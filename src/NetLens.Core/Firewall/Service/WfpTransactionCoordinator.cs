using System.Security.Cryptography;
using System.Text;
using NetLens.Core.Firewall.Wfp;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Core.Firewall.Service;

/// <summary>
/// The logic of one trial transaction in the service (F-15, T-21). At most one trial is active.
/// A trial ends with Keep, with Rollback, when the timer ends, or when the service stops.
/// All state changes go through one lock, so a timer and a Keep cannot run at the same time.
/// </summary>
public sealed class WfpTransactionCoordinator : IDisposable
{
    private readonly IWfpEngine _engine;
    private readonly IWfpStateStore _store;
    private readonly TimeProvider _time;
    private readonly Func<IReadOnlyList<AdapterInfo>> _adapters;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private IReadOnlyList<WfpRule> _rules = [];
    private Trial? _trial;
    private long _nextTrialId;

    public WfpTransactionCoordinator(IWfpEngine engine, IWfpStateStore store, TimeProvider time, Func<IReadOnlyList<AdapterInfo>> adapters)
    {
        _engine = engine;
        _store = store;
        _time = time;
        _adapters = adapters;
    }

    private sealed record Trial(long Id, string Token, IReadOnlyList<WfpRule> Rules, DateTimeOffset Deadline, ITimer Timer);

    /// <summary>
    /// Loads the rules from the state file. If the file is missing or not valid, the service reads the enabled rules from the WFP store.
    /// A damaged file then does not hide the active rules.
    /// </summary>
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _rules = _store.Load()?.Rules ?? await _engine.ReadPersistentRulesAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    public IReadOnlyList<WfpRule> GetRules() => _rules;

    public (bool Active, int SecondsLeft) GetTrialState()
    {
        var trial = _trial;
        return trial is null ? (false, 0) : (true, Math.Max(0, (int)Math.Ceiling((trial.Deadline - _time.GetUtcNow()).TotalSeconds)));
    }

    /// <summary>Plans again, writes the dynamic filters, and starts the timer. A plan with errors changes nothing.</summary>
    public async Task<ServiceMessage> ApplyAsync(IReadOnlyList<WfpOperation> operations, int autoRollbackSeconds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(operations);
        if (autoRollbackSeconds is < ServiceProtocol.MinAutoRollbackSeconds or > ServiceProtocol.MaxAutoRollbackSeconds)
        {
            return new ErrorResponse(ServiceErrors.BadSeconds);
        }

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_trial is not null)
            {
                return new ErrorResponse(ServiceErrors.Busy);
            }

            var adapters = _adapters();
            var known = adapters.Select(a => a.InterfaceLuid).ToHashSet();
            var before = new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, _time.GetUtcNow(), _rules, null);
            var plan = FirewallChangePlanner.Plan(before, operations, known);
            if (plan.HasErrors)
            {
                return new ApplyOutcome(plan.Issues, plan.PreviewLines, null, 0);
            }

            await _engine.ApplyDynamicAsync(plan.ExpectedRules, CriticalWhitelistBuilder.Build(adapters), cancellationToken).ConfigureAwait(false);

            var id = ++_nextTrialId;
            var token = RandomNumberGenerator.GetHexString(64);
            var timer = _time.CreateTimer(_ => _ = ExpireAsync(id), null, TimeSpan.FromSeconds(autoRollbackSeconds), Timeout.InfiniteTimeSpan);
            _trial = new Trial(id, token, plan.ExpectedRules, _time.GetUtcNow().AddSeconds(autoRollbackSeconds), timer);
            return new ApplyOutcome(plan.Issues, plan.PreviewLines, token, autoRollbackSeconds);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Writes the rules of the trial to the persistent store. A wrong token changes nothing.</summary>
    public async Task<ServiceMessage> KeepAsync(string confirmToken, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (CheckToken(confirmToken) is { } error)
            {
                return error;
            }

            var trial = _trial!;
            await _engine.CommitPersistentAsync(cancellationToken).ConfigureAwait(false);
            ClearTrial();
            _rules = trial.Rules;
            _store.Save(new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, _time.GetUtcNow(), _rules, null));
            return new OkResponse();
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<ServiceMessage> RollbackAsync(string confirmToken, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (CheckToken(confirmToken) is { } error)
            {
                return error;
            }

            await AbortLockedAsync().ConfigureAwait(false);
            return new OkResponse();
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Ends an active trial. The service calls this when it stops.</summary>
    public async Task StopAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await AbortLockedAsync().ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>Ends an active trial, deletes all objects of NetLens from the WFP store (T-22), and clears the saved rules.</summary>
    public async Task<ServiceMessage> RemoveAllAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ClearTrial();
            await _engine.RemoveAllNetLensObjectsAsync(cancellationToken).ConfigureAwait(false);
            _rules = [];
            _store.Delete();
            return new OkResponse();
        }
        finally
        {
            _gate.Release();
        }
    }

    public void Dispose()
    {
        ClearTrial();
        _gate.Dispose();
    }

    private ErrorResponse? CheckToken(string given)
    {
        if (_trial is not { } trial)
        {
            return new ErrorResponse(ServiceErrors.NoTransaction);
        }

        var ok = CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(trial.Token), Encoding.UTF8.GetBytes(given ?? string.Empty));
        return ok ? null : new ErrorResponse(ServiceErrors.BadToken);
    }

    private async Task AbortLockedAsync()
    {
        if (_trial is null)
        {
            return;
        }

        ClearTrial(); // The token dies first. A failed abort must not leave a valid token.
        await _engine.AbortDynamicAsync().ConfigureAwait(false);
    }

    private async Task ExpireAsync(long id)
    {
        try
        {
            await _gate.WaitAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        try
        {
            if (_trial?.Id == id)
            {
                await AbortLockedAsync().ConfigureAwait(false);
            }
        }
        catch (Exception)
        {
            // The engine closes the dynamic session on Dispose, and Windows removes it when the process ends.
        }
        finally
        {
            _gate.Release();
        }
    }

    private void ClearTrial()
    {
        _trial?.Timer.Dispose();
        _trial = null;
    }
}
