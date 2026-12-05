using System.Text.Json;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>
/// Writes the rules of NetLens to the Windows Filtering Platform in two phases (T-21).
/// Phase 1 puts the new filters in a dynamic session. They go away when the session closes.
/// Phase 2 (Keep) writes all filters to the persistent store in one transaction, then closes the dynamic session.
/// </summary>
public interface IWfpEngine : IDisposable
{
    /// <summary>True when a dynamic session is open and waits for Keep or Abort.</summary>
    bool HasTrial { get; }

    /// <summary>Applies the rules for a trial. The critical allow group is always in the trial.</summary>
    Task ApplyDynamicAsync(IReadOnlyList<WfpRule> rules, IReadOnlyList<WfpRule> criticalRules, CancellationToken cancellationToken = default);

    /// <summary>Writes the rules of the trial to the persistent store, then closes the dynamic session.</summary>
    Task CommitPersistentAsync(CancellationToken cancellationToken = default);

    /// <summary>Closes the dynamic session. The persistent store does not change.</summary>
    Task AbortDynamicAsync();

    /// <summary>Deletes the filters, then the sublayer, then the provider (T-22).</summary>
    Task RemoveAllNetLensObjectsAsync(CancellationToken cancellationToken = default);

    /// <summary>Reads the rules that are in the persistent store. The critical allow group is not in the result.</summary>
    Task<IReadOnlyList<WfpRule>> ReadPersistentRulesAsync(CancellationToken cancellationToken = default);
}

public sealed class WfpEngine : IWfpEngine
{
    private readonly IWfpApi _api;
    private readonly object _gate = new();
    private IWfpSession? _trial;
    private List<WfpRule> _trialRules = [];
    private List<WfpRule> _trialCritical = [];

    public WfpEngine(IWfpApi api)
    {
        _api = api;
    }

    public bool HasTrial
    {
        get
        {
            lock (_gate)
            {
                return _trial is not null;
            }
        }
    }

    public Task ApplyDynamicAsync(IReadOnlyList<WfpRule> rules, IReadOnlyList<WfpRule> criticalRules, CancellationToken cancellationToken = default) =>
        Task.Run(() => ApplyDynamic(rules, criticalRules, cancellationToken), cancellationToken);

    public Task CommitPersistentAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => CommitPersistent(cancellationToken), cancellationToken);

    public Task AbortDynamicAsync() => Task.Run(CloseTrial);

    public Task RemoveAllNetLensObjectsAsync(CancellationToken cancellationToken = default) =>
        Task.Run(() => RemoveAll(cancellationToken), cancellationToken);

    public Task<IReadOnlyList<WfpRule>> ReadPersistentRulesAsync(CancellationToken cancellationToken = default) =>
        Task.Run<IReadOnlyList<WfpRule>>(ReadPersistent, cancellationToken);

    public void Dispose() => CloseTrial();

    private void ApplyDynamic(IReadOnlyList<WfpRule> rules, IReadOnlyList<WfpRule> criticalRules, CancellationToken ct)
    {
        lock (_gate)
        {
            CloseTrialLocked();
            ct.ThrowIfCancellationRequested();
            var existing = ReadPersistent();
            var persistentCritical = ReadPersistentCritical();

            // The trial adds only what the persistent store does not have. A removal or a disable takes effect at Keep.
            var pending = new List<WfpRule>();
            pending.AddRange(criticalRules.Where(r => r.Enabled && !persistentCritical.Contains(r)));
            pending.AddRange(rules.Where(r => r.Enabled && !existing.Contains(r)));

            ct.ThrowIfCancellationRequested();
            EnsureObjects();
            var session = _api.Open(dynamic: true);
            try
            {
                session.BeginTransaction();
                try
                {
                    foreach (var rule in pending)
                    {
                        foreach (var spec in WfpFilterMapper.Map(rule, persistent: false))
                        {
                            session.AddFilter(spec, persistent: false);
                        }
                    }

                    session.Commit();
                }
                catch
                {
                    session.Abort();
                    throw;
                }
            }
            catch
            {
                session.Dispose();
                throw;
            }

            _trial = session;
            _trialRules = [.. rules];
            _trialCritical = [.. criticalRules];
        }
    }

    /// <summary>Makes the provider and the sublayer first. The dynamic filters refer to them, and they must stay when the dynamic session closes.</summary>
    private void EnsureObjects()
    {
        using var store = _api.Open(dynamic: false);
        store.BeginTransaction();
        try
        {
            store.EnsureProviderAndSubLayer();
            store.Commit();
        }
        catch
        {
            store.Abort();
            throw;
        }
    }

    private void CommitPersistent(CancellationToken ct)
    {
        lock (_gate)
        {
            if (_trial is null)
            {
                throw new InvalidOperationException("There is no trial to keep.");
            }

            ct.ThrowIfCancellationRequested();
            using (var store = _api.Open(dynamic: false))
            {
                store.BeginTransaction();
                try
                {
                    store.EnsureProviderAndSubLayer();
                    foreach (var old in store.EnumFilters().Where(f => f.Persistent))
                    {
                        store.DeleteFilter(old.Key);
                    }

                    foreach (var rule in _trialCritical.Concat(_trialRules))
                    {
                        foreach (var spec in WfpFilterMapper.Map(rule, persistent: true))
                        {
                            store.AddFilter(spec, persistent: true);
                        }
                    }

                    store.Commit();
                }
                catch
                {
                    store.Abort();
                    throw;
                }
            }

            CloseTrialLocked();
        }
    }

    private void RemoveAll(CancellationToken ct)
    {
        lock (_gate)
        {
            CloseTrialLocked();
            ct.ThrowIfCancellationRequested();
            using var store = _api.Open(dynamic: false);
            store.BeginTransaction();
            try
            {
                foreach (var filter in store.EnumFilters())
                {
                    store.DeleteFilter(filter.Key);
                }

                store.DeleteSubLayer();
                store.DeleteProvider();
                store.Commit();
            }
            catch
            {
                store.Abort();
                throw;
            }
        }
    }

    private List<WfpRule> ReadPersistent() =>
        ReadStored().Where(r => !CriticalWhitelistBuilder.IsCriticalId(r.Id)).ToList();

    private List<WfpRule> ReadPersistentCritical() =>
        ReadStored().Where(r => CriticalWhitelistBuilder.IsCriticalId(r.Id)).ToList();

    private List<WfpRule> ReadStored()
    {
        using var session = _api.Open(dynamic: false);
        var seen = new HashSet<Guid>();
        var result = new List<WfpRule>();
        foreach (var filter in session.EnumFilters().Where(f => f.Persistent))
        {
            WfpRule rule;
            try
            {
                rule = WfpJson.DeserializeRule(filter.ProviderData);
            }
            catch (JsonException)
            {
                continue; // A filter with unknown data is not a rule of this program version.
            }

            if (seen.Add(rule.Id))
            {
                result.Add(rule);
            }
        }

        return result;
    }

    private void CloseTrial()
    {
        lock (_gate)
        {
            CloseTrialLocked();
        }
    }

    private void CloseTrialLocked()
    {
        _trial?.Dispose();
        _trial = null;
        _trialRules = [];
        _trialCritical = [];
    }
}
