using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.Core.Firewall.Service;

/// <summary>Sends commands to the control pipe. Each call needs administrator rights (N-02). A null answer means that the user declined UAC.</summary>
public interface IWfpAdminChannel
{
    Task<ServiceMessage?> ApplyAsync(IReadOnlyList<WfpOperation> operations, int autoRollbackSeconds, CancellationToken cancellationToken);

    Task<ServiceMessage?> RemoveAllAsync(CancellationToken cancellationToken);

    Task<ServiceMessage?> SetMonitoringAsync(bool enabled, CancellationToken cancellationToken);
}

/// <summary>The real channel. It starts <c>NetLens.Helper</c> with UAC, and the helper forwards the command to the service.</summary>
public sealed class HelperAdminChannel : IWfpAdminChannel
{
    public Task<ServiceMessage?> ApplyAsync(IReadOnlyList<WfpOperation> operations, int autoRollbackSeconds, CancellationToken cancellationToken) =>
        SendAsync(new WfpApplyRequest(operations, autoRollbackSeconds), cancellationToken);

    public Task<ServiceMessage?> RemoveAllAsync(CancellationToken cancellationToken) => SendAsync(new WfpRemoveAllRequest(), cancellationToken);

    public Task<ServiceMessage?> SetMonitoringAsync(bool enabled, CancellationToken cancellationToken) =>
        SendAsync(new WfpSetMonitoringRequest(enabled), cancellationToken);

    private static async Task<ServiceMessage?> SendAsync(HelperMessage request, CancellationToken cancellationToken)
    {
        HelperClient client;
        try
        {
            client = await HelperClient.LaunchAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (Exception ex) when (ex is IOException or System.ComponentModel.Win32Exception or InvalidOperationException or TimeoutException or UnauthorizedAccessException)
        {
            return new ErrorResponse(ServiceErrors.Failed);
        }

        await using (client.ConfigureAwait(false))
        {
            try
            {
                return await client.SendWfpAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException)
            {
                return new ErrorResponse(ServiceErrors.Failed);
            }
        }
    }
}

public enum TrialStartOutcome
{
    Started,

    /// <summary>The user declined the UAC prompt. Nothing changed.</summary>
    Cancelled,

    /// <summary>The service refused the plan. Nothing changed.</summary>
    Rejected,

    /// <summary>A trial is active. Keep it or roll it back first.</summary>
    Busy,

    /// <summary>The service is not installed or does not run. The program did not ask for UAC.</summary>
    Unavailable,

    Failed,
}

public sealed record TrialStart(TrialStartOutcome Outcome, IReadOnlyList<ValidationIssue> Issues, Msg? Message);

public enum TrialEndOutcome
{
    Confirmed,
    RolledBack,

    /// <summary>The timer ended, or the service stopped. The service closed the dynamic session.</summary>
    AutoRolledBack,

    /// <summary>The service could not do the request. The trial can still be active.</summary>
    Failed,
}

public sealed record TrialEnd(TrialEndOutcome Outcome, Msg? Message);

public enum AdminOutcome
{
    Done,
    Cancelled,
    Unavailable,
    Busy,
    Failed,
}

public sealed record AdminResult(AdminOutcome Outcome, Msg? Message);

/// <summary>
/// The flow of one trial of firewall rules on the UI side (F-15, T-21): the preview comes before this class.
/// Apply (UAC) gives a token. Keep and Rollback use the token on the user pipe (no second UAC). Each step goes to the journal.
/// </summary>
public sealed class WfpTrialController
{
    private readonly WfpServiceClient _client;
    private readonly IWfpAdminChannel _admin;
    private readonly ChangeJournal _journal;
    private readonly TimeProvider _time;
    private string? _token;
    private Guid _changeId;
    private string _operationText = string.Empty;
    private DateTimeOffset _deadline;

    public WfpTrialController(WfpServiceClient client, IWfpAdminChannel admin, ChangeJournal journal, TimeProvider? time = null)
    {
        _client = client;
        _admin = admin;
        _journal = journal;
        _time = time ?? TimeProvider.System;
    }

    public bool IsActive => _token is not null;

    /// <summary>A problem with the journal file. The result of the change is still valid.</summary>
    public string? JournalError { get; private set; }

    public int SecondsLeft => IsActive ? Math.Max(0, (int)Math.Ceiling((_deadline - _time.GetUtcNow()).TotalSeconds)) : 0;

    public async Task<TrialStart> StartAsync(WfpChangePlan plan, int autoRollbackSeconds, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(plan);
        if (plan.HasErrors)
        {
            return new TrialStart(TrialStartOutcome.Rejected, plan.Issues, null);
        }

        if (IsActive)
        {
            return new TrialStart(TrialStartOutcome.Busy, [], Msg.Of("W.Busy"));
        }

        // Do not ask for UAC when the service cannot take the command.
        var (state, status) = await _client.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        if (state != WfpServiceState.Running)
        {
            return new TrialStart(TrialStartOutcome.Unavailable, [], Msg.Of("W.Unavailable"));
        }

        if (status?.TransactionActive == true)
        {
            return new TrialStart(TrialStartOutcome.Busy, [], Msg.Of("W.Busy"));
        }

        var answer = await _admin.ApplyAsync(plan.Operations, autoRollbackSeconds, cancellationToken).ConfigureAwait(false);
        switch (answer)
        {
            case null:
                return new TrialStart(TrialStartOutcome.Cancelled, [], null);
            case ApplyOutcome { ConfirmToken: null } rejected:
                return new TrialStart(TrialStartOutcome.Rejected, rejected.Issues, null);
            case ApplyOutcome outcome:
                _token = outcome.ConfirmToken;
                _changeId = Guid.NewGuid();
                _operationText = "WFP: " + string.Join("; ", plan.PreviewLines);
                _deadline = _time.GetUtcNow().AddSeconds(autoRollbackSeconds);
                Append(ChangeStatus.Applied, null);
                return new TrialStart(TrialStartOutcome.Started, outcome.Issues, null);
            case ErrorResponse error:
                return new TrialStart(error.Code switch
                {
                    ServiceErrors.Busy => TrialStartOutcome.Busy,
                    ServiceErrors.Unavailable => TrialStartOutcome.Unavailable,
                    _ => TrialStartOutcome.Failed,
                }, [], ErrorText(error.Code));
            default:
                return new TrialStart(TrialStartOutcome.Failed, [], Msg.Of("W.Failed"));
        }
    }

    public Task<TrialEnd> KeepAsync(CancellationToken cancellationToken = default) =>
        EndAsync(token => _client.KeepAsync(token, cancellationToken), TrialEndOutcome.Confirmed, ChangeStatus.Confirmed);

    public Task<TrialEnd> RollbackAsync(CancellationToken cancellationToken = default) =>
        EndAsync(token => _client.RollbackAsync(token, cancellationToken), TrialEndOutcome.RolledBack, ChangeStatus.RolledBack);

    /// <summary>
    /// Asks the service whether the trial still runs. Call it when <see cref="SecondsLeft"/> is 0.
    /// Returns the end when the trial is over (the timer rolled it back), else null.
    /// </summary>
    public async Task<TrialEnd?> PollAsync(CancellationToken cancellationToken = default)
    {
        if (!IsActive)
        {
            return null;
        }

        var (state, status) = await _client.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        if (state == WfpServiceState.Running && status?.TransactionActive == true)
        {
            return null;
        }

        Append(ChangeStatus.AutoRolledBack, null);
        Clear();
        return new TrialEnd(TrialEndOutcome.AutoRolledBack, null);
    }

    /// <summary>Deletes all objects of NetLens from the Windows Filtering Platform (T-22). The command needs UAC.</summary>
    public async Task<AdminResult> RemoveAllAsync(CancellationToken cancellationToken = default)
    {
        if (IsActive)
        {
            return new AdminResult(AdminOutcome.Busy, Msg.Of("W.Busy"));
        }

        var (state, _) = await _client.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        if (state != WfpServiceState.Running)
        {
            return new AdminResult(AdminOutcome.Unavailable, Msg.Of("W.Unavailable"));
        }

        var result = ToAdminResult(await _admin.RemoveAllAsync(cancellationToken).ConfigureAwait(false));
        if (result.Outcome == AdminOutcome.Done)
        {
            _changeId = Guid.NewGuid();
            _operationText = "WFP: remove all objects of NetLens";
            Append(ChangeStatus.Applied, null);
            Append(ChangeStatus.Confirmed, null);
        }

        return result;
    }

    /// <summary>Turns the packet drop monitoring of the service on or off. The command needs UAC.</summary>
    public async Task<AdminResult> SetMonitoringAsync(bool enabled, CancellationToken cancellationToken = default)
    {
        var (state, _) = await _client.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        return state != WfpServiceState.Running
            ? new AdminResult(AdminOutcome.Unavailable, Msg.Of("W.Unavailable"))
            : ToAdminResult(await _admin.SetMonitoringAsync(enabled, cancellationToken).ConfigureAwait(false));
    }

    private async Task<TrialEnd> EndAsync(Func<string, Task<ServiceReply>> send, TrialEndOutcome success, ChangeStatus status)
    {
        if (_token is not { } token)
        {
            return new TrialEnd(TrialEndOutcome.Failed, Msg.Of("W.TrialLost"));
        }

        var reply = await send(token).ConfigureAwait(false);
        switch (reply.Message)
        {
            case OkResponse:
                Append(status, null);
                Clear();
                return new TrialEnd(success, null);
            case ErrorResponse { Code: ServiceErrors.NoTransaction or ServiceErrors.BadToken }:
                // The timer ended before the answer, or another trial replaced this one. The service already rolled back.
                Append(ChangeStatus.AutoRolledBack, null);
                Clear();
                return new TrialEnd(TrialEndOutcome.AutoRolledBack, Msg.Of("W.TrialLost"));
            case ErrorResponse error:
                return new TrialEnd(TrialEndOutcome.Failed, ErrorText(error.Code));
            default:
                // The service did not answer. A stopped service closes its dynamic session, so the trial is over.
                Append(ChangeStatus.AutoRolledBack, null);
                Clear();
                return new TrialEnd(TrialEndOutcome.AutoRolledBack, Msg.Of("W.Unavailable"));
        }
    }

    private static AdminResult ToAdminResult(ServiceMessage? answer) => answer switch
    {
        null => new AdminResult(AdminOutcome.Cancelled, null),
        OkResponse => new AdminResult(AdminOutcome.Done, null),
        ErrorResponse { Code: ServiceErrors.Busy } => new AdminResult(AdminOutcome.Busy, ErrorText(ServiceErrors.Busy)),
        ErrorResponse { Code: ServiceErrors.Unavailable } => new AdminResult(AdminOutcome.Unavailable, ErrorText(ServiceErrors.Unavailable)),
        ErrorResponse error => new AdminResult(AdminOutcome.Failed, ErrorText(error.Code)),
        _ => new AdminResult(AdminOutcome.Failed, Msg.Of("W.Failed")),
    };

    private static Msg ErrorText(string code) => code switch
    {
        ServiceErrors.Busy => Msg.Of("W.Busy"),
        ServiceErrors.Unavailable => Msg.Of("W.Unavailable"),
        ServiceErrors.NoTransaction or ServiceErrors.BadToken => Msg.Of("W.TrialLost"),
        _ => Msg.Of("W.Failed"),
    };

    private void Clear() => _token = null;

    private void Append(ChangeStatus status, string? error)
    {
        try
        {
            _journal.Append(_changeId, _operationText, null, status, error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            JournalError = ex.Message;
        }
    }
}
