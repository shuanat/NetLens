using NetLens.Core.Firewall.Service;
using NetLens.Core.Models;

namespace NetLens.Core.Changes.Ipc;

/// <summary>
/// The logic of the helper process. It treats the client as not trusted: it reads the network itself,
/// validates the operations again, and builds the plan and the rollback itself.
/// </summary>
public sealed class HelperHost(Func<NetworkSnapshot> readState, INetworkMutationBackend backend, TimeProvider? timeProvider = null, IWfpServiceBridge? wfpBridge = null)
{
    public static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(15);

    public const int ExitOk = 0;
    public const int ExitRejected = 1;
    public const int ExitProtocolError = 5;
    public const int ExitFailed = 6;

    /// <summary>Handle one change on <paramref name="pipe"/>. Returns an exit code. It returns only after any rollback ends.</summary>
    public async Task<int> RunAsync(Stream pipe, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(pipe);

        HelperMessage first;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(RequestTimeout);
            first = await HelperProtocol.ReadAsync(pipe, timeout.Token).ConfigureAwait(false)
                ?? throw new InvalidDataException("The first message is missing.");
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or OperationCanceledException or EndOfStreamException)
        {
            return ExitProtocolError;
        }

        if (first is WfpApplyRequest or WfpRemoveAllRequest or WfpSetMonitoringRequest)
        {
            return await RunWfpAsync(pipe, first, cancellationToken).ConfigureAwait(false);
        }

        if (first is not ApplyRequest request)
        {
            return ExitProtocolError;
        }

        if (request.AutoRollbackSeconds is { } seconds
            && (seconds < HelperProtocol.MinAutoRollbackSeconds || seconds > HelperProtocol.MaxAutoRollbackSeconds))
        {
            await TrySendAsync(pipe, new PlanRejected([new ValidationIssue(-1, Severity.Error, Msg.Of("H.BadRollbackTime"))])).ConfigureAwait(false);
            return ExitRejected;
        }

        ChangePlan plan;
        try
        {
            var state = await Task.Run(readState, CancellationToken.None).ConfigureAwait(false);
            plan = ChangePlanner.Plan(state, request.Operations);
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or Microsoft.Management.Infrastructure.CimException)
        {
            await TrySendAsync(pipe, new PlanRejected([new ValidationIssue(-1, Severity.Error, Msg.Of("H.ReadFailed", ex.Message))])).ConfigureAwait(false);
            return ExitFailed;
        }

        if (plan.HasErrors)
        {
            await TrySendAsync(pipe, new PlanRejected(plan.Issues)).ConfigureAwait(false);
            return ExitRejected;
        }

        var executor = new ChangeExecutor(backend, timeProvider);
        var after = await executor.ApplyAsync(plan, request.AutoRollbackSeconds is { } s ? TimeSpan.FromSeconds(s) : null, CancellationToken.None).ConfigureAwait(false);

        // Start to listen before the first write. If the client has already gone, the write fails and the rollback starts.
        if (after == ExecutionState.AwaitingConfirmation)
        {
            _ = ListenAsync(pipe, executor);
        }

        if (!await TrySendAsync(pipe, new Applied(after, plan.PreviewCommands)).ConfigureAwait(false) && after == ExecutionState.AwaitingConfirmation)
        {
            await executor.ConnectionLostAsync().ConfigureAwait(false);
        }

        // The rollback uses no cancellation token. The process stays until the final state.
        var result = await executor.Completion.ConfigureAwait(false);
        await TrySendAsync(pipe, new FinalResult(result)).ConfigureAwait(false);
        return ExitOk;
    }

    /// <summary>
    /// Sends one typed command to the service and returns its answer. The helper forwards only the three commands that the
    /// control pipe allows, and it passes only three types of answer back. It treats the client as not trusted.
    /// </summary>
    private async Task<int> RunWfpAsync(Stream pipe, HelperMessage request, CancellationToken cancellationToken)
    {
        ServiceMessage command = request switch
        {
            WfpApplyRequest apply => new ApplyWfpPlanRequest(apply.Operations, apply.AutoRollbackSeconds),
            WfpSetMonitoringRequest monitoring => new SetDropMonitoringRequest(monitoring.Enabled),
            _ => new RemoveAllNetLensObjectsRequest(),
        };

        ServiceMessage answer;
        if (wfpBridge is null)
        {
            answer = new ErrorResponse(ServiceErrors.Unavailable);
        }
        else
        {
            try
            {
                answer = await wfpBridge.SendAsync(command, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or TimeoutException)
            {
                answer = new ErrorResponse(ServiceErrors.Failed);
            }

            if (answer is not (ApplyOutcome or OkResponse or ErrorResponse))
            {
                answer = new ErrorResponse(ServiceErrors.Failed);
            }
        }

        return await TrySendAsync(pipe, new WfpServiceAnswer(answer)).ConfigureAwait(false) ? ExitOk : ExitProtocolError;
    }

    /// <summary>Wait for Confirm or Rollback. A closed stream, an I/O error, or bad data before the answer starts the automatic rollback.</summary>
    private static async Task ListenAsync(Stream pipe, ChangeExecutor executor)
    {
        try
        {
            var message = await HelperProtocol.ReadAsync(pipe, CancellationToken.None).ConfigureAwait(false);
            switch (message)
            {
                case ConfirmRequest:
                    executor.Confirm();
                    break;
                case RollbackRequest:
                    await executor.RollbackAsync().ConfigureAwait(false);
                    break;
                default:
                    await executor.ConnectionLostAsync().ConfigureAwait(false);
                    break;
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ObjectDisposedException or OperationCanceledException)
        {
            await executor.ConnectionLostAsync().ConfigureAwait(false);
        }
    }

    private static async Task<bool> TrySendAsync(Stream pipe, HelperMessage message)
    {
        try
        {
            await HelperProtocol.WriteAsync(pipe, message, CancellationToken.None).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            return false;
        }
    }
}
