using NetLens.Core.Models;

namespace NetLens.Core.Changes.Ipc;

/// <summary>
/// The logic of the helper process. It treats the client as not trusted: it reads the network itself,
/// validates the operations again, and builds the plan and the rollback itself.
/// </summary>
public sealed class HelperHost(Func<NetworkSnapshot> readState, INetworkMutationBackend backend, TimeProvider? timeProvider = null)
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

        ApplyRequest request;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(RequestTimeout);
            request = await HelperProtocol.ReadAsync(pipe, timeout.Token).ConfigureAwait(false) as ApplyRequest
                ?? throw new InvalidDataException("The first message must be an apply request.");
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or OperationCanceledException or EndOfStreamException)
        {
            return ExitProtocolError;
        }

        if (request.AutoRollbackSeconds is { } seconds
            && (seconds < HelperProtocol.MinAutoRollbackSeconds || seconds > HelperProtocol.MaxAutoRollbackSeconds))
        {
            await TrySendAsync(pipe, new PlanRejected([new ValidationIssue(-1, Severity.Error, "The rollback time is not in the allowed range.")])).ConfigureAwait(false);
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
            await TrySendAsync(pipe, new PlanRejected([new ValidationIssue(-1, Severity.Error, "The helper cannot read the network: " + ex.Message)])).ConfigureAwait(false);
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
