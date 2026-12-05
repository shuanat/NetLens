namespace NetLens.Core.Changes;

/// <summary>Writes one operation to the network. An operation must succeed completely or throw. It must not stay half done.</summary>
public interface INetworkMutationBackend
{
    Task ApplyAsync(NetworkOperation operation, CancellationToken cancellationToken);
}

/// <summary>The state of one change. The first four states are not final.</summary>
public enum ExecutionState
{
    NotStarted,
    Applying,
    AwaitingConfirmation,
    RollingBack,
    Confirmed,
    RolledBack,
    AutoRolledBack,
    Failed,
}

/// <summary>The final result of one change. The UI writes it to the journal.</summary>
/// <param name="State">Confirmed, RolledBack, AutoRolledBack, or Failed.</param>
/// <param name="AppliedCount">How many operations the backend applied before the end.</param>
/// <param name="ApplyError">The error of the operation that failed. Null if no operation failed.</param>
/// <param name="RollbackErrors">The errors of the inverse operations that failed.</param>
/// <param name="RollbackIncomplete">True if the program could not undo every applied operation. The user must check the network.</param>
public sealed record ExecutionResult(
    ExecutionState State,
    int AppliedCount,
    Msg? ApplyError,
    IReadOnlyList<Msg> RollbackErrors,
    bool RollbackIncomplete);

/// <summary>
/// Runs a <see cref="ChangePlan"/> and keeps the automatic rollback timer (F-15).
/// One object runs one change. Exactly one outcome wins: confirm, manual rollback, or automatic rollback.
/// The rollback never uses a cancellation token. A lost connection does not cancel it.
/// </summary>
public sealed class ChangeExecutor(INetworkMutationBackend backend, TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private readonly Lock gate = new();
    private readonly TaskCompletionSource<ExecutionResult> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private ExecutionState state = ExecutionState.NotStarted;
    private ChangePlan? plan;
    private int applied;
    private ITimer? timer;
    private Msg? applyError;
    private bool failedOperationIsMultiStep;

    public ExecutionState State
    {
        get { lock (gate) { return state; } }
    }

    /// <summary>Completes when the change has a final result.</summary>
    public Task<ExecutionResult> Completion => completion.Task;

    /// <summary>
    /// Apply the plan. If <paramref name="autoRollbackAfter"/> is null, the change is confirmed when all operations succeed.
    /// Otherwise the state becomes AwaitingConfirmation and the timer starts.
    /// Returns the state at the end of the apply phase.
    /// If an operation fails, the program undoes only the operations that it applied before.
    /// </summary>
    public async Task<ExecutionState> ApplyAsync(ChangePlan changePlan, TimeSpan? autoRollbackAfter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(changePlan);
        lock (gate)
        {
            if (state != ExecutionState.NotStarted)
            {
                throw new InvalidOperationException("This executor already ran a change. Create a new executor.");
            }

            state = ExecutionState.Applying;
            plan = changePlan;
        }

        if (changePlan.HasErrors || changePlan.StepRollbacks.Count != changePlan.Operations.Count)
        {
            Finish(ExecutionState.Failed, Msg.Of("E.InvalidPlan"), [], incomplete: false);
            return (await completion.Task.ConfigureAwait(false)).State;
        }

        for (var i = 0; i < changePlan.Operations.Count; i++)
        {
            try
            {
                cancellationToken.ThrowIfCancellationRequested();
                await backend.ApplyAsync(changePlan.Operations[i], cancellationToken).ConfigureAwait(false);
                applied = i + 1;
            }
            catch (Exception ex)
            {
                applyError = Msg.Of("E.OpFailed", i + 1, ex.Message);

                // A multi-step operation can stop half done. Its inverse restores the whole configuration, so run it too.
                failedOperationIsMultiStep = IsMultiStep(changePlan.Operations[i]);
                await RollBackAsync(ExecutionState.Failed).ConfigureAwait(false);
                return (await completion.Task.ConfigureAwait(false)).State;
            }
        }

        if (autoRollbackAfter is null)
        {
            lock (gate)
            {
                state = ExecutionState.Confirmed;
            }

            Finish(ExecutionState.Confirmed, null, [], incomplete: false);
            return (await completion.Task.ConfigureAwait(false)).State;
        }

        lock (gate)
        {
            state = ExecutionState.AwaitingConfirmation;
            timer = clock.CreateTimer(_ => _ = RollBackAsync(ExecutionState.AutoRolledBack), null, autoRollbackAfter.Value, Timeout.InfiniteTimeSpan);
        }

        return ExecutionState.AwaitingConfirmation;
    }

    /// <summary>Keep the change. Returns false if the change already has another outcome.</summary>
    public bool Confirm()
    {
        lock (gate)
        {
            if (state != ExecutionState.AwaitingConfirmation)
            {
                return false;
            }

            state = ExecutionState.Confirmed;
        }

        Finish(ExecutionState.Confirmed, null, [], incomplete: false);
        return true;
    }

    /// <summary>Undo the change now. Returns false if the change already has another outcome.</summary>
    public async Task<bool> RollbackAsync() => await RollBackAsync(ExecutionState.RolledBack).ConfigureAwait(false);

    /// <summary>The client did not confirm and the connection closed. This starts the automatic rollback.</summary>
    public async Task<bool> ConnectionLostAsync() => await RollBackAsync(ExecutionState.AutoRolledBack).ConfigureAwait(false);

    /// <summary>
    /// A multi-step operation can stop half done: a static configuration, DHCP, or a persistent route (two stores).
    /// </summary>
    private static bool IsMultiStep(NetworkOperation operation) => operation switch
    {
        SetStaticIpOperation or EnableDhcpOperation => true,
        AddRouteOperation { IsPersistent: true } or UpdateRouteOperation { IsPersistent: true } or DeleteRouteOperation { IsPersistent: true } => true,
        _ => false,
    };

    private async Task<bool> RollBackAsync(ExecutionState finalState)
    {
        lock (gate)
        {
            // Failed comes from the apply loop (state Applying). The other outcomes need AwaitingConfirmation.
            var expected = finalState == ExecutionState.Failed ? ExecutionState.Applying : ExecutionState.AwaitingConfirmation;
            if (state != expected)
            {
                return false;
            }

            state = ExecutionState.RollingBack;
        }

        var errors = new List<Msg>();
        var incomplete = false;
        var steps = plan!.StepRollbacks;
        for (var i = (failedOperationIsMultiStep ? applied : applied - 1); i >= 0; i--)
        {
            if (steps[i] is not { } inverse)
            {
                incomplete = true;
                errors.Add(Msg.Of("E.NoInverse", i + 1));
                continue;
            }

            try
            {
                await backend.ApplyAsync(inverse, CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                incomplete = true;
                errors.Add(Msg.Of("E.UndoFailed", i + 1, ex.Message));
            }
        }

        Finish(finalState, applyError, errors, incomplete);
        return true;
    }

    private void Finish(ExecutionState finalState, Msg? error, IReadOnlyList<Msg> rollbackErrors, bool incomplete)
    {
        ITimer? toDispose;
        lock (gate)
        {
            state = finalState;
            toDispose = timer;
            timer = null;
        }

        toDispose?.Dispose();
        completion.TrySetResult(new ExecutionResult(finalState, applied, error, rollbackErrors, incomplete));
    }
}
