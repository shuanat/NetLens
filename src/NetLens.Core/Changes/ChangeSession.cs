using System.ComponentModel;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

public enum SessionStartOutcome
{
    /// <summary>The helper applied the change. The session is in AwaitingConfirmation or in a final state.</summary>
    Started,

    /// <summary>The helper refused the plan. Nothing changed.</summary>
    Rejected,

    /// <summary>The user declined the administrator prompt. Nothing changed.</summary>
    Cancelled,

    /// <summary>The program could not save the snapshot, start the helper, or talk to it.</summary>
    Failed,
}

public sealed record SessionStart(SessionStartOutcome Outcome, IReadOnlyList<ValidationIssue> Issues, string? Message);

/// <summary>
/// The UI side of one change (F-13, F-14, F-15): it saves the snapshot, starts the helper,
/// sends the operations, and writes the journal. The snapshot store and the journal stay in the profile of the normal user.
/// </summary>
public sealed class ChangeSession(
    SnapshotStore snapshots,
    ChangeJournal journal,
    Func<CancellationToken, Task<HelperClient>> launchHelper,
    TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;
    private readonly TaskCompletionSource<ExecutionResult> completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Lock gate = new();
    private HelperClient? client;
    private ExecutionState state = ExecutionState.NotStarted;
    private Guid changeId;
    private string? snapshotBeforeId;
    private string operationText = string.Empty;

    public Guid ChangeId => changeId;

    public string? SnapshotBeforeId => snapshotBeforeId;

    /// <summary>The time when the automatic rollback starts. Null if there is no timer.</summary>
    public DateTimeOffset? AutoRollbackAt { get; private set; }

    /// <summary>A problem with the journal file. The result of the change is still valid.</summary>
    public string? JournalError { get; private set; }

    public ExecutionState State
    {
        get { lock (gate) { return state; } }
    }

    public event Action<ExecutionState>? StateChanged;

    /// <summary>Completes with the final result. The journal has the final entry before it completes.</summary>
    public Task<ExecutionResult> Completion => completion.Task;

    public async Task<SessionStart> StartAsync(NetworkSnapshot before, ChangePlan plan, TimeSpan? autoRollbackAfter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(plan);
        lock (gate)
        {
            if (state != ExecutionState.NotStarted)
            {
                throw new InvalidOperationException("This session already ran a change.");
            }

            state = ExecutionState.Applying;
        }

        if (plan.HasErrors)
        {
            return Stop(new SessionStart(SessionStartOutcome.Rejected, plan.Issues, null));
        }

        changeId = Guid.NewGuid();
        operationText = string.Join("; ", plan.PreviewCommands);

        // F-13: no write without a snapshot of the old state.
        try
        {
            snapshotBeforeId = snapshots.Save(before);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Stop(new SessionStart(SessionStartOutcome.Failed, [], "The program cannot save the snapshot: " + ex.Message));
        }

        try
        {
            client = await launchHelper(cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return Stop(new SessionStart(SessionStartOutcome.Cancelled, [], null));
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException or TimeoutException or UnauthorizedAccessException)
        {
            return Stop(new SessionStart(SessionStartOutcome.Failed, [], "The program cannot start the helper: " + ex.Message));
        }

        HelperMessage answer;
        try
        {
            answer = await client.ApplyAsync(plan.Operations, autoRollbackAfter, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException)
        {
            // The helper rolls back by itself when the connection closes before the answer.
            await client.DisposeAsync().ConfigureAwait(false);
            await FinishAsync(new ExecutionResult(ExecutionState.Failed, 0, "The connection to the helper failed: " + ex.Message, [], RollbackIncomplete: false)).ConfigureAwait(false);
            return new SessionStart(SessionStartOutcome.Failed, [], "The connection to the helper failed: " + ex.Message);
        }

        if (answer is PlanRejected rejected)
        {
            await client.DisposeAsync().ConfigureAwait(false);
            return Stop(new SessionStart(SessionStartOutcome.Rejected, rejected.Issues, null));
        }

        var applied = (Applied)answer;
        Append(ChangeStatus.Applied, null);
        if (autoRollbackAfter is { } after)
        {
            AutoRollbackAt = clock.GetUtcNow() + after;
        }

        SetState(applied.State);
        _ = WatchAsync();
        return new SessionStart(SessionStartOutcome.Started, [], null);
    }

    /// <summary>Keep the change. The final result arrives through <see cref="Completion"/>.</summary>
    public Task ConfirmAsync() => client is { } c ? c.ConfirmAsync(CancellationToken.None) : Task.CompletedTask;

    /// <summary>Undo the change now. The final result arrives through <see cref="Completion"/>.</summary>
    public Task RollbackAsync() => client is { } c ? c.RollbackAsync(CancellationToken.None) : Task.CompletedTask;

    private async Task WatchAsync()
    {
        ExecutionResult result;
        try
        {
            result = await client!.WaitForResultAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException)
        {
            // The helper process ended before it sent the result. The helper rolls back before it ends, but the program did not see the end.
            result = new ExecutionResult(ExecutionState.Failed, 0, "The helper closed the connection before it sent the result: " + ex.Message, [], RollbackIncomplete: true);
        }

        await client!.DisposeAsync().ConfigureAwait(false);
        await FinishAsync(result).ConfigureAwait(false);
    }

    private Task FinishAsync(ExecutionResult result)
    {
        var errors = string.Join(" ", new[] { result.ApplyError }.Concat(result.RollbackErrors).Where(e => !string.IsNullOrEmpty(e)));
        Append(result.State switch
        {
            ExecutionState.Confirmed => ChangeStatus.Confirmed,
            ExecutionState.RolledBack => ChangeStatus.RolledBack,
            ExecutionState.AutoRolledBack => ChangeStatus.AutoRolledBack,
            _ => ChangeStatus.Failed,
        }, errors.Length == 0 ? null : errors);
        SetState(result.State);
        completion.TrySetResult(result);
        return Task.CompletedTask;
    }

    private SessionStart Stop(SessionStart start)
    {
        // Nothing was written to the network. The session ends without a journal entry.
        SetState(ExecutionState.Failed);
        completion.TrySetResult(new ExecutionResult(ExecutionState.Failed, 0, start.Message, [], RollbackIncomplete: false));
        return start;
    }

    private void Append(ChangeStatus status, string? error)
    {
        try
        {
            journal.Append(changeId, operationText, snapshotBeforeId, status, error);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            JournalError = ex.Message;
        }
    }

    private void SetState(ExecutionState next)
    {
        lock (gate)
        {
            state = next;
        }

        StateChanged?.Invoke(next);
    }
}
