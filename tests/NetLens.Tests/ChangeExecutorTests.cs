using System.Net;
using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.Tests;

internal sealed class FakeBackend : INetworkMutationBackend
{
    private readonly object gate = new();
    public List<NetworkOperation> Calls { get; } = [];

    /// <summary>Calls with this number (1-based) throw.</summary>
    public HashSet<int> FailOnCall { get; } = [];

    public Task ApplyAsync(NetworkOperation operation, CancellationToken cancellationToken)
    {
        lock (gate)
        {
            Calls.Add(operation);
            if (FailOnCall.Contains(Calls.Count))
            {
                throw new InvalidOperationException("backend failure");
            }
        }

        return Task.CompletedTask;
    }
}

public class ChangeExecutorTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    private static NetworkSnapshot State() => Make.Snapshot([Make.Adapter(1, dns: ["8.8.8.8"])]);

    /// <summary>A plan with 3 operations: MTU, DNS, and a route. Each has its own inverse.</summary>
    private static ChangePlan ThreeStepPlan()
    {
        var plan = ChangePlanner.Plan(State(),
        [
            new SetInterfaceMtuOperation(1, System.Net.Sockets.AddressFamily.InterNetwork, 1400),
            new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1")]),
            new AddRouteOperation(1, IPAddress.Parse("10.1.0.0"), 16, IPAddress.Parse("192.168.1.1"), 10, false),
        ]);
        Assert.False(plan.HasErrors);
        return plan;
    }

    [Fact]
    public async Task NoTimer_AppliesInOrder_AndConfirms()
    {
        var backend = new FakeBackend();
        var plan = ThreeStepPlan();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        var state = await executor.ApplyAsync(plan, null, CancellationToken.None);

        Assert.Equal(ExecutionState.Confirmed, state);
        Assert.Equal(plan.Operations, backend.Calls);
    }

    [Fact]
    public async Task Timer_ConfirmBeforeTimeout_KeepsChange()
    {
        var backend = new FakeBackend();
        var time = new FakeTimeProvider();
        var executor = new ChangeExecutor(backend, time);
        await executor.ApplyAsync(ThreeStepPlan(), Timeout, CancellationToken.None);

        Assert.Equal(ExecutionState.AwaitingConfirmation, executor.State);
        Assert.True(executor.Confirm());
        time.Advance(Timeout * 2);

        var result = await executor.Completion;
        Assert.Equal(ExecutionState.Confirmed, result.State);
        Assert.Equal(3, backend.Calls.Count);
    }

    [Fact]
    public async Task Timer_Timeout_RollsBackInReverseOrder()
    {
        var backend = new FakeBackend();
        var time = new FakeTimeProvider();
        var plan = ThreeStepPlan();
        var executor = new ChangeExecutor(backend, time);
        await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        time.Advance(Timeout - TimeSpan.FromSeconds(1));
        Assert.Equal(ExecutionState.AwaitingConfirmation, executor.State);
        time.Advance(TimeSpan.FromSeconds(1));

        var result = await executor.Completion;
        Assert.Equal(ExecutionState.AutoRolledBack, result.State);
        Assert.False(result.RollbackIncomplete);
        Assert.Equal(plan.RollbackOperations, backend.Calls.Skip(3));
    }

    [Fact]
    public async Task ConfirmAfterTimeout_ReturnsFalse_AndKeepsRollback()
    {
        var time = new FakeTimeProvider();
        var executor = new ChangeExecutor(new FakeBackend(), time);
        await executor.ApplyAsync(ThreeStepPlan(), Timeout, CancellationToken.None);
        time.Advance(Timeout);
        await executor.Completion;

        Assert.False(executor.Confirm());
        Assert.Equal(ExecutionState.AutoRolledBack, executor.State);
    }

    [Fact]
    public async Task ManualRollback_UndoesChange_OnlyOnce()
    {
        var backend = new FakeBackend();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());
        await executor.ApplyAsync(ThreeStepPlan(), Timeout, CancellationToken.None);

        Assert.True(await executor.RollbackAsync());
        Assert.False(await executor.RollbackAsync());
        Assert.False(await executor.ConnectionLostAsync());

        Assert.Equal(ExecutionState.RolledBack, (await executor.Completion).State);
        Assert.Equal(6, backend.Calls.Count);
    }

    [Fact]
    public async Task ConnectionLost_StartsAutoRollback_EvenWithCancelledToken()
    {
        var backend = new FakeBackend();
        using var cts = new CancellationTokenSource();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());
        await executor.ApplyAsync(ThreeStepPlan(), Timeout, cts.Token);

        await cts.CancelAsync();
        await executor.ConnectionLostAsync();

        var result = await executor.Completion;
        Assert.Equal(ExecutionState.AutoRolledBack, result.State);
        Assert.Equal(6, backend.Calls.Count);
    }

    [Fact]
    public async Task FailureOnSecondOperation_UndoesOnlyTheFirst()
    {
        var backend = new FakeBackend();
        backend.FailOnCall.Add(2);
        var plan = ThreeStepPlan();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        var state = await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        Assert.Equal(ExecutionState.Failed, state);
        var result = await executor.Completion;
        Assert.Contains("Operation 2", result.ApplyError!.English, StringComparison.Ordinal);
        Assert.Equal(1, result.AppliedCount);
        Assert.Equal(3, backend.Calls.Count);
        Assert.Equal(plan.Operations[0], backend.Calls[0]);
        Assert.Equal(plan.StepRollbacks[0], backend.Calls[2]);
        Assert.False(result.RollbackIncomplete);
    }

    [Fact]
    public async Task FailureOfMultiStepOperation_AlsoRunsItsInverse()
    {
        var plan = ChangePlanner.Plan(State(),
        [
            new SetInterfaceMtuOperation(1, System.Net.Sockets.AddressFamily.InterNetwork, 1400),
            new SetStaticIpOperation(1, [new(IPAddress.Parse("192.168.1.20"), 24)], IPAddress.Parse("192.168.1.1")),
        ]);
        var backend = new FakeBackend();
        backend.FailOnCall.Add(2);
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        // Call 3 restores the half-done static configuration. Call 4 undoes the MTU change.
        Assert.Equal(plan.StepRollbacks[1], backend.Calls[2]);
        Assert.Equal(plan.StepRollbacks[0], backend.Calls[3]);
        Assert.Equal(ExecutionState.Failed, executor.State);
    }

    [Fact]
    public async Task FailureOfPersistentRouteOperation_AlsoRunsItsInverse()
    {
        // A persistent route changes in two stores. The first store can change before the second one fails.
        var state = Make.Snapshot([Make.Adapter(1)], [Make.Route("10.5.0.0", 16, "192.168.1.1", persistent: true)]);
        var plan = ChangePlanner.Plan(state,
            [new UpdateRouteOperation(1, IPAddress.Parse("10.5.0.0"), 16, IPAddress.Parse("192.168.1.1"), 9, IsPersistent: true)]);
        Assert.False(plan.HasErrors);
        var backend = new FakeBackend();
        backend.FailOnCall.Add(1);
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        Assert.Equal(2, backend.Calls.Count);
        Assert.Equal(plan.StepRollbacks[0], backend.Calls[1]);
    }

    [Fact]
    public async Task FailureOnFirstOperation_UndoesNothing()
    {
        var backend = new FakeBackend();
        backend.FailOnCall.Add(1);
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        await executor.ApplyAsync(ThreeStepPlan(), null, CancellationToken.None);

        Assert.Single(backend.Calls);
        Assert.Equal(ExecutionState.Failed, executor.State);
    }

    [Fact]
    public async Task RollbackError_DoesNotStopOtherUndoOperations()
    {
        var backend = new FakeBackend();
        var time = new FakeTimeProvider();
        var executor = new ChangeExecutor(backend, time);
        await executor.ApplyAsync(ThreeStepPlan(), Timeout, CancellationToken.None);
        backend.FailOnCall.Add(5); // the second undo call

        time.Advance(Timeout);

        var result = await executor.Completion;
        Assert.Equal(ExecutionState.AutoRolledBack, result.State);
        Assert.Equal(6, backend.Calls.Count);
        Assert.True(result.RollbackIncomplete);
        Assert.Single(result.RollbackErrors);
        Assert.Contains("operation 2", result.RollbackErrors[0].English, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task MissingInverse_IsReportedAsIncomplete()
    {
        var bare = Make.Adapter(1) with { Addresses = [] };
        var plan = ChangePlanner.Plan(Make.Snapshot([bare]), [new EnableDhcpOperation(1)]);
        var backend = new FakeBackend();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());
        await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        await executor.RollbackAsync();

        var result = await executor.Completion;
        Assert.True(result.RollbackIncomplete);
        Assert.Single(backend.Calls);
    }

    [Fact]
    public async Task CancelledApply_FailsBeforeAnyWrite()
    {
        var backend = new FakeBackend();
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        var state = await executor.ApplyAsync(ThreeStepPlan(), Timeout, cts.Token);

        Assert.Equal(ExecutionState.Failed, state);
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task InvalidPlan_NeverCallsBackend()
    {
        var backend = new FakeBackend();
        var plan = ChangePlanner.Plan(State(), []);
        var executor = new ChangeExecutor(backend, new FakeTimeProvider());

        var state = await executor.ApplyAsync(plan, Timeout, CancellationToken.None);

        Assert.Equal(ExecutionState.Failed, state);
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task SecondApply_Throws()
    {
        var executor = new ChangeExecutor(new FakeBackend(), new FakeTimeProvider());
        await executor.ApplyAsync(ThreeStepPlan(), null, CancellationToken.None);

        await Assert.ThrowsAsync<InvalidOperationException>(() => executor.ApplyAsync(ThreeStepPlan(), null, CancellationToken.None));
    }

    [Fact]
    public async Task Race_ConfirmAndTimer_ExactlyOneOutcome()
    {
        for (var run = 0; run < 200; run++)
        {
            var backend = new FakeBackend();
            var time = new FakeTimeProvider();
            var executor = new ChangeExecutor(backend, time);
            await executor.ApplyAsync(ThreeStepPlan(), Timeout, CancellationToken.None);

            var confirmed = false;
            Parallel.Invoke(
                () => confirmed = executor.Confirm(),
                () => time.Advance(Timeout),
                () => executor.RollbackAsync().GetAwaiter().GetResult(),
                () => executor.ConnectionLostAsync().GetAwaiter().GetResult());

            var result = await executor.Completion;
            if (confirmed)
            {
                Assert.Equal(ExecutionState.Confirmed, result.State);
                Assert.Equal(3, backend.Calls.Count);
            }
            else
            {
                Assert.True(result.State is ExecutionState.RolledBack or ExecutionState.AutoRolledBack);
                Assert.Equal(6, backend.Calls.Count);
            }
        }
    }
}
