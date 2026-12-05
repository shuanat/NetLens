using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class ChangeSessionTests : IDisposable
{
    private readonly TempDir dir = new();
    private readonly FakeBackend backend = new();
    private readonly FakeTimeProvider helperTime = new();
    private readonly List<IAsyncDisposable> toDispose = [];
    private readonly NetworkSnapshot state = Make.Snapshot([Make.Adapter(1, dns: ["8.8.8.8"])]);

    private static readonly NetworkOperation[] Ops =
    [
        new SetInterfaceMtuOperation(1, AddressFamily.InterNetwork, 1400),
        new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1")]),
    ];

    public void Dispose()
    {
        GC.SuppressFinalize(this);
        foreach (var d in toDispose)
        {
            d.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        dir.Dispose();
    }

    private ChangeJournal Journal() => new(dir.File("journal.jsonl"));

    private SnapshotStore Store() => new(dir.File("snapshots"));

    /// <summary>A launcher that connects to an in-process helper host. The host sees helperState.</summary>
    private Func<CancellationToken, Task<HelperClient>> Launcher(NetworkSnapshot helperState, Action<NamedPipeServerStream>? onServer = null)
    {
        return async ct =>
        {
            var name = HelperPipe.NewName();
            var server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
            toDispose.Add(server);
            onServer?.Invoke(server);
            var accept = server.WaitForConnectionAsync(ct);
            var clientStream = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            await clientStream.ConnectAsync(5000, ct);
            await accept;
            _ = new HelperHost(() => helperState, backend, helperTime).RunAsync(server, CancellationToken.None);
            return new HelperClient(clientStream);
        };
    }

    [Fact]
    public async Task Confirm_WritesSnapshot_AndJournal()
    {
        var session = new ChangeSession(Store(), Journal(), Launcher(state));
        var plan = ChangePlanner.Plan(state, Ops);

        var start = await session.StartAsync(state, plan, TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal(SessionStartOutcome.Started, start.Outcome);
        Assert.Equal(ExecutionState.AwaitingConfirmation, session.State);
        Assert.NotNull(session.AutoRollbackAt);
        Assert.Single(Store().List());

        await session.ConfirmAsync();
        var result = await session.Completion;

        Assert.Equal(ExecutionState.Confirmed, result.State);
        var entries = Journal().ReadAll().Entries;
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.Confirmed], entries.Select(e => e.Status));
        Assert.All(entries, e => Assert.Equal(session.SnapshotBeforeId, e.SnapshotBeforeId));
        Assert.Contains("Set-NetIPInterface", entries[0].Operation);
    }

    [Fact]
    public async Task Timer_AutoRollback_IsJournaled()
    {
        var session = new ChangeSession(Store(), Journal(), Launcher(state));
        await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);

        helperTime.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(ExecutionState.AutoRolledBack, (await session.Completion).State);
        Assert.Equal(ChangeStatus.AutoRolledBack, Journal().ReadAll().Entries[^1].Status);
    }

    [Fact]
    public async Task ManualRollback_IsJournaled()
    {
        var session = new ChangeSession(Store(), Journal(), Launcher(state));
        await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);

        await session.RollbackAsync();

        Assert.Equal(ExecutionState.RolledBack, (await session.Completion).State);
        Assert.Equal(ChangeStatus.RolledBack, Journal().ReadAll().Entries[^1].Status);
    }

    [Fact]
    public async Task PlanWithErrors_NeverStartsHelper_AndSavesNothing()
    {
        var launched = false;
        var session = new ChangeSession(Store(), Journal(), _ => { launched = true; throw new InvalidOperationException(); });
        var plan = ChangePlanner.Plan(state, []);

        var start = await session.StartAsync(state, plan, null, CancellationToken.None);

        Assert.Equal(SessionStartOutcome.Rejected, start.Outcome);
        Assert.False(launched);
        Assert.Empty(Store().List());
    }

    [Fact]
    public async Task HelperRejectsPlan_WhenItsOwnStateDiffers()
    {
        // The UI thinks that adapter 1 exists. The helper sees an empty network.
        var session = new ChangeSession(Store(), Journal(), Launcher(Make.Snapshot([])));

        var start = await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal(SessionStartOutcome.Rejected, start.Outcome);
        Assert.Empty(backend.Calls);
        Assert.Empty(Journal().ReadAll().Entries);
    }

    [Fact]
    public async Task UserDeclinesUac_IsCancelled_NotFailed()
    {
        var session = new ChangeSession(Store(), Journal(), _ => throw new OperationCanceledException());

        var start = await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.Equal(SessionStartOutcome.Cancelled, start.Outcome);
        Assert.Empty(Journal().ReadAll().Entries);
    }

    [Fact]
    public async Task LaunchFailure_IsFailed()
    {
        var session = new ChangeSession(Store(), Journal(), _ => throw new FileNotFoundException("missing"));
        var start = await session.StartAsync(state, ChangePlanner.Plan(state, Ops), null, CancellationToken.None);
        Assert.Equal(SessionStartOutcome.Failed, start.Outcome);
        Assert.Empty(backend.Calls);
    }

    [Fact]
    public async Task HelperEndsBeforeResult_IsReportedAsIncomplete()
    {
        NamedPipeServerStream? server = null;
        var session = new ChangeSession(Store(), Journal(), Launcher(state, s => server = s));
        await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);

        server!.Disconnect();

        var result = await session.Completion.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(ExecutionState.Failed, result.State);
        Assert.True(result.RollbackIncomplete);
        Assert.Equal(ChangeStatus.Failed, Journal().ReadAll().Entries[^1].Status);
    }

    [Fact]
    public async Task ConfirmAndRollback_AfterTheHelperEnded_DoNotThrow()
    {
        // The window can show the countdown for a moment after the helper ended. A click then must not break the program.
        NamedPipeServerStream? server = null;
        var session = new ChangeSession(Store(), Journal(), Launcher(state, s => server = s));
        await session.StartAsync(state, ChangePlanner.Plan(state, Ops), TimeSpan.FromSeconds(30), CancellationToken.None);
        server!.Disconnect();
        await session.Completion.WaitAsync(TimeSpan.FromSeconds(10));

        await session.ConfirmAsync();
        await session.RollbackAsync();
    }
}

public class SnapshotRestorePlannerTests
{
    private static NetworkSnapshot Snap(AdapterInfo[] adapters, RouteEntry[] routes) => Make.Snapshot(adapters, routes);

    [Fact]
    public void SameState_NoOperations() =>
        Assert.Empty(SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1")]),
            Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1")])));

    [Fact]
    public void RouteAdded_AfterSnapshot_IsDeleted()
    {
        var ops = SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1", persistent: true)]), Snap([Make.Adapter(1)], []));
        var delete = Assert.IsType<DeleteRouteOperation>(Assert.Single(ops));
        Assert.True(delete.IsPersistent);
    }

    [Fact]
    public void RouteRemoved_AfterSnapshot_IsAdded()
    {
        var ops = SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], []), Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1", routeMetric: 7)]));
        Assert.Equal(7u, Assert.IsType<AddRouteOperation>(Assert.Single(ops)).RouteMetric);
    }

    [Fact]
    public void RoutesOfTheSystem_AreNotAddedOrDeleted()
    {
        // Windows creates the routes with protocol Local (2) for the address of an interface: the subnet, the host, and the broadcast.
        // A restore of the address makes them again. A restore of the routes must not try to make or delete them.
        RouteEntry[] local = [Make.Route("198.51.100.0", 24, "0.0.0.0", protocol: 2), Make.Route("198.51.100.10", 32, "0.0.0.0", protocol: 2)];
        Assert.Empty(SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], []), Snap([Make.Adapter(1)], local)));
        Assert.Empty(SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], local), Snap([Make.Adapter(1)], [])));
    }

    [Fact]
    public void RouteMetricChanged_IsUpdated()
    {
        var ops = SnapshotRestorePlanner.Build(Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1", routeMetric: 50)]),
            Snap([Make.Adapter(1)], [Make.Route("10.1.0.0", 16, "192.168.1.1", routeMetric: 5)]));
        Assert.Equal(5u, Assert.IsType<UpdateRouteOperation>(Assert.Single(ops)).NewRouteMetric);
    }

    [Fact]
    public void AdapterMtuMetricAndDns_AreRestored()
    {
        var now = Make.Adapter(1, metric: 99, mtu: 1400, dns: ["1.1.1.1"]);
        var target = Make.Adapter(1, metric: 25, mtu: 1500, dns: ["8.8.8.8"]);
        var ops = SnapshotRestorePlanner.Build(Snap([now], []), Snap([target], []));

        Assert.Contains(ops, o => o is SetInterfaceMetricOperation { Metric: 25 });
        Assert.Contains(ops, o => o is SetInterfaceMtuOperation { Mtu: 1500 });
        Assert.Contains(ops, o => o is SetDnsServersOperation d && d.Servers.Single().Equals(IPAddress.Parse("8.8.8.8")));
    }

    [Fact]
    public void StaticAddress_IsRestoredWithGateway()
    {
        var now = Make.Adapter(1, addresses: ["192.168.1.99/24"], gateways: ["192.168.1.1"]);
        var target = Make.Adapter(1, addresses: ["192.168.1.10/24"], gateways: ["192.168.1.1"]);
        var op = Assert.IsType<SetStaticIpOperation>(Assert.Single(SnapshotRestorePlanner.Build(Snap([now], []), Snap([target], []))));
        Assert.Equal(IPAddress.Parse("192.168.1.10"), Assert.Single(op.Addresses).Address);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), op.Gateway);
    }

    [Fact]
    public void DhcpInSnapshot_StaticNow_EnablesDhcp()
    {
        var now = Make.Adapter(1);
        var target = Make.Adapter(1) with { Addresses = [new IpAddressInfo(IPAddress.Parse("192.168.1.10"), 24, "Dhcp", true)] };
        Assert.IsType<EnableDhcpOperation>(Assert.Single(SnapshotRestorePlanner.Build(Snap([now], []), Snap([target], []))));
    }

    [Fact]
    public void AdapterMissingNow_IsSkipped() =>
        Assert.Empty(SnapshotRestorePlanner.Build(Snap([], []), Snap([Make.Adapter(1, metric: 1)], [])));
}

public class OperationInputTests
{
    [Fact]
    public void AddressWithPrefix_Parses()
    {
        var r = OperationInput.AddressWithPrefix(" 10.1.0.0/16 ");
        Assert.True(r.IsOk);
        Assert.Equal(16, r.Value!.PrefixLength);
        Assert.Equal(IPAddress.Parse("10.1.0.0"), r.Value.Address);
    }

    [Theory]
    [InlineData("10.1.0.0", InputError.BadPrefix)]
    [InlineData("10.1.0.0/", InputError.BadPrefix)]
    [InlineData("10.1.0.0/-1", InputError.BadPrefix)]
    [InlineData("abc/16", InputError.BadAddress)]
    [InlineData("1/16", InputError.BadAddress)]
    public void AddressWithPrefix_BadInput(string text, InputError error) =>
        Assert.Equal(error, OperationInput.AddressWithPrefix(text).Error);

    [Theory]
    [InlineData("", true)]
    [InlineData("  ", true)]
    [InlineData("25", true)]
    [InlineData("-1", false)]
    [InlineData("x", false)]
    [InlineData("99999999999", false)]
    public void OptionalNumber(string text, bool ok) => Assert.Equal(ok, OperationInput.OptionalNumber(text).IsOk);

    [Fact]
    public void AddressList_AcceptsCommaAndSemicolon_AndEmpty()
    {
        Assert.Equal(2, OperationInput.AddressList("1.1.1.1, 8.8.8.8").Value!.Count);
        Assert.Equal(2, OperationInput.AddressList("1.1.1.1;8.8.8.8").Value!.Count);
        Assert.Empty(OperationInput.AddressList("").Value!);
        Assert.Equal(InputError.BadAddress, OperationInput.AddressList("1.1.1.1, nope").Error);
    }

    [Fact]
    public void OptionalAddress_EmptyIsNull()
    {
        Assert.Null(OperationInput.OptionalAddress("").Value);
        Assert.Equal(InputError.BadAddress, OperationInput.OptionalAddress("x").Error);
    }
}
