using System.Net;
using System.Net.Sockets;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class ChangeValidatorTests
{
    private static readonly IPAddress A = IPAddress.Parse("10.1.0.0");
    private static readonly IPAddress Hop = IPAddress.Parse("192.168.1.1");

    private static NetworkSnapshot State() => Make.Snapshot(
        [Make.Adapter(1), Make.Adapter(2, "Other", addresses: ["10.9.9.9/24"], gateways: [])],
        [Make.Route("0.0.0.0", 0, "192.168.1.1", 1, 0), Make.Route("10.5.0.0", 16, "192.168.1.1", 1, 5)]);

    private static string[] Errors(NetworkOperation op) =>
        [.. ChangeValidator.Validate(op, State()).Where(i => i.Severity == Severity.Error).Select(i => i.Message.English)];

    [Fact]
    public void AddRoute_Valid_HasNoIssue() =>
        Assert.Empty(ChangeValidator.Validate(new AddRouteOperation(1, A, 16, Hop, 10, false), State()));

    [Fact]
    public void UnknownInterface_IsError() =>
        Assert.Single(Errors(new AddRouteOperation(99, A, 16, Hop, 10, false)));

    [Fact]
    public void AddRoute_HostBitsSet_IsError() =>
        Assert.Contains(Errors(new AddRouteOperation(1, IPAddress.Parse("10.1.0.5"), 16, Hop, 10, false)), e => e.Contains("host bits"));

    [Fact]
    public void AddRoute_FamilyMismatch_IsError() =>
        Assert.NotEmpty(Errors(new AddRouteOperation(1, A, 16, IPAddress.IPv6Loopback, 10, false)));

    [Theory]
    [InlineData("127.0.0.0", 8)]
    [InlineData("224.0.0.0", 4)]
    public void AddRoute_SpecialDestination_IsError(string net, int len) =>
        Assert.NotEmpty(Errors(new AddRouteOperation(1, IPAddress.Parse(net), len, Hop, 10, false)));

    [Fact]
    public void AddRoute_PrefixTooLong_IsError() =>
        Assert.NotEmpty(Errors(new AddRouteOperation(1, A, 33, Hop, 10, false)));

    [Fact]
    public void AddRoute_MetricTooLarge_IsError() =>
        Assert.NotEmpty(Errors(new AddRouteOperation(1, A, 16, Hop, 10000, false)));

    [Fact]
    public void AddRoute_Duplicate_IsError() =>
        Assert.Contains(Errors(new AddRouteOperation(1, IPAddress.Parse("10.5.0.0"), 16, Hop, 10, false)), e => e.Contains("exists"));

    [Fact]
    public void DeleteRoute_Missing_IsError() =>
        Assert.NotEmpty(Errors(new DeleteRouteOperation(1, A, 16, Hop, false)));

    [Fact]
    public void DeleteDefaultRoute_IsWarningOnly()
    {
        var issues = ChangeValidator.Validate(new DeleteRouteOperation(1, IPAddress.Any, 0, Hop, false), State());
        var issue = Assert.Single(issues);
        Assert.Equal(Severity.Warning, issue.Severity);
    }

    [Theory]
    [InlineData(0u, false)]
    [InlineData(1u, true)]
    [InlineData(9999u, true)]
    [InlineData(10000u, false)]
    public void InterfaceMetric_Range(uint metric, bool valid) =>
        Assert.Equal(valid, Errors(new SetInterfaceMetricOperation(1, AddressFamily.InterNetwork, metric)).Length == 0);

    [Fact]
    public void InterfaceMetric_MissingStack_IsError() =>
        Assert.NotEmpty(Errors(new SetInterfaceMetricOperation(1, AddressFamily.InterNetworkV6, 10)));

    [Theory]
    [InlineData(575u, false)]
    [InlineData(576u, true)]
    [InlineData(65535u, true)]
    [InlineData(65536u, false)]
    public void Mtu_Range(uint mtu, bool valid) =>
        Assert.Equal(valid, Errors(new SetInterfaceMtuOperation(1, AddressFamily.InterNetwork, mtu)).Length == 0);

    [Fact]
    public void Dns_Duplicates_AreError() =>
        Assert.NotEmpty(Errors(new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("1.1.1.1")])));

    [Fact]
    public void Dns_Multicast_IsError() =>
        Assert.NotEmpty(Errors(new SetDnsServersOperation(1, [IPAddress.Parse("224.0.0.1")])));

    [Fact]
    public void Dns_Empty_IsValid() =>
        Assert.Empty(Errors(new SetDnsServersOperation(1, [])));

    [Fact]
    public void StaticIp_Valid() =>
        Assert.Empty(Errors(new SetStaticIpOperation(1, [new(IPAddress.Parse("192.168.1.20"), 24)], Hop)));

    [Theory]
    [InlineData("192.168.1.0", 24)]
    [InlineData("192.168.1.255", 24)]
    [InlineData("0.0.0.0", 24)]
    [InlineData("127.0.0.1", 8)]
    [InlineData("10.9.9.9", 24)]
    public void StaticIp_BadAddress_IsError(string ip, int len) =>
        Assert.NotEmpty(Errors(new SetStaticIpOperation(1, [new(IPAddress.Parse(ip), len)], null)));

    [Fact]
    public void StaticIp_GatewayOutsideSubnet_IsError() =>
        Assert.NotEmpty(Errors(new SetStaticIpOperation(1, [new(IPAddress.Parse("192.168.1.20"), 24)], IPAddress.Parse("10.0.0.1"))));

    [Fact]
    public void StaticIp_GatewayEqualsAddress_IsError() =>
        Assert.NotEmpty(Errors(new SetStaticIpOperation(1, [new(IPAddress.Parse("192.168.1.20"), 24)], IPAddress.Parse("192.168.1.20"))));

    [Fact]
    public void LoopbackInterface_IsRejected()
    {
        var loop = Make.Adapter(7) with { InterfaceType = 24 };
        var state = Make.Snapshot([loop]);
        Assert.Contains(ChangeValidator.Validate(new EnableDhcpOperation(7), state), i => i.Severity == Severity.Error);
    }
}

public class ChangePlannerTests
{
    private static readonly IPAddress Hop = IPAddress.Parse("192.168.1.1");

    private static NetworkSnapshot State() => Make.Snapshot(
        [Make.Adapter(1, dns: ["8.8.8.8"]), Make.Adapter(2, "Wifi", addresses: ["10.9.9.9/24"], gateways: ["10.9.9.1"]) with
        {
            Addresses = [new IpAddressInfo(IPAddress.Parse("10.9.9.9"), 24, "Dhcp", true)],
        }],
        [Make.Route("10.5.0.0", 16, "192.168.1.1", 1, 5)]);

    [Fact]
    public void EmptyPlan_IsError()
    {
        var plan = ChangePlanner.Plan(State(), []);
        Assert.True(plan.HasErrors);
        Assert.Empty(plan.RollbackOperations);
    }

    [Fact]
    public void TooManyOperations_IsError()
    {
        var ops = Enumerable.Repeat<NetworkOperation>(new SetDnsServersOperation(1, []), ChangeValidator.MaxOperations + 1).ToList();
        Assert.True(ChangePlanner.Plan(State(), ops).HasErrors);
    }

    [Fact]
    public void AddRoute_RollbackDeletesSameRoute_AndDiffShowsAddition()
    {
        var op = new AddRouteOperation(1, IPAddress.Parse("10.1.0.0"), 16, Hop, 10, IsPersistent: true);
        var plan = ChangePlanner.Plan(State(), [op]);

        Assert.False(plan.HasErrors);
        var undo = Assert.IsType<DeleteRouteOperation>(Assert.Single(plan.RollbackOperations));
        Assert.True(undo.IsPersistent);
        Assert.Equal(op.Destination, undo.Destination);
        Assert.Single(plan.ExpectedDiff.RoutesAdded);
        Assert.Contains("PersistentStore", Assert.Single(plan.PreviewCommands));
    }

    [Fact]
    public void ActiveStore_ShownInPreview()
    {
        var plan = ChangePlanner.Plan(State(), [new DeleteRouteOperation(1, IPAddress.Parse("10.5.0.0"), 16, Hop, IsPersistent: false)]);
        Assert.Contains("ActiveStore", Assert.Single(plan.PreviewCommands));
    }

    [Fact]
    public void DeleteRoute_RollbackAddsRouteWithOldMetric()
    {
        var plan = ChangePlanner.Plan(State(), [new DeleteRouteOperation(1, IPAddress.Parse("10.5.0.0"), 16, Hop, false)]);
        var undo = Assert.IsType<AddRouteOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Equal(5u, undo.RouteMetric);
        Assert.Single(plan.ExpectedDiff.RoutesRemoved);
    }

    [Fact]
    public void UpdateRoute_RollbackRestoresOldMetric()
    {
        var plan = ChangePlanner.Plan(State(), [new UpdateRouteOperation(1, IPAddress.Parse("10.5.0.0"), 16, Hop, 50, false)]);
        var undo = Assert.IsType<UpdateRouteOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Equal(5u, undo.NewRouteMetric);
        Assert.Single(plan.ExpectedDiff.RoutesChanged);
    }

    [Fact]
    public void Rollback_RunsInReverseOrder()
    {
        var plan = ChangePlanner.Plan(State(),
        [
            new SetInterfaceMtuOperation(1, AddressFamily.InterNetwork, 1400),
            new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1")]),
        ]);
        Assert.IsType<SetDnsServersOperation>(plan.RollbackOperations[0]);
        var mtu = Assert.IsType<SetInterfaceMtuOperation>(plan.RollbackOperations[1]);
        Assert.Equal(1500u, mtu.Mtu);
    }

    [Fact]
    public void LaterOperation_SeesEarlierOne()
    {
        var add = new AddRouteOperation(1, IPAddress.Parse("10.1.0.0"), 16, Hop, 10, false);
        var plan = ChangePlanner.Plan(State(), [add, add]);
        Assert.True(plan.HasErrors);
        Assert.Contains(plan.Issues, i => i.OperationIndex == 1 && i.Severity == Severity.Error);
    }

    [Fact]
    public void Metric_RollbackRestoresAutomaticMode()
    {
        var auto = Make.Adapter(1) with { Ipv4 = new IpStackInfo(25, 1500, true) };
        var plan = ChangePlanner.Plan(Make.Snapshot([auto]), [new SetInterfaceMetricOperation(1, AddressFamily.InterNetwork, 10)]);
        var undo = Assert.IsType<SetInterfaceMetricOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Null(undo.Metric);
    }

    [Fact]
    public void Dns_RollbackRestoresOldList()
    {
        var plan = ChangePlanner.Plan(State(), [new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1")])]);
        var undo = Assert.IsType<SetDnsServersOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Equal([IPAddress.Parse("8.8.8.8")], undo.Servers);
    }

    [Fact]
    public void StaticIp_FromStatic_RollbackRestoresAddressesAndGateway()
    {
        var plan = ChangePlanner.Plan(State(), [new SetStaticIpOperation(1, [new(IPAddress.Parse("192.168.1.20"), 24)], Hop)]);
        var undo = Assert.IsType<SetStaticIpOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Equal(IPAddress.Parse("192.168.1.10"), Assert.Single(undo.Addresses).Address);
        Assert.Equal(Hop, undo.Gateway);
    }

    [Fact]
    public void StaticIp_FromDhcp_RollbackEnablesDhcp()
    {
        var plan = ChangePlanner.Plan(State(), [new SetStaticIpOperation(2, [new(IPAddress.Parse("10.9.9.20"), 24)], IPAddress.Parse("10.9.9.1"))]);
        Assert.IsType<EnableDhcpOperation>(Assert.Single(plan.RollbackOperations));
    }

    [Fact]
    public void EnableDhcp_FromStatic_RollbackRestoresStaticConfiguration()
    {
        var plan = ChangePlanner.Plan(State(), [new EnableDhcpOperation(1)]);
        Assert.IsType<SetStaticIpOperation>(Assert.Single(plan.RollbackOperations));
        Assert.Contains("Dhcp Enabled", Assert.Single(plan.PreviewCommands));
    }

    [Fact]
    public void EnableDhcp_NoOldAddresses_WarnsThatRollbackIsNotPossible()
    {
        var bare = Make.Adapter(1, addresses: [], gateways: []);
        // Make.Adapter with an empty list falls back to the default, so clear the list directly.
        bare = bare with { Addresses = [] };
        var plan = ChangePlanner.Plan(Make.Snapshot([bare]), [new EnableDhcpOperation(1)]);
        Assert.False(plan.HasErrors);
        Assert.Contains(plan.Issues, i => i.Severity == Severity.Warning);
        Assert.Empty(plan.RollbackOperations);
    }

    [Fact]
    public void Plan_DoesNotChangeInputSnapshot()
    {
        var state = State();
        var routesBefore = state.Routes.Count;
        ChangePlanner.Plan(state, [new AddRouteOperation(1, IPAddress.Parse("10.1.0.0"), 16, Hop, 10, false)]);
        Assert.Equal(routesBefore, state.Routes.Count);
    }

    [Fact]
    public void InvalidPlan_HasNoPreviewAndNoRollback()
    {
        var plan = ChangePlanner.Plan(State(), [new AddRouteOperation(99, IPAddress.Parse("10.1.0.0"), 16, Hop, 10, false)]);
        Assert.True(plan.HasErrors);
        Assert.Empty(plan.PreviewCommands);
        Assert.Empty(plan.RollbackOperations);
        Assert.True(plan.ExpectedDiff.IsEmpty);
    }
}
