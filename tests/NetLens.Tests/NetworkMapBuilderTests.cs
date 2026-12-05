using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class NetworkMapBuilderTests
{
    [Fact]
    public void Map_ListsHostAdapterSubnetAndGateway()
    {
        var map = NetworkMapBuilder.Build(Make.Snapshot([Make.Adapter(1, "Ethernet", addresses: ["192.168.1.10/24"], gateways: ["192.168.1.1"])]));

        Assert.Contains(map.Nodes, n => n.Kind == MapNodeKind.Host && n.Label == "TESTPC");
        Assert.Contains(map.Nodes, n => n.Kind == MapNodeKind.Adapter && n.Label == "Ethernet");
        Assert.Contains(map.Nodes, n => n.Kind == MapNodeKind.Subnet && n.Label == "192.168.1.0/24");
        Assert.Contains(map.Nodes, n => n.Kind == MapNodeKind.Gateway && n.Label == "192.168.1.1");
        Assert.Equal(3, map.Edges.Count);
    }

    [Fact]
    public void Map_SkipsAdaptersThatAreDownOrHaveNoAddress()
    {
        var map = NetworkMapBuilder.Build(Make.Snapshot([
            Make.Adapter(1, "Up one"),
            Make.Adapter(2, "Down one", status: "Down"),
            Make.Adapter(3, "Link local", addresses: ["169.254.1.2/16"], gateways: []),
        ]));

        Assert.Equal(["Up one"], map.Nodes.Where(n => n.Kind == MapNodeKind.Adapter).Select(n => n.Label));
    }

    [Fact]
    public void Map_SharesASubnetAndAGatewayBetweenAdapters()
    {
        var map = NetworkMapBuilder.Build(Make.Snapshot([
            Make.Adapter(1, "A", addresses: ["10.0.0.5/24"], gateways: ["10.0.0.1"]),
            Make.Adapter(2, "B", addresses: ["10.0.0.6/24"], gateways: ["10.0.0.1"]),
        ]));

        Assert.Single(map.Nodes, n => n.Kind == MapNodeKind.Subnet);
        Assert.Single(map.Nodes, n => n.Kind == MapNodeKind.Gateway);
        Assert.Equal(2, map.Edges.Count(e => e.ToId == "s:10.0.0.0/24"));
    }

    [Fact]
    public void Map_MarksAnAdapterThatAFindingNames()
    {
        var snap = Make.Snapshot([Make.Adapter(1, "A"), Make.Adapter(2, "B", addresses: ["10.1.0.2/24"], gateways: [])]) with
        {
            Findings = [new Finding("X", Severity.Warning, "t", "d", [2])],
        };

        var map = NetworkMapBuilder.Build(snap);

        Assert.False(map.Nodes.Single(n => n.Label == "A").HasWarning);
        Assert.True(map.Nodes.Single(n => n.Label == "B").HasWarning);
    }
}
