using System.Net;
using NetLens.Core;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class PathChainTests
{
    private static readonly IPAddress Target = IPAddress.Parse("1.1.1.1");
    private static readonly FirewallVerdict Allow = new(FirewallVerdictKind.Allowed, null, [], [], FirewallProfiles.Private);

    private static RouteEntry R(string net, int len, string hop, ulong luid, uint metric) =>
        new(IPAddress.Parse(net), len, IPAddress.Parse(hop), (uint)luid, luid, metric, 25, 3, null, 0);

    private static RouteDecision Decision(RouteEntry? selected, bool matches = true, params RouteEntry[] candidates) =>
        new(Target, true, selected, IPAddress.Parse("192.168.1.10"), selected?.InterfaceIndex ?? 7, candidates.Length == 0 && selected is not null ? [selected] : candidates,
            Msg.Of("R.Single", "x"), matches);

    private static PathStep[] Steps(IEnumerable<PathNode> nodes) => [.. nodes.Select(n => n.Step)];

    [Fact]
    public void FullPath_HasSixNodes_AllWithData()
    {
        var route = R("0.0.0.0", 0, "192.168.1.1", 5, 0);

        var chain = PathChainBuilder.Build(new PathInput(Target, 443, "C:\\app.exe", Decision(route), Allow));

        Assert.Equal([PathStep.Source, PathStep.Adapter, PathStep.Route, PathStep.NextHop, PathStep.Firewall, PathStep.Destination], Steps(chain.Main));
        Assert.All(chain.Main, n => Assert.True(n.Available));
        Assert.All(chain.Main, n => Assert.False(n.DashedIn));
        Assert.Equal(5UL, chain.Main[1].InterfaceLuid);
        Assert.Same(route, chain.Main[2].Route);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), chain.Main[3].Address);
        Assert.Equal(5UL, chain.Main[3].InterfaceLuid);
        Assert.False(chain.Main[3].OnLink);
        Assert.Equal("C:\\app.exe", chain.Main[0].Text);
        Assert.Equal(443, chain.Main[5].Port);
        Assert.Null(chain.EstimateRoute);
        Assert.Empty(chain.DnsBranch);
    }

    [Fact]
    public void DirectNetwork_HasAnOnLinkNextHop()
    {
        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, Decision(R("1.1.1.0", 24, "0.0.0.0", 5, 0)), Allow));

        Assert.True(chain.Main[3].OnLink);
        Assert.Null(chain.Main[0].Text);
    }

    [Fact]
    public void OtherEstimate_GivesADashedSecondRoute()
    {
        var windows = R("0.0.0.0", 0, "192.168.1.1", 5, 50);
        var mine = R("0.0.0.0", 0, "10.0.0.1", 6, 0);

        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, Decision(windows, false, mine, windows), Allow));

        Assert.Same(windows, chain.Main[2].Route);
        Assert.NotNull(chain.EstimateRoute);
        Assert.Same(mine, chain.EstimateRoute.Route);
        Assert.True(chain.EstimateRoute.DashedIn);
    }

    [Fact]
    public void FailedRouteLookup_KeepsTheOtherNodes_WithDashedArrows()
    {
        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, null, Allow));

        Assert.Equal([PathGap.None, PathGap.RouteLookup, PathGap.RouteLookup, PathGap.RouteLookup, PathGap.None, PathGap.None], chain.Main.Select(n => n.Gap));
        Assert.Equal([false, false, true, true, true, false], chain.Main.Select(n => n.DashedIn));
        Assert.Null(chain.EstimateRoute);
    }

    [Fact]
    public void NoRoute_MarksAdapterRouteAndNextHop()
    {
        var none = new RouteDecision(Target, false, null, null, null, [], Msg.Of("R.NoRoute"), false);

        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, none, Allow));

        Assert.Equal(PathGap.NoRoute, chain.Main[1].Gap);
        Assert.Equal(PathGap.NoRoute, chain.Main[2].Gap);
        Assert.Equal(PathGap.NoRoute, chain.Main[3].Gap);
        Assert.Null(chain.EstimateRoute);
    }

    [Fact]
    public void RouteNotInTable_KeepsTheAdapterOfWindows()
    {
        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, Decision(null, false), Allow));

        Assert.True(chain.Main[1].Available);
        Assert.Equal(7u, chain.Main[1].InterfaceIndex);
        Assert.Equal(PathGap.NotInTable, chain.Main[2].Gap);
        Assert.Null(chain.EstimateRoute);
    }

    [Fact]
    public void NoFirewallRead_MarksTheFirewallNode()
    {
        var chain = PathChainBuilder.Build(new PathInput(Target, null, null, Decision(R("0.0.0.0", 0, "192.168.1.1", 5, 0)), null));

        Assert.Equal(PathGap.FirewallRules, chain.Main[4].Gap);
        Assert.True(chain.Main[5].DashedIn);
    }

    [Fact]
    public void DnsBranch_ShowsOnlyForAMatchOrAFailedRead()
    {
        var route = Decision(R("0.0.0.0", 0, "192.168.1.1", 5, 0));
        var rule = new NrptRule("r1", "Corp", [".corp.example"], ["10.0.0.53"], false, []);
        var match = new NrptMatch(rule, ".corp.example", ["10.0.0.53"], false);

        var matched = PathChainBuilder.Build(new PathInput(Target, null, null, route, Allow, "a.corp.example", match));
        var failed = PathChainBuilder.Build(new PathInput(Target, null, null, route, Allow, "a.corp.example", null, DnsRulesFailed: true));
        var noMatch = PathChainBuilder.Build(new PathInput(Target, null, null, route, Allow, "a.example"));
        var noName = PathChainBuilder.Build(new PathInput(Target, null, null, route, Allow, " ", match));

        Assert.Equal([PathStep.Name, PathStep.DnsRule], Steps(matched.DnsBranch));
        Assert.Same(match, matched.DnsBranch[1].DnsRule);
        Assert.Equal("a.corp.example", matched.DnsBranch[0].Text);
        Assert.Equal(PathGap.DnsRules, failed.DnsBranch[1].Gap);
        Assert.Empty(noMatch.DnsBranch);
        Assert.Empty(noName.DnsBranch);
    }
}
