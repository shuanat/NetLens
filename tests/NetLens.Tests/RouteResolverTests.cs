using System.Net;
using NetLens.Core.Analysis;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Tests;

public class RouteResolverTests
{
    private sealed class FakeRoutes(params RouteEntry[] entries) : IRouteReader
    {
        public IReadOnlyList<RouteEntry> ReadRoutes() => entries;
    }

    private sealed class FakeOs(OsRoute? result) : IOsRouteLookup
    {
        public OsRoute? Lookup(IPAddress destination) => result;
    }

    private static RouteEntry R(string net, int len, string hop, uint luid, uint routeMetric, uint ifMetric) =>
        new(IPAddress.Parse(net), len, IPAddress.Parse(hop), luid, luid, routeMetric, ifMetric, 3, null, 0);

    private static OsRoute Os(RouteEntry r, string source) =>
        new(r.Destination, r.PrefixLength, r.NextHop, r.InterfaceLuid, r.InterfaceIndex, IPAddress.Parse(source));

    // T-02: два маршрута на одну подсеть, выигрывает меньшая итоговая метрика (критерий F-05).
    [Fact]
    public void SamePrefix_LowerTotalMetricWins()
    {
        var low = R("10.0.0.0", 8, "192.168.1.1", 1, 10, 5);
        var high = R("10.0.0.0", 8, "192.168.2.1", 2, 50, 5);
        var def = R("0.0.0.0", 0, "192.168.1.1", 1, 0, 5);
        var d = new RouteResolver(new FakeRoutes(high, def, low), new FakeOs(Os(low, "192.168.1.10")))
            .Resolve(IPAddress.Parse("10.1.2.3"));

        Assert.True(d.Found);
        Assert.True(d.MatchesOsDecision);
        Assert.Same(low, d.Selected);
        Assert.Equal(IPAddress.Parse("192.168.1.10"), d.SourceAddress);
        Assert.Equal(3, d.Candidates.Count);
        Assert.Contains("меньшая итоговая метрика", d.Reason, StringComparison.Ordinal);
    }

    // T-03: длинный префикс важнее меньшей метрики.
    [Fact]
    public void LongerPrefix_BeatsLowerMetric()
    {
        var specific = R("10.1.0.0", 16, "192.168.2.1", 2, 500, 50);
        var wide = R("10.0.0.0", 8, "192.168.1.1", 1, 1, 1);
        var d = new RouteResolver(new FakeRoutes(wide, specific), new FakeOs(Os(specific, "192.168.2.10")))
            .Resolve(IPAddress.Parse("10.1.2.3"));

        Assert.Same(specific, d.Selected);
        Assert.True(d.MatchesOsDecision);
        Assert.Contains("длинный", d.Reason, StringComparison.Ordinal);
    }

    // T-11: IPv6 разрешается так же, адреса другого семейства в кандидаты не попадают.
    [Fact]
    public void Ipv6_FamiliesAreNotMixed()
    {
        var v6 = R("2001:db8::", 32, "fe80::1", 1, 10, 5);
        var v4def = R("0.0.0.0", 0, "192.168.1.1", 2, 0, 5);
        var d = new RouteResolver(new FakeRoutes(v4def, v6), new FakeOs(Os(v6, "2001:db8::10")))
            .Resolve(IPAddress.Parse("2001:db8::99"));

        Assert.Single(d.Candidates);
        Assert.Same(v6, d.Selected);
    }

    [Fact]
    public void Unreachable_ReturnsNotFoundWithoutThrowing()
    {
        var d = new RouteResolver(new FakeRoutes(), new FakeOs(null)).Resolve(IPAddress.Parse("203.0.113.5"));

        Assert.False(d.Found);
        Assert.Null(d.Selected);
        Assert.False(d.MatchesOsDecision);
    }

    // R-02: если ОС выбрала не то, что дала бы оценка, это видно по флагу и причине.
    [Fact]
    public void OsChoosesDifferently_IsFlagged()
    {
        var best = R("10.0.0.0", 8, "192.168.1.1", 1, 1, 1);
        var other = R("10.0.0.0", 8, "192.168.2.1", 2, 100, 10);
        var d = new RouteResolver(new FakeRoutes(best, other), new FakeOs(Os(other, "192.168.2.10")))
            .Resolve(IPAddress.Parse("10.9.9.9"));

        Assert.Same(other, d.Selected);
        Assert.False(d.MatchesOsDecision);
        Assert.Contains("хотя", d.Reason, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("10.0.0.0", 8, "10.255.1.1", true)]
    [InlineData("10.0.0.0", 8, "11.0.0.1", false)]
    [InlineData("192.168.1.128", 25, "192.168.1.200", true)]
    [InlineData("192.168.1.128", 25, "192.168.1.100", false)]
    [InlineData("0.0.0.0", 0, "8.8.8.8", true)]
    public void PrefixMath_Covers(string net, int len, string addr, bool expected) =>
        Assert.Equal(expected, PrefixMath.Covers(IPAddress.Parse(net), len, IPAddress.Parse(addr)));
}
