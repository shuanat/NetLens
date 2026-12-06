using System.Net;
using System.Net.Sockets;
using NetLens.Core.Analysis;
using NetLens.Core.Export;
using NetLens.Core.Models;
using Xunit;

namespace NetLens.Tests;

public class AdapterBadgesTests
{
    private const ulong Wifi = 10;
    private const ulong Vpn = 20;

    private static AdapterInfo Adapter(ulong luid, string name, string status = "Up", string description = "") =>
        new(luid, (uint)luid, name, description, 71, status, "", 0, null, null, [], [], []);

    private static MainInternetResult MainOf(ulong? v4, ulong? v6, string? gateway = "192.168.1.1") => new(
        v4 is { } a ? new MainRoute(AddressFamily.InterNetwork, Adapter(a, "x"), gateway is null ? null : IPAddress.Parse(gateway)) : null,
        v6 is { } b ? new MainRoute(AddressFamily.InterNetworkV6, Adapter(b, "x"), IPAddress.Parse("fe80::1")) : null,
        null);

    private static Finding FindingFor(ulong luid, Severity severity) => new("F06-X", severity, "t", "d", [luid]);

    private static RouteEntry Route(string destination, int prefix, string nextHop, ulong luid, uint metric = 0, uint? ifMetric = 25) =>
        new(IPAddress.Parse(destination), prefix, IPAddress.Parse(nextHop), (uint)luid, luid, metric, ifMetric, 3, null, 0);

    private static BadgeKind[] Kinds(IEnumerable<AdapterBadge> badges) => [.. badges.Select(b => b.Kind)];

    [Fact]
    public void MainAdapter_HasUpAndBothFamilies()
    {
        var badges = AdapterBadges.For(Adapter(Wifi, "Wi-Fi"), MainOf(Wifi, Wifi), []);

        Assert.Equal([BadgeKind.Up, BadgeKind.MainInternetV4, BadgeKind.MainInternetV6], Kinds(badges));
        Assert.All(badges.Skip(1), b => Assert.Equal(BadgeTone.Accent, b.Tone));
    }

    [Fact]
    public void MainInternet_IsPerFamily()
    {
        var main = MainOf(Wifi, Vpn);

        Assert.Equal([BadgeKind.Up, BadgeKind.MainInternetV4], Kinds(AdapterBadges.For(Adapter(Wifi, "Wi-Fi"), main, [])));
        Assert.Equal([BadgeKind.Up, BadgeKind.MainInternetV6, BadgeKind.Vpn], Kinds(AdapterBadges.For(Adapter(Vpn, "WireGuard"), main, [])));
    }

    [Theory]
    [InlineData("vEthernet (WSL)", AdapterCategory.Wsl)]
    [InlineData("vEthernet (Default Switch)", AdapterCategory.HyperV)]
    [InlineData("Loopback Pseudo-Interface 1", AdapterCategory.Loopback)]
    [InlineData("VMware Network Adapter VMnet8", AdapterCategory.VirtualOther)]
    public void VirtualAdapter_GivesTheCategory(string name, AdapterCategory category)
    {
        var badge = Assert.Single(AdapterBadges.For(Adapter(Wifi, name), null, []), b => b.Kind == BadgeKind.Virtual);

        Assert.Equal(category, badge.Detail);
        Assert.Equal(BadgeTone.Neutral, badge.Tone);
    }

    [Fact]
    public void PhysicalAdapter_HasNoCategoryBadge() =>
        Assert.Equal([BadgeKind.Up], Kinds(AdapterBadges.For(Adapter(Wifi, "Ethernet"), null, [])));

    [Fact]
    public void Down_IsNeutral_OrCriticalIfAFindingNamesIt()
    {
        var down = Adapter(Wifi, "Ethernet", status: "Down");

        Assert.Equal(BadgeTone.Neutral, AdapterBadges.For(down, null, [])[0].Tone);
        Assert.Equal(BadgeTone.Critical, AdapterBadges.For(down, null, [FindingFor(Wifi, Severity.Warning)])[0].Tone);
        Assert.Equal(BadgeKind.Down, AdapterBadges.For(down, null, [])[0].Kind);
    }

    [Theory]
    [InlineData(Severity.Info, BadgeTone.Caution)]
    [InlineData(Severity.Warning, BadgeTone.Caution)]
    [InlineData(Severity.Error, BadgeTone.Critical)]
    public void Conflict_ToneFollowsTheSeverity(Severity severity, BadgeTone tone)
    {
        var badges = AdapterBadges.For(Adapter(Wifi, "Ethernet"), null, [FindingFor(Wifi, severity), FindingFor(Vpn, Severity.Error)]);

        Assert.Equal(tone, Assert.Single(badges, b => b.Kind == BadgeKind.Conflict).Tone);
    }

    [Fact]
    public void FindingOfOtherAdapter_GivesNoConflict() =>
        Assert.DoesNotContain(AdapterBadges.For(Adapter(Wifi, "Ethernet"), null, [FindingFor(Vpn, Severity.Error)]), b => b.Kind == BadgeKind.Conflict);

    [Fact]
    public void CardGroup_MainThenUpThenDown()
    {
        var main = MainOf(Wifi, null);

        Assert.Equal(0, AdapterBadges.CardGroup(Adapter(Wifi, "a", status: "Down"), main));
        Assert.Equal(1, AdapterBadges.CardGroup(Adapter(Vpn, "b"), main));
        Assert.Equal(2, AdapterBadges.CardGroup(Adapter(Vpn, "b", status: "Down"), main));
        Assert.Equal(1, AdapterBadges.CardGroup(Adapter(Wifi, "a"), null));
    }

    [Fact]
    public void MainInternetRoute_NeedsDefaultPrefixAdapterAndGateway()
    {
        var main = MainOf(Wifi, null);

        Assert.True(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 0, "192.168.1.1", Wifi), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 0, "192.168.1.254", Wifi), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 0, "192.168.1.1", Vpn), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("192.168.1.0", 24, "0.0.0.0", Wifi), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("::", 0, "fe80::1", Wifi), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 0, "192.168.1.1", Wifi), null));
    }

    [Fact]
    public void MainInternetRoute_OnLinkVpnSplit()
    {
        var main = MainOf(Vpn, null, gateway: null);

        Assert.True(AdapterBadges.IsMainInternetRoute(Route("128.0.0.0", 1, "0.0.0.0", Vpn), main));
        Assert.True(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 1, "0.0.0.0", Vpn), main));
        Assert.False(AdapterBadges.IsMainInternetRoute(Route("0.0.0.0", 0, "10.8.0.1", Vpn), main));
    }

    [Fact]
    public void MainInternetRoute_IPv6GatewayIgnoresTheScope()
    {
        var main = MainOf(null, Wifi);
        var route = Route("::", 0, "fe80::1", Wifi) with { NextHop = new IPAddress(IPAddress.Parse("fe80::1").GetAddressBytes(), 12) };

        Assert.True(AdapterBadges.IsMainInternetRoute(route, main));
    }

    [Fact]
    public void FormatAdapter_GivesTheExportBlock()
    {
        var adapter = new AdapterInfo(Wifi, 7, "Ethernet", "NIC", 6, "Up", "00-11-22-33-44-55", 1_000_000_000, new IpStackInfo(25, 1500, true), null,
            [new IpAddressInfo(IPAddress.Parse("10.0.0.5"), 24, "Dhcp", true)], [IPAddress.Parse("10.0.0.1")], [IPAddress.Parse("10.0.0.1")]);

        var text = TextSnapshotFormatter.FormatAdapter(adapter);

        Assert.StartsWith("Ethernet [Physical] Up, index 7, MAC 00-11-22-33-44-55", text, StringComparison.Ordinal);
        Assert.Contains("IPv4: metric 25, MTU 1500", text, StringComparison.Ordinal);
        Assert.Contains("address 10.0.0.5/24 (Dhcp)", text, StringComparison.Ordinal);
        Assert.Contains("DNS: 10.0.0.1", text, StringComparison.Ordinal);
    }
}

public class RouteOrderTests
{
    private static RouteEntry Route(string destination, int prefix, ulong luid, uint metric, uint? ifMetric = 25, string nextHop = "0.0.0.0") =>
        new(IPAddress.Parse(destination), prefix, IPAddress.Parse(nextHop), (uint)luid, luid, metric, ifMetric, 3, null, 0);

    [Fact]
    public void OnlyRoute_HasPositionOne()
    {
        var route = Route("10.0.0.0", 8, 1, 0);

        Assert.Equal(new RouteRank(1, 1, 0, null, null), RouteOrder.Rank(route, [route, Route("10.0.0.0", 16, 1, 0)]));
    }

    [Fact]
    public void LowestTotal_IsFirst_AndNamesTheNext()
    {
        var a = Route("0.0.0.0", 0, 1, 0, 25);     // 25
        var b = Route("0.0.0.0", 0, 2, 0, 35);     // 35
        var c = Route("0.0.0.0", 0, 3, 100, 5);    // 105
        var all = new[] { c, b, a };

        Assert.Equal(new RouteRank(3, 1, 0, null, b), RouteOrder.Rank(a, all));
        Assert.Equal(new RouteRank(3, 2, 0, a, null), RouteOrder.Rank(b, all));
        Assert.Equal(new RouteRank(3, 3, 0, a, null), RouteOrder.Rank(c, all));
    }

    [Fact]
    public void SameTotal_IsATie()
    {
        var a = Route("0.0.0.0", 0, 1, 10, 25);
        var b = Route("0.0.0.0", 0, 2, 0, 35);

        var rank = RouteOrder.Rank(a, [a, b]);

        Assert.Equal(1, rank.Position);
        Assert.Equal(1, rank.Ties);
        Assert.Null(rank.Better);
        Assert.Null(rank.Next);
    }

    [Fact]
    public void UnknownInterfaceMetric_GivesPositionZero()
    {
        var a = Route("0.0.0.0", 0, 1, 0, null);

        Assert.Equal(0, RouteOrder.Rank(a, [a, Route("0.0.0.0", 0, 2, 0)]).Position);
        Assert.Equal(2, RouteOrder.Rank(a, [a, Route("0.0.0.0", 0, 2, 0)]).Count);
    }

    [Fact]
    public void OtherRouteWithUnknownMetric_IsCountedButNotRanked()
    {
        var a = Route("0.0.0.0", 0, 1, 0, 25);

        Assert.Equal(new RouteRank(2, 1, 0, null, null), RouteOrder.Rank(a, [a, Route("0.0.0.0", 0, 2, 0, null)]));
    }

    [Fact]
    public void FamiliesAreSeparate()
    {
        var v4 = Route("0.0.0.0", 0, 1, 0);

        Assert.Equal(1, RouteOrder.Rank(v4, [v4, Route("::", 0, 2, 0, 1, "::")]).Count);
    }

    [Fact]
    public void LinkLocalPrefix_IsPerAdapter()
    {
        var a = Route("fe80::", 64, 1, 256, 25, "::");
        var b = Route("fe80::", 64, 2, 256, 5, "::");

        Assert.Equal(new RouteRank(1, 1, 0, null, null), RouteOrder.Rank(a, [a, b]));
    }

    [Theory]
    [InlineData("0.0.0.0", 0, "192.0.2.1")]
    [InlineData("128.0.0.0", 1, "192.0.2.1")]
    [InlineData("0.0.0.0", 1, "0.0.0.1")]
    [InlineData("10.1.2.0", 24, "10.1.2.1")]
    [InlineData("10.1.2.7", 24, "10.1.2.1")]
    [InlineData("10.1.2.8", 31, "10.1.2.8")]
    [InlineData("10.1.2.9", 32, "10.1.2.9")]
    [InlineData("255.255.255.255", 32, "255.255.255.255")]
    [InlineData("::", 0, "2001:db8::1")]
    [InlineData("fd00:1::", 64, "fd00:1::1")]
    [InlineData("::1", 128, "::1")]
    public void SampleAddress_IsInThePrefix(string destination, int prefix, string expected)
    {
        var sample = RouteOrder.SampleAddress(Route(destination, prefix, 1, 0));

        Assert.Equal(IPAddress.Parse(expected), sample);
        Assert.True(PrefixMath.Covers(IPAddress.Parse(destination), prefix, sample));
    }

    [Fact]
    public void SampleAddress_OfLinkLocalRoute_HasTheScopeOfTheRoute()
    {
        var sample = RouteOrder.SampleAddress(Route("fe80::", 64, 12, 256));

        Assert.Equal(IPAddress.Parse("fe80::1%12"), sample);
        Assert.Equal(12, sample.ScopeId);
    }

    [Fact]
    public void SameRoute_IgnoresTheMetrics()
    {
        var route = Route("10.0.0.0", 8, 1, 0);

        Assert.True(route.IsSameRoute(route with { RouteMetric = 50, InterfaceMetric = 5 }));
        Assert.False(route.IsSameRoute(route with { InterfaceLuid = 2 }));
        Assert.False(route.IsSameRoute(route with { NextHop = IPAddress.Parse("10.0.0.1") }));
    }

    [Theory]
    [InlineData(2, "Local (2)")]
    [InlineData(3, "NetMgmt (3)")]
    [InlineData(10002, "NtAutostatic (10002)")]
    [InlineData(77, "77")]
    public void ProtocolName_GivesNameAndNumber(int protocol, string expected) => Assert.Equal(expected, RouteOrder.ProtocolName(protocol));
}
