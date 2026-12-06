using System.Net;
using System.Net.Sockets;
using NetLens.Core.Analysis;
using NetLens.Core.Models;
using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class DestinationQueryTests
{
    [Theory]
    [InlineData("10.0.0.5", "10.0.0.5", null)]
    [InlineData(" 10.0.0.5:443 ", "10.0.0.5", 443)]
    [InlineData("2001:db8::1", "2001:db8::1", null)]
    [InlineData("[2001:db8::1]", "2001:db8::1", null)]
    [InlineData("[2001:db8::1]:8080", "2001:db8::1", 8080)]
    [InlineData("192.168.1.1:65535", "192.168.1.1", 65535)]
    [InlineData("fe80::1%12", "fe80::1%12", null)]
    public void Address_IsParsed(string text, string address, int? port)
    {
        var q = DestinationQuery.Parse(text);

        Assert.Equal(DestinationKind.Address, q.Kind);
        Assert.Equal(IPAddress.Parse(address), q.Address);
        Assert.Equal(port, q.Port);
        Assert.Null(q.Error);
    }

    [Theory]
    [InlineData("example.com", "example.com", null)]
    [InlineData("example.com.", "example.com", null)]
    [InlineData("intranet:8443", "intranet", 8443)]
    [InlineData("a-b.c1.example", "a-b.c1.example", null)]
    public void Name_IsParsed(string text, string name, int? port)
    {
        var q = DestinationQuery.Parse(text);

        Assert.Equal(DestinationKind.Name, q.Kind);
        Assert.Equal(name, q.Name);
        Assert.Equal(port, q.Port);
        Assert.Null(q.Address);
    }

    [Theory]
    [InlineData(null, "O.Empty")]
    [InlineData("   ", "O.Empty")]
    [InlineData("10.0.0.5:0", "O.Port")]
    [InlineData("10.0.0.5:65536", "O.Port")]
    [InlineData("10.0.0.5:abc", "O.Port")]
    [InlineData("10.0.0.5:+80", "O.Port")]
    [InlineData("[2001:db8::1]:", "O.Port")]
    [InlineData("1.2.3", "O.Bad")]
    [InlineData("300.1.1.1", "O.Bad")]
    [InlineData("-bad.com", "O.Bad")]
    [InlineData("bad-.com", "O.Bad")]
    [InlineData("a..b", "O.Bad")]
    [InlineData("exa mple.com", "O.Bad")]
    [InlineData("[2001:db8::1", "O.Bad")]
    [InlineData("[10.0.0.5]:80", "O.Bad")]
    [InlineData("[2001:db8::1]x", "O.Bad")]
    [InlineData("пример.рф", "O.Bad")]
    public void BadText_GivesError(string? text, string code)
    {
        var q = DestinationQuery.Parse(text);

        Assert.Equal(DestinationKind.Invalid, q.Kind);
        Assert.Equal(code, q.Error?.Code);
    }

    [Fact]
    public void LongName_IsRejected()
    {
        var label = new string('a', 64);
        Assert.Equal(DestinationKind.Invalid, DestinationQuery.Parse(label + ".com").Kind);
        Assert.Equal(DestinationKind.Name, DestinationQuery.Parse(new string('a', 63) + ".com").Kind);
    }
}

public class MainInternetTests
{
    private const ulong WifiLuid = 71;
    private const ulong VpnLuid = 99;

    private sealed class FakeOs(Func<IPAddress, OsRoute?> answer) : IOsRouteLookup
    {
        public OsRoute? Lookup(IPAddress destination) => answer(destination);
    }

    private static AdapterInfo Adapter(ulong luid, string name) =>
        new(luid, (uint)luid, name, name, 71, "Up", "", 0, null, null, [], [], []);

    private static OsRoute Route(IPAddress destination, int prefix, string nextHop, ulong luid) =>
        new(destination, prefix, IPAddress.Parse(nextHop), luid, (uint)luid, IPAddress.Any);

    private static readonly AdapterInfo[] Adapters = [Adapter(WifiLuid, "Wi-Fi"), Adapter(VpnLuid, "VPN")];

    [Fact]
    public void DefaultRoutes_GiveAdapterAndGateway()
    {
        var os = new FakeOs(d => d.AddressFamily == AddressFamily.InterNetwork
            ? Route(IPAddress.Any, 0, "192.168.1.1", WifiLuid)
            : Route(IPAddress.IPv6Any, 0, "fe80::1", WifiLuid));

        var result = MainInternet.Find(os, Adapters);

        Assert.Null(result.Error);
        Assert.Equal("Wi-Fi", result.IPv4?.Adapter.Name);
        Assert.Equal(IPAddress.Parse("192.168.1.1"), result.IPv4?.Gateway);
        Assert.Equal(AddressFamily.InterNetworkV6, result.IPv6?.Family);
        Assert.Same(result.IPv4, result.Primary);
    }

    [Fact]
    public void VpnSplitRoute_IsTheInternet()
    {
        var os = new FakeOs(d => d.AddressFamily == AddressFamily.InterNetwork
            ? Route(IPAddress.Parse("128.0.0.0"), 1, "0.0.0.0", VpnLuid)
            : null);

        var result = MainInternet.Find(os, Adapters);

        Assert.Equal("VPN", result.IPv4?.Adapter.Name);
        Assert.Null(result.IPv4?.Gateway);
        Assert.Null(result.IPv6);
        Assert.Same(result.IPv4, result.Primary);
    }

    [Fact]
    public void NarrowRoute_IsNotTheInternet()
    {
        var os = new FakeOs(_ => Route(IPAddress.Parse("192.0.2.0"), 24, "10.0.0.1", WifiLuid));

        var result = MainInternet.Find(os, Adapters);

        Assert.Null(result.IPv4);
        Assert.Null(result.Primary);
        Assert.Null(result.Error);
    }

    [Fact]
    public void OnlyIPv6_IsPrimary()
    {
        var os = new FakeOs(d => d.AddressFamily == AddressFamily.InterNetworkV6
            ? Route(IPAddress.IPv6Any, 0, "fe80::1", WifiLuid)
            : null);

        var result = MainInternet.Find(os, Adapters);

        Assert.Null(result.IPv4);
        Assert.Same(result.IPv6, result.Primary);
    }

    [Fact]
    public void UnknownAdapter_GivesNoRoute()
    {
        var os = new FakeOs(_ => Route(IPAddress.Any, 0, "192.168.1.1", 12345));

        Assert.Null(MainInternet.Find(os, Adapters).IPv4);
    }

    [Fact]
    public void LookupFailure_GivesError()
    {
        var os = new FakeOs(_ => throw new InvalidOperationException("boom"));

        var result = MainInternet.Find(os, Adapters);

        Assert.Equal("B.MainRoute", result.Error?.Code);
        Assert.Null(result.Primary);
    }
}

public class LinkRateMeterTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static InterfaceCounters[] C(ulong luid, ulong inOctets, ulong outOctets) => [new(luid, inOctets, outOctets, 0, 0)];

    [Fact]
    public void FirstReading_IsNull_NextGivesRate()
    {
        var meter = new LinkRateMeter();

        Assert.Null(meter.Add(C(1, 1000, 500), 1, T0));
        var rate = meter.Add(C(1, 3000, 1500), 1, T0.AddSeconds(2));

        Assert.Equal(new LinkRate(1000, 500), rate);
    }

    [Fact]
    public void InterfaceChange_StartsAgain()
    {
        var meter = new LinkRateMeter();
        meter.Add([.. C(1, 1000, 500), .. C(2, 50, 50)], 1, T0);

        Assert.Null(meter.Add([.. C(1, 2000, 600), .. C(2, 60, 60)], 2, T0.AddSeconds(1)));
        Assert.Equal(new LinkRate(10, 10), meter.Add([.. C(1, 3000, 700), .. C(2, 70, 70)], 2, T0.AddSeconds(2)));
    }

    [Fact]
    public void CounterReset_GivesNull()
    {
        var meter = new LinkRateMeter();
        meter.Add(C(1, 1000, 500), 1, T0);

        Assert.Null(meter.Add(C(1, 10, 500), 1, T0.AddSeconds(1)));
        Assert.Equal(new LinkRate(10, 0), meter.Add(C(1, 20, 500), 1, T0.AddSeconds(2)));
    }

    [Fact]
    public void SameTime_GivesNull()
    {
        var meter = new LinkRateMeter();
        meter.Add(C(1, 1000, 500), 1, T0);

        Assert.Null(meter.Add(C(1, 2000, 600), 1, T0));
    }

    [Fact]
    public void MissingInterface_GivesNull()
    {
        var meter = new LinkRateMeter();
        meter.Add(C(1, 1000, 500), 1, T0);

        Assert.Null(meter.Add(C(2, 2000, 600), 1, T0.AddSeconds(1)));
        Assert.Null(meter.Add(C(1, 3000, 700), 1, T0.AddSeconds(2)));
    }
}
