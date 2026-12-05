using System.Net;
using System.Text.Json;
using NetLens.Core.Export;
using NetLens.Core.Models;
using NetLens.Core.Reading;
using Xunit.Abstractions;

namespace NetLens.Tests;

public class ExportTests
{
    private sealed class FakeAdapters(params AdapterInfo[] a) : IAdapterReader
    {
        public IReadOnlyList<AdapterInfo> ReadAdapters() => a;
    }

    private sealed class FakeRoutes(params RouteEntry[] r) : IRouteReader
    {
        public IReadOnlyList<RouteEntry> ReadRoutes() => r;
    }

    private sealed class FixedTime(DateTimeOffset now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => now;
    }

    private static NetworkSnapshot Sample()
    {
        var adapter = new AdapterInfo(10, 4, "Ethernet", "Realtek", 6, "Up", "AA-BB-CC-DD-EE-FF", 1_000_000_000,
            new IpStackInfo(25, 1500, true), new IpStackInfo(25, 1500, true),
            [new IpAddressInfo(IPAddress.Parse("192.168.1.10"), 24, "Dhcp", true), new IpAddressInfo(IPAddress.Parse("fe80::1%4"), 64, "WellKnown", false)],
            [IPAddress.Parse("192.168.1.1")], [IPAddress.Parse("8.8.8.8"), IPAddress.Parse("2001:4860:4860::8888")]);
        var routes = new[]
        {
            new RouteEntry(IPAddress.Parse("0.0.0.0"), 0, IPAddress.Parse("192.168.1.1"), 4, 10, 0, 25, 3, null, 0),
            new RouteEntry(IPAddress.Parse("fe80::"), 64, IPAddress.IPv6Any, 4, 10, 256, 25, 2, null, 4),
        };
        return new NetworkSnapshotBuilder(new FakeAdapters(adapter), new FakeRoutes(routes), new FixedTime(new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero))).Capture();
    }

    [Fact]
    public void Json_RoundTrip_PreservesIpv4Ipv6AndScope()
    {
        var original = Sample();

        var back = SnapshotJson.Deserialize(SnapshotJson.Serialize(original));

        Assert.Equal(1, back.SchemaVersion);
        Assert.Equal(original.CapturedAtUtc, back.CapturedAtUtc);
        Assert.Equal(original.Adapters[0].Addresses[1].Address, back.Adapters[0].Addresses[1].Address);
        Assert.Equal(4, back.Adapters[0].Addresses[1].Address.ScopeId);
        Assert.Equal(original.Routes[0].NextHop, back.Routes[0].NextHop);
        Assert.Equal(original.Adapters[0].DnsServers, back.Adapters[0].DnsServers);
        Assert.Equal(25u, back.Routes[0].TotalMetric);
    }

    [Fact]
    public void Json_UsesStringsForAddressesAndSeverity()
    {
        var json = SnapshotJson.Serialize(Sample());

        Assert.Contains("\"192.168.1.10\"", json, StringComparison.Ordinal);
        Assert.Contains("\"SchemaVersion\": 1", json, StringComparison.Ordinal);
    }

    [Fact]
    public void Json_NewerSchema_IsRejected()
    {
        var json = SnapshotJson.Serialize(Sample()).Replace("\"SchemaVersion\": 1", "\"SchemaVersion\": 99", StringComparison.Ordinal);

        Assert.Throws<JsonException>(() => SnapshotJson.Deserialize(json));
    }

    [Fact]
    public void Json_InvalidAddress_Throws()
    {
        var json = SnapshotJson.Serialize(Sample()).Replace("\"192.168.1.10\"", "\"not-an-ip\"", StringComparison.Ordinal);

        Assert.Throws<JsonException>(() => SnapshotJson.Deserialize(json));
    }

    [Fact]
    public void Text_ContainsKeyFacts()
    {
        var text = TextSnapshotFormatter.Format(Sample());

        Assert.Contains("Ethernet [Physical] Up", text, StringComparison.Ordinal);
        Assert.Contains("0.0.0.0/0", text, StringComparison.Ordinal);
        Assert.Contains("метрика 25 (0+25)", text, StringComparison.Ordinal);
        Assert.Contains("== Предупреждения (0) ==", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Text_HidesAdaptersWithoutIpStack()
    {
        var snap = Sample() with
        {
            Adapters = [.. Sample().Adapters, new AdapterInfo(99, 99, "Eth-QoS Filter", "", 6, "Up", "", 0, null, null, [], [], [])],
        };

        var text = TextSnapshotFormatter.Format(snap);

        Assert.DoesNotContain("QoS Filter", text, StringComparison.Ordinal);
        Assert.Contains("(1 из 2)", text, StringComparison.Ordinal);
    }
}

[Trait("Category", "Integration")]
public class ExportIntegrationTests(ITestOutputHelper output)
{
    [Fact]
    public void RealMachine_JsonRoundTrips_AndTextIsProduced()
    {
        var snap = new NetworkSnapshotBuilder(new IpHelperAdapterReader(), new IpHelperRouteReader()).Capture();

        var back = SnapshotJson.Deserialize(SnapshotJson.Serialize(snap));
        var text = TextSnapshotFormatter.Format(snap);
        output.WriteLine(text);

        Assert.Equal(snap.Routes.Count, back.Routes.Count);
        Assert.Equal(snap.Adapters.Count, back.Adapters.Count);
        Assert.Equal(snap.Routes.Select(r => r.NextHop), back.Routes.Select(r => r.NextHop));
        Assert.Contains("== Маршруты", text, StringComparison.Ordinal);
    }
}
