using System.Net;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class ConflictDetectorTests
{
    private static AdapterInfo A(ulong luid, string name, string status = "Up", string desc = "", uint type = 6, params (string Ip, int Len)[] addrs) =>
        new(luid, (uint)luid, name, desc, type, status, "00-00-00-00-00-00", 0, null, null,
            addrs.Select(a => new IpAddressInfo(IPAddress.Parse(a.Ip), a.Len, "Manual", false)).ToList(), [], []);

    private static RouteEntry R(string net, int len, string hop, ulong luid, uint routeMetric = 0, uint ifMetric = 10) =>
        new(IPAddress.Parse(net), len, IPAddress.Parse(hop), (uint)luid, luid, routeMetric, ifMetric, 3, null, 0);

    // T-04
    [Fact]
    public void TwoDefaultRoutes_OnActiveAdapters_Warns()
    {
        var adapters = new[] { A(1, "Ethernet"), A(2, "Wi-Fi") };
        var routes = new[] { R("0.0.0.0", 0, "192.168.1.1", 1, 0, 25), R("0.0.0.0", 0, "10.0.0.1", 2, 0, 50) };

        var f = Assert.Single(ConflictDetector.Analyze(adapters, routes));

        Assert.Equal("F06-DEFAULT-MULTI", f.Code);
        Assert.Contains("Побеждает: Ethernet", f.Details, StringComparison.Ordinal);
        Assert.Equal([1UL, 2UL], f.RelatedInterfaceLuids.OrderBy(x => x));
    }

    [Fact]
    public void DefaultRoutes_V4AndV6_AreCheckedSeparately_AndSingleIsFine()
    {
        var adapters = new[] { A(1, "Ethernet"), A(2, "Wi-Fi") };
        var routes = new[] { R("0.0.0.0", 0, "192.168.1.1", 1), R("::", 0, "fe80::1", 2) };

        Assert.Empty(ConflictDetector.Analyze(adapters, routes));
    }

    [Fact]
    public void DefaultRoute_OnDownAdapter_IsNotCountedAsDuplicate()
    {
        var adapters = new[] { A(1, "Ethernet"), A(2, "Wi-Fi", "Down") };
        var routes = new[] { R("0.0.0.0", 0, "192.168.1.1", 1), R("0.0.0.0", 0, "10.0.0.1", 2) };

        var codes = ConflictDetector.Analyze(adapters, routes).Select(f => f.Code).ToList();

        Assert.DoesNotContain("F06-DEFAULT-MULTI", codes);
        Assert.Contains("F06-ROUTE-INACTIVE", codes);
    }

    [Fact]
    public void InactiveInterface_IgnoresLoopbackLinkLocalMulticast()
    {
        var adapters = new[] { A(1, "Wi-Fi", "Down") };
        var routes = new[]
        {
            R("127.0.0.0", 8, "0.0.0.0", 1), R("169.254.0.0", 16, "0.0.0.0", 1),
            R("224.0.0.0", 4, "0.0.0.0", 1), R("255.255.255.255", 32, "0.0.0.0", 1), R("fe80::", 64, "::", 1),
        };

        Assert.Empty(ConflictDetector.Analyze(adapters, routes));
    }

    // T-05
    [Fact]
    public void OverlappingSubnets_ReportsBothSubnets()
    {
        var adapters = new[]
        {
            A(1, "Ethernet", addrs: ("192.168.1.10", 24)),
            A(2, "Wi-Fi", addrs: ("192.168.1.77", 25)),
        };

        var f = Assert.Single(ConflictDetector.Analyze(adapters, []));

        Assert.Equal("F06-OVERLAP", f.Code);
        Assert.Contains("192.168.1.0/24", f.Details, StringComparison.Ordinal);
        Assert.Contains("192.168.1.0/25", f.Details, StringComparison.Ordinal);
    }

    [Fact]
    public void Wsl_OverlappingLocalSubnet_IsFlaggedAsVirtual()
    {
        var adapters = new[]
        {
            A(1, "Ethernet", addrs: ("172.20.1.5", 16)),
            A(2, "vEthernet (WSL)", desc: "Hyper-V Virtual Ethernet Adapter", addrs: ("172.20.0.1", 20)),
        };

        var f = Assert.Single(ConflictDetector.Analyze(adapters, []));

        Assert.Equal("F06-OVERLAP-VIRTUAL", f.Code);
        Assert.Contains("Wsl", f.Details, StringComparison.Ordinal);
    }

    [Fact]
    public void LinkLocalAndLoopbackAddresses_NeverOverlap()
    {
        var adapters = new[]
        {
            A(1, "Ethernet", addrs: [("fe80::1", 64), ("169.254.1.1", 16)]),
            A(2, "Wi-Fi", addrs: [("fe80::2", 64), ("169.254.2.2", 16)]),
        };

        Assert.Empty(ConflictDetector.Analyze(adapters, []));
    }

    [Fact]
    public void DistinctSubnets_NoFindings() =>
        Assert.Empty(ConflictDetector.Analyze(
            [A(1, "Ethernet", addrs: ("192.168.1.10", 24)), A(2, "Wi-Fi", addrs: ("192.168.2.10", 24))], []));
}

public class AddressInputTests
{
    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("  192.168.1.1  ", true)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("fe80::1", true)]
    [InlineData("", false)]
    [InlineData(null, false)]
    [InlineData("1", false)]
    [InlineData("8.8.8", false)]
    [InlineData("example.com", false)]
    [InlineData("999.1.1.1", false)]
    public void TryParse(string? text, bool ok)
    {
        Assert.Equal(ok, AddressInput.TryParse(text, out var address, out var hint));
        Assert.Equal(ok, address is not null);
        Assert.Equal(!ok, hint is not null);
    }
}
