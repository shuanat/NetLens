using NetLens.Core.Changes;

namespace NetLens.Tests;

public class SnapshotDiffTests
{
    [Fact]
    public void IdenticalSnapshots_AreEmpty_EvenIfTimeAndMachineDiffer()
    {
        var a = Make.Snapshot(at: new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        var b = Make.Snapshot(at: new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero)) with { MachineName = "OTHER" };

        Assert.True(SnapshotDiff.Compare(a, b).IsEmpty);
    }

    // T-06: after a route is added and rolled back, the snapshots are equal.
    [Fact]
    public void AddedThenRemovedRoute_IsDetected_AndRollbackGivesEmptyDiff()
    {
        var before = Make.Snapshot();
        var withRoute = Make.Snapshot(routes: [.. before.Routes, Make.Route("198.51.100.0", 24, "192.168.1.1")]);

        var applied = SnapshotDiff.Compare(before, withRoute);
        var rolledBack = SnapshotDiff.Compare(before, Make.Snapshot());

        Assert.Equal("198.51.100.0/24", Assert.Single(applied.RoutesAdded).DestinationPrefix);
        Assert.Empty(applied.RoutesRemoved);
        Assert.True(rolledBack.IsEmpty);
    }

    [Fact]
    public void RemovedRoute_IsDetected()
    {
        var before = Make.Snapshot(routes: [Make.Route("0.0.0.0", 0, "192.168.1.1"), Make.Route("10.0.0.0", 8, "192.168.1.1")]);
        var after = Make.Snapshot(routes: [Make.Route("0.0.0.0", 0, "192.168.1.1")]);

        var diff = SnapshotDiff.Compare(before, after);

        Assert.Equal("10.0.0.0/8", Assert.Single(diff.RoutesRemoved).DestinationPrefix);
    }

    [Fact]
    public void RouteMetricAndPersistence_AreChanges_ButOtherNextHopIsAddPlusRemove()
    {
        var before = Make.Snapshot(routes: [Make.Route("10.0.0.0", 8, "192.168.1.1", routeMetric: 10, persistent: false)]);
        var metric = Make.Snapshot(routes: [Make.Route("10.0.0.0", 8, "192.168.1.1", routeMetric: 50, persistent: false)]);
        var hop = Make.Snapshot(routes: [Make.Route("10.0.0.0", 8, "192.168.1.254", routeMetric: 10, persistent: false)]);

        var byMetric = SnapshotDiff.Compare(before, metric);
        var byHop = SnapshotDiff.Compare(before, hop);

        var change = Assert.Single(byMetric.RoutesChanged);
        Assert.Equal(10u, change.Before.RouteMetric);
        Assert.Equal(50u, change.After.RouteMetric);
        Assert.Empty(byHop.RoutesChanged);
        Assert.Single(byHop.RoutesAdded);
        Assert.Single(byHop.RoutesRemoved);
    }

    [Fact]
    public void SameRouteOnDifferentInterface_IsDifferentRoute()
    {
        var before = Make.Snapshot(routes: [Make.Route("10.0.0.0", 8, "192.168.1.1", luid: 1)]);
        var after = Make.Snapshot(routes: [Make.Route("10.0.0.0", 8, "192.168.1.1", luid: 2)]);

        var diff = SnapshotDiff.Compare(before, after);

        Assert.Single(diff.RoutesAdded);
        Assert.Single(diff.RoutesRemoved);
    }

    [Fact]
    public void AdapterAddedAndRemoved_AreDetected()
    {
        var before = Make.Snapshot(adapters: [Make.Adapter(1), Make.Adapter(2, "Wi-Fi")]);
        var after = Make.Snapshot(adapters: [Make.Adapter(1), Make.Adapter(3, "VPN")]);

        var diff = SnapshotDiff.Compare(before, after);

        Assert.Equal("VPN", Assert.Single(diff.AdaptersAdded).Name);
        Assert.Equal("Wi-Fi", Assert.Single(diff.AdaptersRemoved).Name);
    }

    [Fact]
    public void AdapterMetricMtuStatus_AreReported_WithBeforeAndAfter()
    {
        var before = Make.Snapshot(adapters: [Make.Adapter(1, metric: 25, mtu: 1500, status: "Up")]);
        var after = Make.Snapshot(adapters: [Make.Adapter(1, metric: 100, mtu: 1400, status: "Down")]);

        var change = Assert.Single(SnapshotDiff.Compare(before, after).AdaptersChanged);

        Assert.Equal(1UL, change.InterfaceLuid);
        Assert.Contains(change.Changes, c => c is { Property: "IPv4.Metric", Before: "25", After: "100" });
        Assert.Contains(change.Changes, c => c is { Property: "IPv4.Mtu", Before: "1500", After: "1400" });
        Assert.Contains(change.Changes, c => c is { Property: "Status", Before: "Up", After: "Down" });
    }

    [Fact]
    public void IpAndDnsChanges_AreReported()
    {
        var before = Make.Snapshot(adapters: [Make.Adapter(1, addresses: ["192.168.1.10/24"], dns: ["8.8.8.8"], gateways: ["192.168.1.1"])]);
        var after = Make.Snapshot(adapters: [Make.Adapter(1, addresses: ["192.168.1.20/24"], dns: ["1.1.1.1", "8.8.8.8"], gateways: ["192.168.1.254"])]);

        var changes = Assert.Single(SnapshotDiff.Compare(before, after).AdaptersChanged).Changes;

        Assert.Contains(changes, c => c is { Property: "Addresses", Before: "192.168.1.10/24", After: "192.168.1.20/24" });
        Assert.Contains(changes, c => c is { Property: "DnsServers", Before: "8.8.8.8", After: "1.1.1.1, 8.8.8.8" });
        Assert.Contains(changes, c => c is { Property: "Gateways", Before: "192.168.1.1", After: "192.168.1.254" });
    }

    [Fact]
    public void AddressOrder_DoesNotMatter_ButDnsOrderDoes()
    {
        var a = Make.Snapshot(adapters: [Make.Adapter(1, addresses: ["192.168.1.10/24", "10.0.0.5/8"], dns: ["8.8.8.8", "1.1.1.1"])]);
        var sameSets = Make.Snapshot(adapters: [Make.Adapter(1, addresses: ["10.0.0.5/8", "192.168.1.10/24"], dns: ["8.8.8.8", "1.1.1.1"])]);
        var dnsSwapped = Make.Snapshot(adapters: [Make.Adapter(1, addresses: ["192.168.1.10/24", "10.0.0.5/8"], dns: ["1.1.1.1", "8.8.8.8"])]);

        Assert.True(SnapshotDiff.Compare(a, sameSets).IsEmpty);
        Assert.Equal("DnsServers", Assert.Single(Assert.Single(SnapshotDiff.Compare(a, dnsSwapped).AdaptersChanged).Changes).Property);
    }

    [Fact]
    public void LinkSpeedChange_IsIgnored()
    {
        var a = Make.Snapshot(adapters: [Make.Adapter(1)]);
        var b = Make.Snapshot(adapters: [Make.Adapter(1) with { TransmitSpeedBps = 5 }]);

        Assert.True(SnapshotDiff.Compare(a, b).IsEmpty);
    }
}
