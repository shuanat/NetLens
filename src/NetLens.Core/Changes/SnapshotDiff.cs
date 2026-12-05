using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>A change of one property. Before and After are text. A value is null if there was no value.</summary>
public sealed record PropertyChange(string Property, string? Before, string? After);

public sealed record RouteChange(RouteEntry Before, RouteEntry After);

public sealed record AdapterChange(ulong InterfaceLuid, string Name, IReadOnlyList<PropertyChange> Changes);

public sealed record SnapshotDiffResult(
    IReadOnlyList<RouteEntry> RoutesAdded,
    IReadOnlyList<RouteEntry> RoutesRemoved,
    IReadOnlyList<RouteChange> RoutesChanged,
    IReadOnlyList<AdapterInfo> AdaptersAdded,
    IReadOnlyList<AdapterInfo> AdaptersRemoved,
    IReadOnlyList<AdapterChange> AdaptersChanged)
{
    public bool IsEmpty =>
        RoutesAdded.Count + RoutesRemoved.Count + RoutesChanged.Count
        + AdaptersAdded.Count + AdaptersRemoved.Count + AdaptersChanged.Count == 0;
}

/// <summary>
/// Compares two snapshots. The result is for the change preview and for the rollback check.
/// The comparison ignores the snapshot time, the machine name, and the findings. It also ignores the link speed, because the speed changes by itself.
/// A route is identified by (interface, destination, prefix, next hop), as in the Windows route table.
/// </summary>
public static class SnapshotDiff
{
    private const string None = "—";

    public static SnapshotDiffResult Compare(NetworkSnapshot before, NetworkSnapshot after)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(after);

        var oldRoutes = IndexRoutes(before.Routes);
        var newRoutes = IndexRoutes(after.Routes);
        var oldAdapters = IndexAdapters(before.Adapters);
        var newAdapters = IndexAdapters(after.Adapters);

        var routeChanges = oldRoutes.Where(p => newRoutes.TryGetValue(p.Key, out var n) && RouteDiffers(p.Value, n))
            .Select(p => new RouteChange(p.Value, newRoutes[p.Key])).ToList();

        var adapterChanges = new List<AdapterChange>();
        foreach (var (luid, old) in oldAdapters)
        {
            if (newAdapters.TryGetValue(luid, out var now) && ComparePropertiesOf(old, now) is { Count: > 0 } changes)
            {
                adapterChanges.Add(new AdapterChange(luid, now.Name, changes));
            }
        }

        return new SnapshotDiffResult(
            [.. newRoutes.Where(p => !oldRoutes.ContainsKey(p.Key)).Select(p => p.Value)],
            [.. oldRoutes.Where(p => !newRoutes.ContainsKey(p.Key)).Select(p => p.Value)],
            routeChanges,
            [.. newAdapters.Where(p => !oldAdapters.ContainsKey(p.Key)).Select(p => p.Value)],
            [.. oldAdapters.Where(p => !newAdapters.ContainsKey(p.Key)).Select(p => p.Value)],
            adapterChanges);
    }

    private static Dictionary<(ulong, string, int, string), RouteEntry> IndexRoutes(IEnumerable<RouteEntry> routes)
    {
        var map = new Dictionary<(ulong, string, int, string), RouteEntry>();
        foreach (var r in routes)
        {
            map[(r.InterfaceLuid, r.Destination.ToString(), r.PrefixLength, r.NextHop.ToString())] = r;
        }

        return map;
    }

    private static Dictionary<ulong, AdapterInfo> IndexAdapters(IEnumerable<AdapterInfo> adapters)
    {
        var map = new Dictionary<ulong, AdapterInfo>();
        foreach (var a in adapters)
        {
            map[a.InterfaceLuid] = a;
        }

        return map;
    }

    private static bool RouteDiffers(RouteEntry a, RouteEntry b) =>
        a.RouteMetric != b.RouteMetric || a.IsPersistent != b.IsPersistent || a.Protocol != b.Protocol;

    private static List<PropertyChange> ComparePropertiesOf(AdapterInfo a, AdapterInfo b)
    {
        var changes = new List<PropertyChange>();
        Add(changes, "Name", a.Name, b.Name);
        Add(changes, "Status", a.Status, b.Status);
        AddStack(changes, "IPv4", a.Ipv4, b.Ipv4);
        AddStack(changes, "IPv6", a.Ipv6, b.Ipv6);
        // The order of addresses and gateways does not matter. The order of DNS servers sets their priority, so the code compares it as is.
        Add(changes, "Addresses", Join(a.Addresses.Select(x => $"{x.Address}/{x.PrefixLength}").Order(StringComparer.Ordinal)),
            Join(b.Addresses.Select(x => $"{x.Address}/{x.PrefixLength}").Order(StringComparer.Ordinal)));
        Add(changes, "Gateways", Join(a.Gateways.Select(x => x.ToString()).Order(StringComparer.Ordinal)),
            Join(b.Gateways.Select(x => x.ToString()).Order(StringComparer.Ordinal)));
        Add(changes, "DnsServers", Join(a.DnsServers.Select(x => x.ToString())), Join(b.DnsServers.Select(x => x.ToString())));
        return changes;
    }

    private static void AddStack(List<PropertyChange> changes, string prefix, IpStackInfo? a, IpStackInfo? b)
    {
        Add(changes, prefix + ".Metric", Num(a?.Metric), Num(b?.Metric));
        Add(changes, prefix + ".Mtu", Num(a?.Mtu), Num(b?.Mtu));
        Add(changes, prefix + ".AutoMetric", a?.UseAutomaticMetric.ToString(), b?.UseAutomaticMetric.ToString());
    }

    private static string? Num(uint? value) => value?.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private static void Add(List<PropertyChange> changes, string property, string? before, string? after)
    {
        if (!string.Equals(before, after, StringComparison.Ordinal))
        {
            changes.Add(new PropertyChange(property, before, after));
        }
    }

    private static string Join(IEnumerable<string> items) => string.Join(", ", items) is { Length: > 0 } s ? s : None;
}
