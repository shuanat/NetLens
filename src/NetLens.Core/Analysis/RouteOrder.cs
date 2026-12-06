using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>The place of a route among the routes to the same prefix, by total metric.</summary>
/// <param name="Count">The number of routes to the same prefix, with this route.</param>
/// <param name="Position">1 for the lowest total metric. Routes with the same total metric have the same position. 0 if the total metric of this route is not known.</param>
/// <param name="Ties">The number of other routes with the same total metric.</param>
/// <param name="Better">The other route with the lowest total metric, if that metric is lower than the metric of this route. Otherwise null.</param>
/// <param name="Next">If this route has position 1: the other route with the lowest higher total metric. Otherwise null.</param>
public sealed record RouteRank(int Count, int Position, int Ties, RouteEntry? Better, RouteEntry? Next);

/// <summary>
/// Explains the order of the routes to one prefix. Windows first selects the longest prefix that matches,
/// then the lowest total metric (route metric + interface metric). This class explains only the second step.
/// </summary>
public static class RouteOrder
{
    private static readonly Dictionary<int, string> ProtocolNames = new()
    {
        [1] = "Other", [2] = "Local", [3] = "NetMgmt", [4] = "Icmp", [5] = "Egp", [6] = "Ggp", [7] = "Hello", [8] = "Rip",
        [9] = "IsIs", [10] = "EsIs", [11] = "Cisco", [12] = "Bbn", [13] = "Ospf", [14] = "Bgp", [15] = "Idpr", [16] = "Eigrp",
        [17] = "Dvmrp", [18] = "Rpl", [19] = "Dhcp", [10002] = "NtAutostatic", [10006] = "NtStatic", [10007] = "NtStaticNonDod",
    };

    /// <summary>Finds the place of the route among the routes to the same prefix.</summary>
    public static RouteRank Rank(RouteEntry route, IReadOnlyList<RouteEntry> routes)
    {
        ArgumentNullException.ThrowIfNull(route);
        ArgumentNullException.ThrowIfNull(routes);
        var others = routes.Where(r => r != route && SamePrefix(r, route)).ToList();
        if (route.TotalMetric is not { } total)
        {
            return new RouteRank(others.Count + 1, 0, 0, null, null);
        }

        var known = others.Where(r => r.TotalMetric is not null).OrderBy(r => r.TotalMetric).ToList();
        var lower = known.Where(r => r.TotalMetric < total).ToList();
        var ties = known.Count(r => r.TotalMetric == total);
        var next = lower.Count == 0 ? known.FirstOrDefault(r => r.TotalMetric > total) : null;
        return new RouteRank(others.Count + 1, lower.Count + 1, ties, lower.FirstOrDefault(), next);
    }

    /// <summary>
    /// An address in the prefix for the check "Where does the packet go?". It is the documentation address of
    /// <see cref="MainInternet"/> if the prefix covers it (for example a default route). Else it is the first host address,
    /// or the network address for prefixes of 1 or 2 addresses. A link-local IPv6 address gets the interface of the route
    /// as its scope, because each adapter has the same link-local prefix.
    /// </summary>
    public static IPAddress SampleAddress(RouteEntry route)
    {
        ArgumentNullException.ThrowIfNull(route);
        var probe = route.Destination.AddressFamily == AddressFamily.InterNetwork ? MainInternet.ProbeV4 : MainInternet.ProbeV6;
        if (PrefixMath.Covers(route.Destination, route.PrefixLength, probe))
        {
            return probe;
        }

        var network = PrefixMath.Network(route.Destination, route.PrefixLength);
        var bytes = network.GetAddressBytes();
        if (route.PrefixLength < (bytes.Length * 8) - 1)
        {
            bytes[^1] |= 1;
        }

        var sample = new IPAddress(bytes);
        return sample.IsIPv6LinkLocal ? new IPAddress(bytes, route.InterfaceIndex) : sample;
    }

    /// <summary>The name of the route protocol (NL_ROUTE_PROTOCOL) and its number, for example "NetMgmt (3)".</summary>
    public static string ProtocolName(int protocol) =>
        ProtocolNames.TryGetValue(protocol, out var name) ? $"{name} ({protocol})" : protocol.ToString(System.Globalization.CultureInfo.InvariantCulture);

    // A link-local IPv6 prefix is on each adapter. Windows selects the adapter by the scope of the address, not by the metric.
    private static bool SamePrefix(RouteEntry a, RouteEntry b) =>
        a.PrefixLength == b.PrefixLength
        && a.Destination.AddressFamily == b.Destination.AddressFamily
        && a.Destination.GetAddressBytes().AsSpan().SequenceEqual(b.Destination.GetAddressBytes())
        && (!a.Destination.IsIPv6LinkLocal || a.InterfaceLuid == b.InterfaceLuid);
}
