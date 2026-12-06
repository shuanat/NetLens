using System.Globalization;
using System.Net;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Core.Analysis;

/// <summary>
/// Explains the choice of a route. The decision of the OS (GetBestRoute2) is the truth. The own estimate
/// (longest prefix, then total metric) is only for the explanation and the check (R-02).
/// </summary>
public sealed class RouteResolver(IRouteReader routes, IOsRouteLookup os)
{
    public RouteDecision Resolve(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);

        // An IPv6 address with a scope (for example fe80::1%12) can go out only through the interface of its scope.
        // IPAddress.ScopeId is not available for IPv4.
        var scope = destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? destination.ScopeId : 0;
        var candidates = routes.ReadRoutes()
            .Where(r => r.Destination.AddressFamily == destination.AddressFamily
                     && PrefixMath.Covers(r.Destination, r.PrefixLength, destination)
                     && (scope == 0 || r.InterfaceIndex == scope))
            .OrderByDescending(r => r.PrefixLength)
            .ThenBy(r => r.TotalMetric ?? uint.MaxValue)
            .ToList();

        var osRoute = os.Lookup(destination);
        if (osRoute is null)
        {
            return new RouteDecision(destination, false, null, null, null, candidates,
                Msg.Of("R.NoRoute"), false);
        }

        var selected = candidates.FirstOrDefault(r => IsSame(r, osRoute));
        // Compare by the sort key, not by reference. In a tie, the OS can choose any of the equal routes.
        var matches = selected is not null && candidates.Count > 0
            && candidates[0].PrefixLength == selected.PrefixLength
            && candidates[0].TotalMetric == selected.TotalMetric;
        return new RouteDecision(destination, true, selected, osRoute.SourceAddress, osRoute.InterfaceIndex,
            candidates, Explain(osRoute, selected, candidates, matches), matches);
    }

    private static bool IsSame(RouteEntry r, OsRoute o) =>
        r.InterfaceLuid == o.InterfaceLuid
        && r.PrefixLength == o.PrefixLength
        && r.Destination.Equals(o.Destination)
        && r.NextHop.Equals(o.NextHop);

    private static Msg Explain(OsRoute os, RouteEntry? selected, List<RouteEntry> candidates, bool matches)
    {
        if (selected is null)
        {
            return Msg.Of("R.NotInTable", os.Destination, os.PrefixLength, os.InterfaceIndex);
        }

        if (!matches)
        {
            var mine = candidates[0];
            return Msg.Of("R.Mismatch", selected.DestinationPrefix, selected.InterfaceIndex, mine.DestinationPrefix, mine.InterfaceIndex);
        }

        var rivals = candidates.Skip(1).ToList();
        if (rivals.Count == 0)
        {
            return Msg.Of("R.Single", selected.DestinationPrefix);
        }

        var samePrefix = rivals.Where(r => r.PrefixLength == selected.PrefixLength).ToList();
        if (samePrefix.Count == 0)
        {
            return Msg.Of("R.LongestPrefix", selected.PrefixLength, selected.DestinationPrefix);
        }

        var other = samePrefix[0];
        return Msg.Of("R.EqualPrefix", selected.PrefixLength, selected.TotalMetric, selected.RouteMetric, selected.InterfaceMetric, other.TotalMetric);
    }
}
