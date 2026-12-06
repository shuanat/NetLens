using System.Net;

namespace NetLens.Core.Models;

/// <summary>An entry of the route table (ActiveStore).</summary>
/// <param name="Destination">The destination address (prefix).</param>
/// <param name="PrefixLength">The prefix length.</param>
/// <param name="NextHop">The next hop. 0.0.0.0 or :: means on-link.</param>
/// <param name="InterfaceIndex">The interface index.</param>
/// <param name="InterfaceLuid">The interface LUID.</param>
/// <param name="RouteMetric">The route metric (the Metric field of the structure, RouteMetric in PowerShell).</param>
/// <param name="InterfaceMetric">The interface metric from GetIpInterfaceTable. Null if not found.</param>
/// <param name="Protocol">The source of the route (NL_ROUTE_PROTOCOL).</param>
/// <param name="IsPersistent">True if the route is in PersistentStore. Null if the program did not read PersistentStore.</param>
/// <param name="ScopeId">The IPv6 scope ID of the destination or next hop (link-local). Otherwise 0.</param>
public sealed record RouteEntry(
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    uint InterfaceIndex,
    ulong InterfaceLuid,
    uint RouteMetric,
    uint? InterfaceMetric,
    int Protocol,
    bool? IsPersistent,
    uint ScopeId)
{
    /// <summary>Total metric = route metric + interface metric.</summary>
    public uint? TotalMetric => InterfaceMetric is null ? null : RouteMetric + InterfaceMetric.Value;

    public string DestinationPrefix => $"{Destination}/{PrefixLength}";

    /// <summary>
    /// True if the other entry is the same route: the same interface, prefix, and next hop. The metrics can be different.
    /// Windows uses these values as the key of a route.
    /// </summary>
    public bool IsSameRoute(RouteEntry other) =>
        InterfaceLuid == other.InterfaceLuid && PrefixLength == other.PrefixLength && Destination.Equals(other.Destination) && NextHop.Equals(other.NextHop);
}
