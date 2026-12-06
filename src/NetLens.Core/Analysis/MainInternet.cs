using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>The adapter and the gateway that Windows uses for internet traffic of one address family.</summary>
public sealed record MainRoute(AddressFamily Family, AdapterInfo Adapter, IPAddress? Gateway);

/// <summary>The main internet routes for IPv4 and IPv6. <see cref="Error"/> is set if the lookup failed (N-06).</summary>
public sealed record MainInternetResult(MainRoute? IPv4, MainRoute? IPv6, Msg? Error)
{
    /// <summary>The route that the health strip shows: IPv4 first, then IPv6.</summary>
    public MainRoute? Primary => IPv4 ?? IPv6;
}

/// <summary>
/// Finds the main internet adapter with the decision of Windows (GetBestRoute2), not with an own estimate.
/// The lookup reads the route table only. It sends no packet (N-05).
/// </summary>
public static class MainInternet
{
    /// <summary>
    /// Documentation addresses (RFC 5737 and RFC 3849). No real host has them, so only the default route
    /// (or a VPN route that covers the internet) matches them.
    /// </summary>
    public static readonly IPAddress ProbeV4 = IPAddress.Parse("192.0.2.1");

    /// <inheritdoc cref="ProbeV4"/>
    public static readonly IPAddress ProbeV6 = IPAddress.Parse("2001:db8::1");

    public static MainInternetResult Find(IOsRouteLookup lookup, IReadOnlyList<AdapterInfo> adapters)
    {
        ArgumentNullException.ThrowIfNull(lookup);
        ArgumentNullException.ThrowIfNull(adapters);
        try
        {
            return new MainInternetResult(Route(lookup, adapters, ProbeV4), Route(lookup, adapters, ProbeV6), null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new MainInternetResult(null, null, Msg.Of("B.MainRoute", ex.Message));
        }
    }

    private static MainRoute? Route(IOsRouteLookup lookup, IReadOnlyList<AdapterInfo> adapters, IPAddress probe)
    {
        if (lookup.Lookup(probe) is not { } route)
        {
            return null;
        }

        // A route that is not a default route and not a wide VPN route is not the internet. /0, /1 (VPN split), and wider are.
        if (route.PrefixLength > 1)
        {
            return null;
        }

        var adapter = adapters.FirstOrDefault(a => a.InterfaceLuid == route.InterfaceLuid);
        if (adapter is null)
        {
            return null;
        }

        var gateway = route.NextHop.Equals(IPAddress.Any) || route.NextHop.Equals(IPAddress.IPv6Any) ? null : route.NextHop;
        return new MainRoute(probe.AddressFamily, adapter, gateway);
    }
}
