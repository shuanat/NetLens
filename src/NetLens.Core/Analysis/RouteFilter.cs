using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

public enum FamilyFilter
{
    All,
    IPv4,
    IPv6,
}

/// <summary>The pure logic of the route table filter (F-04).</summary>
public static class RouteFilter
{
    /// <param name="adapterName">The adapter name of the route, for the text search (can be null).</param>
    /// <param name="adapterLuid">If set, only the routes of this adapter stay.</param>
    public static bool Matches(RouteEntry route, string? text, FamilyFilter family, ulong? adapterLuid, string? adapterName)
    {
        ArgumentNullException.ThrowIfNull(route);

        if (family == FamilyFilter.IPv4 && route.Destination.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        if (family == FamilyFilter.IPv6 && route.Destination.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }

        if (adapterLuid is not null && route.InterfaceLuid != adapterLuid)
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(text))
        {
            return true;
        }

        var needle = text.Trim();
        return route.DestinationPrefix.Contains(needle, StringComparison.OrdinalIgnoreCase)
            || route.NextHop.ToString().Contains(needle, StringComparison.OrdinalIgnoreCase)
            || (adapterName?.Contains(needle, StringComparison.OrdinalIgnoreCase) ?? false);
    }
}
