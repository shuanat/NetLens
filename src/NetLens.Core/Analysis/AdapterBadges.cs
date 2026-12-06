using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>The kinds of adapter badges.</summary>
public enum BadgeKind
{
    Up,
    Down,
    MainInternetV4,
    MainInternetV6,
    Vpn,
    Virtual,
    Conflict,
}

/// <summary>The state that the color of a badge shows. The view gives each tone a color pair. The text of the badge also shows the state.</summary>
public enum BadgeTone
{
    Neutral,
    Success,
    Caution,
    Critical,
    Info,
    Accent,

    /// <summary>A neutral outline, for a value that is an estimate.</summary>
    Outline,
}

/// <summary>One badge of an adapter.</summary>
/// <param name="Detail">The category of a virtual adapter (Hyper-V, WSL, Docker, loopback, other). Otherwise null.</param>
public sealed record AdapterBadge(BadgeKind Kind, BadgeTone Tone, AdapterCategory? Detail = null);

/// <summary>The badges of the adapters and the order of the adapter cards. The rules use only data that NetLens already read.</summary>
public static class AdapterBadges
{
    /// <summary>The badges of one adapter, in the order that the view shows them.</summary>
    /// <param name="main">The main internet routes. Null before the first lookup.</param>
    /// <param name="findings">The findings of the analysis (F-06).</param>
    public static IReadOnlyList<AdapterBadge> For(AdapterInfo adapter, MainInternetResult? main, IReadOnlyList<Finding> findings)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        ArgumentNullException.ThrowIfNull(findings);
        var related = findings.Where(f => f.RelatedInterfaceLuids.Contains(adapter.InterfaceLuid)).ToList();
        var badges = new List<AdapterBadge>();

        if (IsUp(adapter))
        {
            badges.Add(new(BadgeKind.Up, BadgeTone.Success));
        }
        else
        {
            badges.Add(new(BadgeKind.Down, related.Count > 0 ? BadgeTone.Critical : BadgeTone.Neutral));
        }

        if (main?.IPv4?.Adapter.InterfaceLuid == adapter.InterfaceLuid)
        {
            badges.Add(new(BadgeKind.MainInternetV4, BadgeTone.Accent));
        }

        if (main?.IPv6?.Adapter.InterfaceLuid == adapter.InterfaceLuid)
        {
            badges.Add(new(BadgeKind.MainInternetV6, BadgeTone.Accent));
        }

        var category = AdapterClassifier.Classify(adapter);
        if (category == AdapterCategory.Vpn)
        {
            badges.Add(new(BadgeKind.Vpn, BadgeTone.Info));
        }
        else if (category != AdapterCategory.Physical)
        {
            badges.Add(new(BadgeKind.Virtual, BadgeTone.Neutral, category));
        }

        if (related.Count > 0)
        {
            var error = related.Any(f => f.Severity == Severity.Error);
            badges.Add(new(BadgeKind.Conflict, error ? BadgeTone.Critical : BadgeTone.Caution));
        }

        return badges;
    }

    /// <summary>True if Windows reports the adapter as up.</summary>
    public static bool IsUp(AdapterInfo adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        return string.Equals(adapter.Status, "Up", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>The group of a card: 0 for the main internet adapter, 1 for an adapter that is up, 2 for the others. The view sorts by group, then by name.</summary>
    public static int CardGroup(AdapterInfo adapter, MainInternetResult? main)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        if (main?.IPv4?.Adapter.InterfaceLuid == adapter.InterfaceLuid || main?.IPv6?.Adapter.InterfaceLuid == adapter.InterfaceLuid)
        {
            return 0;
        }

        return IsUp(adapter) ? 1 : 2;
    }

    /// <summary>
    /// True if the route is a main internet route. Such a route is a default route or a VPN route of /1.
    /// It goes through the main adapter of its family, with the gateway that Windows selected.
    /// </summary>
    public static bool IsMainInternetRoute(RouteEntry route, MainInternetResult? main)
    {
        ArgumentNullException.ThrowIfNull(route);
        var chosen = route.Destination.AddressFamily == AddressFamily.InterNetwork ? main?.IPv4 : main?.IPv6;
        if (chosen is null || route.PrefixLength > 1 || route.InterfaceLuid != chosen.Adapter.InterfaceLuid)
        {
            return false;
        }

        var onLink = route.NextHop.Equals(IPAddress.Any) || route.NextHop.Equals(IPAddress.IPv6Any);

        // Compare the address bytes only. A link-local IPv6 gateway can have a scope ID in one table and not in the other.
        // The adapter is already the same, so the scope is the same.
        return chosen.Gateway is null ? onLink : chosen.Gateway.GetAddressBytes().AsSpan().SequenceEqual(route.NextHop.GetAddressBytes());
    }
}
