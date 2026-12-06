using System.Globalization;
using System.Net.Sockets;
using NetLens.App.Localization;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

/// <summary>
/// An adapter for the cards, the table, and the inspector. The text is in the language of the window at the time of the read.
/// The main view model makes the rows again when the language changes.
/// </summary>
public sealed class AdapterRow
{
    // The mark for a value that the adapter does not have. It is not a word, so it needs no translation.
    private const string NoValue = "—";

    public AdapterRow(AdapterInfo info, MainInternetResult? main = null, IReadOnlyList<Finding>? findings = null)
    {
        Info = info;
        Category = AdapterClassifier.Classify(info).ToString();
        Badges = [.. AdapterBadges.For(info, main, findings ?? []).Select(b => new BadgeItem(b))];
        CardGroup = AdapterBadges.CardGroup(info, main);
    }

    public AdapterInfo Info { get; }

    public string Name => Info.Name;
    public string Description => Info.Description;
    public uint Index => Info.InterfaceIndex;
    // The OS gives the state as an English word. A word that has no resource stays as it is.
    public string Status => Loc.Instance["AdapterStatus" + Info.Status] is var text && text != "AdapterStatus" + Info.Status ? text : Info.Status;
    public string Category { get; }
    public string Mac => Info.MacAddress;
    public double SpeedMbps => Info.TransmitSpeedBps / 1_000_000d;
    public uint? Ipv4Metric => Info.Ipv4?.Metric;
    public uint? Ipv6Metric => Info.Ipv6?.Metric;
    public uint? Mtu => Normalize(Info.Ipv4?.Mtu ?? Info.Ipv6?.Mtu);

    // Loopback gives MTU = -1 (0xFFFFFFFF). Treat it as unknown.
    private static uint? Normalize(uint? mtu) => mtu == uint.MaxValue ? null : mtu;
    public string Addresses => string.Join(", ", Info.Addresses.Select(a => $"{a.Address}/{a.PrefixLength}"));
    public string Gateways => string.Join(", ", Info.Gateways);
    public string Dns => string.Join(", ", Info.DnsServers);

    /// <summary>A service interface with no IP stack (NDIS filters and similar).</summary>
    public bool IsService => Info.Ipv4 is null && Info.Ipv6 is null;

    /// <summary>The badges of the adapter.</summary>
    public IReadOnlyList<BadgeItem> Badges { get; }

    /// <summary>The order of the cards: the main internet adapter, then adapters that are up, then the others.</summary>
    public int CardGroup { get; }

    public bool IsUp => AdapterBadges.IsUp(Info);

    /// <summary>The first IPv4 address of the card. An adapter without IPv4 shows its first address.</summary>
    public string CardAddress =>
        (Info.Addresses.FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork) ?? (Info.Addresses.Count > 0 ? Info.Addresses[0] : null)) is { } a
            ? $"{a.Address}/{a.PrefixLength}"
            : NoValue;

    public string CardGateway => Info.Gateways.Count > 0 ? Info.Gateways[0].ToString() : NoValue;

    public string SpeedText => Info.TransmitSpeedBps == 0 ? NoValue : Loc.Format("SpeedMbit", SpeedMbps);

    /// <summary>The addresses of the inspector: one line for each address, with its origin.</summary>
    public string AddressLines => Lines(Info.Addresses.Select(a => $"{a.Address}/{a.PrefixLength}  {a.Origin}"));

    public string GatewayLines => Lines(Info.Gateways.Select(g => g.ToString()));

    public string DnsLines => Lines(Info.DnsServers.Select(s => s.ToString()));

    /// <summary>DHCP if an IPv4 address comes from DHCP, static if the adapter has only manual IPv4 addresses.</summary>
    public string Ipv4Mode
    {
        get
        {
            var v4 = Info.Addresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork).ToList();
            return v4.Count == 0 ? Loc.Instance["InspNone"]
                : v4.Any(a => a.IsDhcp) ? Loc.Instance["ModeDhcp"]
                : Loc.Instance["ModeStatic"];
        }
    }

    public string MetricText => Loc.Format("InspFamilies", Text(Ipv4Metric), Text(Ipv6Metric));

    public string MtuText => Loc.Format("InspFamilies", Text(Normalize(Info.Ipv4?.Mtu)), Text(Normalize(Info.Ipv6?.Mtu)));

    /// <summary>True if the text is in the name, the description, an address, or the MAC address. An empty text matches all.</summary>
    public bool Matches(string text)
    {
        var t = text.Trim();
        return t.Length == 0
            || Name.Contains(t, StringComparison.CurrentCultureIgnoreCase)
            || Description.Contains(t, StringComparison.CurrentCultureIgnoreCase)
            || Addresses.Contains(t, StringComparison.OrdinalIgnoreCase)
            || Mac.Contains(t, StringComparison.OrdinalIgnoreCase);
    }

    private static string Text(uint? value) => value?.ToString(CultureInfo.InvariantCulture) ?? NoValue;

    private static string Lines(IEnumerable<string> items)
    {
        var text = string.Join(Environment.NewLine, items);
        return text.Length == 0 ? Loc.Instance["InspNone"] : text;
    }
}

/// <summary>One badge with its text, tooltip, and icon in the language of the window.</summary>
public sealed class BadgeItem(AdapterBadge badge)
{
    public BadgeKind Kind => badge.Kind;
    public BadgeTone Tone => badge.Tone;

    public string Text => badge.Kind switch
    {
        BadgeKind.Up => Loc.Instance["BadgeUp"],
        BadgeKind.Down => Loc.Instance["BadgeDown"],
        BadgeKind.MainInternetV4 => Loc.Instance["BadgeMainV4"],
        BadgeKind.MainInternetV6 => Loc.Instance["BadgeMainV6"],
        BadgeKind.Vpn => Loc.Instance["BadgeVpn"],
        BadgeKind.Conflict => Loc.Instance["BadgeConflict"],
        _ => badge.Detail switch
        {
            AdapterCategory.HyperV => Loc.Instance["BadgeHyperV"],
            AdapterCategory.Wsl => Loc.Instance["BadgeWsl"],
            AdapterCategory.Docker => Loc.Instance["BadgeDocker"],
            AdapterCategory.Loopback => Loc.Instance["BadgeLoopback"],
            _ => Loc.Instance["BadgeVirtual"],
        },
    };

    public string Tip => badge.Kind switch
    {
        BadgeKind.Up => Loc.Instance["TipBadgeUp"],
        BadgeKind.Down => Loc.Instance["TipBadgeDown"],
        BadgeKind.MainInternetV4 => Loc.Instance["TipBadgeMainV4"],
        BadgeKind.MainInternetV6 => Loc.Instance["TipBadgeMainV6"],
        BadgeKind.Vpn => Loc.Instance["TipBadgeVpn"],
        BadgeKind.Conflict => Loc.Instance["TipBadgeConflict"],
        _ => Loc.Instance["TipBadgeVirtual"],
    };

    /// <summary>Segoe Fluent Icons: StatusCircleCheckmark, StatusCircleBlock, Globe, Lock, Warning, Devices3.</summary>
    public string Glyph => badge.Kind switch
    {
        BadgeKind.Up => "",
        BadgeKind.Down => "",
        BadgeKind.MainInternetV4 or BadgeKind.MainInternetV6 => "",
        BadgeKind.Vpn => "",
        BadgeKind.Conflict => "",
        _ => "",
    };
}

public sealed class RouteRow(RouteEntry route, string adapterName, bool isMainInternet = false)
{
    public RouteEntry Route { get; } = route;

    public string Destination => Route.DestinationPrefix;
    public string NextHop => Route.NextHop.ToString();
    public string Adapter { get; } = adapterName;
    public uint InterfaceIndex => Route.InterfaceIndex;
    public uint RouteMetric => Route.RouteMetric;
    public uint? InterfaceMetric => Route.InterfaceMetric;
    public uint? TotalMetric => Route.TotalMetric;
    public string Family => Route.Destination.AddressFamily == AddressFamily.InterNetwork ? "IPv4" : "IPv6";

    /// <summary>True if Windows uses this route for the internet traffic of its family.</summary>
    public bool IsMainInternet { get; } = isMainInternet;

    /// <summary>Sort key: family, address bytes, prefix length.</summary>
    public string SortKey =>
        $"{Family}-{Convert.ToHexString(Route.Destination.GetAddressBytes())}-{Route.PrefixLength:D3}";
}

public sealed record AdapterChoice(ulong? Luid, string Name);
