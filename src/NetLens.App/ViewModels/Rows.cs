using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

public sealed class AdapterRow(AdapterInfo info)
{
    public AdapterInfo Info { get; } = info;

    public string Name => Info.Name;
    public string Description => Info.Description;
    public uint Index => Info.InterfaceIndex;
    public string Status => Info.Status;
    public string Category { get; } = AdapterClassifier.Classify(info).ToString();
    public string Mac => Info.MacAddress;
    public double SpeedMbps => Info.TransmitSpeedBps / 1_000_000d;
    public uint? Ipv4Metric => Info.Ipv4?.Metric;
    public uint? Ipv6Metric => Info.Ipv6?.Metric;
    public uint? Mtu => Normalize(Info.Ipv4?.Mtu ?? Info.Ipv6?.Mtu);

    // Loopback отдаёт MTU = -1 (0xFFFFFFFF): считаем неизвестным.
    private static uint? Normalize(uint? mtu) => mtu == uint.MaxValue ? null : mtu;
    public string Addresses => string.Join(", ", Info.Addresses.Select(a => $"{a.Address}/{a.PrefixLength}"));
    public string Gateways => string.Join(", ", Info.Gateways);
    public string Dns => string.Join(", ", Info.DnsServers);

    /// <summary>Служебный интерфейс без IP-стека (NDIS-фильтры и т. п.).</summary>
    public bool IsService => Info.Ipv4 is null && Info.Ipv6 is null;
}

public sealed class RouteRow(RouteEntry route, string adapterName)
{
    public RouteEntry Route { get; } = route;

    public string Destination => Route.DestinationPrefix;
    public string NextHop => Route.NextHop.ToString();
    public string Adapter { get; } = adapterName;
    public uint InterfaceIndex => Route.InterfaceIndex;
    public uint RouteMetric => Route.RouteMetric;
    public uint? InterfaceMetric => Route.InterfaceMetric;
    public uint? TotalMetric => Route.TotalMetric;
    public string Family => Route.Destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? "IPv4" : "IPv6";

    /// <summary>Ключ сортировки: семейство, байты адреса, длина префикса.</summary>
    public string SortKey =>
        $"{Family}-{Convert.ToHexString(Route.Destination.GetAddressBytes())}-{Route.PrefixLength:D3}";
}

public sealed record AdapterChoice(ulong? Luid, string Name);
