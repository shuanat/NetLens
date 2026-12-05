using System.Net;

namespace NetLens.Core.Models;

/// <summary>Параметры IP-стека адаптера для одного семейства (v4 или v6).</summary>
public sealed record IpStackInfo(uint Metric, uint Mtu, bool UseAutomaticMetric);

/// <summary>IP-адрес адаптера.</summary>
/// <param name="Origin">Источник префикса: Dhcp, Manual, WellKnown, RouterAdvertisement, Other.</param>
public sealed record IpAddressInfo(IPAddress Address, int PrefixLength, string Origin, bool IsDhcp);

/// <summary>Сетевой адаптер. Ключ связи с другими таблицами — InterfaceLuid.</summary>
public sealed record AdapterInfo(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    string Name,
    string Description,
    uint InterfaceType,
    string Status,
    string MacAddress,
    ulong TransmitSpeedBps,
    IpStackInfo? Ipv4,
    IpStackInfo? Ipv6,
    IReadOnlyList<IpAddressInfo> Addresses,
    IReadOnlyList<IPAddress> Gateways,
    IReadOnlyList<IPAddress> DnsServers);
