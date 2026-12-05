using System.Net;

namespace NetLens.Core.Models;

/// <summary>The IP stack settings of an adapter for one family (v4 or v6).</summary>
public sealed record IpStackInfo(uint Metric, uint Mtu, bool UseAutomaticMetric);

/// <summary>An IP address of an adapter.</summary>
/// <param name="Origin">The source of the prefix: Dhcp, Manual, WellKnown, RouterAdvertisement, Other.</param>
public sealed record IpAddressInfo(IPAddress Address, int PrefixLength, string Origin, bool IsDhcp);

/// <summary>A network adapter. The key to the other tables is InterfaceLuid.</summary>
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
