using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using NetLens.Core.Models;

namespace NetLens.Core.Firewall;

/// <summary>
/// Builds the critical allow group (F-35): the traffic that a NetLens rule must never block.
/// The group has loopback, DHCP, the DNS servers of the adapters, incoming RDP, and ICMPv6.
/// The result depends only on the adapters, so the same adapters give the same rules and the same identifiers.
/// The engine gives these rules the highest weight. A user cannot disable, remove, or replace them (see <see cref="WfpValidator"/>).
/// </summary>
public static class CriticalWhitelistBuilder
{
    /// <summary>The program uses at most this number of DNS servers. More servers get no allow rule.</summary>
    public const int MaxDnsServers = 16;

    // The first 4 bytes of the identifier of every rule of the group. They read "WCLN".
    private static readonly byte[] Marker = [0x57, 0x43, 0x4C, 0x4E];

    public static bool IsCriticalId(Guid id) => id.ToByteArray().AsSpan(0, 4).SequenceEqual(Marker);

    public static IReadOnlyList<WfpRule> Build(IEnumerable<AdapterInfo> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        var rules = new List<WfpRule>();

        var v4Loopback = new WfpAddress(IPAddress.Parse("127.0.0.0"), 8);
        var v6Loopback = new WfpAddress(IPAddress.IPv6Loopback, 128);
        foreach (var (name, address) in new[] { ("IPv4", v4Loopback), ("IPv6", v6Loopback) })
        {
            rules.Add(Rule($"loopback.{name}.out", $"Loopback {name} out", FirewallDirection.Outbound, WfpProtocol.Any, remoteAddress: address));
            rules.Add(Rule($"loopback.{name}.in", $"Loopback {name} in", FirewallDirection.Inbound, WfpProtocol.Any, remoteAddress: address));
        }

        // DHCP: the client port is 68 (IPv4) or 546 (IPv6). The server port is 67 or 547.
        foreach (var (name, client, server) in new[] { ("IPv4", 68, 67), ("IPv6", 546, 547) })
        {
            rules.Add(Rule($"dhcp.{name}.out", $"DHCP {name} out", FirewallDirection.Outbound, WfpProtocol.Udp, localPort: client, remotePort: server));
            rules.Add(Rule($"dhcp.{name}.in", $"DHCP {name} in", FirewallDirection.Inbound, WfpProtocol.Udp, localPort: client, remotePort: server));
        }

        foreach (var server in DnsServers(adapters))
        {
            var prefix = server.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
            var host = new WfpAddress(server, prefix);
            rules.Add(Rule($"dns.udp.{server}", $"DNS UDP to {server}", FirewallDirection.Outbound, WfpProtocol.Udp, remoteAddress: host, remotePort: 53));
            rules.Add(Rule($"dns.tcp.{server}", $"DNS TCP to {server}", FirewallDirection.Outbound, WfpProtocol.Tcp, remoteAddress: host, remotePort: 53));
        }

        rules.Add(Rule("rdp.tcp", "RDP TCP in", FirewallDirection.Inbound, WfpProtocol.Tcp, localPort: 3389));
        rules.Add(Rule("rdp.udp", "RDP UDP in", FirewallDirection.Inbound, WfpProtocol.Udp, localPort: 3389));
        rules.Add(Rule("icmpv6.out", "ICMPv6 out", FirewallDirection.Outbound, WfpProtocol.IcmpV6));
        rules.Add(Rule("icmpv6.in", "ICMPv6 in", FirewallDirection.Inbound, WfpProtocol.IcmpV6));
        return rules;
    }

    private static List<IPAddress> DnsServers(IEnumerable<AdapterInfo> adapters) =>
    [
        .. adapters
            .SelectMany(a => a.DnsServers)
            .Select(Clean)
            .Where(IsUsableServer)
            .DistinctBy(a => a.ToString())
            .OrderBy(a => a.AddressFamily)
            .ThenBy(a => a.ToString(), StringComparer.Ordinal)
            .Take(MaxDnsServers),
    ];

    // A DNS server is a unicast address. Zero, multicast, and broadcast are not servers.
    private static bool IsUsableServer(IPAddress a) =>
        !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any) && !a.IsIPv6Multicast
        && (a.AddressFamily != AddressFamily.InterNetwork || a.GetAddressBytes()[0] < 224);

    // The rule has no scope identifier. The rule applies on all interfaces.
    private static IPAddress Clean(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0 ? new IPAddress(address.GetAddressBytes()) : address;

    private static WfpRule Rule(
        string key, string name, FirewallDirection direction, WfpProtocol protocol,
        WfpAddress? remoteAddress = null, int? localPort = null, int? remotePort = null) =>
        new(IdFor(key), "NetLens critical: " + name, direction, FirewallAction.Allow, protocol,
            LocalAddress: null, remoteAddress,
            localPort is { } l ? new WfpPortRange(l, l) : null,
            remotePort is { } r ? new WfpPortRange(r, r) : null,
            ProgramPath: null, InterfaceLuid: null);

    private static Guid IdFor(string key)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes("NetLens.Critical." + key));
        var bytes = new byte[16];
        Marker.CopyTo(bytes, 0);
        Array.Copy(hash, 0, bytes, 4, 12);
        return new Guid(bytes);
    }
}
