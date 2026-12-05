using System.Net;
using System.Net.Sockets;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>A problem that the validator found in one operation.</summary>
/// <param name="OperationIndex">Position of the operation in the plan. -1 means the plan as a whole.</param>
public sealed record ValidationIssue(int OperationIndex, Severity Severity, string Message);

/// <summary>
/// Checks an operation against the state of the network. The helper runs the same checks again
/// before it writes to the network. The client is not trusted.
/// </summary>
public static class ChangeValidator
{
    public const int MaxOperations = 50;
    public const int MaxDnsServers = 16;
    public const uint MaxMetric = 9999;
    private const uint LoopbackInterfaceType = 24;

    /// <summary>Check one operation against <paramref name="state"/>. Return no issue if the operation is valid.</summary>
    public static IReadOnlyList<ValidationIssue> Validate(NetworkOperation operation, NetworkSnapshot state, int index = 0)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(state);

        var issues = new List<ValidationIssue>();
        void Error(string text) => issues.Add(new ValidationIssue(index, Severity.Error, text));
        void Warn(string text) => issues.Add(new ValidationIssue(index, Severity.Warning, text));

        var adapter = state.Adapters.FirstOrDefault(a => a.InterfaceLuid == operation.InterfaceLuid);
        if (adapter is null)
        {
            Error($"The interface with LUID {operation.InterfaceLuid} does not exist.");
            return issues;
        }

        if (adapter.InterfaceType == LoopbackInterfaceType)
        {
            Error("The loopback interface cannot change.");
            return issues;
        }

        switch (operation)
        {
            case AddRouteOperation add:
                CheckRouteKey(add.Destination, add.PrefixLength, add.NextHop, Error);
                CheckRouteMetric(add.RouteMetric, Error);
                if (FindRoute(state, add.InterfaceLuid, add.Destination, add.PrefixLength, add.NextHop) is not null)
                {
                    Error($"The route {add.Destination}/{add.PrefixLength} through {add.NextHop} exists on this interface.");
                }

                break;

            case UpdateRouteOperation update:
                CheckRouteKey(update.Destination, update.PrefixLength, update.NextHop, Error);
                CheckRouteMetric(update.NewRouteMetric, Error);
                RequireRoute(state, update.InterfaceLuid, update.Destination, update.PrefixLength, update.NextHop, Error);
                break;

            case DeleteRouteOperation delete:
                CheckRouteKey(delete.Destination, delete.PrefixLength, delete.NextHop, Error);
                if (RequireRoute(state, delete.InterfaceLuid, delete.Destination, delete.PrefixLength, delete.NextHop, Error)
                    && delete.PrefixLength == 0)
                {
                    Warn("This operation deletes a default route. The computer can lose the path to other networks.");
                }

                break;

            case SetInterfaceMetricOperation metric:
                if (RequireStack(adapter, metric.Family, Error) is not null && metric.Metric is { } m && (m < 1 || m > MaxMetric))
                {
                    Error($"The interface metric must be from 1 to {MaxMetric}.");
                }

                break;

            case SetInterfaceMtuOperation mtu:
                if (RequireStack(adapter, mtu.Family, Error) is not null)
                {
                    var min = mtu.Family == AddressFamily.InterNetworkV6 ? 1280u : 576u;
                    if (mtu.Mtu < min || mtu.Mtu > 65535)
                    {
                        Error($"The MTU must be from {min} to 65535.");
                    }
                }

                break;

            case SetDnsServersOperation dns:
                CheckDns(dns.Servers, Error);
                break;

            case SetStaticIpOperation ip:
                CheckStaticIp(ip, state, adapter, Error);
                break;

            case EnableDhcpOperation:
                if (adapter.Ipv4 is null)
                {
                    Error("The interface has no IPv4 stack.");
                }

                break;

            default:
                Error($"The operation type {operation.GetType().Name} is not supported.");
                break;
        }

        return issues;
    }

    /// <summary>Find the route in the snapshot. The key is interface, destination, prefix, and next hop.</summary>
    internal static RouteEntry? FindRoute(NetworkSnapshot state, ulong luid, IPAddress destination, int prefix, IPAddress nextHop) =>
        state.Routes.FirstOrDefault(r => r.InterfaceLuid == luid && r.PrefixLength == prefix
            && r.Destination.Equals(destination) && r.NextHop.Equals(nextHop));

    private static bool RequireRoute(NetworkSnapshot state, ulong luid, IPAddress destination, int prefix, IPAddress nextHop, Action<string> error)
    {
        // shortcut: only routes that the snapshot shows can change. A route that is only in PersistentStore is not in the snapshot,
        // because the reader marks IsPersistent for active routes only. Remove this limit when the reader lists persistent-only routes.
        if (FindRoute(state, luid, destination, prefix, nextHop) is null)
        {
            error($"The route {destination}/{prefix} through {nextHop} does not exist on this interface.");
            return false;
        }

        return true;
    }

    private static IpStackInfo? RequireStack(AdapterInfo adapter, AddressFamily family, Action<string> error)
    {
        var stack = family switch
        {
            AddressFamily.InterNetwork => adapter.Ipv4,
            AddressFamily.InterNetworkV6 => adapter.Ipv6,
            _ => null,
        };
        if (stack is null)
        {
            error($"The interface has no stack for the address family {family}.");
        }

        return stack;
    }

    private static void CheckRouteMetric(uint metric, Action<string> error)
    {
        if (metric > MaxMetric)
        {
            error($"The route metric must be from 0 to {MaxMetric}.");
        }
    }

    private static void CheckRouteKey(IPAddress destination, int prefix, IPAddress nextHop, Action<string> error)
    {
        if (destination.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            error("The destination must be an IPv4 or IPv6 address.");
            return;
        }

        if (nextHop.AddressFamily != destination.AddressFamily)
        {
            error("The destination and the next hop must use the same address family.");
            return;
        }

        var bits = destination.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > bits)
        {
            error($"The prefix length must be from 0 to {bits}.");
            return;
        }

        if (!PrefixMath.Network(destination, prefix).Equals(destination))
        {
            error($"The destination {destination} has host bits set for the prefix length {prefix}.");
        }

        if (IPAddress.IsLoopback(destination) || IsMulticastOrBroadcast(destination))
        {
            error("The destination cannot be a loopback, multicast, or broadcast address.");
        }

        if (IsMulticastOrBroadcast(nextHop))
        {
            error("The next hop cannot be a multicast or broadcast address.");
        }
    }

    private static void CheckDns(IReadOnlyList<IPAddress> servers, Action<string> error)
    {
        if (servers is null)
        {
            error("The DNS server list is missing.");
            return;
        }

        if (servers.Count > MaxDnsServers)
        {
            error($"The DNS server list can have {MaxDnsServers} entries at most.");
        }

        if (servers.Distinct().Count() != servers.Count)
        {
            error("The DNS server list has the same address more than one time.");
        }

        foreach (var s in servers)
        {
            if (s.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                || IPAddress.Any.Equals(s) || IPAddress.IPv6Any.Equals(s) || IsMulticastOrBroadcast(s))
            {
                error($"{s} is not a valid DNS server address.");
            }
        }
    }

    private static void CheckStaticIp(SetStaticIpOperation op, NetworkSnapshot state, AdapterInfo adapter, Action<string> error)
    {
        if (adapter.Ipv4 is null)
        {
            error("The interface has no IPv4 stack.");
            return;
        }

        if (op.Addresses is null || op.Addresses.Count == 0 || op.Addresses.Count > 8)
        {
            error("A static configuration needs 1 to 8 IPv4 addresses.");
            return;
        }

        foreach (var a in op.Addresses)
        {
            if (a.Address.AddressFamily != AddressFamily.InterNetwork || a.PrefixLength is < 1 or > 32)
            {
                error($"{a.Address}/{a.PrefixLength} is not a valid IPv4 address with a prefix length from 1 to 32.");
                continue;
            }

            if (IPAddress.Any.Equals(a.Address) || PrefixMath.IsSpecial(a.Address))
            {
                error($"{a.Address} is not an address that an interface can use.");
                continue;
            }

            if (a.PrefixLength < 31)
            {
                var network = PrefixMath.Network(a.Address, a.PrefixLength);
                if (network.Equals(a.Address))
                {
                    error($"{a.Address} is the network address of its subnet.");
                }
                else if (IsLastAddress(a.Address, a.PrefixLength))
                {
                    error($"{a.Address} is the broadcast address of its subnet.");
                }
            }

            var other = state.Adapters.FirstOrDefault(x => x.InterfaceLuid != adapter.InterfaceLuid
                && x.Addresses.Any(y => y.Address.Equals(a.Address)));
            if (other is not null)
            {
                error($"The address {a.Address} is in use on the interface {other.Name}.");
            }
        }

        if (op.Addresses.Select(a => a.Address).Distinct().Count() != op.Addresses.Count)
        {
            error("The static configuration has the same address more than one time.");
        }

        if (op.Gateway is { } gw)
        {
            if (gw.AddressFamily != AddressFamily.InterNetwork || IPAddress.Any.Equals(gw) || IsMulticastOrBroadcast(gw))
            {
                error($"{gw} is not a valid IPv4 gateway.");
            }
            else if (op.Addresses.Any(a => a.Address.Equals(gw)))
            {
                error("The gateway cannot be one of the addresses of the interface.");
            }
            else if (!op.Addresses.Any(a => a.PrefixLength is >= 1 and <= 32 && PrefixMath.Covers(PrefixMath.Network(a.Address, a.PrefixLength), a.PrefixLength, gw)))
            {
                error($"The gateway {gw} is not in a subnet of the interface.");
            }
        }
    }

    private static bool IsMulticastOrBroadcast(IPAddress a) =>
        a.AddressFamily == AddressFamily.InterNetworkV6
            ? a.IsIPv6Multicast
            : a.GetAddressBytes() is { } b && (b[0] >= 224);

    private static bool IsLastAddress(IPAddress address, int prefix)
    {
        var bytes = address.GetAddressBytes();
        for (var bit = prefix; bit < bytes.Length * 8; bit++)
        {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) == 0)
            {
                return false;
            }
        }

        return true;
    }
}
