using System.Net;
using System.Net.Sockets;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>A problem that the validator found in one operation.</summary>
/// <param name="OperationIndex">Position of the operation in the plan. -1 means the plan as a whole.</param>
public sealed record ValidationIssue(int OperationIndex, Severity Severity, Msg Message);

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
        void Error(Msg text) => issues.Add(new ValidationIssue(index, Severity.Error, text));
        void Warn(Msg text) => issues.Add(new ValidationIssue(index, Severity.Warning, text));

        var adapter = state.Adapters.FirstOrDefault(a => a.InterfaceLuid == operation.InterfaceLuid);
        if (adapter is null)
        {
            Error(Msg.Of("V.NoAdapter", operation.InterfaceLuid));
            return issues;
        }

        if (adapter.InterfaceType == LoopbackInterfaceType)
        {
            Error(Msg.Of("V.Loopback"));
            return issues;
        }

        switch (operation)
        {
            case AddRouteOperation add:
                CheckRouteKey(add.Destination, add.PrefixLength, add.NextHop, Error);
                CheckRouteMetric(add.RouteMetric, Error);
                if (FindRoute(state, add.InterfaceLuid, add.Destination, add.PrefixLength, add.NextHop) is not null)
                {
                    Error(Msg.Of("V.RouteExists", add.Destination, add.PrefixLength, add.NextHop));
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
                    Warn(Msg.Of("V.DefaultRouteDelete"));
                }

                break;

            case SetInterfaceMetricOperation metric:
                if (RequireStack(adapter, metric.Family, Error) is not null && metric.Metric is { } m && (m < 1 || m > MaxMetric))
                {
                    Error(Msg.Of("V.MetricRange", MaxMetric));
                }

                break;

            case SetInterfaceMtuOperation mtu:
                if (RequireStack(adapter, mtu.Family, Error) is not null)
                {
                    var min = mtu.Family == AddressFamily.InterNetworkV6 ? 1280u : 576u;
                    if (mtu.Mtu < min || mtu.Mtu > 65535)
                    {
                        Error(Msg.Of("V.MtuRange", min));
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
                    Error(Msg.Of("V.NoIpv4"));
                }

                break;

            default:
                Error(Msg.Of("V.OpUnsupported", operation.GetType().Name));
                break;
        }

        return issues;
    }

    /// <summary>Find the route in the snapshot. The key is interface, destination, prefix, and next hop.</summary>
    internal static RouteEntry? FindRoute(NetworkSnapshot state, ulong luid, IPAddress destination, int prefix, IPAddress nextHop) =>
        state.Routes.FirstOrDefault(r => r.InterfaceLuid == luid && r.PrefixLength == prefix
            && r.Destination.Equals(destination) && r.NextHop.Equals(nextHop));

    private static bool RequireRoute(NetworkSnapshot state, ulong luid, IPAddress destination, int prefix, IPAddress nextHop, Action<Msg> error)
    {
        // shortcut: only routes that the snapshot shows can change. A route that is only in PersistentStore is not in the snapshot,
        // because the reader marks IsPersistent for active routes only. Remove this limit when the reader lists persistent-only routes.
        if (FindRoute(state, luid, destination, prefix, nextHop) is null)
        {
            error(Msg.Of("V.RouteMissing", destination, prefix, nextHop));
            return false;
        }

        return true;
    }

    private static IpStackInfo? RequireStack(AdapterInfo adapter, AddressFamily family, Action<Msg> error)
    {
        var stack = family switch
        {
            AddressFamily.InterNetwork => adapter.Ipv4,
            AddressFamily.InterNetworkV6 => adapter.Ipv6,
            _ => null,
        };
        if (stack is null)
        {
            error(Msg.Of("V.NoStack", family));
        }

        return stack;
    }

    private static void CheckRouteMetric(uint metric, Action<Msg> error)
    {
        if (metric > MaxMetric)
        {
            error(Msg.Of("V.RouteMetricRange", MaxMetric));
        }
    }

    private static void CheckRouteKey(IPAddress destination, int prefix, IPAddress nextHop, Action<Msg> error)
    {
        if (destination.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
        {
            error(Msg.Of("V.DestFamily"));
            return;
        }

        if (nextHop.AddressFamily != destination.AddressFamily)
        {
            error(Msg.Of("V.FamilyMismatch"));
            return;
        }

        var bits = destination.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (prefix < 0 || prefix > bits)
        {
            error(Msg.Of("V.PrefixRange", bits));
            return;
        }

        if (!PrefixMath.Network(destination, prefix).Equals(destination))
        {
            error(Msg.Of("V.HostBits", destination, prefix));
        }

        if (IPAddress.IsLoopback(destination) || IsMulticastOrBroadcast(destination))
        {
            error(Msg.Of("V.DestSpecial"));
        }

        if (IsMulticastOrBroadcast(nextHop))
        {
            error(Msg.Of("V.HopSpecial"));
        }
    }

    private static void CheckDns(IReadOnlyList<IPAddress> servers, Action<Msg> error)
    {
        if (servers is null)
        {
            error(Msg.Of("V.DnsMissing"));
            return;
        }

        if (servers.Count > MaxDnsServers)
        {
            error(Msg.Of("V.DnsCount", MaxDnsServers));
        }

        if (servers.Distinct().Count() != servers.Count)
        {
            error(Msg.Of("V.DnsDuplicate"));
        }

        foreach (var s in servers)
        {
            if (s.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                || IPAddress.Any.Equals(s) || IPAddress.IPv6Any.Equals(s) || IsMulticastOrBroadcast(s))
            {
                error(Msg.Of("V.DnsBad", s));
            }
        }
    }

    private static void CheckStaticIp(SetStaticIpOperation op, NetworkSnapshot state, AdapterInfo adapter, Action<Msg> error)
    {
        if (adapter.Ipv4 is null)
        {
            error(Msg.Of("V.NoIpv4"));
            return;
        }

        if (op.Addresses is null || op.Addresses.Count == 0 || op.Addresses.Count > 8)
        {
            error(Msg.Of("V.StaticCount"));
            return;
        }

        foreach (var a in op.Addresses)
        {
            if (a.Address.AddressFamily != AddressFamily.InterNetwork || a.PrefixLength is < 1 or > 32)
            {
                error(Msg.Of("V.StaticBadAddress", a.Address, a.PrefixLength));
                continue;
            }

            if (IPAddress.Any.Equals(a.Address) || PrefixMath.IsSpecial(a.Address))
            {
                error(Msg.Of("V.StaticUnusable", a.Address));
                continue;
            }

            if (a.PrefixLength < 31)
            {
                var network = PrefixMath.Network(a.Address, a.PrefixLength);
                if (network.Equals(a.Address))
                {
                    error(Msg.Of("V.StaticNetworkAddr", a.Address));
                }
                else if (IsLastAddress(a.Address, a.PrefixLength))
                {
                    error(Msg.Of("V.StaticBroadcast", a.Address));
                }
            }

            var other = state.Adapters.FirstOrDefault(x => x.InterfaceLuid != adapter.InterfaceLuid
                && x.Addresses.Any(y => y.Address.Equals(a.Address)));
            if (other is not null)
            {
                error(Msg.Of("V.StaticInUse", a.Address, other.Name));
            }
        }

        if (op.Addresses.Select(a => a.Address).Distinct().Count() != op.Addresses.Count)
        {
            error(Msg.Of("V.StaticDuplicate"));
        }

        if (op.Gateway is { } gw)
        {
            if (gw.AddressFamily != AddressFamily.InterNetwork || IPAddress.Any.Equals(gw) || IsMulticastOrBroadcast(gw))
            {
                error(Msg.Of("V.GatewayBad", gw));
            }
            else if (op.Addresses.Any(a => a.Address.Equals(gw)))
            {
                error(Msg.Of("V.GatewayIsAddress"));
            }
            else if (!op.Addresses.Any(a => a.PrefixLength is >= 1 and <= 32 && PrefixMath.Covers(PrefixMath.Network(a.Address, a.PrefixLength), a.PrefixLength, gw)))
            {
                error(Msg.Of("V.GatewayOutside", gw));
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
