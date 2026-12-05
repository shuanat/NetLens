using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>
/// Applies an operation to a snapshot in memory. The planner uses it to show the expected result.
/// The caller must validate the operation first. This class does not change the network.
/// </summary>
internal static class SnapshotSimulator
{
    private const int ProtocolNetMgmt = 3;

    public static NetworkSnapshot Apply(NetworkSnapshot state, NetworkOperation operation)
    {
        switch (operation)
        {
            case AddRouteOperation add:
            {
                var adapter = state.Adapters.First(a => a.InterfaceLuid == add.InterfaceLuid);
                var stack = add.Destination.AddressFamily == AddressFamily.InterNetwork ? adapter.Ipv4 : adapter.Ipv6;
                var route = new RouteEntry(add.Destination, add.PrefixLength, add.NextHop, adapter.InterfaceIndex, adapter.InterfaceLuid,
                    add.RouteMetric, stack?.Metric, ProtocolNetMgmt, add.IsPersistent, 0);
                return state with { Routes = [.. state.Routes, route] };
            }

            case UpdateRouteOperation update:
                return state with
                {
                    Routes = [.. state.Routes.Select(r => IsTarget(r, update.InterfaceLuid, update.Destination, update.PrefixLength, update.NextHop)
                        ? r with { RouteMetric = update.NewRouteMetric }
                        : r)],
                };

            case DeleteRouteOperation delete:
                return state with
                {
                    Routes = [.. state.Routes.Where(r => !IsTarget(r, delete.InterfaceLuid, delete.Destination, delete.PrefixLength, delete.NextHop))],
                };

            case SetInterfaceMetricOperation metric:
                return WithAdapter(state, metric.InterfaceLuid, a => metric.Family == AddressFamily.InterNetwork
                    ? a with { Ipv4 = a.Ipv4! with { Metric = metric.Metric ?? a.Ipv4.Metric, UseAutomaticMetric = metric.Metric is null } }
                    : a with { Ipv6 = a.Ipv6! with { Metric = metric.Metric ?? a.Ipv6.Metric, UseAutomaticMetric = metric.Metric is null } });

            case SetInterfaceMtuOperation mtu:
                return WithAdapter(state, mtu.InterfaceLuid, a => mtu.Family == AddressFamily.InterNetwork
                    ? a with { Ipv4 = a.Ipv4! with { Mtu = mtu.Mtu } }
                    : a with { Ipv6 = a.Ipv6! with { Mtu = mtu.Mtu } });

            case SetDnsServersOperation dns:
                return WithAdapter(state, dns.InterfaceLuid, a => a with { DnsServers = [.. dns.Servers] });

            case SetStaticIpOperation ip:
                return WithAdapter(state, ip.InterfaceLuid, a => a with
                {
                    Addresses = [.. a.Addresses.Where(x => x.Address.AddressFamily != AddressFamily.InterNetwork),
                        .. ip.Addresses.Select(x => new IpAddressInfo(x.Address, x.PrefixLength, "Manual", false))],
                    Gateways = [.. a.Gateways.Where(g => g.AddressFamily != AddressFamily.InterNetwork), .. ip.Gateway is null ? [] : new[] { ip.Gateway }],
                });

            case EnableDhcpOperation dhcp:
                // The addresses that DHCP gives are not known now. The expected result shows that the static addresses go away.
                return WithAdapter(state, dhcp.InterfaceLuid, a => a with
                {
                    Addresses = [.. a.Addresses.Where(x => x.Address.AddressFamily != AddressFamily.InterNetwork)],
                    Gateways = [.. a.Gateways.Where(g => g.AddressFamily != AddressFamily.InterNetwork)],
                });

            default:
                throw new ArgumentException($"The operation type {operation.GetType().Name} is not supported.", nameof(operation));
        }
    }

    private static bool IsTarget(RouteEntry r, ulong luid, IPAddress destination, int prefix, IPAddress nextHop) =>
        r.InterfaceLuid == luid && r.PrefixLength == prefix && r.Destination.Equals(destination) && r.NextHop.Equals(nextHop);

    private static NetworkSnapshot WithAdapter(NetworkSnapshot state, ulong luid, Func<AdapterInfo, AdapterInfo> change) =>
        state with { Adapters = [.. state.Adapters.Select(a => a.InterfaceLuid == luid ? change(a) : a)] };
}
