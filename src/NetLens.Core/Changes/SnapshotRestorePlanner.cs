using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>
/// Builds the operations that move the network from the current state to the state of an old snapshot.
/// The result is only a list of operations. The user still sees the preview and confirms it (N-02).
/// </summary>
public static class SnapshotRestorePlanner
{
    public static IReadOnlyList<NetworkOperation> Build(NetworkSnapshot current, NetworkSnapshot target)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(target);

        // Windows owns the routes with protocol Local (the subnet, the host, and the broadcast of an address).
        // A change of the address makes or deletes them. The planner does not touch them.
        current = current with { Routes = [.. current.Routes.Where(IsManaged)] };
        target = target with { Routes = [.. target.Routes.Where(IsManaged)] };

        var ops = new List<NetworkOperation>();
        var currentAdapters = current.Adapters.ToDictionary(a => a.InterfaceLuid);

        // Delete first, then change, then add. This order avoids a clash between routes.
        foreach (var route in current.Routes.Where(r => !target.Routes.Any(t => SameKey(r, t))))
        {
            ops.Add(new DeleteRouteOperation(route.InterfaceLuid, route.Destination, route.PrefixLength, route.NextHop, route.IsPersistent == true));
        }

        foreach (var route in target.Routes)
        {
            var now = current.Routes.FirstOrDefault(r => SameKey(r, route));
            if (now is not null && now.RouteMetric != route.RouteMetric)
            {
                ops.Add(new UpdateRouteOperation(route.InterfaceLuid, route.Destination, route.PrefixLength, route.NextHop, route.RouteMetric, now.IsPersistent == true));
            }
        }

        foreach (var wanted in target.Adapters)
        {
            if (!currentAdapters.TryGetValue(wanted.InterfaceLuid, out var now))
            {
                continue;
            }

            AddStackOperations(ops, wanted, now.Ipv4, wanted.Ipv4, AddressFamily.InterNetwork);
            AddStackOperations(ops, wanted, now.Ipv6, wanted.Ipv6, AddressFamily.InterNetworkV6);

            if (!now.DnsServers.SequenceEqual(wanted.DnsServers))
            {
                ops.Add(new SetDnsServersOperation(wanted.InterfaceLuid, [.. wanted.DnsServers]));
            }

            AddIpv4ConfigurationOperation(ops, now, wanted);
        }

        foreach (var route in target.Routes.Where(r => !current.Routes.Any(c => SameKey(r, c))))
        {
            ops.Add(new AddRouteOperation(route.InterfaceLuid, route.Destination, route.PrefixLength, route.NextHop, route.RouteMetric, route.IsPersistent == true));
        }

        return ops;
    }

    private const int ProtocolLocal = 2;

    private static bool IsManaged(RouteEntry route) => route.Protocol != ProtocolLocal;

    private static bool SameKey(RouteEntry a, RouteEntry b) =>
        a.InterfaceLuid == b.InterfaceLuid && a.PrefixLength == b.PrefixLength && a.Destination.Equals(b.Destination) && a.NextHop.Equals(b.NextHop);

    private static void AddStackOperations(List<NetworkOperation> ops, AdapterInfo wanted, IpStackInfo? now, IpStackInfo? target, AddressFamily family)
    {
        if (now is null || target is null)
        {
            return;
        }

        if (now.UseAutomaticMetric != target.UseAutomaticMetric || (!target.UseAutomaticMetric && now.Metric != target.Metric))
        {
            ops.Add(new SetInterfaceMetricOperation(wanted.InterfaceLuid, family, target.UseAutomaticMetric ? null : target.Metric));
        }

        if (now.Mtu != target.Mtu)
        {
            ops.Add(new SetInterfaceMtuOperation(wanted.InterfaceLuid, family, target.Mtu));
        }
    }

    private static void AddIpv4ConfigurationOperation(List<NetworkOperation> ops, AdapterInfo now, AdapterInfo wanted)
    {
        var nowV4 = Ipv4(now);
        var wantedV4 = Ipv4(wanted);
        var sameAddresses = nowV4.Select(a => (a.Address, a.PrefixLength)).ToHashSet().SetEquals(wantedV4.Select(a => (a.Address, a.PrefixLength)));
        var gatewayNow = now.Gateways.FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork);
        var gatewayWanted = wanted.Gateways.FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork);
        var wantedDhcp = wantedV4.Any(a => a.IsDhcp);
        var nowDhcp = nowV4.Any(a => a.IsDhcp);

        if (wantedDhcp)
        {
            if (!nowDhcp)
            {
                ops.Add(new EnableDhcpOperation(wanted.InterfaceLuid));
            }
        }
        else if (wantedV4.Count > 0 && (nowDhcp || !sameAddresses || !Equals(gatewayNow, gatewayWanted)))
        {
            ops.Add(new SetStaticIpOperation(wanted.InterfaceLuid, [.. wantedV4.Select(a => new AddressAndPrefix(a.Address, a.PrefixLength))], gatewayWanted));
        }
    }

    private static List<IpAddressInfo> Ipv4(AdapterInfo adapter) =>
        [.. adapter.Addresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork && !a.Address.Equals(IPAddress.None))];
}
