namespace NetLens.Core.Changes;

/// <summary>
/// The real backend. It sends each operation to the IP Helper API or to CIM.
/// A route with <c>IsPersistent</c> goes to PersistentStore and to ActiveStore. A route without it goes to ActiveStore only.
/// The caller must run <see cref="ChangeValidator"/> first. The helper process must have administrator rights.
/// </summary>
public sealed class WindowsMutationBackend : INetworkMutationBackend
{
    public Task ApplyAsync(NetworkOperation operation, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(operation);
        cancellationToken.ThrowIfCancellationRequested();

        // The native calls block. Run them on a pool thread so the caller does not wait on its own thread.
        return Task.Run(() => Apply(operation), CancellationToken.None);
    }

    private static void Apply(NetworkOperation operation)
    {
        switch (operation)
        {
            case AddRouteOperation add when add.IsPersistent:
                CimMutationBackend.AddPersistentRoute(IpHelperMutationBackend.IndexOf(add.InterfaceLuid), add);

                // The persistent route can become active at once or not. Add the active route only if it is missing.
                if (!IpHelperMutationBackend.RouteExists(add.InterfaceLuid, add.Destination, add.PrefixLength, add.NextHop))
                {
                    IpHelperMutationBackend.AddRoute(add, ignoreExisting: true);
                }

                break;
            case AddRouteOperation add:
                IpHelperMutationBackend.AddRoute(add, ignoreExisting: false);
                break;

            case UpdateRouteOperation update:
                IpHelperMutationBackend.UpdateRoute(update, ignoreMissing: update.IsPersistent);
                if (update.IsPersistent)
                {
                    CimMutationBackend.UpdatePersistentRoute(IpHelperMutationBackend.IndexOf(update.InterfaceLuid), update);
                }

                break;

            case DeleteRouteOperation delete:
                if (delete.IsPersistent)
                {
                    CimMutationBackend.DeletePersistentRoute(IpHelperMutationBackend.IndexOf(delete.InterfaceLuid), delete);
                }

                IpHelperMutationBackend.DeleteRoute(delete, ignoreMissing: delete.IsPersistent);
                break;

            case SetInterfaceMetricOperation metric:
                IpHelperMutationBackend.SetMetric(metric);
                break;

            case SetInterfaceMtuOperation mtu:
                IpHelperMutationBackend.SetMtu(mtu);
                break;

            case SetDnsServersOperation dns:
                CimMutationBackend.SetDnsServers(IpHelperMutationBackend.IndexOf(dns.InterfaceLuid), dns);
                break;

            case SetStaticIpOperation ip:
                CimMutationBackend.SetStaticIp(IpHelperMutationBackend.IndexOf(ip.InterfaceLuid), ip);
                break;

            case EnableDhcpOperation dhcp:
                CimMutationBackend.EnableDhcp(IpHelperMutationBackend.IndexOf(dhcp.InterfaceLuid));
                break;

            default:
                throw new NotSupportedException($"The operation type {operation.GetType().Name} is not supported.");
        }
    }
}
