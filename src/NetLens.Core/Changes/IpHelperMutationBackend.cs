using System.Net;
using System.Net.Sockets;
using NetLens.Core.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.Networking.WinSock;

namespace NetLens.Core.Changes;

/// <summary>
/// Writes to ActiveStore through the IP Helper API: routes, interface metric, and MTU.
/// The caller must run <see cref="ChangeValidator"/> first. The helper process must have administrator rights.
/// </summary>
internal static unsafe class IpHelperMutationBackend
{
    private const uint ErrorNotFound = 1168;
    private const uint ErrorObjectAlreadyExists = 5010;

    public static void AddRoute(AddRouteOperation op, bool ignoreExisting)
    {
        var row = NewRow(op.InterfaceLuid, op.Destination, op.PrefixLength, op.NextHop);
        row.Metric = op.RouteMetric;
        row.Protocol = NL_ROUTE_PROTOCOL.MIB_IPPROTO_NETMGMT;
        Check(PInvoke.CreateIpForwardEntry2(&row), "CreateIpForwardEntry2", ignoreExisting ? ErrorObjectAlreadyExists : null);
    }

    public static void UpdateRoute(UpdateRouteOperation op, bool ignoreMissing)
    {
        var row = NewRow(op.InterfaceLuid, op.Destination, op.PrefixLength, op.NextHop);
        var read = (uint)PInvoke.GetIpForwardEntry2(&row);
        if (read != 0)
        {
            if (ignoreMissing && read == ErrorNotFound)
            {
                return;
            }

            throw Failure("GetIpForwardEntry2", read);
        }

        row.Metric = op.NewRouteMetric;
        Check(PInvoke.SetIpForwardEntry2(&row), "SetIpForwardEntry2");
    }

    public static void DeleteRoute(DeleteRouteOperation op, bool ignoreMissing)
    {
        var row = NewRow(op.InterfaceLuid, op.Destination, op.PrefixLength, op.NextHop);
        Check(PInvoke.DeleteIpForwardEntry2(&row), "DeleteIpForwardEntry2", ignoreMissing ? ErrorNotFound : null);
    }

    public static bool RouteExists(ulong luid, IPAddress destination, int prefix, IPAddress nextHop)
    {
        var row = NewRow(luid, destination, prefix, nextHop);
        return (uint)PInvoke.GetIpForwardEntry2(&row) == 0;
    }

    public static void SetMetric(SetInterfaceMetricOperation op)
    {
        var row = ReadInterface(op.InterfaceLuid, op.Family);
        row.UseAutomaticMetric = op.Metric is null;
        if (op.Metric is { } metric)
        {
            row.Metric = metric;
        }

        WriteInterface(row);
    }

    public static void SetMtu(SetInterfaceMtuOperation op)
    {
        var row = ReadInterface(op.InterfaceLuid, op.Family);
        row.NlMtu = op.Mtu;
        WriteInterface(row);
    }

    public static uint IndexOf(ulong luid)
    {
        var l = new NET_LUID_LH { Value = luid };
        uint index = 0;
        Check(PInvoke.ConvertInterfaceLuidToIndex(&l, &index), "ConvertInterfaceLuidToIndex");
        return index;
    }

    // InitializeIpForwardEntry first: fields that stay uninitialized give ERROR_INVALID_PARAMETER.
    private static MIB_IPFORWARD_ROW2 NewRow(ulong luid, IPAddress destination, int prefix, IPAddress nextHop)
    {
        var row = default(MIB_IPFORWARD_ROW2);
        PInvoke.InitializeIpForwardEntry(&row);
        row.InterfaceLuid = new NET_LUID_LH { Value = luid };
        row.DestinationPrefix.Prefix = SockAddrHelper.From(destination);
        row.DestinationPrefix.PrefixLength = (byte)prefix;
        row.NextHop = SockAddrHelper.From(nextHop);
        return row;
    }

    // Read the whole row first, change one field, then write. A new row would reset the other fields.
    private static MIB_IPINTERFACE_ROW ReadInterface(ulong luid, AddressFamily family)
    {
        var row = default(MIB_IPINTERFACE_ROW);
        row.Family = family == AddressFamily.InterNetworkV6 ? ADDRESS_FAMILY.AF_INET6 : ADDRESS_FAMILY.AF_INET;
        row.InterfaceLuid = new NET_LUID_LH { Value = luid };
        Check(PInvoke.GetIpInterfaceEntry(&row), "GetIpInterfaceEntry");
        return row;
    }

    private static void WriteInterface(MIB_IPINTERFACE_ROW row)
    {
        // Known behavior of the IPv4 API: SitePrefixLength must be 0 on write.
        if (row.Family == ADDRESS_FAMILY.AF_INET)
        {
            row.SitePrefixLength = 0;
        }

        Check(PInvoke.SetIpInterfaceEntry(&row), "SetIpInterfaceEntry");
    }

    private static void Check(WIN32_ERROR status, string api, uint? tolerated = null)
    {
        var code = (uint)status;
        if (code != 0 && code != tolerated)
        {
            throw Failure(api, code);
        }
    }

    private static InvalidOperationException Failure(string api, uint code) =>
        new($"{api} failed with error {code}.");
}
