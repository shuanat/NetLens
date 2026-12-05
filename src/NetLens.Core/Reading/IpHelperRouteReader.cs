using System.Net;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;
using NetLens.Core.Native;
using NetLens.Core.Models;

namespace NetLens.Core.Reading;

/// <summary>Reads the routes through GetIpForwardTable2 (ActiveStore).</summary>
public sealed unsafe class IpHelperRouteReader : IRouteReader
{
    public IReadOnlyList<RouteEntry> ReadRoutes()
    {
        var interfaceMetrics = ReadInterfaceMetrics();

        MIB_IPFORWARD_TABLE2* table = null;
        var status = PInvoke.GetIpForwardTable2(ADDRESS_FAMILY.AF_UNSPEC, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIpForwardTable2 returned {(uint)status}.");
            }

            var rows = table->Table.AsSpan((int)table->NumEntries);
            var result = new List<RouteEntry>(rows.Length);
            foreach (ref readonly var row in rows)
            {
                var (dest, destScope) = SockAddrHelper.Parse(row.DestinationPrefix.Prefix);
                var (next, nextScope) = SockAddrHelper.Parse(row.NextHop);
                var family = row.DestinationPrefix.Prefix.si_family;
                uint? ifMetric = interfaceMetrics.TryGetValue((row.InterfaceLuid.Value, (ushort)family), out var m) ? m : null;

                result.Add(new RouteEntry(
                    dest,
                    row.DestinationPrefix.PrefixLength,
                    next,
                    row.InterfaceIndex,
                    row.InterfaceLuid.Value,
                    row.Metric,
                    ifMetric,
                    (int)row.Protocol,
                    null,
                    destScope != 0 ? destScope : nextScope));
            }

            return result;
        }
        finally
        {
            if (table is not null)
            {
                PInvoke.FreeMibTable(table);
            }
        }
    }

    private static Dictionary<(ulong Luid, ushort Family), uint> ReadInterfaceMetrics()
    {
        MIB_IPINTERFACE_TABLE* table = null;
        var status = PInvoke.GetIpInterfaceTable(ADDRESS_FAMILY.AF_UNSPEC, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIpInterfaceTable returned {(uint)status}.");
            }

            var map = new Dictionary<(ulong, ushort), uint>();
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                map[(row.InterfaceLuid.Value, (ushort)row.Family)] = row.Metric;
            }

            return map;
        }
        finally
        {
            if (table is not null)
            {
                PInvoke.FreeMibTable(table);
            }
        }
    }
}
