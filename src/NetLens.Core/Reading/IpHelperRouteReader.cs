using System.Net;
using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;
using NetLens.Core.Models;

namespace NetLens.Core.Reading;

/// <summary>Чтение маршрутов через GetIpForwardTable2 (ActiveStore).</summary>
public sealed unsafe class IpHelperRouteReader : IRouteReader
{
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;

    public IReadOnlyList<RouteEntry> ReadRoutes()
    {
        var interfaceMetrics = ReadInterfaceMetrics();

        MIB_IPFORWARD_TABLE2* table = null;
        var status = PInvoke.GetIpForwardTable2(ADDRESS_FAMILY.AF_UNSPEC, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIpForwardTable2 вернул {(uint)status}.");
            }

            var rows = table->Table.AsSpan((int)table->NumEntries);
            var result = new List<RouteEntry>(rows.Length);
            foreach (ref readonly var row in rows)
            {
                var (dest, destScope) = ParseAddress(row.DestinationPrefix.Prefix);
                var (next, nextScope) = ParseAddress(row.NextHop);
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
                throw new InvalidOperationException($"GetIpInterfaceTable вернул {(uint)status}.");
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

    /// <summary>Разбор SOCKADDR_INET по si_family; для IPv6 возвращает ещё scope id.</summary>
    private static (IPAddress Address, uint ScopeId) ParseAddress(in SOCKADDR_INET sa)
    {
        fixed (SOCKADDR_INET* p = &sa)
        {
            var bytes = new ReadOnlySpan<byte>(p, sizeof(SOCKADDR_INET));
            var family = MemoryMarshal.Read<ushort>(bytes);
            return family switch
            {
                AfInet => (new IPAddress(bytes.Slice(4, 4)), 0u),
                AfInet6 => (new IPAddress(bytes.Slice(8, 16), MemoryMarshal.Read<uint>(bytes.Slice(24, 4))),
                            MemoryMarshal.Read<uint>(bytes.Slice(24, 4))),
                _ => (IPAddress.None, 0u),
            };
        }
    }
}
