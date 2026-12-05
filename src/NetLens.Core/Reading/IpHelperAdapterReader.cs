using System.Net.NetworkInformation;
using NetLens.Core.Models;
using NetLens.Core.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.Networking.WinSock;

namespace NetLens.Core.Reading;

/// <summary>Adapters through GetIfTable2, GetIpInterfaceTable, and GetUnicastIpAddressTable. Gateways and DNS come from System.Net.NetworkInformation.</summary>
public sealed unsafe class IpHelperAdapterReader : IAdapterReader
{
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;

    public IReadOnlyList<AdapterInfo> ReadAdapters()
    {
        var stacks = ReadStacks();
        var addresses = ReadAddresses();
        var managed = ReadManagedProperties();

        MIB_IF_TABLE2* table = null;
        var status = PInvoke.GetIfTable2(&table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIfTable2 returned {(uint)status}.");
            }

            var result = new List<AdapterInfo>();
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                var luid = row.InterfaceLuid.Value;
                stacks.TryGetValue((luid, AfInet), out var v4);
                stacks.TryGetValue((luid, AfInet6), out var v6);
                managed.TryGetValue(row.InterfaceIndex, out var props);

                result.Add(new AdapterInfo(
                    luid,
                    row.InterfaceIndex,
                    row.Alias.ToString(),
                    row.Description.ToString(),
                    (uint)row.Type,
                    row.OperStatus.ToString().Replace("IfOperStatus", string.Empty, StringComparison.Ordinal),
                    FormatMac(row),
                    row.TransmitLinkSpeed,
                    v4,
                    v6,
                    addresses.TryGetValue(luid, out var list) ? list : [],
                    props?.Gateways ?? [],
                    props?.Dns ?? []));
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

    private static string FormatMac(in MIB_IF_ROW2 row)
    {
        var len = (int)Math.Min(row.PhysicalAddressLength, 32u);
        return string.Join('-', row.PhysicalAddress.AsReadOnlySpan()[..len].ToArray().Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));
    }

    private static Dictionary<(ulong, ushort), IpStackInfo> ReadStacks()
    {
        MIB_IPINTERFACE_TABLE* table = null;
        var status = PInvoke.GetIpInterfaceTable(ADDRESS_FAMILY.AF_UNSPEC, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIpInterfaceTable returned {(uint)status}.");
            }

            var map = new Dictionary<(ulong, ushort), IpStackInfo>();
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                map[(row.InterfaceLuid.Value, (ushort)row.Family)] =
                    new IpStackInfo(row.Metric, row.NlMtu, row.UseAutomaticMetric);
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

    private static Dictionary<ulong, List<IpAddressInfo>> ReadAddresses()
    {
        MIB_UNICASTIPADDRESS_TABLE* table = null;
        var status = PInvoke.GetUnicastIpAddressTable(ADDRESS_FAMILY.AF_UNSPEC, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetUnicastIpAddressTable returned {(uint)status}.");
            }

            var map = new Dictionary<ulong, List<IpAddressInfo>>();
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                var (address, _) = SockAddrHelper.Parse(row.Address);
                var origin = row.PrefixOrigin.ToString().Replace("IpPrefixOrigin", string.Empty, StringComparison.Ordinal);
                var isDhcp = row.PrefixOrigin == NL_PREFIX_ORIGIN.IpPrefixOriginDhcp
                          || row.SuffixOrigin == NL_SUFFIX_ORIGIN.NlsoDhcp;
                var luid = row.InterfaceLuid.Value;
                if (!map.TryGetValue(luid, out var list))
                {
                    map[luid] = list = [];
                }

                list.Add(new IpAddressInfo(address, row.OnLinkPrefixLength, origin, isDhcp));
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

    private sealed record ManagedProps(List<System.Net.IPAddress> Gateways, List<System.Net.IPAddress> Dns);

    /// <summary>Gateways and DNS by interface index (simple fields).</summary>
    private static Dictionary<uint, ManagedProps> ReadManagedProperties()
    {
        var map = new Dictionary<uint, ManagedProps>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            var ip = nic.GetIPProperties();
            var index = TryIndex(ip);
            if (index is null)
            {
                continue;
            }

            map[index.Value] = new ManagedProps(
                ip.GatewayAddresses.Select(g => g.Address).ToList(),
                ip.DnsAddresses.ToList());
        }

        return map;
    }

    private static uint? TryIndex(IPInterfaceProperties ip)
    {
        try
        {
            return (uint)ip.GetIPv4Properties().Index;
        }
        catch (NetworkInformationException)
        {
            try
            {
                return (uint)ip.GetIPv6Properties().Index;
            }
            catch (NetworkInformationException)
            {
                return null;
            }
        }
    }
}
