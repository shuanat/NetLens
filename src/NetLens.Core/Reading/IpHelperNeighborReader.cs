using NetLens.Core.Models;
using NetLens.Core.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;

namespace NetLens.Core.Reading;

/// <summary>Reads the neighbors with GetIpNetTable2 for IPv4 and IPv6. It needs no administrator rights.</summary>
public sealed unsafe class IpHelperNeighborReader : INeighborReader
{
    public IReadOnlyList<NeighborEntry> ReadNeighbors()
    {
        MIB_IPNET_TABLE2* table = null;
        var status = PInvoke.GetIpNetTable2(0, &table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIpNetTable2 returned {(uint)status}.");
            }

            var result = new List<NeighborEntry>((int)table->NumEntries);
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                var (address, scope) = SockAddrHelper.Parse(row.Address);
                var length = (int)Math.Min(row.PhysicalAddressLength, 32u);
                var mac = string.Join('-', row.PhysicalAddress.AsReadOnlySpan()[..length].ToArray()
                    .Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));
                result.Add(new NeighborEntry(
                    row.InterfaceLuid.Value,
                    row.InterfaceIndex,
                    address,
                    mac,
                    Enum.IsDefined((NeighborState)(int)row.State) ? (NeighborState)(int)row.State : NeighborState.Unreachable,
                    (row.Anonymous.Flags & 1) != 0));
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
}
