using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;

namespace NetLens.Core.Monitoring;

/// <summary>Counters of one interface at one moment. The values only grow, unless the adapter resets.</summary>
public readonly record struct InterfaceCounters(ulong InterfaceLuid, ulong InOctets, ulong OutOctets, ulong InUcastPackets, ulong OutUcastPackets);

public interface IInterfaceCounterReader
{
    IReadOnlyList<InterfaceCounters> Read();
}

/// <summary>Reads the counters of all interfaces with one call of GetIfTable2.</summary>
public sealed unsafe class IpHelperCounterReader : IInterfaceCounterReader
{
    public IReadOnlyList<InterfaceCounters> Read()
    {
        MIB_IF_TABLE2* table = null;
        var status = PInvoke.GetIfTable2(&table);
        try
        {
            if (status != WIN32_ERROR.NO_ERROR)
            {
                throw new InvalidOperationException($"GetIfTable2 returned {(uint)status}.");
            }

            var result = new List<InterfaceCounters>((int)table->NumEntries);
            foreach (ref readonly var row in table->Table.AsSpan((int)table->NumEntries))
            {
                result.Add(new InterfaceCounters(row.InterfaceLuid.Value, row.InOctets, row.OutOctets, row.InUcastPkts, row.OutUcastPkts));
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
