using System.Buffers.Binary;
using System.Net;

namespace NetLens.Core.Monitoring;

public enum TcpState
{
    None = 0,
    Closed = 1,
    Listen = 2,
    SynSent = 3,
    SynReceived = 4,
    Established = 5,
    FinWait1 = 6,
    FinWait2 = 7,
    CloseWait = 8,
    Closing = 9,
    LastAck = 10,
    TimeWait = 11,
    DeleteTcb = 12,
}

/// <summary>One TCP connection or one UDP endpoint (F-22). UDP has no remote address and no state.</summary>
public sealed record ConnectionInfo(
    string Protocol,
    bool IsIPv6,
    IPAddress LocalAddress,
    ushort LocalPort,
    IPAddress? RemoteAddress,
    ushort RemotePort,
    TcpState State,
    uint ProcessId,
    string ProcessName);

/// <summary>Parses the raw tables of GetExtendedTcpTable and GetExtendedUdpTable. It has no native calls, so tests can feed it bytes.</summary>
internal static class ConnectionTables
{
    // Row sizes of the MIB_*ROW_OWNER_PID structures.
    internal const int Tcp4Row = 24;
    internal const int Tcp6Row = 56;
    internal const int Udp4Row = 12;
    internal const int Udp6Row = 28;

    public static IEnumerable<ConnectionInfo> ParseTcp4(ReadOnlySpan<byte> table, IReadOnlyDictionary<uint, string> names)
    {
        var result = new List<ConnectionInfo>();
        foreach (var raw in Rows(table, Tcp4Row))
        {
            ReadOnlySpan<byte> row = raw;
            result.Add(new ConnectionInfo(
                "TCP", false,
                new IPAddress(row.Slice(4, 4)), Port(row, 8),
                new IPAddress(row.Slice(12, 4)), Port(row, 16),
                (TcpState)U32(row, 0), U32(row, 20), Name(names, U32(row, 20))));
        }

        return result;
    }

    public static IEnumerable<ConnectionInfo> ParseTcp6(ReadOnlySpan<byte> table, IReadOnlyDictionary<uint, string> names)
    {
        var result = new List<ConnectionInfo>();
        foreach (var raw in Rows(table, Tcp6Row))
        {
            ReadOnlySpan<byte> row = raw;
            result.Add(new ConnectionInfo(
                "TCP", true,
                new IPAddress(row.Slice(0, 16), U32(row, 16)), Port(row, 20),
                new IPAddress(row.Slice(24, 16), U32(row, 40)), Port(row, 44),
                (TcpState)U32(row, 48), U32(row, 52), Name(names, U32(row, 52))));
        }

        return result;
    }

    public static IEnumerable<ConnectionInfo> ParseUdp4(ReadOnlySpan<byte> table, IReadOnlyDictionary<uint, string> names)
    {
        var result = new List<ConnectionInfo>();
        foreach (var raw in Rows(table, Udp4Row))
        {
            ReadOnlySpan<byte> row = raw;
            result.Add(new ConnectionInfo(
                "UDP", false, new IPAddress(row.Slice(0, 4)), Port(row, 4), null, 0, TcpState.None, U32(row, 8), Name(names, U32(row, 8))));
        }

        return result;
    }

    public static IEnumerable<ConnectionInfo> ParseUdp6(ReadOnlySpan<byte> table, IReadOnlyDictionary<uint, string> names)
    {
        var result = new List<ConnectionInfo>();
        foreach (var raw in Rows(table, Udp6Row))
        {
            ReadOnlySpan<byte> row = raw;
            result.Add(new ConnectionInfo(
                "UDP", true, new IPAddress(row.Slice(0, 16), U32(row, 16)), Port(row, 20), null, 0, TcpState.None, U32(row, 24), Name(names, U32(row, 24))));
        }

        return result;
    }

    // The table starts with the count of rows (DWORD). A count that is larger than the buffer is cut to the buffer, never read past it.
    private static List<byte[]> Rows(ReadOnlySpan<byte> table, int rowSize)
    {
        var rows = new List<byte[]>();
        if (table.Length < 4)
        {
            return rows;
        }

        var count = BinaryPrimitives.ReadUInt32LittleEndian(table);
        var fit = (table.Length - 4) / rowSize;
        for (var i = 0; i < Math.Min(count, (uint)fit); i++)
        {
            rows.Add(table.Slice(4 + (i * rowSize), rowSize).ToArray());
        }

        return rows;
    }

    private static uint U32(ReadOnlySpan<byte> row, int offset) => BinaryPrimitives.ReadUInt32LittleEndian(row.Slice(offset, 4));

    // The port sits in the low 16 bits of the DWORD, in network byte order.
    private static ushort Port(ReadOnlySpan<byte> row, int offset) => BinaryPrimitives.ReadUInt16BigEndian(row.Slice(offset, 2));

    private static string Name(IReadOnlyDictionary<uint, string> names, uint pid) => names.TryGetValue(pid, out var n) ? n : string.Empty;
}
