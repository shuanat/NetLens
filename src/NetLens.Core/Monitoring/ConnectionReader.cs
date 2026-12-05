using System.Buffers;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.System.Diagnostics.ToolHelp;

namespace NetLens.Core.Monitoring;

public interface IConnectionReader
{
    IReadOnlyList<ConnectionInfo> Read();
}

/// <summary>Reads TCP and UDP connections with the process of each (F-22). It needs no administrator rights.</summary>
public sealed unsafe class ConnectionReader : IConnectionReader
{
    private const uint AfInet = 2;
    private const uint AfInet6 = 23;
    private const int Attempts = 3;
    private const uint TcpTableOwnerPidAll = 5;
    private const uint UdpTableOwnerPid = 1;

    public IReadOnlyList<ConnectionInfo> Read()
    {
        var names = ReadProcessNames();
        var result = new List<ConnectionInfo>();
        result.AddRange(ConnectionTables.ParseTcp4(Table(AfInet, tcp: true), names));
        result.AddRange(ConnectionTables.ParseTcp6(Table(AfInet6, tcp: true), names));
        result.AddRange(ConnectionTables.ParseUdp4(Table(AfInet, tcp: false), names));
        result.AddRange(ConnectionTables.ParseUdp6(Table(AfInet6, tcp: false), names));
        return result;
    }

    /// <summary>One snapshot of all processes. It opens no handle to a process.</summary>
    internal static Dictionary<uint, string> ReadProcessNames()
    {
        var names = new Dictionary<uint, string>();
        var raw = PInvoke.CreateToolhelp32Snapshot(CREATE_TOOLHELP_SNAPSHOT_FLAGS.TH32CS_SNAPPROCESS, 0);
        if ((nint)raw.Value == -1)
        {
            return names;
        }

        using var snapshot = new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)raw.Value, ownsHandle: true);
        var entry = new PROCESSENTRY32W { dwSize = (uint)sizeof(PROCESSENTRY32W) };
        for (var ok = PInvoke.Process32FirstW(snapshot, ref entry); ok; ok = PInvoke.Process32NextW(snapshot, ref entry))
        {
            names[entry.th32ProcessID] = entry.szExeFile.ToString();
        }

        return names;
    }

    // Two steps: ask for the size, then read. The table can grow between the calls, so the loop tries again.
    private static byte[] Table(uint family, bool tcp)
    {
        uint size = 0;
        for (var attempt = 0; attempt < Attempts; attempt++)
        {
            var status = Call(null, ref size, family, tcp);
            if (status != (uint)WIN32_ERROR.ERROR_INSUFFICIENT_BUFFER && status != 0)
            {
                throw new InvalidOperationException($"The connection table call returned {status}.");
            }

            // Slack for rows that appear between the two calls.
            var rented = ArrayPool<byte>.Shared.Rent((int)size + 4096);
            try
            {
                uint length = (uint)rented.Length;
                fixed (byte* p = rented)
                {
                    status = Call(p, ref length, family, tcp);
                }

                if (status == 0)
                {
                    return rented.AsSpan(0, (int)length).ToArray();
                }

                if (status != (uint)WIN32_ERROR.ERROR_INSUFFICIENT_BUFFER)
                {
                    throw new InvalidOperationException($"The connection table call returned {status}.");
                }

                size = length;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }

        throw new InvalidOperationException("The connection table kept growing during the read.");
    }

    private static uint Call(byte* buffer, ref uint size, uint family, bool tcp)
    {
        fixed (uint* pSize = &size)
        {
            return tcp
                ? (uint)PInvoke.GetExtendedTcpTable(buffer, pSize, false, family, TCP_TABLE_CLASS.TCP_TABLE_OWNER_PID_ALL, 0)
                : (uint)PInvoke.GetExtendedUdpTable(buffer, pSize, false, family, UDP_TABLE_CLASS.UDP_TABLE_OWNER_PID, 0);
        }
    }
}
