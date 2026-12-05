using System.Net;
using System.Runtime.InteropServices;
using Windows.Win32.Networking.WinSock;

namespace NetLens.Core.Native;

internal static unsafe class SockAddrHelper
{
    private const ushort AfInet = 2;
    private const ushort AfInet6 = 23;

    /// <summary>Parse SOCKADDR_INET by si_family. For IPv6 it also returns the scope ID.</summary>
    public static (IPAddress Address, uint ScopeId) Parse(in SOCKADDR_INET sa)
    {
        fixed (SOCKADDR_INET* p = &sa)
        {
            var bytes = new ReadOnlySpan<byte>(p, sizeof(SOCKADDR_INET));
            return MemoryMarshal.Read<ushort>(bytes) switch
            {
                AfInet => (new IPAddress(bytes.Slice(4, 4)), 0u),
                AfInet6 => ParseV6(bytes),
                _ => (IPAddress.None, 0u),
            };
        }
    }

    /// <summary>Build SOCKADDR_INET from an IPAddress (IPv4 or IPv6).</summary>
    public static SOCKADDR_INET From(IPAddress address)
    {
        var sa = default(SOCKADDR_INET);
        var bytes = new Span<byte>(&sa, sizeof(SOCKADDR_INET));
        if (address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            MemoryMarshal.Write(bytes, AfInet);
            address.TryWriteBytes(bytes.Slice(4, 4), out _);
        }
        else
        {
            MemoryMarshal.Write(bytes, AfInet6);
            address.TryWriteBytes(bytes.Slice(8, 16), out _);
            MemoryMarshal.Write(bytes.Slice(24, 4), (uint)address.ScopeId);
        }

        return sa;
    }

    private static (IPAddress, uint) ParseV6(ReadOnlySpan<byte> bytes)
    {
        var scope = MemoryMarshal.Read<uint>(bytes.Slice(24, 4));
        return (new IPAddress(bytes.Slice(8, 16), scope), scope);
    }
}
