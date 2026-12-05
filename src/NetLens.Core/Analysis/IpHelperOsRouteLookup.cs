using System.Net;
using NetLens.Core.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;
using Windows.Win32.Networking.WinSock;

namespace NetLens.Core.Analysis;

public sealed unsafe class IpHelperOsRouteLookup : IOsRouteLookup
{
    public OsRoute? Lookup(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var dest = SockAddrHelper.From(destination);
        MIB_IPFORWARD_ROW2 route = default;
        SOCKADDR_INET source = default;

        var status = PInvoke.GetBestRoute2(null, 0, null, dest, 0, out route, out source);
        if (status == WIN32_ERROR.ERROR_NETWORK_UNREACHABLE
            || status == WIN32_ERROR.ERROR_HOST_UNREACHABLE
            || status == WIN32_ERROR.ERROR_NOT_FOUND)
        {
            return null;
        }

        if (status != WIN32_ERROR.NO_ERROR)
        {
            throw new InvalidOperationException($"GetBestRoute2 returned {(uint)status}.");
        }

        var (prefix, _) = SockAddrHelper.Parse(route.DestinationPrefix.Prefix);
        var (next, _) = SockAddrHelper.Parse(route.NextHop);
        var (src, _) = SockAddrHelper.Parse(source);
        return new OsRoute(prefix, route.DestinationPrefix.PrefixLength, next,
            route.InterfaceLuid.Value, route.InterfaceIndex, src);
    }
}
