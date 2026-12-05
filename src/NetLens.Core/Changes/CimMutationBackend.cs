using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;
using NetLens.Core.Cim;

namespace NetLens.Core.Changes;

/// <summary>
/// Writes through CIM (ROOT\StandardCimv2): PersistentStore routes, DNS servers, static IPv4, and DHCP.
/// The method and option names come from the CDXML files of the PowerShell NetTCPIP and DnsClient modules.
/// The caller must run <see cref="ChangeValidator"/> first. The helper process must have administrator rights.
/// </summary>
internal static class CimMutationBackend
{
    private const string PersistentStore = "PersistentStore";
    private const uint FamilyIPv4 = 2;
    private const uint PrefixOriginManual = 1;
    private const uint ProtocolNetMgmt = 3;

    public static void AddPersistentRoute(uint interfaceIndex, AddRouteOperation op)
    {
        try
        {
            AddPersistentRouteWithCim(interfaceIndex, op);
        }
        catch (CimException ex) when (ex.NativeErrorCode == NativeErrorCode.InvalidParameter)
        {
            // On Windows build 26300, CIM refuses PersistentStore. The cause is not confirmed. Use route.exe instead.
            if (op.Destination.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new InvalidOperationException("This build of Windows does not support persistent IPv6 routes.", ex);
            }

            RouteExeFallback.Run(RouteExeFallback.AddArguments(op, interfaceIndex));
        }
    }

    private static void AddPersistentRouteWithCim(uint interfaceIndex, AddRouteOperation op)
    {
        using var session = CimAccess.OpenSession();
        Invoke(session, "MSFT_NetRoute", "Create",
            Str("DestinationPrefix", $"{op.Destination}/{op.PrefixLength}"),
            Num("InterfaceIndex", interfaceIndex),
            Family(op.Destination.AddressFamily == AddressFamily.InterNetworkV6 ? 23 : FamilyIPv4),
            Str("NextHop", op.NextHop.ToString()),
            Str("PolicyStore", PersistentStore),
            CimMethodParameter.Create("RouteMetric", (ushort)op.RouteMetric, CimType.UInt16, CimFlags.In));
    }

    public static void UpdatePersistentRoute(uint interfaceIndex, UpdateRouteOperation op)
    {
        try
        {
            using var session = CimAccess.OpenSession();
            foreach (var route in FindRoutes(session, interfaceIndex, op.Destination, op.PrefixLength, op.NextHop, PersistentStore))
            {
                route.CimInstanceProperties["RouteMetric"].Value = (ushort)op.NewRouteMetric;
                session.ModifyInstance(CimAccess.Namespace, route, StoreOptions(PersistentStore));
            }
        }
        catch (CimException ex) when (ex.NativeErrorCode == NativeErrorCode.InvalidParameter)
        {
            // The same refusal as for a new route (Windows 11 build 26300). Use route.exe for IPv4.
            if (op.Destination.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new InvalidOperationException("This build of Windows does not support persistent IPv6 routes.", ex);
            }

            RouteExeFallback.Update(op, interfaceIndex);
        }
    }

    public static void DeletePersistentRoute(uint interfaceIndex, DeleteRouteOperation op)
    {
        using var session = CimAccess.OpenSession();
        foreach (var route in FindRoutes(session, interfaceIndex, op.Destination, op.PrefixLength, op.NextHop, PersistentStore))
        {
            session.DeleteInstance(CimAccess.Namespace, route, StoreOptions(PersistentStore));
        }
    }

    public static void SetDnsServers(uint interfaceIndex, SetDnsServersOperation op)
    {
        using var session = CimAccess.OpenSession();
        foreach (var (family, code) in new[] { (AddressFamily.InterNetwork, 2u), (AddressFamily.InterNetworkV6, 23u) })
        {
            var servers = op.Servers.Where(s => s.AddressFamily == family).Select(s => s.ToString()).ToArray();
            var found = CimAccess.Query(session,
                $"SELECT * FROM MSFT_DnsClientServerAddress WHERE InterfaceIndex = {interfaceIndex.ToString(CultureInfo.InvariantCulture)} AND AddressFamily = {code.ToString(CultureInfo.InvariantCulture)}");
            if (found.Count == 0)
            {
                continue;
            }

            var instance = found[0];

            var options = CimAccess.Options();
            if (servers.Length == 0)
            {
                options.SetCustomOption("ResetServerAddresses", true, mustComply: true);
            }
            else
            {
                options.SetCustomOption("ServerAddresses", servers, CimType.StringArray, mustComply: true);
            }

            session.ModifyInstance(CimAccess.Namespace, instance, options);
        }
    }

    /// <summary>
    /// Steps: turn DHCP off, remove the old addresses and gateway, then add the new addresses.
    /// The steps are not atomic. If a step fails, the executor runs the inverse operation (see ChangeExecutor).
    /// </summary>
    public static void SetStaticIp(uint interfaceIndex, SetStaticIpOperation op)
    {
        using var session = CimAccess.OpenSession();
        SetDhcp(session, interfaceIndex, enabled: false);
        RemoveIpv4Configuration(session, interfaceIndex, manualOnly: false);

        for (var i = 0; i < op.Addresses.Count; i++)
        {
            var a = op.Addresses[i];
            var parameters = new List<CimMethodParameter>
            {
                Str("IPAddress", a.Address.ToString()),
                Num("InterfaceIndex", interfaceIndex),
                Family(FamilyIPv4),
                CimMethodParameter.Create("PrefixLength", (byte)a.PrefixLength, CimType.UInt8, CimFlags.In),
            };
            if (i == 0 && op.Gateway is not null)
            {
                parameters.Add(Str("DefaultGateway", op.Gateway.ToString()));
            }

            Invoke(session, "MSFT_NetIPAddress", "Create", [.. parameters]);
        }
    }

    public static void EnableDhcp(uint interfaceIndex)
    {
        using var session = CimAccess.OpenSession();
        RemoveIpv4Configuration(session, interfaceIndex, manualOnly: true);
        SetDhcp(session, interfaceIndex, enabled: true);
    }

    private static void SetDhcp(CimSession session, uint interfaceIndex, bool enabled)
    {
        var found = CimAccess.Query(session,
            $"SELECT * FROM MSFT_NetIPInterface WHERE InterfaceIndex = {interfaceIndex.ToString(CultureInfo.InvariantCulture)} AND AddressFamily = {FamilyIPv4.ToString(CultureInfo.InvariantCulture)}");
        var iface = found.Count > 0 ? found[0] : throw new InvalidOperationException("The interface has no IPv4 configuration.");
        iface.CimInstanceProperties["Dhcp"].Value = enabled ? 1u : 0u;
        session.ModifyInstance(CimAccess.Namespace, iface, CimAccess.Options());
    }

    private static void RemoveIpv4Configuration(CimSession session, uint interfaceIndex, bool manualOnly)
    {
        var index = interfaceIndex.ToString(CultureInfo.InvariantCulture);
        var addresses = CimAccess.Query(session, $"SELECT * FROM MSFT_NetIPAddress WHERE InterfaceIndex = {index} AND AddressFamily = {FamilyIPv4}");
        foreach (var address in addresses)
        {
            var origin = address.CimInstanceProperties["PrefixOrigin"]?.Value;
            var isLinkLocal = address.CimInstanceProperties["IPAddress"]?.Value is string text && text.StartsWith("169.254.", StringComparison.Ordinal);
            if (!isLinkLocal && (!manualOnly || Convert.ToUInt32(origin, CultureInfo.InvariantCulture) == PrefixOriginManual))
            {
                session.DeleteInstance(CimAccess.Namespace, address, CimAccess.Options());
            }
        }

        var gateways = CimAccess.Query(session, $"SELECT * FROM MSFT_NetRoute WHERE InterfaceIndex = {index} AND DestinationPrefix = '0.0.0.0/0'");
        foreach (var gateway in gateways)
        {
            if (!manualOnly || Convert.ToUInt32(gateway.CimInstanceProperties["Protocol"]?.Value, CultureInfo.InvariantCulture) == ProtocolNetMgmt)
            {
                session.DeleteInstance(CimAccess.Namespace, gateway, CimAccess.Options());
            }
        }
    }

    private static IReadOnlyList<CimInstance> FindRoutes(CimSession session, uint interfaceIndex, IPAddress destination, int prefix, IPAddress nextHop, string store) =>
        CimAccess.Query(session,
            $"SELECT * FROM MSFT_NetRoute WHERE InterfaceIndex = {interfaceIndex.ToString(CultureInfo.InvariantCulture)} AND DestinationPrefix = {CimAccess.Quote($"{destination}/{prefix}")} AND NextHop = {CimAccess.Quote(nextHop.ToString())}",
            "PolicyStore", store);

    private static CimOperationOptions StoreOptions(string store)
    {
        var options = CimAccess.Options();
        options.SetCustomOption("PolicyStore", store, mustComply: false);
        return options;
    }

    private static CimMethodParameter Str(string name, string value) => CimMethodParameter.Create(name, value, CimType.String, CimFlags.In);

    /// <summary>The CIM class MSFT_NetRoute and MSFT_NetIPAddress declare AddressFamily as UInt16. Another type gives "Type mismatch".</summary>
    private static CimMethodParameter Family(uint code) => CimMethodParameter.Create("AddressFamily", (ushort)code, CimType.UInt16, CimFlags.In);

    private static CimMethodParameter Num(string name, uint value) => CimMethodParameter.Create(name, value, CimType.UInt32, CimFlags.In);

    private static void Invoke(CimSession session, string className, string method, params CimMethodParameter[] parameters)
    {
        var collection = new CimMethodParametersCollection();
        foreach (var p in parameters)
        {
            collection.Add(p);
        }

        using var result = session.InvokeMethod(CimAccess.Namespace, className, method, collection, CimAccess.Options());
        if (result.ReturnValue?.Value is { } value && Convert.ToUInt32(value, CultureInfo.InvariantCulture) != 0)
        {
            throw new InvalidOperationException($"{className}.{method} returned {value}.");
        }
    }
}
