using System.Net;
using NetLens.Core.Cim;
using NetLens.Core.Models;

namespace NetLens.Core.Reading;

/// <summary>The key of a route in PersistentStore. The interface index is the key that CIM gives.</summary>
public readonly record struct PersistentRouteKey(uint InterfaceIndex, IPAddress Destination, int PrefixLength, IPAddress NextHop);

/// <summary>Reads the routes of PersistentStore.</summary>
public interface IPersistentRouteSource
{
    IReadOnlyCollection<PersistentRouteKey> ReadPersistentRoutes();
}

/// <summary>Reads PersistentStore through CIM (MSFT_NetRoute). It only reads.</summary>
public sealed class CimPersistentRouteSource : IPersistentRouteSource
{
    public IReadOnlyCollection<PersistentRouteKey> ReadPersistentRoutes()
    {
        using var session = CimAccess.OpenSession();
        var result = new List<PersistentRouteKey>();
        foreach (var route in CimAccess.Query(session, "SELECT * FROM MSFT_NetRoute", "PolicyStore", "PersistentStore"))
        {
            var prefix = route.CimInstanceProperties["DestinationPrefix"]?.Value as string;
            var nextHop = route.CimInstanceProperties["NextHop"]?.Value as string;
            var index = route.CimInstanceProperties["InterfaceIndex"]?.Value;
            var slash = prefix?.LastIndexOf('/') ?? -1;
            if (slash > 0 && index is not null
                && IPAddress.TryParse(prefix![..slash], out var dest)
                && int.TryParse(prefix[(slash + 1)..], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var len)
                && IPAddress.TryParse(nextHop, out var hop))
            {
                result.Add(new PersistentRouteKey(Convert.ToUInt32(index, System.Globalization.CultureInfo.InvariantCulture), dest, len, hop));
            }
        }

        return result;
    }
}

/// <summary>
/// Adds IsPersistent to the routes of another reader. If PersistentStore cannot be read,
/// IsPersistent stays null and the program does not fail (N-06).
/// </summary>
public sealed class PersistentAwareRouteReader(IRouteReader inner, IPersistentRouteSource source) : IRouteReader
{
    public IReadOnlyList<RouteEntry> ReadRoutes()
    {
        var routes = inner.ReadRoutes();
        HashSet<PersistentRouteKey> persistent;
        try
        {
            persistent = [.. source.ReadPersistentRoutes()];
        }
        catch (Exception ex) when (ex is Microsoft.Management.Infrastructure.CimException or InvalidOperationException or UnauthorizedAccessException or TimeoutException)
        {
            return routes;
        }

        return [.. routes.Select(r => r with { IsPersistent = persistent.Contains(new PersistentRouteKey(r.InterfaceIndex, r.Destination, r.PrefixLength, r.NextHop)) })];
    }
}
