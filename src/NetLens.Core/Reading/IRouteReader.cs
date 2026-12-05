using NetLens.Core.Models;

namespace NetLens.Core.Reading;

public interface IRouteReader
{
    /// <summary>Reads the active route table for IPv4 and IPv6.</summary>
    IReadOnlyList<RouteEntry> ReadRoutes();
}
