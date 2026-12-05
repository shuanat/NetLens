using NetLens.Core.Models;

namespace NetLens.Core.Reading;

public interface IRouteReader
{
    /// <summary>Читает активную таблицу маршрутов IPv4 и IPv6.</summary>
    IReadOnlyList<RouteEntry> ReadRoutes();
}
