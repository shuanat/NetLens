using System.Globalization;
using System.Net;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Core.Analysis;

/// <summary>
/// Объясняет выбор маршрута. Истина — решение ОС (GetBestRoute2); собственная оценка
/// (длинный префикс, затем итоговая метрика) нужна только для объяснения и проверки (R-02).
/// </summary>
public sealed class RouteResolver(IRouteReader routes, IOsRouteLookup os)
{
    public RouteDecision Resolve(IPAddress destination)
    {
        ArgumentNullException.ThrowIfNull(destination);

        var candidates = routes.ReadRoutes()
            .Where(r => r.Destination.AddressFamily == destination.AddressFamily
                     && PrefixMath.Covers(r.Destination, r.PrefixLength, destination))
            .OrderByDescending(r => r.PrefixLength)
            .ThenBy(r => r.TotalMetric ?? uint.MaxValue)
            .ToList();

        var osRoute = os.Lookup(destination);
        if (osRoute is null)
        {
            return new RouteDecision(destination, false, null, null, null, candidates,
                "ОС не нашла маршрут: сеть или узел недостижимы.", false);
        }

        var selected = candidates.FirstOrDefault(r => IsSame(r, osRoute));
        // Равенство по ключу сортировки, а не по ссылке: при ничьей ОС могла выбрать любого из равных.
        var matches = selected is not null && candidates.Count > 0
            && candidates[0].PrefixLength == selected.PrefixLength
            && candidates[0].TotalMetric == selected.TotalMetric;
        return new RouteDecision(destination, true, selected, osRoute.SourceAddress, osRoute.InterfaceIndex,
            candidates, Explain(osRoute, selected, candidates, matches), matches);
    }

    private static bool IsSame(RouteEntry r, OsRoute o) =>
        r.InterfaceLuid == o.InterfaceLuid
        && r.PrefixLength == o.PrefixLength
        && r.Destination.Equals(o.Destination)
        && r.NextHop.Equals(o.NextHop);

    private static string Explain(OsRoute os, RouteEntry? selected, List<RouteEntry> candidates, bool matches)
    {
        var inv = CultureInfo.InvariantCulture;
        if (selected is null)
        {
            return string.Create(inv, $"ОС выбрала {os.Destination}/{os.PrefixLength} через интерфейс {os.InterfaceIndex}, но такой записи нет в прочитанной таблице (таблица могла измениться).");
        }

        if (!matches)
        {
            var mine = candidates[0];
            return string.Create(inv, $"ОС выбрала {selected.DestinationPrefix} (интерфейс {selected.InterfaceIndex}), хотя по префиксу и метрике первым был {mine.DestinationPrefix} (интерфейс {mine.InterfaceIndex}). Возможные причины: состояние интерфейса, политика или изменение таблицы.");
        }

        var rivals = candidates.Skip(1).ToList();
        if (rivals.Count == 0)
        {
            return string.Create(inv, $"Единственный подходящий маршрут: {selected.DestinationPrefix}.");
        }

        var samePrefix = rivals.Where(r => r.PrefixLength == selected.PrefixLength).ToList();
        if (samePrefix.Count == 0)
        {
            return string.Create(inv, $"Выбран самый длинный подходящий префикс /{selected.PrefixLength} ({selected.DestinationPrefix}); остальные кандидаты имеют префикс короче.");
        }

        var other = samePrefix[0];
        return string.Create(inv, $"Префиксы равны (/{selected.PrefixLength}), побеждает меньшая итоговая метрика: {selected.TotalMetric} (маршрут {selected.RouteMetric} + интерфейс {selected.InterfaceMetric}) против {other.TotalMetric}.");
    }
}
