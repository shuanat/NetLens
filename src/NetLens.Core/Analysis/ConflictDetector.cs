using System.Globalization;
using System.Net;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>Правила F-06: несколько маршрутов по умолчанию, маршрут через неактивный интерфейс, пересечение подсетей.</summary>
public static class ConflictDetector
{
    private const string StatusUp = "Up";

    public static IReadOnlyList<Finding> Analyze(IReadOnlyList<AdapterInfo> adapters, IReadOnlyList<RouteEntry> routes)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        ArgumentNullException.ThrowIfNull(routes);

        var byLuid = adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First());
        var findings = new List<Finding>();
        findings.AddRange(MultipleDefaults(byLuid, routes));
        findings.AddRange(InactiveInterfaces(byLuid, routes));
        findings.AddRange(OverlappingSubnets(adapters));
        return findings;
    }

    private static bool IsUp(AdapterInfo a) => string.Equals(a.Status, StatusUp, StringComparison.Ordinal);

    private static IEnumerable<Finding> MultipleDefaults(Dictionary<ulong, AdapterInfo> byLuid, IReadOnlyList<RouteEntry> routes)
    {
        foreach (var family in routes.Where(r => r.PrefixLength == 0).GroupBy(r => r.Destination.AddressFamily))
        {
            var active = family
                .Where(r => byLuid.TryGetValue(r.InterfaceLuid, out var a) && IsUp(a))
                .OrderBy(r => r.TotalMetric ?? uint.MaxValue)
                .ToList();
            if (active.Select(r => r.InterfaceLuid).Distinct().Count() < 2)
            {
                continue;
            }

            var prefix = active[0].DestinationPrefix;
            var lines = active.Select(r => string.Create(CultureInfo.InvariantCulture,
                $"{byLuid[r.InterfaceLuid].Name}: через {r.NextHop}, итоговая метрика {r.TotalMetric}"));
            var winner = byLuid[active[0].InterfaceLuid].Name;
            yield return new Finding(
                "F06-DEFAULT-MULTI",
                Severity.Warning,
                $"Несколько маршрутов по умолчанию ({prefix})",
                $"{string.Join("; ", lines)}. Побеждает: {winner}.",
                active.Select(r => r.InterfaceLuid).Distinct().ToList());
        }
    }

    private static IEnumerable<Finding> InactiveInterfaces(Dictionary<ulong, AdapterInfo> byLuid, IReadOnlyList<RouteEntry> routes)
    {
        foreach (var group in routes
            .Where(r => !PrefixMath.IsSpecial(r.Destination)
                     && !(r.Destination.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && r.Destination.Equals(IPAddress.Broadcast))
                     && byLuid.TryGetValue(r.InterfaceLuid, out var a) && !IsUp(a))
            .GroupBy(r => r.InterfaceLuid))
        {
            var adapter = byLuid[group.Key];
            var list = string.Join(", ", group.Take(5).Select(r => r.DestinationPrefix));
            var more = group.Count() > 5 ? string.Create(CultureInfo.InvariantCulture, $" и ещё {group.Count() - 5}") : string.Empty;
            yield return new Finding(
                "F06-ROUTE-INACTIVE",
                Severity.Warning,
                $"Маршруты через неактивный интерфейс {adapter.Name}",
                string.Create(CultureInfo.InvariantCulture, $"Интерфейс в состоянии {adapter.Status}, но в таблице есть маршруты: {list}{more}."),
                [group.Key]);
        }
    }

    private static IEnumerable<Finding> OverlappingSubnets(IReadOnlyList<AdapterInfo> adapters)
    {
        var subnets = adapters
            .Where(IsUp)
            .SelectMany(a => a.Addresses.Select(x => (Adapter: a, x.Address, x.PrefixLength)))
            .Where(s => !PrefixMath.IsSpecial(s.Address) && s.PrefixLength < s.Address.GetAddressBytes().Length * 8)
            .Select(s => (s.Adapter, Net: PrefixMath.Network(s.Address, s.PrefixLength), s.PrefixLength))
            .ToList();

        var seen = new HashSet<(ulong, ulong)>();
        for (var i = 0; i < subnets.Count; i++)
        {
            for (var j = i + 1; j < subnets.Count; j++)
            {
                var (a, b) = (subnets[i], subnets[j]);
                if (a.Adapter.InterfaceLuid == b.Adapter.InterfaceLuid
                    || !PrefixMath.Overlaps(a.Net, a.PrefixLength, b.Net, b.PrefixLength))
                {
                    continue;
                }

                var key = (Math.Min(a.Adapter.InterfaceLuid, b.Adapter.InterfaceLuid), Math.Max(a.Adapter.InterfaceLuid, b.Adapter.InterfaceLuid));
                var catA = AdapterClassifier.Classify(a.Adapter);
                var catB = AdapterClassifier.Classify(b.Adapter);
                var virtualConflict = AdapterClassifier.IsConflictProne(catA) || AdapterClassifier.IsConflictProne(catB);
                if (!seen.Add(key) && !virtualConflict)
                {
                    continue;
                }

                yield return new Finding(
                    virtualConflict ? "F06-OVERLAP-VIRTUAL" : "F06-OVERLAP",
                    Severity.Warning,
                    "Пересекающиеся подсети",
                    string.Create(CultureInfo.InvariantCulture,
                        $"{a.Adapter.Name} [{catA}]: {a.Net}/{a.PrefixLength} пересекается с {b.Adapter.Name} [{catB}]: {b.Net}/{b.PrefixLength}."),
                    [a.Adapter.InterfaceLuid, b.Adapter.InterfaceLuid]);
            }
        }
    }
}
