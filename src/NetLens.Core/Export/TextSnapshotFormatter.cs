using System.Globalization;
using System.Text;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Core.Export;

/// <summary>Читаемая сводка для баг-репорта или тикета.</summary>
public static class TextSnapshotFormatter
{
    public static string Format(NetworkSnapshot s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var inv = CultureInfo.InvariantCulture;
        var sb = new StringBuilder();
        sb.AppendLine(inv, $"NetLens: снимок {s.CapturedAtUtc:u}, узел {s.MachineName}, схема v{s.SchemaVersion}");

        sb.AppendLine().AppendLine(inv, $"== Предупреждения ({s.Findings.Count}) ==");
        if (s.Findings.Count == 0)
        {
            sb.AppendLine("нет");
        }

        foreach (var f in s.Findings)
        {
            sb.AppendLine(inv, $"[{f.Severity}] {f.Code}: {f.Title}").AppendLine(inv, $"    {f.Details}");
        }

        // Служебные интерфейсы без IP-стека в сводку не попадают.
        var shown = s.Adapters.Where(a => a.Ipv4 is not null || a.Ipv6 is not null).ToList();
        sb.AppendLine().AppendLine(inv, $"== Адаптеры ({shown.Count} из {s.Adapters.Count}) ==");
        foreach (var a in shown)
        {
            sb.AppendLine(inv, $"{a.Name} [{AdapterClassifier.Classify(a)}] {a.Status}, индекс {a.InterfaceIndex}, MAC {a.MacAddress}");
            if (a.Ipv4 is not null)
            {
                sb.AppendLine(inv, $"    IPv4: метрика {a.Ipv4.Metric}, MTU {a.Ipv4.Mtu}");
            }

            if (a.Ipv6 is not null)
            {
                sb.AppendLine(inv, $"    IPv6: метрика {a.Ipv6.Metric}, MTU {a.Ipv6.Mtu}");
            }

            foreach (var ip in a.Addresses)
            {
                sb.AppendLine(inv, $"    адрес {ip.Address}/{ip.PrefixLength} ({ip.Origin})");
            }

            if (a.Gateways.Count > 0)
            {
                sb.AppendLine(inv, $"    шлюзы: {string.Join(", ", a.Gateways)}");
            }

            if (a.DnsServers.Count > 0)
            {
                sb.AppendLine(inv, $"    DNS: {string.Join(", ", a.DnsServers)}");
            }
        }

        sb.AppendLine().AppendLine(inv, $"== Маршруты ({s.Routes.Count}) ==");
        var names = s.Adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);
        foreach (var r in s.Routes.OrderBy(r => r.Destination.AddressFamily).ThenByDescending(r => r.PrefixLength).ThenBy(r => r.TotalMetric))
        {
            var iface = names.TryGetValue(r.InterfaceLuid, out var n) ? n : r.InterfaceIndex.ToString(inv);
            sb.AppendLine(inv, $"{r.DestinationPrefix,-24} via {r.NextHop,-18} if {iface} метрика {r.TotalMetric?.ToString(inv) ?? "?"} ({r.RouteMetric}+{r.InterfaceMetric?.ToString(inv) ?? "?"})");
        }

        return sb.ToString();
    }
}
