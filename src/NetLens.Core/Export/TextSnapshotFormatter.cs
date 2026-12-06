using System.Globalization;
using System.Text;
using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Core.Export;

/// <summary>A readable summary for a bug report or a ticket.</summary>
public static class TextSnapshotFormatter
{
    public static string Format(NetworkSnapshot s)
    {
        ArgumentNullException.ThrowIfNull(s);
        var inv = CultureInfo.InvariantCulture;
        var sb = new StringBuilder();
        sb.AppendLine(inv, $"NetLens: snapshot {s.CapturedAtUtc:u}, host {s.MachineName}, schema v{s.SchemaVersion}");

        sb.AppendLine().AppendLine(inv, $"== Warnings ({s.Findings.Count}) ==");
        if (s.Findings.Count == 0)
        {
            sb.AppendLine("none");
        }

        foreach (var f in s.Findings)
        {
            sb.AppendLine(inv, $"[{f.Severity}] {f.Code}: {f.Title}").AppendLine(inv, $"    {f.Details}");
        }

        // The summary does not show service interfaces with no IP stack.
        var shown = s.Adapters.Where(a => a.Ipv4 is not null || a.Ipv6 is not null).ToList();
        sb.AppendLine().AppendLine(inv, $"== Adapters ({shown.Count} of {s.Adapters.Count}) ==");
        foreach (var a in shown)
        {
            AppendAdapter(sb, a);
        }

        sb.AppendLine().AppendLine(inv, $"== Routes ({s.Routes.Count}) ==");
        var names = s.Adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);
        foreach (var r in s.Routes.OrderBy(r => r.Destination.AddressFamily).ThenByDescending(r => r.PrefixLength).ThenBy(r => r.TotalMetric))
        {
            var iface = names.TryGetValue(r.InterfaceLuid, out var n) ? n : r.InterfaceIndex.ToString(inv);
            sb.AppendLine(inv, $"{r.DestinationPrefix,-24} via {r.NextHop,-18} if {iface} metric {r.TotalMetric?.ToString(inv) ?? "?"} ({r.RouteMetric}+{r.InterfaceMetric?.ToString(inv) ?? "?"})");
        }

        return sb.ToString();
    }

    /// <summary>The block of one adapter, in the same form as in <see cref="Format"/>. The "Copy" button of the adapter inspector uses it.</summary>
    public static string FormatAdapter(AdapterInfo adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        var sb = new StringBuilder();
        AppendAdapter(sb, adapter);
        return sb.ToString();
    }

    private static void AppendAdapter(StringBuilder sb, AdapterInfo a)
    {
        var inv = CultureInfo.InvariantCulture;
        sb.AppendLine(inv, $"{a.Name} [{AdapterClassifier.Classify(a)}] {a.Status}, index {a.InterfaceIndex}, MAC {a.MacAddress}");
        if (a.Ipv4 is not null)
        {
            sb.AppendLine(inv, $"    IPv4: metric {a.Ipv4.Metric}, MTU {a.Ipv4.Mtu}");
        }

        if (a.Ipv6 is not null)
        {
            sb.AppendLine(inv, $"    IPv6: metric {a.Ipv6.Metric}, MTU {a.Ipv6.Mtu}");
        }

        foreach (var ip in a.Addresses)
        {
            sb.AppendLine(inv, $"    address {ip.Address}/{ip.PrefixLength} ({ip.Origin})");
        }

        if (a.Gateways.Count > 0)
        {
            sb.AppendLine(inv, $"    gateways: {string.Join(", ", a.Gateways)}");
        }

        if (a.DnsServers.Count > 0)
        {
            sb.AppendLine(inv, $"    DNS: {string.Join(", ", a.DnsServers)}");
        }
    }
}
