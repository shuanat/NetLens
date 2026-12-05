using System.Diagnostics;
using System.Text.Json;
using NetLens.Core.Reading;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class RouteReaderIntegrationTests
{
    // T-01: множество записей совпадает с Get-NetRoute по (префикс, next hop, интерфейс); порядок не гарантирован.
    [Fact]
    public void ReadRoutes_MatchesGetNetRoute()
    {
        var expected = ReadFromPowerShell();
        var actual = new IpHelperRouteReader().ReadRoutes()
            .Select(r => (r.DestinationPrefix, Hop(r.NextHop.ToString()), (int)r.InterfaceIndex, (int)r.RouteMetric, (int)(r.InterfaceMetric ?? 0)))
            .OrderBy(x => x)
            .ToList();

        Assert.NotEmpty(actual);
        Assert.Equal(expected.OrderBy(x => x).ToList(), actual);
    }

    private static string Hop(string s) => s.Split('%')[0];

    private static List<(string, string, int, int, int)> ReadFromPowerShell()
    {
        const string cmd = "Get-NetRoute -PolicyStore ActiveStore | Select-Object DestinationPrefix,NextHop,InterfaceIndex,RouteMetric,InterfaceMetric | ConvertTo-Json -Compress";
        var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"{cmd}\"")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var p = Process.Start(psi)!;
        var json = p.StandardOutput.ReadToEnd();
        p.WaitForExit();

        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.EnumerateArray()
            .Select(e => (Norm(e.GetProperty("DestinationPrefix").GetString()!),
                          Hop(e.GetProperty("NextHop").GetString()!),
                          e.GetProperty("InterfaceIndex").GetInt32(),
                          e.GetProperty("RouteMetric").GetInt32(),
                          e.GetProperty("InterfaceMetric").GetInt32()))
            .ToList();
    }

    private static string Norm(string prefix)
    {
        var parts = prefix.Split('/');
        return $"{System.Net.IPAddress.Parse(parts[0])}/{parts[1]}";
    }
}
