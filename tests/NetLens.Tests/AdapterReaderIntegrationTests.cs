using System.Diagnostics;
using System.Text.Json;
using NetLens.Core.Reading;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class AdapterReaderIntegrationTests
{
    private static readonly IReadOnlyList<NetLens.Core.Models.AdapterInfo> Adapters = new IpHelperAdapterReader().ReadAdapters();

    // Все адаптеры из Get-NetAdapter присутствуют, имя, MAC и состояние совпадают.
    [Fact]
    public void ReadAdapters_ContainsGetNetAdapter()
    {
        using var doc = RunPowerShell("Get-NetAdapter -IncludeHidden:$false | Select-Object Name,ifIndex,MacAddress,Status | ConvertTo-Json -Compress");
        // GetIfTable2 видит только компартмент по умолчанию: адаптеры без IP-интерфейса в нём
        // (например, контейнерные vNIC компартмента HCN) в таблицу не попадают.
        using var ipIf = RunPowerShell("Get-NetIPInterface -ErrorAction SilentlyContinue | Select-Object -ExpandProperty InterfaceIndex | ConvertTo-Json -Compress");
        var visible = Items(ipIf).Select(x => x.GetUInt32()).ToHashSet();
        var byIndex = Adapters.ToDictionary(a => a.InterfaceIndex);
        foreach (var e in Items(doc))
        {
            var index = e.GetProperty("ifIndex").GetUInt32();
            if (!visible.Contains(index))
            {
                continue;
            }

            Assert.True(byIndex.TryGetValue(index, out var a), $"нет адаптера {index}");
            Assert.Equal(e.GetProperty("Name").GetString(), a!.Name);
            Assert.Equal(e.GetProperty("MacAddress").GetString(), a.MacAddress);
            // Get-NetAdapter уточняет Down как Disconnected/Disabled/Not Present; сверяем только Up и не-Up.
            var psUp = string.Equals(e.GetProperty("Status").GetString(), "Up", StringComparison.OrdinalIgnoreCase);
            Assert.Equal(psUp, string.Equals(a.Status, "Up", StringComparison.Ordinal));
        }
    }

    // Множество (интерфейс, адрес, префикс) совпадает с Get-NetIPAddress.
    [Fact]
    public void ReadAdapters_AddressesMatchGetNetIpAddress()
    {
        using var doc = RunPowerShell("Get-NetIPAddress | Select-Object InterfaceIndex,IPAddress,PrefixLength | ConvertTo-Json -Compress");
        var expected = Items(doc)
            .Select(e => ((uint)e.GetProperty("InterfaceIndex").GetInt32(), System.Net.IPAddress.Parse(e.GetProperty("IPAddress").GetString()!.Split('%')[0]).ToString(), e.GetProperty("PrefixLength").GetInt32()))
            .OrderBy(x => x).ToList();
        var actual = Adapters
            .SelectMany(a => a.Addresses.Select(x => (a.InterfaceIndex, x.Address.ToString().Split('%')[0], x.PrefixLength)))
            .OrderBy(x => x).ToList();

        Assert.NotEmpty(actual);
        Assert.Equal(expected, actual);
    }

    private static IEnumerable<JsonElement> Items(JsonDocument doc) =>
        doc.RootElement.ValueKind == JsonValueKind.Array ? doc.RootElement.EnumerateArray() : [doc.RootElement];

    private static JsonDocument RunPowerShell(string cmd)
    {
        var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"{cmd}\"")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var p = Process.Start(psi)!;
        var json = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        return JsonDocument.Parse(json);
    }
}
