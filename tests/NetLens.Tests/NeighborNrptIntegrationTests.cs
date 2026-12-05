using System.Diagnostics;
using System.Net;
using System.Text.Json;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class NeighborNrptIntegrationTests
{
    [Fact]
    public void Neighbors_PermanentEntries_MatchGetNetNeighbor()
    {
        var actual = new IpHelperNeighborReader().ReadNeighbors();
        using var doc = RunPowerShell("Get-NetNeighbor | Where-Object { $_.State -eq 'Permanent' } | ForEach-Object { [pscustomobject]@{ Index = [int]$_.InterfaceIndex; Ip = $_.IPAddress; Mac = $_.LinkLayerAddress } } | ConvertTo-Json -Compress");

        var byKey = actual.ToLookup(n => (n.InterfaceIndex, Strip(n.Address)));
        var expected = Items(doc).ToList();
        Assert.NotEmpty(expected);
        var missing = 0;
        foreach (var e in expected)
        {
            var key = ((uint)e.GetProperty("Index").GetInt32(), Strip(IPAddress.Parse(e.GetProperty("Ip").GetString()!)));
            var found = byKey[key].ToList();
            if (found.Count == 0)
            {
                missing++;
                continue;
            }

            Assert.Equal(e.GetProperty("Mac").GetString()!.ToUpperInvariant(), found[0].MacAddress.ToUpperInvariant());
            Assert.Equal(NeighborState.Permanent, found[0].State);
        }

        // The table can change between the two reads. Allow a few lost entries.
        Assert.True(missing <= Math.Max(2, expected.Count / 20), $"{missing} of {expected.Count} permanent entries are missing.");
    }

    [Fact]
    public void Neighbors_EveryEntryHasAnAdapterLuidAndAnIpAddress()
    {
        var all = new IpHelperNeighborReader().ReadNeighbors();

        Assert.NotEmpty(all);
        Assert.All(all, n =>
        {
            Assert.NotEqual(0ul, n.InterfaceLuid);
            Assert.Contains(n.Address.AddressFamily, new[] { System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.AddressFamily.InterNetworkV6 });
        });
    }

    [Fact]
    public void Nrpt_ReaderWorksWithoutAdministratorRights_AndMatchesGetDnsClientNrptRule()
    {
        var rules = new CimNrptReader().ReadRules();
        using var doc = RunPowerShell("@(Get-DnsClientNrptRule | ForEach-Object { [pscustomobject]@{ Name = $_.Name } }) | ConvertTo-Json -Compress");

        var expected = doc.RootElement.ValueKind == JsonValueKind.Null ? 0 : Items(doc).Count();
        Assert.Equal(expected, rules.Count);
    }

    // The address without the scope: the neighbor table and PowerShell write link-local addresses in a different way.
    private static string Strip(IPAddress address) => new IPAddress(address.GetAddressBytes()).ToString();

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
        return JsonDocument.Parse(string.IsNullOrWhiteSpace(json) ? "null" : json);
    }
}
