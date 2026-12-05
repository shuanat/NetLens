using System.Diagnostics;
using System.Text.Json;
using NetLens.Core.Firewall;

namespace NetLens.Tests;

public class FirewallReaderTests
{
    private static FirewallRule Parse(string text, string id = "x") => FirewallRuleParser.Parse(id, text, fromGroupPolicy: false)!;

    [Fact]
    public void Parse_OutboundDnsRule()
    {
        var rule = Parse(@"v2.33|Action=Allow|Active=TRUE|Dir=Out|Protocol=17|RPort=53|App=%SystemRoot%\system32\svchost.exe|Svc=dnscache|Name=@FirewallAPI.dll,-25405|Desc=@FirewallAPI.dll,-25406|EmbedCtxt=@FirewallAPI.dll,-25000|", "CoreNet-DNS-Out-UDP");

        Assert.Equal(FirewallDirection.Outbound, rule.Direction);
        Assert.Equal(FirewallAction.Allow, rule.Action);
        Assert.True(rule.Enabled);
        Assert.Equal("UDP", rule.Protocol);
        Assert.Equal(["53"], rule.RemotePorts);
        Assert.Empty(rule.LocalPorts);
        Assert.Equal(@"%SystemRoot%\system32\svchost.exe", rule.ProgramPath);
        Assert.Equal("dnscache", rule.Service);
        Assert.Equal(FirewallProfiles.All, rule.Profiles);
        Assert.False(rule.HasUnsupportedConditions);
    }

    [Fact]
    public void Parse_RepeatedKeys_GiveListsAndProfileFlags()
    {
        var rule = Parse("v2.33|Action=Block|Active=FALSE|Dir=In|Profile=Public|Profile=Private|Protocol=6|LPort=445|LPort=139|LPort2_10=5000-5020|RA4=LocalSubnet|RA4=10.0.0.0/255.0.0.0|RA6=fe80::/64|Name=Test|");

        Assert.Equal(FirewallAction.Block, rule.Action);
        Assert.False(rule.Enabled);
        Assert.Equal(FirewallProfiles.Public | FirewallProfiles.Private, rule.Profiles);
        Assert.Equal(["445", "139", "5000-5020"], rule.LocalPorts);
        Assert.Equal(["LocalSubnet", "10.0.0.0/255.0.0.0", "fe80::/64"], rule.RemoteAddresses);
        Assert.Equal("Test", rule.DisplayName);
    }

    [Fact]
    public void Parse_ProtocolNumbers()
    {
        Assert.Equal("TCP", Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|").Protocol);
        Assert.Equal("ICMPv6", Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=58|ICMP6=128:*|").Protocol);
        Assert.Equal("47", Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=47|").Protocol);
        Assert.Equal("Any", Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|").Protocol);
        Assert.Equal(["128:*"], Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=58|ICMP6=128:*|").IcmpTypes);
    }

    [Fact]
    public void Parse_UserAndSecurityConditions_AreFlagged()
    {
        Assert.True(Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|LUAuth=O:LSD:(A;;CC;;;S-1-5-84-0-0-0-0-0)|").HasUnsupportedConditions);
        Assert.True(Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|Security=Authenticate|").HasUnsupportedConditions);
    }

    [Fact]
    public void Parse_AnyWordMeansNoLimit()
    {
        var rule = Parse("v2.33|Action=Allow|Active=TRUE|Dir=In|RA4=Any|RPort=*|App=*|");

        Assert.Empty(rule.RemoteAddresses);
        Assert.Empty(rule.RemotePorts);
        Assert.Null(rule.ProgramPath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a rule")]
    [InlineData("v2.33|Action=Allow|Active=TRUE|")]
    public void Parse_NotARule_GivesNull(string text)
    {
        Assert.Null(FirewallRuleParser.Parse("x", text, fromGroupPolicy: false));
    }

    [Fact]
    public void ActiveProfiles_FollowTheNetworkCategories()
    {
        Assert.Equal(FirewallProfiles.Private | FirewallProfiles.Domain, FirewallReader.ActiveFrom([1, 2]));
        Assert.Equal(FirewallProfiles.Public, FirewallReader.ActiveFrom([0]));
        Assert.Equal(FirewallProfiles.None, FirewallReader.ActiveFrom([]));
    }

    [Fact]
    public void ResourceString_PlainTextStaysAsIs()
    {
        Assert.Equal("My rule", ResourceString.Resolve("My rule"));
        Assert.Equal("@no-such-file.dll,-1", ResourceString.Resolve("@no-such-file.dll,-1"));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Live_ReaderWorksWithoutAdministratorRights_AndIsFast()
    {
        var stopwatch = Stopwatch.StartNew();
        var snapshot = new FirewallReader().Read();
        var elapsed = stopwatch.Elapsed;

        Assert.True(elapsed < TimeSpan.FromSeconds(3), $"The read took {elapsed}.");
        Assert.True(snapshot.Rules.Count > 50);
        Assert.Equal(3, snapshot.Profiles.Count);

        // A built-in rule of Core Networking. It is on every Windows 10 and Windows 11 system.
        var dns = snapshot.Rules.Single(r => r.Id == "CoreNet-DNS-Out-UDP");
        Assert.Equal(FirewallDirection.Outbound, dns.Direction);
        Assert.Equal(FirewallAction.Allow, dns.Action);
        Assert.Equal("UDP", dns.Protocol);
        Assert.Equal(["53"], dns.RemotePorts);
        Assert.DoesNotContain("@FirewallAPI", dns.DisplayName, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Live_RulesMatchGetNetFirewallRule()
    {
        var mine = new FirewallReader().Read().Rules.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        var psi = new ProcessStartInfo("powershell.exe",
            "-NoProfile -NonInteractive -Command \"Get-NetFirewallRule | ForEach-Object { [pscustomobject]@{ Id = $_.Name; Name = $_.DisplayName; Enabled = [string]$_.Enabled; Direction = [string]$_.Direction; Action = [string]$_.Action } } | ConvertTo-Json -Compress\"")
        {
            RedirectStandardOutput = true,
            StandardOutputEncoding = System.Text.Encoding.UTF8,
            UseShellExecute = false,
        };
        using var p = Process.Start(psi)!;
        var json = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        using var doc = JsonDocument.Parse(json);

        var rows = doc.RootElement.EnumerateArray().ToList();
        Assert.True(rows.Count > 50);
        var missing = 0;
        var different = new List<string>();
        foreach (var row in rows)
        {
            var id = row.GetProperty("Id").GetString()!;
            if (!mine.TryGetValue(id, out var rule))
            {
                missing++;
                continue;
            }

            var same = rule.Enabled == (row.GetProperty("Enabled").GetString() == "True")
                && rule.Direction.ToString() == row.GetProperty("Direction").GetString()
                && rule.Action.ToString() == row.GetProperty("Action").GetString();
            if (!same)
            {
                different.Add(id);
            }
        }

        // A rule can change between the two reads, so allow a few.
        Assert.True(missing <= 3, $"{missing} rules of PowerShell are missing in the reader.");
        Assert.True(different.Count <= 3, "Different: " + string.Join(", ", different.Take(10)));
    }
}
