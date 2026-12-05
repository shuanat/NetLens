using System.Net;
using NetLens.Core.Changes;
using NetLens.Core.Firewall;

namespace NetLens.Tests;

/// <summary>Tests for the problems that the audit of stage 4 found.</summary>
public class Stage4AuditTests
{
    [Theory]
    [InlineData("v3.00|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=443|Name=x|")]
    [InlineData("v1.0|Action=Block|Active=TRUE|Dir=Out|Name=x|")]
    public void Parse_UnknownVersion_IsFlaggedAsNotChecked(string text)
    {
        var rule = FirewallRuleParser.Parse("id", text, fromGroupPolicy: false)!;

        Assert.True(rule.HasUnsupportedConditions);
    }

    [Fact]
    public void Parse_Version2_IsNotFlagged() =>
        Assert.False(FirewallRuleParser.Parse("id", "v2.10|Action=Allow|Active=TRUE|Dir=In|", fromGroupPolicy: false)!.HasUnsupportedConditions);

    [Theory]
    [InlineData("v2.33|")]
    [InlineData("v|Dir=Out")]
    [InlineData("v2.33|=|=x|Dir=|Dir=Out|Action|Profile=|Protocol=|LPort=|RA4=|App=|")]
    [InlineData("v2.33|Dir=Out|Name=a|b|c=|=d|||")]
    [InlineData("||||")]
    public void Parse_OddText_DoesNotThrow(string text) =>
        Assert.Null(Record.Exception(() => FirewallRuleParser.Parse("id", text, fromGroupPolicy: false)));

    [Theory]
    [InlineData("@{Microsoft.WindowsStore_22.1_x64__8wekyb3d8bbwe?ms-resource://Microsoft.WindowsStore/Resources/Name}", "Microsoft.WindowsStore")]
    [InlineData("@{Pkg?ms-resource://x}", "Pkg")]
    [InlineData("Plain name", "Plain name")]
    [InlineData("@FirewallAPI.dll,-1", "@FirewallAPI.dll,-1")]
    public void ResourceString_Fallback_GivesReadablePackageName(string text, string expected) =>
        Assert.Equal(expected, ResourceString.Fallback(text));

    [Fact]
    public void Evaluate_WeirdProgramPath_DoesNotThrow()
    {
        var rule = new FirewallRule("r", "r", null, FirewallDirection.Outbound, FirewallAction.Block, true, FirewallProfiles.All, "Any",
            [], [""], [], [], @"C:\a:b\c.exe", null, null, [], false, false);
        var snapshot = new FirewallSnapshot([rule], [], FirewallProfiles.Public);
        var query = new FirewallQuery(FirewallDirection.Outbound, "TCP", IPAddress.Parse("203.0.113.5"), 443, ProgramPath: "C:foo:bar|?*");

        Assert.Null(Record.Exception(() => FirewallEvaluator.Evaluate(snapshot, query)));
    }

    [Fact]
    public void Load_ProfileWithNullLists_GivesAReason()
    {
        using var dir = new TempDir();
        var store = new ProfileStore(dir.Path);
        File.WriteAllText(dir.File("Null.json"), """{"SchemaVersion":1,"Name":"Null","CreatedAtUtc":"2026-01-01T00:00:00Z","Adapters":null,"Routes":null}""");

        Assert.False(store.TryLoad("Null", out _, out var error));
        Assert.Contains("no adapters", error);
    }
}
