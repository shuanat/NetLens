using NetLens.Core.Analysis;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class NrptEvaluatorTests
{
    private static NrptRule Rule(string name, string[] namespaces, string[]? servers = null, bool da = false, string[]? daServers = null) =>
        new(name, name, namespaces, servers ?? [], da, daServers ?? []);

    [Fact]
    public void SuffixRule_MatchesNamesBelowAndTheDomainItself()
    {
        var rules = new[] { Rule("corp", [".corp.internal"], ["10.0.0.53"]) };

        Assert.Equal("10.0.0.53", Assert.Single(NrptEvaluator.Find(rules, "app.corp.internal")!.Servers));
        Assert.NotNull(NrptEvaluator.Find(rules, "corp.internal"));
        Assert.Null(NrptEvaluator.Find(rules, "example.com"));
        Assert.Null(NrptEvaluator.Find(rules, "notcorp.internal"));
    }

    [Fact]
    public void LongestSuffixWins()
    {
        var rules = new[]
        {
            Rule("wide", [".internal"], ["10.0.0.1"]),
            Rule("narrow", [".corp.internal"], ["10.0.0.2"]),
        };

        var match = NrptEvaluator.Find(rules, "db.corp.internal")!;

        Assert.Equal("narrow", match.Rule.Name);
        Assert.Equal(".corp.internal", match.MatchedNamespace);
    }

    [Fact]
    public void ExactName_BeatsAnySuffix()
    {
        var rules = new[]
        {
            Rule("suffix", [".corp.internal"], ["10.0.0.2"]),
            Rule("exact", ["vpn.corp.internal"], ["10.0.0.9"]),
        };

        Assert.Equal("exact", NrptEvaluator.Find(rules, "vpn.corp.internal")!.Rule.Name);
        Assert.Equal("suffix", NrptEvaluator.Find(rules, "www.corp.internal")!.Rule.Name);
    }

    [Fact]
    public void DotNamespace_MatchesAllNames_ButLosesToAnythingMoreSpecific()
    {
        var rules = new[]
        {
            Rule("all", ["."], ["10.0.0.1"]),
            Rule("corp", [".corp.internal"], ["10.0.0.2"]),
        };

        Assert.Equal("all", NrptEvaluator.Find(rules, "example.com")!.Rule.Name);
        Assert.Equal("corp", NrptEvaluator.Find(rules, "a.corp.internal")!.Rule.Name);
    }

    [Fact]
    public void CaseAndTrailingDot_AreIgnored()
    {
        var rules = new[] { Rule("corp", [".Corp.Internal."], ["10.0.0.2"]) };

        Assert.NotNull(NrptEvaluator.Find(rules, "APP.corp.internal."));
    }

    [Fact]
    public void RuleWithoutServers_IsAnExemption()
    {
        var rules = new[]
        {
            Rule("all", ["."], ["10.0.0.1"]),
            Rule("exempt", [".lan"], []),
        };

        var match = NrptEvaluator.Find(rules, "printer.lan")!;

        Assert.True(match.IsExemption);
        Assert.Empty(match.Servers);
    }

    [Fact]
    public void DirectAccessRule_UsesItsOwnServers()
    {
        var rules = new[] { Rule("da", [".corp.internal"], [], da: true, daServers: ["2001:db8::53"]) };

        var match = NrptEvaluator.Find(rules, "x.corp.internal")!;

        Assert.False(match.IsExemption);
        Assert.Equal(["2001:db8::53"], match.Servers);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void EmptyName_GivesNoMatch(string? name)
    {
        Assert.Null(NrptEvaluator.Find([Rule("all", ["."], ["10.0.0.1"])], name));
    }

    [Fact]
    public void NoRules_GiveNoMatch() => Assert.Null(NrptEvaluator.Find([], "example.com"));
}
