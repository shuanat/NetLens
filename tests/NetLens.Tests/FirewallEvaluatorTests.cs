using System.Net;
using NetLens.Core.Firewall;

namespace NetLens.Tests;

public class FirewallEvaluatorTests
{
    private static FirewallRule Rule(
        string name,
        FirewallAction action = FirewallAction.Allow,
        FirewallDirection direction = FirewallDirection.Outbound,
        string protocol = "Any",
        string[]? remotePorts = null,
        string[]? localPorts = null,
        string[]? remoteAddresses = null,
        string? program = null,
        string? service = null,
        bool enabled = true,
        FirewallProfiles profiles = FirewallProfiles.All,
        bool unsupported = false,
        string[]? icmp = null) =>
        new(name, name, null, direction, action, enabled, profiles, protocol, [], remoteAddresses ?? [], localPorts ?? [], remotePorts ?? [],
            program, service, null, icmp ?? [], unsupported, false);

    private static FirewallSnapshot Snapshot(
        FirewallRule[] rules,
        FirewallProfiles active = FirewallProfiles.Public,
        FirewallAction inbound = FirewallAction.Block,
        FirewallAction outbound = FirewallAction.Allow,
        bool enabled = true) =>
        new(rules,
            [
                new FirewallProfileState(FirewallProfiles.Domain, enabled, inbound, outbound),
                new FirewallProfileState(FirewallProfiles.Private, enabled, inbound, outbound),
                new FirewallProfileState(FirewallProfiles.Public, enabled, inbound, outbound),
            ],
            active);

    private static FirewallQuery Out(string protocol = "TCP", string address = "203.0.113.5", int? port = 443, string? program = null) =>
        new(FirewallDirection.Outbound, protocol, IPAddress.Parse(address), RemotePort: port, ProgramPath: program);

    private static FirewallQuery In(string protocol = "TCP", string address = "203.0.113.5", int? localPort = 3389, string? program = null) =>
        new(FirewallDirection.Inbound, protocol, IPAddress.Parse(address), LocalPort: localPort, ProgramPath: program);

    [Fact]
    public void BlockRule_WinsOverAllowRule()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("allow"), Rule("block", FirewallAction.Block)]), Out());

        Assert.Equal(FirewallVerdictKind.Blocked, v.Kind);
        Assert.Equal("block", v.Rule!.Id);
        Assert.Equal("W.Block", v.Reasons[0].Code);
        Assert.True(v.IsEstimate);
    }

    [Fact]
    public void Inbound_NoRule_IsBlockedByTheDefault_AndAnAllowRuleOpensIt()
    {
        var none = FirewallEvaluator.Evaluate(Snapshot([]), In());
        Assert.Equal(FirewallVerdictKind.Blocked, none.Kind);
        Assert.Null(none.Rule);
        Assert.Equal("W.DefaultBlockIn", none.Reasons[0].Code);

        var open = FirewallEvaluator.Evaluate(
            Snapshot([Rule("rdp", direction: FirewallDirection.Inbound, protocol: "TCP", localPorts: ["3389"])]), In());
        Assert.Equal(FirewallVerdictKind.Allowed, open.Kind);
        Assert.Equal("rdp", open.Rule!.Id);
    }

    [Fact]
    public void Outbound_NoRule_IsAllowedByTheDefault()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([]), Out());

        Assert.Equal(FirewallVerdictKind.Allowed, v.Kind);
        Assert.Equal("W.DefaultAllowOut", v.Reasons[0].Code);
    }

    [Fact]
    public void ProfileDefaultAction_IsUsed_WhenConfigured()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([], outbound: FirewallAction.Block), Out());

        Assert.Equal(FirewallVerdictKind.Blocked, v.Kind);
        Assert.Equal("W.DefaultBlockOut", v.Reasons[0].Code);
    }

    [Fact]
    public void DisabledRule_WrongDirection_AndOtherProfile_AreIgnored()
    {
        var rules = new[]
        {
            Rule("off", FirewallAction.Block, enabled: false),
            Rule("inbound", FirewallAction.Block, FirewallDirection.Inbound),
            Rule("domain-only", FirewallAction.Block, profiles: FirewallProfiles.Domain),
        };

        var v = FirewallEvaluator.Evaluate(Snapshot(rules, active: FirewallProfiles.Public), Out());

        Assert.Equal(FirewallVerdictKind.Allowed, v.Kind);
        Assert.Empty(v.Candidates);
    }

    [Theory]
    [InlineData(443, true)]
    [InlineData(8080, true)]
    [InlineData(8100, true)]
    [InlineData(80, false)]
    [InlineData(8101, false)]
    public void Ports_AreSingleValuesListsAndRanges(int port, bool blocked)
    {
        var v = FirewallEvaluator.Evaluate(
            Snapshot([Rule("b", FirewallAction.Block, protocol: "TCP", remotePorts: ["443", "8080-8100"])]), Out(port: port));

        Assert.Equal(blocked ? FirewallVerdictKind.Blocked : FirewallVerdictKind.Allowed, v.Kind);
    }

    [Fact]
    public void MissingPort_WithABlockRuleOnPorts_GivesUnknown()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block, protocol: "TCP", remotePorts: ["443"])]), Out(port: null));

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
        Assert.Equal("b", v.Rule!.Id);
    }

    [Fact]
    public void PortWord_LikeRpc_GivesUnknownForABlockRule()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block, protocol: "TCP", remotePorts: ["RPC"])]), Out(port: 135));

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
    }

    [Fact]
    public void ProtocolMismatch_DoesNotMatch()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("udp-only", FirewallAction.Block, protocol: "UDP")]), Out("TCP"));

        Assert.Equal(FirewallVerdictKind.Allowed, v.Kind);
    }

    [Theory]
    [InlineData("10.0.0.0/8", "10.1.2.3", true)]
    [InlineData("10.0.0.0/8", "11.1.2.3", false)]
    [InlineData("10.0.0.0/255.0.0.0", "10.9.9.9", true)]
    [InlineData("10.0.0.0/255.0.0.0", "172.16.0.1", false)]
    [InlineData("192.0.2.10-192.0.2.20", "192.0.2.15", true)]
    [InlineData("192.0.2.10-192.0.2.20", "192.0.2.21", false)]
    [InlineData("198.51.100.7", "198.51.100.7", true)]
    [InlineData("198.51.100.7", "198.51.100.8", false)]
    [InlineData("2001:db8::/32", "2001:db8::5", true)]
    [InlineData("2001:db8::/32", "10.0.0.1", false)]
    [InlineData("fe80::/64", "203.0.113.5", false)]
    public void Addresses_AreSubnetsMasksRangesAndSingles(string entry, string address, bool blocked)
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block, remoteAddresses: [entry])]), Out(address: address));

        Assert.Equal(blocked ? FirewallVerdictKind.Blocked : FirewallVerdictKind.Allowed, v.Kind);
    }

    [Fact]
    public void LocalSubnet_IsCheckedWithTheContext_AndUnknownWithout()
    {
        var snapshot = Snapshot([Rule("lan", FirewallAction.Block, remoteAddresses: ["LocalSubnet"])]);
        var context = new FirewallContext([(IPAddress.Parse("192.168.1.0"), 24)], [], []);

        Assert.Equal(FirewallVerdictKind.Blocked, FirewallEvaluator.Evaluate(snapshot, Out(address: "192.168.1.9"), context).Kind);
        Assert.Equal(FirewallVerdictKind.Allowed, FirewallEvaluator.Evaluate(snapshot, Out(address: "203.0.113.5"), context).Kind);
        Assert.Equal(FirewallVerdictKind.Unknown, FirewallEvaluator.Evaluate(snapshot, Out(address: "203.0.113.5")).Kind);
    }

    [Fact]
    public void AddressWord_LikeInternet_GivesUnknownForABlockRule()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block, remoteAddresses: ["Internet"])]), Out());

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
    }

    [Fact]
    public void ProgramPath_ExpandsEnvironmentWords_AndIgnoresCaseAndSeparators()
    {
        var root = Environment.GetEnvironmentVariable("SystemRoot")!;
        var rule = Rule("svc", FirewallAction.Block, program: @"%SystemRoot%\system32\svchost.exe");

        var v = FirewallEvaluator.Evaluate(Snapshot([rule]), Out(program: (root + "/System32/SVCHOST.EXE").ToUpperInvariant()));

        Assert.Equal(FirewallVerdictKind.Blocked, v.Kind);
    }

    [Fact]
    public void RuleForOneProgram_IsNotUsedWithoutAProgram_AndTheReasonSaysSo()
    {
        var snapshot = Snapshot([Rule("only-chrome", FirewallAction.Block, program: @"C:\Apps\chrome.exe")]);

        var without = FirewallEvaluator.Evaluate(snapshot, Out());
        Assert.Equal(FirewallVerdictKind.Allowed, without.Kind);
        Assert.Contains(without.Reasons, m => m.Code == "W.ProgramSpecific" && m.Args[0] == "1");

        var other = FirewallEvaluator.Evaluate(snapshot, Out(program: @"C:\Apps\other.exe"));
        Assert.Equal(FirewallVerdictKind.Allowed, other.Kind);

        var same = FirewallEvaluator.Evaluate(snapshot, Out(program: @"c:\apps\CHROME.exe"));
        Assert.Equal(FirewallVerdictKind.Blocked, same.Kind);
    }

    [Fact]
    public void ProgramSpecificRule_ThatWouldNotMatchAnyway_IsNotCounted()
    {
        var snapshot = Snapshot([Rule("udp-chrome", FirewallAction.Block, protocol: "UDP", program: @"C:\Apps\chrome.exe")]);

        var v = FirewallEvaluator.Evaluate(snapshot, Out("TCP"));

        Assert.DoesNotContain(v.Reasons, m => m.Code == "W.ProgramSpecific");
    }

    [Fact]
    public void ServiceRule_GivesUnknown_BecauseTheServiceIsNotKnown()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("svc", FirewallAction.Block, service: "Dnscache")]), Out());

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
    }

    [Fact]
    public void UnsupportedCondition_GivesUnknownForABlockRule()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block, unsupported: true)]), Out());

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
    }

    [Fact]
    public void PossibleAllowRule_MattersOnlyWhenTheDefaultBlocks()
    {
        var maybeAllow = Rule("a", FirewallAction.Allow, unsupported: true);

        Assert.Equal(FirewallVerdictKind.Allowed, FirewallEvaluator.Evaluate(Snapshot([maybeAllow]), Out()).Kind);

        var inbound = Rule("a", FirewallAction.Allow, FirewallDirection.Inbound, unsupported: true);
        Assert.Equal(FirewallVerdictKind.Unknown, FirewallEvaluator.Evaluate(Snapshot([inbound]), In()).Kind);
    }

    [Fact]
    public void IcmpRuleWithTypes_GivesUnknown()
    {
        var v = FirewallEvaluator.Evaluate(
            Snapshot([Rule("b", FirewallAction.Block, protocol: "ICMPv4", icmp: ["8:*"])]), new FirewallQuery(FirewallDirection.Outbound, "ICMPv4", IPAddress.Parse("203.0.113.5")));

        Assert.Equal(FirewallVerdictKind.Unknown, v.Kind);
    }

    [Fact]
    public void ManyActiveProfiles_TheStrictestResultWins()
    {
        // Allowed in the Private profile by a rule, blocked in the Public profile by the default.
        var rule = Rule("rdp", direction: FirewallDirection.Inbound, protocol: "TCP", localPorts: ["3389"], profiles: FirewallProfiles.Private);

        var v = FirewallEvaluator.Evaluate(Snapshot([rule], active: FirewallProfiles.Private | FirewallProfiles.Public), In());

        Assert.Equal(FirewallVerdictKind.Blocked, v.Kind);
        Assert.Equal(FirewallProfiles.Private | FirewallProfiles.Public, v.Profiles);
    }

    [Fact]
    public void NoActiveNetwork_UsesThePublicProfile()
    {
        var rule = Rule("rdp", direction: FirewallDirection.Inbound, protocol: "TCP", localPorts: ["3389"], profiles: FirewallProfiles.Private);

        var v = FirewallEvaluator.Evaluate(Snapshot([rule], active: FirewallProfiles.None), In());

        Assert.Equal(FirewallVerdictKind.Blocked, v.Kind);
        Assert.Equal(FirewallProfiles.Public, v.Profiles);
    }

    [Fact]
    public void FirewallThatIsOff_BlocksNothing()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("b", FirewallAction.Block)], enabled: false), Out());

        Assert.Equal(FirewallVerdictKind.Allowed, v.Kind);
        Assert.Equal("W.FirewallOff", v.Reasons[0].Code);
    }

    [Fact]
    public void Candidates_ListTheBlockingRulesFirst()
    {
        var v = FirewallEvaluator.Evaluate(Snapshot([Rule("a1"), Rule("a2"), Rule("b", FirewallAction.Block)]), Out());

        Assert.Equal("b", v.Candidates[0].Id);
        Assert.Equal(3, v.Candidates.Count);
    }
}
