using System.Net;
using System.Text.Json;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Firewall;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class WfpCoreTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 5, 1, 2, 3, TimeSpan.Zero);

    private static WfpRule Rule(
        string name = "Block web",
        FirewallAction action = FirewallAction.Block,
        FirewallDirection direction = FirewallDirection.Outbound,
        WfpProtocol protocol = WfpProtocol.Tcp,
        string? remote = "203.0.113.0/24",
        int? remotePort = 443,
        string? program = null,
        ulong? luid = null,
        Guid? id = null) =>
        new(id ?? Guid.NewGuid(), name, direction, action, protocol, null, Address(remote), null,
            remotePort is { } p ? new WfpPortRange(p, p) : null, program, luid);

    private static WfpAddress? Address(string? text)
    {
        if (text is null)
        {
            return null;
        }

        var parts = text.Split('/');
        return new WfpAddress(IPAddress.Parse(parts[0]), int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture));
    }

    private static string[] Errors(WfpRule rule, IReadOnlySet<ulong>? known = null) =>
        [.. WfpValidator.ValidateRule(rule, 0, known).Where(i => i.Severity == Severity.Error).Select(i => i.Message.Code)];

    private static string[] Errors(WfpOperation op, params WfpRule[] state) =>
        [.. WfpValidator.Validate(op, state, 0).Where(i => i.Severity == Severity.Error).Select(i => i.Message.Code)];

    // ---- validator ----

    [Fact]
    public void Validator_AcceptsAGoodRule() => Assert.Empty(Errors(Rule()));

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("bad\nname")]
    public void Validator_RefusesBadNames(string name) => Assert.Contains("F.NameLength", Errors(Rule(name: name)));

    [Fact]
    public void Validator_RefusesALongName() => Assert.Contains("F.NameLength", Errors(Rule(name: new string('a', 65))));

    [Fact]
    public void Validator_AcceptsTheLongestName() => Assert.Empty(Errors(Rule(name: new string('a', 64))));

    [Fact]
    public void Validator_RefusesARuleWithNoCondition() =>
        Assert.Contains("F.NoConditions", Errors(Rule(protocol: WfpProtocol.Any, remote: null, remotePort: null)));

    [Fact]
    public void Validator_RefusesAction_NotConfigured() =>
        Assert.Contains("F.ActionBad", Errors(Rule(action: FirewallAction.NotConfigured)));

    [Fact]
    public void Validator_RefusesAnEmptyId() => Assert.Contains("F.IdBad", Errors(Rule(id: Guid.Empty)));

    [Fact]
    public void Validator_RefusesHostBitsAndBadPrefix()
    {
        Assert.Contains("V.HostBits", Errors(Rule(remote: "203.0.113.5/24")));
        Assert.Contains("V.PrefixRange", Errors(Rule(remote: "203.0.113.0/33")));
        Assert.Contains("V.PrefixRange", Errors(Rule(remote: "2001:db8::/129", protocol: WfpProtocol.Tcp)));
    }

    [Fact]
    public void Validator_RefusesAScopedAddress()
    {
        var scoped = IPAddress.Parse("fe80::1%5");
        var rule = Rule(remote: null) with { RemoteAddress = new WfpAddress(scoped, 128) };

        Assert.Contains("F.AddrBad", Errors(rule));
    }

    [Fact]
    public void Validator_RefusesMixedFamilies_AndProtocolOfTheOtherFamily()
    {
        var mixed = Rule(remote: "203.0.113.0/24") with { LocalAddress = new WfpAddress(IPAddress.Parse("2001:db8::1"), 128) };
        Assert.Contains("F.AddrFamily", Errors(mixed));
        Assert.Contains("F.ProtocolFamily", Errors(Rule(protocol: WfpProtocol.IcmpV6, remote: "203.0.113.0/24", remotePort: null)));
        Assert.Contains("F.ProtocolFamily", Errors(Rule(protocol: WfpProtocol.IcmpV4, remote: "2001:db8::/32", remotePort: null)));
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 65536)]
    [InlineData(500, 100)]
    [InlineData(-1, 5)]
    public void Validator_RefusesBadPortRanges(int low, int high)
    {
        var rule = Rule(remotePort: null) with { RemotePort = new WfpPortRange(low, high) };

        Assert.Contains("F.PortRange", Errors(rule));
    }

    [Fact]
    public void Validator_AcceptsAPortRange_AndWholeRange()
    {
        Assert.Empty(Errors(Rule(remotePort: null) with { RemotePort = new WfpPortRange(1000, 2000) }));
        Assert.Empty(Errors(Rule(remotePort: null) with { RemotePort = new WfpPortRange(1, 65535) }));
    }

    [Theory]
    [InlineData(WfpProtocol.Any)]
    [InlineData(WfpProtocol.IcmpV4)]
    public void Validator_RefusesAPortWithoutTcpOrUdp(WfpProtocol protocol) =>
        Assert.Contains("F.PortProtocol", Errors(Rule(protocol: protocol, remotePort: 80)));

    [Theory]
    [InlineData(@"C:\Windows\System32\curl.exe", true)]
    [InlineData(@"c:\Program Files\App\a b.EXE", true)]
    [InlineData(@"curl.exe", false)]
    [InlineData(@"..\curl.exe", false)]
    [InlineData(@"\\server\share\a.exe", false)]
    [InlineData(@"C:\Windows\*.exe", false)]
    [InlineData(@"C:\Windows\a?.exe", false)]
    [InlineData(@"C:\Windows\a.dll", false)]
    [InlineData(@"C:\a\..\b.exe", false)]
    [InlineData(@"C:\a|b.exe", false)]
    [InlineData("C:\\a\\b\u0001.exe", false)]
    [InlineData(@"C:\", false)]
    public void Validator_ChecksTheProgramPath(string path, bool good)
    {
        var errors = Errors(Rule(program: path));

        Assert.Equal(good, !errors.Contains("F.ProgramPath"));
    }

    [Fact]
    public void Validator_RefusesAProgramPathThatIsTooLong() =>
        Assert.Contains("F.ProgramPath", Errors(Rule(program: @"C:\" + new string('a', 300) + ".exe")));

    [Fact]
    public void Validator_ChecksTheAdapter_OnlyWhenTheListIsGiven()
    {
        Assert.Empty(Errors(Rule(luid: 7)));
        Assert.Contains("F.NoInterface", Errors(Rule(luid: 7), new HashSet<ulong> { 1 }));
        Assert.Empty(Errors(Rule(luid: 1), new HashSet<ulong> { 1 }));
    }

    [Fact]
    public void Validator_WarnsForAWideBlock_NotForANarrowOne()
    {
        var wide = Rule(protocol: WfpProtocol.Tcp, remote: null, remotePort: null);
        var all = Rule(protocol: WfpProtocol.Any, remote: "0.0.0.0/0", remotePort: null);
        var narrow = Rule();

        Assert.Contains(WfpValidator.ValidateRule(wide, 0), i => i.Message.Code == "F.BlockWide" && i.Severity == Severity.Warning);
        Assert.Contains(WfpValidator.ValidateRule(all, 0), i => i.Message.Code == "F.BlockWide");
        Assert.DoesNotContain(WfpValidator.ValidateRule(narrow, 0), i => i.Message.Code == "F.BlockWide");
        Assert.DoesNotContain(WfpValidator.ValidateRule(wide with { Action = FirewallAction.Allow }, 0), i => i.Message.Code == "F.BlockWide");
    }

    [Fact]
    public void Validator_Add_RefusesADuplicateId_AndTooManyRules()
    {
        var existing = Rule();
        Assert.Contains("F.Duplicate", Errors(new AddWfpRule(existing with { Name = "Other" }), existing));

        var full = Enumerable.Range(0, WfpValidator.MaxRules).Select(_ => Rule()).ToArray();
        Assert.Contains("F.TooMany", Errors(new AddWfpRule(Rule()), full));
        Assert.DoesNotContain("F.TooMany", Errors(new AddWfpRule(Rule()), full[..^1]));
    }

    [Fact]
    public void Validator_RemoveAndToggle_NeedAnExistingRule()
    {
        var rule = Rule();
        Assert.Empty(Errors(new RemoveWfpRule(rule.Id), rule));
        Assert.Empty(Errors(new ToggleWfpRule(rule.Id, false), rule));
        Assert.Contains("F.Missing", Errors(new RemoveWfpRule(Guid.NewGuid()), rule));
        Assert.Contains("F.Missing", Errors(new ToggleWfpRule(Guid.NewGuid(), true), rule));
        Assert.Contains("F.IdBad", Errors(new RemoveWfpRule(Guid.Empty), rule));
    }

    [Fact]
    public void Validator_ClearAll_WarnsWhenThereIsNothing()
    {
        Assert.Contains(WfpValidator.Validate(new ClearAllNetLensWfp(), [], 0), i => i.Message.Code == "F.NothingToClear" && i.Severity == Severity.Warning);
        Assert.Empty(WfpValidator.Validate(new ClearAllNetLensWfp(), [Rule()], 0));
    }

    // ---- critical allow group (F-35, T-23) ----

    private static AdapterInfo Adapter(params string[] dns) =>
        new(1, 1, "Ethernet", "desc", 6, "Up", "AA-BB-CC-DD-EE-FF", 1_000_000_000, new IpStackInfo(25, 1500, false), null, [], [], [.. dns.Select(IPAddress.Parse)]);

    [Fact]
    public void Whitelist_HasLoopbackDhcpDnsRdpAndIcmpV6()
    {
        var rules = CriticalWhitelistBuilder.Build([Adapter("192.168.1.1", "2001:4860:4860::8888")]);

        bool Has(FirewallDirection d, WfpProtocol p, Func<WfpRule, bool> extra) => rules.Any(r => r.Direction == d && r.Protocol == p && r.Action == FirewallAction.Allow && extra(r));

        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Any, r => r.RemoteAddress is { PrefixLength: 8 } a && a.Address.ToString() == "127.0.0.0"));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Any, r => r.RemoteAddress is { PrefixLength: 8 }));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Any, r => r.RemoteAddress is { PrefixLength: 128 } a && a.Address.Equals(IPAddress.IPv6Loopback)));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Any, r => r.RemoteAddress is { PrefixLength: 128 }));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Udp, r => r.LocalPort == new WfpPortRange(68, 68) && r.RemotePort == new WfpPortRange(67, 67)));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Udp, r => r.LocalPort == new WfpPortRange(68, 68) && r.RemotePort == new WfpPortRange(67, 67)));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Udp, r => r.LocalPort == new WfpPortRange(546, 546) && r.RemotePort == new WfpPortRange(547, 547)));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Udp, r => r.LocalPort == new WfpPortRange(546, 546)));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Udp, r => r.RemoteAddress is { PrefixLength: 32 } a && a.Address.ToString() == "192.168.1.1" && r.RemotePort == new WfpPortRange(53, 53)));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Tcp, r => r.RemoteAddress is { PrefixLength: 32 } && r.RemotePort == new WfpPortRange(53, 53)));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.Udp, r => r.RemoteAddress is { PrefixLength: 128 } a && a.Address.ToString() == "2001:4860:4860::8888"));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Tcp, r => r.LocalPort == new WfpPortRange(3389, 3389)));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.Udp, r => r.LocalPort == new WfpPortRange(3389, 3389)));
        Assert.True(Has(FirewallDirection.Outbound, WfpProtocol.IcmpV6, _ => true));
        Assert.True(Has(FirewallDirection.Inbound, WfpProtocol.IcmpV6, _ => true));
    }

    [Fact]
    public void Whitelist_EveryRuleIsAnAllowRule_WithAReservedId_AndPassesTheValidator()
    {
        var rules = CriticalWhitelistBuilder.Build([Adapter("10.0.0.1")]);

        Assert.All(rules, r =>
        {
            Assert.Equal(FirewallAction.Allow, r.Action);
            Assert.True(CriticalWhitelistBuilder.IsCriticalId(r.Id));
            Assert.DoesNotContain(WfpValidator.ValidateRule(r, 0, allowCritical: true), i => i.Severity == Severity.Error);
        });
        Assert.Equal(rules.Count, rules.Select(r => r.Id).Distinct().Count());
    }

    [Fact]
    public void Whitelist_IsDeterministic_AndIgnoresTheOrderOfAdapters()
    {
        var a = CriticalWhitelistBuilder.Build([Adapter("10.0.0.1"), Adapter("8.8.8.8")]);
        var b = CriticalWhitelistBuilder.Build([Adapter("8.8.8.8"), Adapter("10.0.0.1")]);

        Assert.Equal(a.Select(r => r.Id), b.Select(r => r.Id));
        Assert.Equal(a, CriticalWhitelistBuilder.Build([Adapter("10.0.0.1"), Adapter("8.8.8.8")]));
    }

    [Fact]
    public void Whitelist_DnsServers_AreUnique_UsableAndLimited()
    {
        var servers = Enumerable.Range(1, 30).Select(i => $"10.0.0.{i}").Concat(["10.0.0.1", "0.0.0.0", "224.0.0.1", "ff02::1", "fe80::53%7"]).ToArray();
        var rules = CriticalWhitelistBuilder.Build([Adapter(servers)]);
        var dns = rules.Where(r => r.RemotePort == new WfpPortRange(53, 53)).ToList();

        Assert.Equal(CriticalWhitelistBuilder.MaxDnsServers * 2, dns.Count);
        Assert.DoesNotContain(dns, r => r.RemoteAddress!.Address.ToString() is "0.0.0.0" or "224.0.0.1" or "ff02::1");
        Assert.All(dns.Where(r => r.RemoteAddress!.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6), r => Assert.Equal(0, r.RemoteAddress!.Address.ScopeId));
    }

    [Fact]
    public void Whitelist_ScopedLinkLocalDns_LosesTheScope()
    {
        var rules = CriticalWhitelistBuilder.Build([Adapter("fe80::53%7")]);

        var dns = Assert.Single(rules, r => r.RemotePort == new WfpPortRange(53, 53) && r.Protocol == WfpProtocol.Udp);
        Assert.Equal("fe80::53", dns.RemoteAddress!.Address.ToString());
    }

    [Fact]
    public void Whitelist_CannotBeChangedByAUser()
    {
        var critical = CriticalWhitelistBuilder.Build([Adapter("10.0.0.1")]);
        var one = critical[0];

        Assert.Contains("F.IdBad", Errors(new AddWfpRule(Rule(id: one.Id))));
        Assert.Contains("F.IdBad", Errors(new RemoveWfpRule(one.Id), Rule()));
        Assert.Contains("F.IdBad", Errors(new ToggleWfpRule(one.Id, false), Rule()));
        Assert.False(CriticalWhitelistBuilder.IsCriticalId(Guid.NewGuid()));
    }

    [Fact]
    public void Whitelist_StillWorksWithNoAdapters() =>
        Assert.NotEmpty(CriticalWhitelistBuilder.Build([]));

    // ---- planner ----

    private static WfpSnapshot Snapshot(params WfpRule[] rules) => new(WfpSnapshot.CurrentSchemaVersion, Now, rules, null);

    private static IEnumerable<Guid> Ids(IEnumerable<WfpRule> rules) => rules.Select(r => r.Id).Order();

    [Fact]
    public void Planner_Add_GivesPreviewDiffAndRollback()
    {
        var rule = Rule("Block TLS", remote: "198.51.100.0/24", remotePort: 443);

        var plan = FirewallChangePlanner.Plan(Snapshot(), [new AddWfpRule(rule)]);

        Assert.False(plan.HasErrors);
        Assert.Equal(rule, Assert.Single(plan.Diff.Added));
        Assert.Contains("\"Block TLS\": block outbound TCP to remote address 198.51.100.0/24 to remote port 443", plan.PreviewLines[0]);
        Assert.Equal(new RemoveWfpRule(rule.Id), Assert.Single(plan.RollbackOperations));
        Assert.DoesNotContain(plan.Issues, i => i.Message.Code == "F.TrialNote");
    }

    [Fact]
    public void Planner_RollbackRestoresTheOldRules_ForEveryKindOfOperation()
    {
        var a = Rule("A");
        var b = Rule("B", action: FirewallAction.Allow);
        var c = Rule("C");
        var before = Snapshot(a, b);
        var ops = new WfpOperation[] { new AddWfpRule(c), new ToggleWfpRule(a.Id, false), new RemoveWfpRule(b.Id) };

        var plan = FirewallChangePlanner.Plan(before, ops);
        var back = FirewallChangePlanner.Plan(before with { Rules = plan.ExpectedRules }, plan.RollbackOperations);

        Assert.False(plan.HasErrors);
        Assert.Equal(Ids([a, c]), Ids(plan.ExpectedRules));
        Assert.False(plan.ExpectedRules.Single(r => r.Id == a.Id).Enabled);
        Assert.False(back.HasErrors);
        Assert.Equal(Ids([a, b]), Ids(back.ExpectedRules));
        Assert.True(back.ExpectedRules.Single(r => r.Id == a.Id).Enabled);
    }

    [Fact]
    public void Planner_ClearAll_RollbackAddsEveryRuleAgain()
    {
        var a = Rule("A");
        var b = Rule("B");
        var before = Snapshot(a, b);

        var plan = FirewallChangePlanner.Plan(before, [new ClearAllNetLensWfp()]);
        var back = FirewallChangePlanner.Plan(before with { Rules = plan.ExpectedRules }, plan.RollbackOperations);

        Assert.Empty(plan.ExpectedRules);
        Assert.Equal(2, plan.Diff.Removed.Count);
        Assert.Contains("Remove all rules of NetLens (2)", plan.PreviewLines[0]);
        Assert.Contains(plan.Issues, i => i.Message.Code == "F.TrialNote" && i.Severity == Severity.Info);
        Assert.Equal(Ids([a, b]), Ids(back.ExpectedRules));
    }

    [Fact]
    public void Planner_RemoveAndTurnOff_AddTheTrialNote_ButTurnOnDoesNot()
    {
        var on = Rule("On");
        var off = Rule("Off") with { Enabled = false };

        Assert.Contains(FirewallChangePlanner.Plan(Snapshot(on), [new RemoveWfpRule(on.Id)]).Issues, i => i.Message.Code == "F.TrialNote");
        Assert.Contains(FirewallChangePlanner.Plan(Snapshot(on), [new ToggleWfpRule(on.Id, false)]).Issues, i => i.Message.Code == "F.TrialNote");
        Assert.DoesNotContain(FirewallChangePlanner.Plan(Snapshot(off), [new ToggleWfpRule(off.Id, true)]).Issues, i => i.Message.Code == "F.TrialNote");
    }

    [Fact]
    public void Planner_ChecksEachOperationAgainstTheStateThatEarlierOperationsLeave()
    {
        var rule = Rule();

        var removeTwice = FirewallChangePlanner.Plan(Snapshot(rule), [new RemoveWfpRule(rule.Id), new RemoveWfpRule(rule.Id)]);
        var addThenRemove = FirewallChangePlanner.Plan(Snapshot(), [new AddWfpRule(rule), new RemoveWfpRule(rule.Id)]);

        Assert.True(removeTwice.HasErrors);
        Assert.Contains(removeTwice.Issues, i => i.OperationIndex == 1 && i.Message.Code == "F.Missing");
        Assert.False(addThenRemove.HasErrors);
        Assert.Empty(addThenRemove.Diff.Added);
    }

    [Fact]
    public void Planner_StopsAtTheFirstError_AndKeepsTheOldRules()
    {
        var plan = FirewallChangePlanner.Plan(Snapshot(), [new AddWfpRule(Rule(name: "")), new AddWfpRule(Rule())]);

        Assert.True(plan.HasErrors);
        Assert.Empty(plan.ExpectedRules);
        Assert.Empty(plan.PreviewLines);
        Assert.All(plan.Issues.Where(i => i.Severity == Severity.Error), i => Assert.Equal(0, i.OperationIndex));
    }

    [Fact]
    public void Planner_RefusesNoOperations_AndTooManyOperations()
    {
        Assert.Contains(FirewallChangePlanner.Plan(Snapshot(), []).Issues, i => i.Message.Code == "P.NoOps");
        var many = Enumerable.Range(0, FirewallChangePlanner.MaxOperations + 1).Select(_ => (WfpOperation)new AddWfpRule(Rule())).ToArray();
        Assert.Contains(FirewallChangePlanner.Plan(Snapshot(), many).Issues, i => i.Message.Code == "P.TooMany");
    }

    [Fact]
    public void Planner_Diff_FindsAChangedRule()
    {
        var rule = Rule();

        var plan = FirewallChangePlanner.Plan(Snapshot(rule), [new ToggleWfpRule(rule.Id, false)]);

        var change = Assert.Single(plan.Diff.Changed);
        Assert.True(change.Before.Enabled);
        Assert.False(change.After.Enabled);
        Assert.False(plan.Diff.IsEmpty);
    }

    [Fact]
    public void Planner_TheWarningOfAWideBlockReachesThePlan_WithoutStoppingIt()
    {
        var plan = FirewallChangePlanner.Plan(Snapshot(), [new AddWfpRule(Rule(protocol: WfpProtocol.Tcp, remote: null, remotePort: null))]);

        Assert.False(plan.HasErrors);
        Assert.Contains(plan.Issues, i => i.Message.Code == "F.BlockWide");
    }

    [Fact]
    public void Describe_WritesProgramAdapterAndTurnedOff()
    {
        var text = FirewallChangePlanner.Describe(Rule("Curl", action: FirewallAction.Allow, program: @"C:\Windows\System32\curl.exe", luid: 42, remote: null, remotePort: null) with { Enabled = false });

        Assert.Contains(@"for the program C:\Windows\System32\curl.exe", text);
        Assert.Contains("on the adapter with LUID 42", text);
        Assert.EndsWith("(turned off)", text);
    }

    // ---- JSON ----

    [Fact]
    public void Json_Snapshot_RoundTrips()
    {
        var snapshot = new WfpSnapshot(1, Now, [Rule(program: @"C:\a\b.exe", luid: 9), Rule(remote: "2001:db8::/32")], AuditSetting.Success | AuditSetting.Failure);

        var back = WfpJson.Deserialize(WfpJson.Serialize(snapshot));

        Assert.Equal(snapshot.Rules, back.Rules);
        Assert.Equal(snapshot.PacketDropAudit, back.PacketDropAudit);
        Assert.Equal(snapshot.CapturedAtUtc, back.CapturedAtUtc);
    }

    [Fact]
    public void Json_Operations_RoundTrip_WithTheirKind()
    {
        var rule = Rule();
        WfpOperation[] ops = [new AddWfpRule(rule), new RemoveWfpRule(rule.Id), new ToggleWfpRule(rule.Id, false), new ClearAllNetLensWfp()];

        foreach (var op in ops)
        {
            var json = WfpJson.Serialize(op);
            Assert.Equal(op, WfpJson.DeserializeOperation(json));
        }

        Assert.Contains("\"op\": \"addWfpRule\"", WfpJson.Serialize(ops[0]));
    }

    [Fact]
    public void Json_RefusesANewerSchema_ANullList_AndAnUnknownOperation()
    {
        Assert.Throws<JsonException>(() => WfpJson.Deserialize("""{"SchemaVersion":99,"CapturedAtUtc":"2026-01-01T00:00:00Z","Rules":[],"PacketDropAudit":null}"""));
        Assert.Throws<JsonException>(() => WfpJson.Deserialize("""{"SchemaVersion":1,"CapturedAtUtc":"2026-01-01T00:00:00Z","Rules":null,"PacketDropAudit":null}"""));
        Assert.Throws<JsonException>(() => WfpJson.DeserializeOperation("""{"op":"formatDisk"}"""));
    }

    // ---- Security Center ----

    [Theory]
    [InlineData(266240u, true)]
    [InlineData(262144u, false)]
    [InlineData(266256u, true)]
    [InlineData(270336u, false)]
    [InlineData(274432u, false)]
    [InlineData(0u, false)]
    public void SecurityCenter_ProductState_IsOnOnlyForState1(uint state, bool expected) =>
        Assert.Equal(expected, CimSecurityCenterReader.IsOn(state));

    [Fact]
    [Trait("Category", "Integration")]
    public void Live_SecurityCenter_ReadsWithoutAdministratorRights()
    {
        var products = new CimSecurityCenterReader().ReadFirewallProducts();

        // A null result means that the class is not there. A list is the normal result.
        if (products is not null)
        {
            Assert.All(products, p => Assert.False(string.IsNullOrEmpty(p.DisplayName)));
        }
    }
}
