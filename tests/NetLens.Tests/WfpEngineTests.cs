using System.Net;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

public sealed class WfpEngineTests
{
    private static WfpRule UserRule(int n, FirewallAction action = FirewallAction.Block, bool enabled = true) => new(
        new Guid(n, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]),
        $"Rule {n}",
        FirewallDirection.Outbound,
        action,
        WfpProtocol.Tcp,
        null,
        new WfpAddress(IPAddress.Parse("198.51.100.0"), 24),
        null,
        new WfpPortRange(443, 443),
        null,
        null,
        enabled);

    private static IReadOnlyList<WfpRule> Critical() => CriticalWhitelistBuilder.Build([]);

    // ---------- Mapper ----------

    [Fact]
    public void Mapper_DisabledRule_GivesNoFilter() =>
        Assert.Empty(WfpFilterMapper.Map(UserRule(1, enabled: false), persistent: true));

    [Fact]
    public void Mapper_RuleWithoutAddress_GivesOneFilterForEachFamily()
    {
        var rule = UserRule(1) with { RemoteAddress = null };
        var filters = WfpFilterMapper.Map(rule, persistent: false);
        Assert.Equal([WfpLayer.ConnectV4, WfpLayer.ConnectV6], filters.Select(f => f.Layer).ToArray());
    }

    [Fact]
    public void Mapper_AddressFamilyAndDirection_ChooseTheLayer()
    {
        var v4Out = WfpFilterMapper.Map(UserRule(1), false).Single();
        var v6In = WfpFilterMapper.Map(
            UserRule(2) with { Direction = FirewallDirection.Inbound, RemoteAddress = new WfpAddress(IPAddress.Parse("2001:db8::"), 32) },
            false).Single();
        Assert.Equal(WfpLayer.ConnectV4, v4Out.Layer);
        Assert.Equal(WfpLayer.RecvAcceptV6, v6In.Layer);
    }

    [Fact]
    public void Mapper_IcmpV6WithoutAddress_GivesOnlyAnIpV6Filter()
    {
        var rule = UserRule(1) with { Protocol = WfpProtocol.IcmpV6, RemoteAddress = null, RemotePort = null };
        Assert.Equal(WfpLayer.ConnectV6, WfpFilterMapper.Map(rule, false).Single().Layer);
    }

    [Fact]
    public void Mapper_Weights_CriticalIsAboveBlockAndBlockIsAboveAllow()
    {
        var critical = WfpFilterMapper.Map(Critical()[0], false)[0];
        var block = WfpFilterMapper.Map(UserRule(1), false)[0];
        var allow = WfpFilterMapper.Map(UserRule(2, FirewallAction.Allow), false)[0];
        Assert.True(critical.Weight > block.Weight);
        Assert.True(block.Weight > allow.Weight);
        Assert.True(critical.Permit);
        Assert.False(block.Permit);
    }

    [Fact]
    public void Mapper_FilterKeys_DifferForDynamicAndPersistentButAreStable()
    {
        var rule = UserRule(1);
        var dynamicKey = WfpFilterMapper.Map(rule, false)[0].Key;
        var persistentKey = WfpFilterMapper.Map(rule, true)[0].Key;
        Assert.NotEqual(dynamicKey, persistentKey);
        Assert.Equal(persistentKey, WfpFilterMapper.Map(rule, true)[0].Key);
    }

    [Fact]
    public void Mapper_ProviderData_HoldsTheRuleAndConditionsAreComplete()
    {
        var rule = UserRule(1) with { ProgramPath = @"C:\Tools\a.exe", InterfaceLuid = 42, LocalPort = new WfpPortRange(1000, 2000) };
        var filter = WfpFilterMapper.Map(rule, true).Single();
        Assert.Equal(rule, WfpJson.DeserializeRule(filter.ProviderData));
        Assert.Equal(
            [WfpField.Protocol, WfpField.RemoteAddress, WfpField.LocalPort, WfpField.RemotePort, WfpField.AppPath, WfpField.Interface],
            filter.Conditions.Select(c => c.Field).ToArray());
        Assert.Equal((byte)6, filter.Conditions[0].Protocol);
    }

    // ---------- Engine: T-21 ----------

    [Fact]
    public async Task Abort_AfterApply_RemovesDynamicFilters_AndKeepsThePersistentStoreUntouched()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1));
        using var engine = new WfpEngine(api);

        await engine.ApplyDynamicAsync([UserRule(1), UserRule(2)], Critical());
        Assert.True(engine.HasTrial);
        Assert.NotEmpty(api.Dynamic);

        await engine.AbortDynamicAsync();

        Assert.False(engine.HasTrial);
        Assert.Empty(api.Dynamic);
        Assert.Single(api.PersistentRuleIds());
        Assert.True(api.ProviderExists && api.SubLayerExists);
        Assert.Equal(0, api.OpenSessions);
    }

    [Fact]
    public async Task Apply_AddsOnlyWhatThePersistentStoreDoesNotHave()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1));
        using var engine = new WfpEngine(api);

        await engine.ApplyDynamicAsync([UserRule(1), UserRule(2), UserRule(3, enabled: false)], []);

        Assert.Equal([UserRule(2).Id], api.Dynamic.Select(f => f.RuleId).Distinct().ToArray());
    }

    [Fact]
    public async Task Apply_MakesProviderAndSubLayerBeforeTheDynamicFilters()
    {
        var api = new FakeWfpApi();
        using var engine = new WfpEngine(api);

        await engine.ApplyDynamicAsync([UserRule(1)], Critical());

        Assert.True(api.ProviderExists && api.SubLayerExists);
        Assert.True(api.Log.IndexOf("ensure") < api.Log.IndexOf("add:dynamic"));
    }

    [Fact]
    public async Task Commit_WritesCriticalAndUserRulesToThePersistentStore_AndClosesTheDynamicSession()
    {
        var api = new FakeWfpApi();
        using var engine = new WfpEngine(api);
        var critical = Critical();

        await engine.ApplyDynamicAsync([UserRule(1), UserRule(2)], critical);
        var commitsBefore = api.Commits;
        await engine.CommitPersistentAsync();

        Assert.False(engine.HasTrial);
        Assert.Empty(api.Dynamic);
        var ids = api.PersistentRuleIds();
        Assert.Contains(UserRule(1).Id, ids);
        Assert.Contains(UserRule(2).Id, ids);
        Assert.All(critical, c => Assert.Contains(c.Id, ids));
        Assert.Equal(1, api.Commits - commitsBefore); // Keep is one transaction.
    }

    [Fact]
    public async Task Commit_RemovesRulesThatAreNotInTheTrial()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1));
        using var engine = new WfpEngine(api);

        await engine.ApplyDynamicAsync([UserRule(2)], []);
        await engine.CommitPersistentAsync();

        Assert.Equal([UserRule(2).Id], api.PersistentRuleIds().ToArray());
    }

    [Fact]
    public async Task Commit_WithoutTrial_Throws()
    {
        using var engine = new WfpEngine(new FakeWfpApi());
        await Assert.ThrowsAsync<InvalidOperationException>(() => engine.CommitPersistentAsync());
    }

    [Fact]
    public async Task Commit_FailureInTheMiddle_AbortsTheTransaction_AndKeepsTheOldStoreAndTheTrial()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1));
        using var engine = new WfpEngine(api);
        await engine.ApplyDynamicAsync([UserRule(2), UserRule(3)], []);
        api.FailOnPersistentAddNumber = 2;

        await Assert.ThrowsAsync<WfpException>(() => engine.CommitPersistentAsync());

        Assert.Equal([UserRule(1).Id], api.PersistentRuleIds().ToArray());
        Assert.Equal(1, api.AbortCount);
        Assert.True(engine.HasTrial);
        await engine.AbortDynamicAsync();
        Assert.Empty(api.Dynamic);
    }

    [Fact]
    public async Task Apply_FailureInTheMiddle_AbortsAndClosesTheDynamicSession()
    {
        var api = new FakeWfpApi { FailOnDynamicAddNumber = 2 };
        using var engine = new WfpEngine(api);

        await Assert.ThrowsAsync<WfpException>(() => engine.ApplyDynamicAsync([UserRule(1), UserRule(2)], []));

        Assert.False(engine.HasTrial);
        Assert.Empty(api.Dynamic);
        Assert.Equal(1, api.AbortCount);
        Assert.Equal(0, api.OpenSessions);
    }

    [Fact]
    public async Task Apply_Cancelled_DoesNotOpenADynamicSession()
    {
        var api = new FakeWfpApi();
        using var engine = new WfpEngine(api);
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => engine.ApplyDynamicAsync([UserRule(1)], [], cts.Token));

        Assert.False(engine.HasTrial);
        Assert.Equal(0, api.DynamicOpenCount);
    }

    [Fact]
    public async Task Dispose_ClosesAnOpenTrial()
    {
        var api = new FakeWfpApi();
        var engine = new WfpEngine(api);
        await engine.ApplyDynamicAsync([UserRule(1)], []);

        engine.Dispose();

        Assert.Empty(api.Dynamic);
        Assert.Equal(0, api.OpenSessions);
    }

    // ---------- Engine: T-22 ----------

    [Fact]
    public async Task RemoveAll_DeletesFiltersThenSubLayerThenProvider()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1), UserRule(2));
        using var engine = new WfpEngine(api);

        await engine.RemoveAllNetLensObjectsAsync();

        var deletes = api.Log.Where(l => l.StartsWith("delete:", StringComparison.Ordinal)).ToList();
        Assert.Equal(["delete:filter", "delete:filter", "delete:sublayer", "delete:provider"], deletes);
        Assert.Empty(api.PersistentRuleIds());
        Assert.False(api.ProviderExists || api.SubLayerExists);
    }

    [Fact]
    public async Task RemoveAll_AlsoClosesAnOpenTrial()
    {
        var api = new FakeWfpApi();
        using var engine = new WfpEngine(api);
        await engine.ApplyDynamicAsync([UserRule(1)], Critical());

        await engine.RemoveAllNetLensObjectsAsync();

        Assert.False(engine.HasTrial);
        Assert.Empty(api.Dynamic);
    }

    [Fact]
    public async Task RemoveAll_FailureInTheMiddle_AbortsAndLeavesTheStoreAsItWas()
    {
        var api = new FakeWfpApi { FailOnDeleteSubLayer = true };
        api.SeedPersistent(UserRule(1), UserRule(2));
        using var engine = new WfpEngine(api);

        await Assert.ThrowsAsync<WfpException>(() => engine.RemoveAllNetLensObjectsAsync());

        Assert.Equal(2, api.PersistentRuleIds().Count);
        Assert.True(api.ProviderExists && api.SubLayerExists);
        Assert.Equal(1, api.AbortCount);
    }

    // ---------- Engine: reading ----------

    [Fact]
    public async Task ReadPersistentRules_SkipsCriticalRulesAndUnknownData()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1), Critical()[0]);
        api.SeedRaw("not json");
        using var engine = new WfpEngine(api);

        var rules = await engine.ReadPersistentRulesAsync();

        Assert.Equal([UserRule(1)], rules);
    }

    [Fact]
    public async Task ReadPersistentRules_GivesOneRuleForTwoFamilies()
    {
        var api = new FakeWfpApi();
        api.SeedPersistent(UserRule(1) with { RemoteAddress = null });
        using var engine = new WfpEngine(api);

        Assert.Single(await engine.ReadPersistentRulesAsync());
    }

    // ---------- Events and audit ----------

    [Fact]
    public void DropBuffer_WhenFull_KeepsTheNewestEvents()
    {
        var buffer = new DropEventBuffer();
        for (var i = 0; i < DropEventBuffer.Capacity + 5; i++)
        {
            buffer.Publish(new FirewallDropEvent(DateTimeOffset.UnixEpoch, false, 6, null, 0, null, i, null, 0));
        }

        buffer.Complete();
        var ports = new List<int>();
        while (buffer.Reader.TryRead(out var item))
        {
            ports.Add(item.RemotePort);
        }

        Assert.Equal(DropEventBuffer.Capacity, ports.Count);
        Assert.Equal(5, ports[0]);
        Assert.Equal(DropEventBuffer.Capacity + 4, ports[^1]);
    }

    [Fact]
    public void AuditScope_TurnsSuccessOn_AndRestoresTheEarlierSettingOnDispose()
    {
        var policy = new FakeAudit(AuditSetting.Failure);
        var scope = new PacketDropAuditScope(policy);
        Assert.Equal(AuditSetting.Failure | AuditSetting.Success, policy.Current);

        scope.Dispose();
        scope.Dispose();

        Assert.Equal(AuditSetting.Failure, policy.Current);
        Assert.Equal(2, policy.Writes);
    }

    [Fact]
    public void AuditScope_WhenAlreadyOn_DoesNotWrite()
    {
        var policy = new FakeAudit(AuditSetting.Success);
        new PacketDropAuditScope(policy).Dispose();
        Assert.Equal(0, policy.Writes);
    }

    [Fact]
    public void AuditScope_WhenTheSettingIsUnreadable_DoesNotWrite()
    {
        var policy = new FakeAudit(null);
        new PacketDropAuditScope(policy).Dispose();
        Assert.Equal(0, policy.Writes);
    }

    private sealed class FakeAudit(AuditSetting? initial) : IAuditPolicy
    {
        public AuditSetting? Current { get; private set; } = initial;

        public int Writes { get; private set; }

        public AuditSetting? Query() => Current;

        public void Apply(AuditSetting setting)
        {
            Current = setting;
            Writes++;
        }
    }

    /// <summary>An in-memory filter engine with transactions, dynamic sessions, and fault injection.</summary>
    private sealed class FakeWfpApi : IWfpApi
    {
        private readonly Dictionary<Guid, WfpStoredFilter> _persistent = [];
        private readonly Dictionary<Guid, Guid> _persistentRuleOf = [];
        private int _openSessions;
        private int _persistentAdds;
        private int _dynamicAdds;
        private int _commits;

        public List<WfpFilterSpec> Dynamic { get; } = [];

        public List<string> Log { get; } = [];

        public bool ProviderExists { get; private set; }

        public bool SubLayerExists { get; private set; }

        public int OpenSessions => _openSessions;

        public int AbortCount { get; private set; }

        public int DynamicOpenCount { get; private set; }

        public int FailOnPersistentAddNumber { get; set; }

        public int FailOnDynamicAddNumber { get; set; }

        public bool FailOnDeleteSubLayer { get; set; }

        public int Commits => _commits;

        public void SeedPersistent(params WfpRule[] rules)
        {
            ProviderExists = true;
            SubLayerExists = true;
            foreach (var rule in rules)
            {
                foreach (var spec in WfpFilterMapper.Map(rule, persistent: true))
                {
                    _persistent[spec.Key] = new WfpStoredFilter(spec.Key, spec.ProviderData, true);
                    _persistentRuleOf[spec.Key] = rule.Id;
                }
            }
        }

        public void SeedRaw(string data)
        {
            var key = Guid.NewGuid();
            _persistent[key] = new WfpStoredFilter(key, data, true);
        }

        public HashSet<Guid> PersistentRuleIds() => [.. _persistentRuleOf.Where(p => _persistent.ContainsKey(p.Key)).Select(p => p.Value)];

        public IWfpSession Open(bool dynamic)
        {
            _openSessions++;
            if (dynamic)
            {
                DynamicOpenCount++;
            }

            return new Session(this, dynamic);
        }

        private sealed class Session(FakeWfpApi api, bool dynamic) : IWfpSession
        {
            private Dictionary<Guid, WfpStoredFilter>? _backup;
            private Dictionary<Guid, Guid>? _backupRules;
            private bool _backupProvider;
            private bool _backupSubLayer;
            private readonly List<WfpFilterSpec> _own = [];

            public void BeginTransaction()
            {
                _backup = new Dictionary<Guid, WfpStoredFilter>(api._persistent);
                _backupRules = new Dictionary<Guid, Guid>(api._persistentRuleOf);
                _backupProvider = api.ProviderExists;
                _backupSubLayer = api.SubLayerExists;
                api._persistentAdds = 0;
                api._dynamicAdds = 0;
            }

            public void Commit()
            {
                api._commits++;
                _backup = null;
            }

            public void Abort()
            {
                api.AbortCount++;
                if (_backup is null)
                {
                    return;
                }

                api._persistent.Clear();
                foreach (var pair in _backup)
                {
                    api._persistent[pair.Key] = pair.Value;
                }

                api._persistentRuleOf.Clear();
                foreach (var pair in _backupRules!)
                {
                    api._persistentRuleOf[pair.Key] = pair.Value;
                }

                api.ProviderExists = _backupProvider;
                api.SubLayerExists = _backupSubLayer;
                foreach (var spec in _own)
                {
                    api.Dynamic.Remove(spec);
                }

                _own.Clear();
                _backup = null;
            }

            public void EnsureProviderAndSubLayer()
            {
                api.Log.Add("ensure");
                api.ProviderExists = true;
                api.SubLayerExists = true;
            }

            public void AddFilter(WfpFilterSpec spec, bool persistent)
            {
                api.Log.Add(persistent ? "add:persistent" : "add:dynamic");
                if (persistent)
                {
                    api._persistentAdds++;
                    if (api.FailOnPersistentAddNumber == api._persistentAdds)
                    {
                        throw new WfpException("FwpmFilterAdd0", 0x80320009, "injected");
                    }

                    api._persistent[spec.Key] = new WfpStoredFilter(spec.Key, spec.ProviderData, true);
                    api._persistentRuleOf[spec.Key] = spec.RuleId;
                }
                else
                {
                    api._dynamicAdds++;
                    if (api.FailOnDynamicAddNumber == api._dynamicAdds)
                    {
                        throw new WfpException("FwpmFilterAdd0", 0x80320009, "injected");
                    }

                    api.Dynamic.Add(spec);
                    _own.Add(spec);
                }
            }

            public IReadOnlyList<WfpStoredFilter> EnumFilters() =>
                [.. api._persistent.Values, .. api.Dynamic.Select(s => new WfpStoredFilter(s.Key, s.ProviderData, false))];

            public void DeleteFilter(Guid key)
            {
                api.Log.Add("delete:filter");
                api._persistent.Remove(key);
            }

            public void DeleteSubLayer()
            {
                api.Log.Add("delete:sublayer");
                if (api.FailOnDeleteSubLayer)
                {
                    throw new WfpException("FwpmSubLayerDeleteByKey0", 0x80320006, "injected");
                }

                api.SubLayerExists = false;
            }

            public void DeleteProvider()
            {
                api.Log.Add("delete:provider");
                api.ProviderExists = false;
            }

            public void Dispose()
            {
                api._openSessions--;
                if (dynamic)
                {
                    foreach (var spec in _own)
                    {
                        api.Dynamic.Remove(spec);
                    }

                    _own.Clear();
                }
            }
        }
    }
}
