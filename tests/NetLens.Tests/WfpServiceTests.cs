using System.IO.Pipes;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Threading.Channels;
using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

public sealed class WfpServiceTests
{
    internal static readonly Guid RuleOne = new(1, 0, 0, [0, 0, 0, 0, 0, 0, 0, 1]);

    internal static WfpRule Rule(Guid id) => new(
        id, "Block TLS", FirewallDirection.Outbound, FirewallAction.Block, WfpProtocol.Tcp,
        null, new WfpAddress(IPAddress.Parse("198.51.100.0"), 24), null, new WfpPortRange(443, 443), null, null);

    internal static IReadOnlyList<WfpOperation> AddOne() => [new AddWfpRule(Rule(RuleOne))];

    internal sealed class Fixture : IDisposable
    {
        public Fixture()
        {
            Coordinator = new WfpTransactionCoordinator(Engine, Store, Time, () => []);
        }

        public FakeEngine Engine { get; } = new();

        public FakeStore Store { get; } = new();

        public FakeTimeProvider Time { get; } = new(DateTimeOffset.Parse("2026-12-06T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

        public WfpTransactionCoordinator Coordinator { get; }

        public async Task<ApplyOutcome> ApplyAsync(int seconds = 30) =>
            Assert.IsType<ApplyOutcome>(await Coordinator.ApplyAsync(AddOne(), seconds));

        public void Dispose() => Coordinator.Dispose();
    }

    internal sealed class FakeEngine : IWfpEngine
    {
        public int Applied { get; private set; }

        public int Commits { get; private set; }

        public int Aborts { get; private set; }

        public int RemoveAlls { get; private set; }

        public bool FailCommit { get; set; }

        public IReadOnlyList<WfpRule> LastRules { get; private set; } = [];

        public IReadOnlyList<WfpRule> LastCritical { get; private set; } = [];

        public IReadOnlyList<WfpRule> Persistent { get; set; } = [];

        public bool HasTrial { get; private set; }

        public Task ApplyDynamicAsync(IReadOnlyList<WfpRule> rules, IReadOnlyList<WfpRule> criticalRules, CancellationToken cancellationToken = default)
        {
            Applied++;
            LastRules = rules;
            LastCritical = criticalRules;
            HasTrial = true;
            return Task.CompletedTask;
        }

        public Task CommitPersistentAsync(CancellationToken cancellationToken = default)
        {
            if (FailCommit)
            {
                throw new WfpException("commit", 1, "injected");
            }

            Commits++;
            HasTrial = false;
            return Task.CompletedTask;
        }

        public Task AbortDynamicAsync()
        {
            Aborts++;
            HasTrial = false;
            return Task.CompletedTask;
        }

        public Task RemoveAllNetLensObjectsAsync(CancellationToken cancellationToken = default)
        {
            RemoveAlls++;
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<WfpRule>> ReadPersistentRulesAsync(CancellationToken cancellationToken = default) => Task.FromResult(Persistent);

        public void Dispose()
        {
        }
    }

    internal sealed class FakeStore : IWfpStateStore
    {
        public WfpSnapshot? Saved { get; set; }

        public int Deletes { get; private set; }

        public WfpSnapshot? Load() => Saved;

        public void Save(WfpSnapshot snapshot) => Saved = snapshot;

        public void Delete()
        {
            Saved = null;
            Deletes++;
        }
    }

    internal sealed class FakeSource : IFirewallEventSource
    {
        private readonly Channel<FirewallDropEvent> _channel = Channel.CreateUnbounded<FirewallDropEvent>();

        public ChannelReader<FirewallDropEvent> Events => _channel.Reader;

        public bool Started { get; private set; }

        public bool Disposed { get; private set; }

        public void Start() => Started = true;

        public void Publish(FirewallDropEvent item) => _channel.Writer.TryWrite(item);

        public void Dispose()
        {
            Disposed = true;
            _channel.Writer.TryComplete();
        }
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var i = 0; i < 200 && !condition(); i++)
        {
            await Task.Delay(10);
        }

        Assert.True(condition(), "The condition did not become true.");
    }

    // ---------- Coordinator ----------

    [Fact]
    public async Task ApplyThenKeep_CommitsSavesTheRules_AndEndsTheTrial()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();

        Assert.NotNull(outcome.ConfirmToken);
        Assert.Equal(64, outcome.ConfirmToken.Length);
        Assert.True(f.Coordinator.GetTrialState().Active);
        Assert.Contains(Rule(RuleOne), f.Engine.LastRules);
        Assert.NotEmpty(f.Engine.LastCritical);

        Assert.IsType<OkResponse>(await f.Coordinator.KeepAsync(outcome.ConfirmToken));

        Assert.Equal(1, f.Engine.Commits);
        Assert.False(f.Coordinator.GetTrialState().Active);
        Assert.Equal([Rule(RuleOne)], f.Coordinator.GetRules());
        Assert.Equal([Rule(RuleOne)], f.Store.Saved?.Rules);
    }

    [Fact]
    public async Task ApplyThenRollback_AbortsAndKeepsTheOldRules()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();

        Assert.IsType<OkResponse>(await f.Coordinator.RollbackAsync(outcome.ConfirmToken!));

        Assert.Equal(1, f.Engine.Aborts);
        Assert.Equal(0, f.Engine.Commits);
        Assert.Empty(f.Coordinator.GetRules());
        Assert.Null(f.Store.Saved);
        Assert.False(f.Coordinator.GetTrialState().Active);
    }

    [Fact]
    public async Task Timer_RollsBackAutomatically_AndTheOldTokenIsDead()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync(seconds: 20);

        f.Time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(10, f.Coordinator.GetTrialState().SecondsLeft);
        Assert.Equal(0, f.Engine.Aborts);

        f.Time.Advance(TimeSpan.FromSeconds(10));
        await WaitForAsync(() => f.Engine.Aborts == 1);

        Assert.False(f.Coordinator.GetTrialState().Active);
        var late = Assert.IsType<ErrorResponse>(await f.Coordinator.KeepAsync(outcome.ConfirmToken!));
        Assert.Equal(ServiceErrors.NoTransaction, late.Code);
        Assert.Equal(0, f.Engine.Commits);
    }

    [Fact]
    public async Task Keep_CancelsTheTimer()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync(seconds: 10);
        await f.Coordinator.KeepAsync(outcome.ConfirmToken!);

        f.Time.Advance(TimeSpan.FromSeconds(60));
        await Task.Delay(50);

        Assert.Equal(0, f.Engine.Aborts);
    }

    [Fact]
    public async Task WrongToken_ChangesNothing_AndTheRightTokenStillWorks()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();

        foreach (var bad in new[] { string.Empty, "abc", new string('0', 64), outcome.ConfirmToken![..63] + "x" })
        {
            Assert.Equal(ServiceErrors.BadToken, Assert.IsType<ErrorResponse>(await f.Coordinator.KeepAsync(bad)).Code);
            Assert.Equal(ServiceErrors.BadToken, Assert.IsType<ErrorResponse>(await f.Coordinator.RollbackAsync(bad)).Code);
        }

        Assert.True(f.Coordinator.GetTrialState().Active);
        Assert.Equal(0, f.Engine.Commits + f.Engine.Aborts);
        Assert.IsType<OkResponse>(await f.Coordinator.KeepAsync(outcome.ConfirmToken));
    }

    [Fact]
    public async Task Token_WorksOnlyOnce()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();
        await f.Coordinator.KeepAsync(outcome.ConfirmToken!);

        Assert.Equal(ServiceErrors.NoTransaction, Assert.IsType<ErrorResponse>(await f.Coordinator.KeepAsync(outcome.ConfirmToken!)).Code);
        Assert.Equal(ServiceErrors.NoTransaction, Assert.IsType<ErrorResponse>(await f.Coordinator.RollbackAsync(outcome.ConfirmToken!)).Code);
    }

    [Fact]
    public async Task TwoTrials_HaveDifferentTokens()
    {
        using var f = new Fixture();
        var first = await f.ApplyAsync();
        await f.Coordinator.RollbackAsync(first.ConfirmToken!);
        var second = await f.ApplyAsync();

        Assert.NotEqual(first.ConfirmToken, second.ConfirmToken);
    }

    [Fact]
    public async Task SecondApply_DuringATrial_IsBusy_AndDoesNotTouchTheEngine()
    {
        using var f = new Fixture();
        await f.ApplyAsync();

        var second = Assert.IsType<ErrorResponse>(await f.Coordinator.ApplyAsync(AddOne(), 30));

        Assert.Equal(ServiceErrors.Busy, second.Code);
        Assert.Equal(1, f.Engine.Applied);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(4)]
    [InlineData(601)]
    [InlineData(-1)]
    public async Task Apply_WithBadSeconds_IsRefused(int seconds)
    {
        using var f = new Fixture();
        Assert.Equal(ServiceErrors.BadSeconds, Assert.IsType<ErrorResponse>(await f.Coordinator.ApplyAsync(AddOne(), seconds)).Code);
        Assert.Equal(0, f.Engine.Applied);
    }

    [Fact]
    public async Task Apply_WithAnInvalidOperation_ReturnsIssues_AndWritesNothing()
    {
        using var f = new Fixture();
        var bad = Rule(RuleOne) with { Name = string.Empty };

        var outcome = Assert.IsType<ApplyOutcome>(await f.Coordinator.ApplyAsync([new AddWfpRule(bad)], 30));

        Assert.NotEmpty(outcome.Issues);
        Assert.Null(outcome.ConfirmToken);
        Assert.Equal(0, f.Engine.Applied);
        Assert.False(f.Coordinator.GetTrialState().Active);
    }

    [Fact]
    public async Task Apply_WithACriticalId_IsRefused()
    {
        using var f = new Fixture();
        var critical = CriticalWhitelistBuilder.Build([])[0];

        var outcome = Assert.IsType<ApplyOutcome>(await f.Coordinator.ApplyAsync([new RemoveWfpRule(critical.Id)], 30));

        Assert.Null(outcome.ConfirmToken);
        Assert.Equal(0, f.Engine.Applied);
    }

    [Fact]
    public async Task KeepFailure_LeavesTheTrialActive_AndTheRulesUnchanged()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();
        f.Engine.FailCommit = true;

        await Assert.ThrowsAsync<WfpException>(() => f.Coordinator.KeepAsync(outcome.ConfirmToken!));

        Assert.True(f.Coordinator.GetTrialState().Active);
        Assert.Empty(f.Coordinator.GetRules());
        Assert.Null(f.Store.Saved);
    }

    [Fact]
    public async Task Stop_AbortsAnActiveTrial()
    {
        using var f = new Fixture();
        await f.ApplyAsync();

        await f.Coordinator.StopAsync();

        Assert.Equal(1, f.Engine.Aborts);
        Assert.False(f.Coordinator.GetTrialState().Active);
    }

    [Fact]
    public async Task Stop_WithoutATrial_DoesNothing()
    {
        using var f = new Fixture();
        await f.Coordinator.StopAsync();
        Assert.Equal(0, f.Engine.Aborts);
    }

    [Fact]
    public async Task RemoveAll_ClearsTheStore_TheRules_AndATrial()
    {
        using var f = new Fixture();
        var outcome = await f.ApplyAsync();
        await f.Coordinator.KeepAsync(outcome.ConfirmToken!);
        await f.ApplyAsync();

        Assert.IsType<OkResponse>(await f.Coordinator.RemoveAllAsync());

        Assert.Equal(1, f.Engine.RemoveAlls);
        Assert.Equal(1, f.Store.Deletes);
        Assert.Empty(f.Coordinator.GetRules());
        Assert.False(f.Coordinator.GetTrialState().Active);
    }

    [Fact]
    public async Task Initialize_UsesTheStateFile_AndFallsBackToTheWfpStore()
    {
        using var withFile = new Fixture();
        withFile.Store.Saved = new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, DateTimeOffset.UnixEpoch, [Rule(RuleOne)], null);
        await withFile.Coordinator.InitializeAsync();
        Assert.Equal([Rule(RuleOne)], withFile.Coordinator.GetRules());

        using var noFile = new Fixture();
        noFile.Engine.Persistent = [Rule(RuleOne)];
        await noFile.Coordinator.InitializeAsync();
        Assert.Equal([Rule(RuleOne)], noFile.Coordinator.GetRules());
    }

    // ---------- Handler: what each pipe allows ----------

    private static async Task<ServiceMessage> OneAsync(ServiceRequestHandler handler, ServiceMessage request)
    {
        var list = new List<ServiceMessage>();
        await foreach (var item in handler.HandleAsync(request, CancellationToken.None))
        {
            list.Add(item);
        }

        return Assert.Single(list);
    }

    [Fact]
    public async Task UserPipe_CannotApplyCleanUpOrChangeTheAudit()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var handler = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User);

        foreach (var request in new ServiceMessage[] { new ApplyWfpPlanRequest(AddOne(), 30), new RemoveAllNetLensObjectsRequest(), new SetDropMonitoringRequest(true) })
        {
            Assert.Equal(ServiceErrors.Forbidden, Assert.IsType<ErrorResponse>(await OneAsync(handler, request)).Code);
        }

        Assert.Equal(0, f.Engine.Applied + f.Engine.RemoveAlls);
        Assert.False(monitor.IsEnabled);
    }

    [Fact]
    public async Task AdminPipe_CannotKeepRollbackReadOrSubscribe()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var handler = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.Admin);

        foreach (var request in new ServiceMessage[] { new KeepRequest("x"), new RollbackWfpRequest("x"), new GetRulesRequest(), new SubscribeDropsRequest() })
        {
            Assert.Equal(ServiceErrors.Forbidden, Assert.IsType<ErrorResponse>(await OneAsync(handler, request)).Code);
        }
    }

    [Fact]
    public async Task AdminApply_ThenUserKeep_Works_AndStatusShowsTheTrial()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var admin = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.Admin);
        var user = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User);

        var outcome = Assert.IsType<ApplyOutcome>(await OneAsync(admin, new ApplyWfpPlanRequest(AddOne(), 30)));
        var status = Assert.IsType<StatusResponse>(await OneAsync(user, new GetStatusRequest()));
        Assert.True(status.TransactionActive);
        Assert.InRange(status.SecondsLeft, 1, 30);

        Assert.IsType<OkResponse>(await OneAsync(user, new KeepRequest(outcome.ConfirmToken!)));
        var rules = Assert.IsType<RulesResponse>(await OneAsync(user, new GetRulesRequest()));
        Assert.Equal([Rule(RuleOne)], rules.Rules);
    }

    [Fact]
    public async Task AdminPipe_SwitchesTheDropMonitoring()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var admin = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.Admin);

        Assert.IsType<OkResponse>(await OneAsync(admin, new SetDropMonitoringRequest(true)));
        Assert.True(Assert.IsType<StatusResponse>(await OneAsync(admin, new GetStatusRequest())).DropMonitoringOn);
        Assert.IsType<OkResponse>(await OneAsync(admin, new SetDropMonitoringRequest(false)));
        Assert.False(monitor.IsEnabled);
    }

    [Fact]
    public async Task HandlerWithAFailingEngine_GivesAShortCode()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var outcome = await f.ApplyAsync();
        f.Engine.FailCommit = true;
        var user = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User);

        var answer = Assert.IsType<ErrorResponse>(await OneAsync(user, new KeepRequest(outcome.ConfirmToken!)));

        Assert.Equal(ServiceErrors.Failed, answer.Code);
    }

    [Fact]
    public async Task HandlerWithAFailingEngine_GivesTheCauseToTheLogCallback()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var outcome = await f.ApplyAsync();
        f.Engine.FailCommit = true;
        Exception? cause = null;
        var user = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User, ex => cause = ex);

        await OneAsync(user, new KeepRequest(outcome.ConfirmToken!));

        Assert.NotNull(cause);
    }

    [Fact]
    public void Claim_FailsWhenAnotherProcessHoldsTheNameOfThePipe()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var name = "NetLensTest" + Guid.NewGuid().ToString("N");
        var handler = new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User);
        var first = new ServicePipeServer(name, CurrentUserSecurity, handler);
        var second = new ServicePipeServer(name, CurrentUserSecurity, handler);
        first.Claim();

        Assert.ThrowsAny<Exception>(second.Claim);
    }

    // ---------- Drop monitor ----------

    [Fact]
    public async Task Monitor_SendsEventsToSubscribers_AndStopsTheSourceWhenDisabled()
    {
        FakeSource? source = null;
        using var monitor = new DropMonitor(() => source = new FakeSource());
        monitor.SetEnabled(true);
        Assert.True(source!.Started);
        Assert.True(monitor.IsEnabled);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var received = new List<FirewallDropEvent>();
        var reader = Task.Run(async () =>
        {
            await foreach (var item in monitor.SubscribeAsync(cts.Token))
            {
                received.Add(item);
                if (received.Count == 2)
                {
                    break;
                }
            }
        });
        await Task.Delay(200);
        source.Publish(new FirewallDropEvent(DateTimeOffset.UnixEpoch, false, 6, null, 0, null, 1, null, 0));
        source.Publish(new FirewallDropEvent(DateTimeOffset.UnixEpoch, true, 17, null, 0, null, 2, null, 0));
        await reader;

        Assert.Equal([1, 2], received.Select(e => e.RemotePort).ToArray());
        monitor.SetEnabled(false);
        Assert.True(source.Disposed);
        Assert.False(monitor.IsEnabled);
    }

    [Fact]
    public void Monitor_Dispose_StopsTheSource()
    {
        FakeSource? source = null;
        var monitor = new DropMonitor(() => source = new FakeSource());
        monitor.SetEnabled(true);
        monitor.Dispose();
        Assert.True(source!.Disposed);
    }

    // ---------- Protocol ----------

    public static TheoryData<ServiceMessage> Messages() => new()
    {
        new ApplyWfpPlanRequest(AddOne(), 30),
        new ApplyWfpPlanRequest([new RemoveWfpRule(RuleOne), new ToggleWfpRule(RuleOne, false), new ClearAllNetLensWfp()], 5),
        new RemoveAllNetLensObjectsRequest(),
        new SetDropMonitoringRequest(true),
        new GetStatusRequest(),
        new GetRulesRequest(),
        new SubscribeDropsRequest(),
        new KeepRequest("token"),
        new RollbackWfpRequest("token"),
        new ApplyOutcome([], ["Block"], "token", 30),
        new ApplyOutcome([new NetLens.Core.Changes.ValidationIssue(0, NetLens.Core.Models.Severity.Error, NetLens.Core.Msg.Of("F.IdBad"))], [], null, 0),
        new StatusResponse(true, 12, false, 3),
        new RulesResponse([Rule(RuleOne)]),
        new DropEventMessage(new FirewallDropEvent(DateTimeOffset.UnixEpoch, true, 6, IPAddress.Loopback, 80, IPAddress.IPv6Loopback, 443, @"C:\a.exe", 7)),
        new OkResponse(),
        new ErrorResponse(ServiceErrors.Busy),
    };

    [Theory]
    [MemberData(nameof(Messages))]
    public async Task Protocol_RoundTripsEveryMessage(ServiceMessage message)
    {
        using var stream = new MemoryStream();
        await ServiceProtocol.WriteAsync(stream, message, CancellationToken.None);
        stream.Position = 0;

        var back = await ServiceProtocol.ReadAsync(stream, CancellationToken.None);

        Assert.Equal(message.GetType(), back!.GetType());
        using var again = new MemoryStream();
        await ServiceProtocol.WriteAsync(again, back, CancellationToken.None);
        Assert.Equal(stream.ToArray(), again.ToArray());
    }

    [Fact]
    public async Task Protocol_WriteRefusesAMessageOverOneMegabyte()
    {
        using var stream = new MemoryStream();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            ServiceProtocol.WriteAsync(stream, new ErrorResponse(new string('x', ServiceProtocol.MaxMessageBytes)), CancellationToken.None));
        Assert.Equal(0, stream.Length);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(1024 * 1024 + 1)]
    [InlineData(int.MaxValue)]
    public async Task Protocol_ReadRefusesABadLength_WithoutAllocatingIt(int length)
    {
        var bytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(bytes, length);
        using var stream = new MemoryStream(bytes);
        await Assert.ThrowsAsync<InvalidDataException>(() => ServiceProtocol.ReadAsync(stream, CancellationToken.None));
    }

    private static MemoryStream Frame(string json)
    {
        var payload = System.Text.Encoding.UTF8.GetBytes(json);
        var bytes = new byte[4 + payload.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(bytes, payload.Length);
        payload.CopyTo(bytes, 4);
        return new MemoryStream(bytes);
    }

    [Fact]
    public async Task Protocol_ReadAcceptsAValidFrame()
    {
        using var stream = Frame("{\"type\":\"getStatus\"}");
        Assert.IsType<GetStatusRequest>(await ServiceProtocol.ReadAsync(stream, CancellationToken.None));
    }

    [Theory]
    [InlineData("{\"type\":\"nope\"}")]
    [InlineData("{\"type\":\"getStatus\",\"extra\":1}")]
    [InlineData("not json")]
    [InlineData("null")]
    public async Task Protocol_ReadRefusesUnknownOrBadJson(string json)
    {
        using var stream = Frame(json);
        await Assert.ThrowsAsync<InvalidDataException>(() => ServiceProtocol.ReadAsync(stream, CancellationToken.None));
    }

    [Fact]
    public async Task Protocol_ReadReturnsNullAtTheEnd_AndThrowsOnATruncatedMessage()
    {
        using var empty = new MemoryStream();
        Assert.Null(await ServiceProtocol.ReadAsync(empty, CancellationToken.None));

        using var cut = new MemoryStream([10, 0, 0, 0, 1, 2]);
        await Assert.ThrowsAsync<EndOfStreamException>(() => ServiceProtocol.ReadAsync(cut, CancellationToken.None));
    }

    // ---------- Access rules ----------

    private static SecurityIdentifier Sid(WellKnownSidType type) => new(type, null);

    private static List<PipeAccessRule> PipeRules(PipeSecurity security) =>
        [.. security.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<PipeAccessRule>()];

    private static HashSet<IdentityReference> Allowed(IEnumerable<PipeAccessRule> rules) =>
        [.. rules.Where(r => r.AccessControlType == AccessControlType.Allow).Select(r => r.IdentityReference)];

    [Fact]
    public void AdminPipe_AllowsOnlyAdministratorsAndSystem_AndDeniesTheNetwork()
    {
        var rules = PipeRules(ServiceSecurity.CreateAdminPipeSecurity());
        var allowed = Allowed(rules);

        Assert.Equal(2, allowed.Count);
        Assert.Contains(Sid(WellKnownSidType.LocalSystemSid), allowed);
        Assert.Contains(Sid(WellKnownSidType.BuiltinAdministratorsSid), allowed);
        Assert.Contains(rules, r => r.AccessControlType == AccessControlType.Deny && r.IdentityReference.Equals(Sid(WellKnownSidType.NetworkSid)));
    }

    [Fact]
    public void UserPipe_AddsTheInteractiveUser_ButNotEveryone_AndDeniesTheNetwork()
    {
        var rules = PipeRules(ServiceSecurity.CreateUserPipeSecurity());
        var allowed = Allowed(rules);

        Assert.Equal(3, allowed.Count);
        Assert.Contains(Sid(WellKnownSidType.InteractiveSid), allowed);
        Assert.DoesNotContain(Sid(WellKnownSidType.WorldSid), allowed);
        Assert.DoesNotContain(Sid(WellKnownSidType.BuiltinUsersSid), allowed);
        Assert.Contains(rules, r => r.AccessControlType == AccessControlType.Deny && r.IdentityReference.Equals(Sid(WellKnownSidType.NetworkSid)));
    }

    [Fact]
    public void Pipes_GiveClientsOnlyReadAndWrite_ButSystemFullControl()
    {
        foreach (var security in new[] { ServiceSecurity.CreateAdminPipeSecurity(), ServiceSecurity.CreateUserPipeSecurity() })
        {
            foreach (var rule in PipeRules(security).Where(r => r.AccessControlType == AccessControlType.Allow))
            {
                var expected = rule.IdentityReference.Equals(Sid(WellKnownSidType.LocalSystemSid))
                    ? PipeAccessRights.FullControl
                    : PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize;
                Assert.Equal(expected, rule.PipeAccessRights);
            }
        }
    }

    [Fact]
    public void DataDirectory_IsProtected_UsersCanOnlyRead_AdministratorsAndSystemHaveFullControl()
    {
        var security = ServiceSecurity.CreateDataDirectorySecurity();
        Assert.True(security.AreAccessRulesProtected);

        var rules = security.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Equal(3, rules.Count);
        Assert.All(rules, r => Assert.Equal(AccessControlType.Allow, r.AccessControlType));
        Assert.Equal(FileSystemRights.FullControl, rules.Single(r => r.IdentityReference.Equals(Sid(WellKnownSidType.LocalSystemSid))).FileSystemRights);
        Assert.Equal(FileSystemRights.FullControl, rules.Single(r => r.IdentityReference.Equals(Sid(WellKnownSidType.BuiltinAdministratorsSid))).FileSystemRights);
        var users = rules.Single(r => r.IdentityReference.Equals(Sid(WellKnownSidType.BuiltinUsersSid)));
        const FileSystemRights Write = FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.Delete
            | FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        Assert.Equal(0, (int)(users.FileSystemRights & Write));
        Assert.Equal(FileSystemRights.ReadAndExecute, users.FileSystemRights & FileSystemRights.ReadAndExecute);
    }

    [Fact]
    public void DataDirectory_IsUnderProgramData_AndTheStateFileHasAFixedName()
    {
        Assert.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ServiceSecurity.DataDirectory, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("wfp-state.json", Path.GetFileName(ServiceSecurity.StatePath));
    }

    // ---------- State file ----------

    [Fact]
    public void StateStore_RoundTrips_AndLeavesNoTemporaryFile()
    {
        var dir = Directory.CreateTempSubdirectory("netlens-state").FullName;
        try
        {
            var path = Path.Combine(dir, "sub", "wfp-state.json");
            var store = new WfpStateStore(path);
            Assert.Null(store.Load());

            var at = DateTimeOffset.Parse("2026-12-06T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
            var snapshot = new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, at, [Rule(RuleOne), Rule(Guid.NewGuid()) with { Enabled = false }], null);
            store.Save(snapshot);
            store.Save(snapshot);

            var back = store.Load()!;
            Assert.Equal(snapshot.Rules, back.Rules);
            Assert.Equal(WfpSnapshot.CurrentSchemaVersion, back.SchemaVersion);
            Assert.False(File.Exists(path + ".tmp"));

            store.Delete();
            Assert.Null(store.Load());
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"SchemaVersion\":99,\"CapturedAtUtc\":\"2026-01-01T00:00:00Z\",\"Rules\":[],\"PacketDropAudit\":null}")]
    [InlineData("")]
    public void StateStore_BadFile_GivesNull(string content)
    {
        var dir = Directory.CreateTempSubdirectory("netlens-state").FullName;
        try
        {
            var path = Path.Combine(dir, "wfp-state.json");
            File.WriteAllText(path, content);
            Assert.Null(new WfpStateStore(path).Load());
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    // ---------- A real pipe ----------

    internal static PipeSecurity CurrentUserSecurity()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    [Fact]
    public async Task Pipe_AnswersARequest_AndRefusesACommandOfTheOtherPipe()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var name = "NetLensTest" + Guid.NewGuid().ToString("N");
        var server = new ServicePipeServer(name, CurrentUserSecurity, new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var run = server.RunAsync(stop.Token);

        await using (var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await client.ConnectAsync(5000, stop.Token);
            await ServiceProtocol.WriteAsync(client, new GetStatusRequest(), stop.Token);
            Assert.IsType<StatusResponse>(await ServiceProtocol.ReadAsync(client, stop.Token));

            await ServiceProtocol.WriteAsync(client, new RemoveAllNetLensObjectsRequest(), stop.Token);
            Assert.Equal(ServiceErrors.Forbidden, Assert.IsType<ErrorResponse>(await ServiceProtocol.ReadAsync(client, stop.Token)).Code);
        }

        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(0, f.Engine.RemoveAlls);
    }

    [Fact]
    public async Task Pipe_ServerSurvivesClientsThatConnectAndLeaveAtOnce()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var name = "NetLensTest" + Guid.NewGuid().ToString("N");
        var server = new ServicePipeServer(name, CurrentUserSecurity, new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var run = server.RunAsync(stop.Token);

        for (var i = 0; i < 20; i++)
        {
            await using var quick = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
            await quick.ConnectAsync(5000, stop.Token);
        }

        await using (var good = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await good.ConnectAsync(5000, stop.Token);
            await ServiceProtocol.WriteAsync(good, new GetStatusRequest(), stop.Token);
            Assert.IsType<StatusResponse>(await ServiceProtocol.ReadAsync(good, stop.Token));
        }

        Assert.False(run.IsCompleted);
        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task Pipe_ClosesAConnectionThatSendsBadData_AndKeepsServing()
    {
        using var f = new Fixture();
        using var monitor = new DropMonitor(() => new FakeSource());
        var name = "NetLensTest" + Guid.NewGuid().ToString("N");
        var server = new ServicePipeServer(name, CurrentUserSecurity, new ServiceRequestHandler(f.Coordinator, monitor, ServiceAccess.User));
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var run = server.RunAsync(stop.Token);

        await using (var bad = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await bad.ConnectAsync(5000, stop.Token);
            await bad.WriteAsync(new byte[] { 0xFF, 0xFF, 0xFF, 0x7F }, stop.Token);
            await bad.FlushAsync(stop.Token);
            var buffer = new byte[16];
            Assert.Equal(0, await bad.ReadAsync(buffer, stop.Token));
        }

        await using (var good = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous))
        {
            await good.ConnectAsync(5000, stop.Token);
            await ServiceProtocol.WriteAsync(good, new GetStatusRequest(), stop.Token);
            Assert.IsType<StatusResponse>(await ServiceProtocol.ReadAsync(good, stop.Token));
        }

        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
    }
}
