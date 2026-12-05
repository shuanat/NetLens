using System.Net;
using Microsoft.Extensions.Time.Testing;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

public sealed class WfpTrialControllerTests
{
    private sealed class FakeAdmin(WfpServiceTests.Fixture service) : IWfpAdminChannel
    {
        public int Calls { get; private set; }

        public bool Decline { get; set; }

        public ServiceMessage? Override { get; set; }

        public bool? LastMonitoring { get; private set; }

        public async Task<ServiceMessage?> ApplyAsync(IReadOnlyList<WfpOperation> operations, int autoRollbackSeconds, CancellationToken cancellationToken)
        {
            Calls++;
            return Decline ? null : Override ?? await service.Coordinator.ApplyAsync(operations, autoRollbackSeconds, cancellationToken);
        }

        public async Task<ServiceMessage?> RemoveAllAsync(CancellationToken cancellationToken)
        {
            Calls++;
            return Decline ? null : Override ?? await service.Coordinator.RemoveAllAsync(cancellationToken);
        }

        public Task<ServiceMessage?> SetMonitoringAsync(bool enabled, CancellationToken cancellationToken)
        {
            Calls++;
            LastMonitoring = enabled;
            return Task.FromResult(Decline ? null : Override ?? new OkResponse());
        }
    }

    private sealed class Rig : IAsyncDisposable
    {
        private readonly string _dir = Directory.CreateTempSubdirectory("netlens-trial").FullName;
        private readonly DropMonitor _monitor = new(() => new WfpServiceTests.FakeSource());
        private readonly Task _run = Task.CompletedTask;
        private readonly CancellationTokenSource? _stop;

        public Rig(bool serviceUp)
        {
            Service = new WfpServiceTests.Fixture();
            Admin = new FakeAdmin(Service);
            Journal = new ChangeJournal(Path.Combine(_dir, "journal.jsonl"), Time);
            if (serviceUp)
            {
                var name = "NetLensTest" + Guid.NewGuid().ToString("N");
                var server = new ServicePipeServer(name, WfpServiceTests.CurrentUserSecurity, new ServiceRequestHandler(Service.Coordinator, _monitor, ServiceAccess.User));
                _stop = new CancellationTokenSource(TimeSpan.FromSeconds(60));
                _run = server.RunAsync(_stop.Token);
                Client = new WfpServiceClient(async ct =>
                {
                    if (!Reachable)
                    {
                        return null;
                    }

                    var pipe = new System.IO.Pipes.NamedPipeClientStream(".", name, System.IO.Pipes.PipeDirection.InOut, System.IO.Pipes.PipeOptions.Asynchronous);
                    await pipe.ConnectAsync(5000, ct);
                    return pipe;
                }, () => true);
            }
            else
            {
                Client = new WfpServiceClient(_ => Task.FromResult<Stream?>(null), () => true);
            }

            Controller = new WfpTrialController(Client, Admin, Journal, Time);
        }

        public WfpServiceTests.Fixture Service { get; }

        public bool Reachable { get; set; } = true;

        public FakeAdmin Admin { get; }

        public FakeTimeProvider Time { get; } = new(DateTimeOffset.Parse("2026-12-06T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture));

        public ChangeJournal Journal { get; }

        public WfpServiceClient Client { get; }

        public WfpTrialController Controller { get; }

        public IReadOnlyList<ChangeStatus> Statuses => [.. Journal.ReadAll().Entries.Select(e => e.Status)];

        public WfpChangePlan Plan() => FirewallChangePlanner.Plan(WfpSnapshot.Empty(Time.GetUtcNow()), WfpServiceTests.AddOne());

        public async ValueTask DisposeAsync()
        {
            if (_stop is not null)
            {
                await _stop.CancelAsync();
                await _run.WaitAsync(TimeSpan.FromSeconds(10));
                _stop.Dispose();
            }

            _monitor.Dispose();
            Service.Dispose();
            Directory.Delete(_dir, recursive: true);
        }
    }

    private static async Task WaitForAsync(Func<bool> condition)
    {
        for (var i = 0; i < 300 && !condition(); i++)
        {
            await Task.Delay(10);
        }

        Assert.True(condition(), "The condition did not become true.");
    }

    // ---------- The trial ----------

    [Fact]
    public async Task Start_Started_SetsTheTokenTheTimerAndTheJournal()
    {
        await using var rig = new Rig(serviceUp: true);

        var start = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Started, start.Outcome);
        Assert.True(rig.Controller.IsActive);
        Assert.Equal(30, rig.Controller.SecondsLeft);
        rig.Time.Advance(TimeSpan.FromSeconds(12));
        Assert.Equal(18, rig.Controller.SecondsLeft);
        Assert.Equal([ChangeStatus.Applied], rig.Statuses);
        Assert.StartsWith("WFP: ", rig.Journal.ReadAll().Entries[0].Operation, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Keep_Confirms_WithoutAnotherAdminCall_AndWritesTheJournal()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 30);
        var adminCalls = rig.Admin.Calls;

        var end = await rig.Controller.KeepAsync();

        Assert.Equal(TrialEndOutcome.Confirmed, end.Outcome);
        Assert.Equal(adminCalls, rig.Admin.Calls);
        Assert.False(rig.Controller.IsActive);
        Assert.Equal(1, rig.Service.Engine.Commits);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.Confirmed], rig.Statuses);
    }

    [Fact]
    public async Task Rollback_EndsTheTrial_AndWritesTheJournal()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 30);

        var end = await rig.Controller.RollbackAsync();

        Assert.Equal(TrialEndOutcome.RolledBack, end.Outcome);
        Assert.Equal(1, rig.Service.Engine.Aborts);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.RolledBack], rig.Statuses);
    }

    [Fact]
    public async Task Poll_ReturnsNullWhileTheTrialRuns_AndTheAutoRollbackAfterTheServiceTimer()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 20);

        Assert.Null(await rig.Controller.PollAsync());

        rig.Service.Time.Advance(TimeSpan.FromSeconds(20));
        await WaitForAsync(() => rig.Service.Engine.Aborts == 1);
        var end = await rig.Controller.PollAsync();

        Assert.Equal(TrialEndOutcome.AutoRolledBack, end!.Outcome);
        Assert.False(rig.Controller.IsActive);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.AutoRolledBack], rig.Statuses);
        Assert.Null(await rig.Controller.PollAsync());
    }

    [Fact]
    public async Task Keep_AfterTheServiceTimerEnded_ReportsAnAutoRollback_AndTheTokenIsDead()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 10);
        rig.Service.Time.Advance(TimeSpan.FromSeconds(10));
        await WaitForAsync(() => rig.Service.Engine.Aborts == 1);

        var end = await rig.Controller.KeepAsync();

        Assert.Equal(TrialEndOutcome.AutoRolledBack, end.Outcome);
        Assert.Equal("W.TrialLost", end.Message!.Code);
        Assert.Equal(0, rig.Service.Engine.Commits);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.AutoRolledBack], rig.Statuses);
    }

    [Fact]
    public async Task KeepFailure_LeavesTheTrialActive_SoTheUserCanRollBack()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 30);
        rig.Service.Engine.FailCommit = true;

        var end = await rig.Controller.KeepAsync();

        Assert.Equal(TrialEndOutcome.Failed, end.Outcome);
        Assert.True(rig.Controller.IsActive);
        Assert.Equal(TrialEndOutcome.RolledBack, (await rig.Controller.RollbackAsync()).Outcome);
    }

    [Fact]
    public async Task KeepOrRollback_WithoutATrial_Fails_AndWritesNothing()
    {
        await using var rig = new Rig(serviceUp: true);

        Assert.Equal(TrialEndOutcome.Failed, (await rig.Controller.KeepAsync()).Outcome);
        Assert.Equal(TrialEndOutcome.Failed, (await rig.Controller.RollbackAsync()).Outcome);
        Assert.Empty(rig.Statuses);
    }

    [Fact]
    public async Task Keep_WhenTheServiceIsGone_EndsTheTrialAsAutoRolledBack()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 30);
        rig.Reachable = false;

        var end = await rig.Controller.KeepAsync();

        Assert.Equal(TrialEndOutcome.AutoRolledBack, end.Outcome);
        Assert.Equal("W.Unavailable", end.Message!.Code);
        Assert.False(rig.Controller.IsActive);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.AutoRolledBack], rig.Statuses);
    }

    // ---------- Start refusals ----------

    [Fact]
    public async Task Start_WhenTheServiceIsNotThere_DoesNotAskForUac()
    {
        await using var rig = new Rig(serviceUp: false);

        var start = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Unavailable, start.Outcome);
        Assert.Equal(0, rig.Admin.Calls);
        Assert.False(rig.Controller.IsActive);
        Assert.Empty(rig.Statuses);
    }

    [Fact]
    public async Task Start_WhenTheUserDeclinesUac_ChangesNothing()
    {
        await using var rig = new Rig(serviceUp: true);
        rig.Admin.Decline = true;

        var start = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Cancelled, start.Outcome);
        Assert.False(rig.Controller.IsActive);
        Assert.Empty(rig.Statuses);
    }

    [Fact]
    public async Task Start_WithAPlanWithErrors_IsRejected_BeforeUac()
    {
        await using var rig = new Rig(serviceUp: true);
        var bad = FirewallChangePlanner.Plan(WfpSnapshot.Empty(rig.Time.GetUtcNow()), [new RemoveWfpRule(Guid.NewGuid())]);
        Assert.True(bad.HasErrors);

        var start = await rig.Controller.StartAsync(bad, 30);

        Assert.Equal(TrialStartOutcome.Rejected, start.Outcome);
        Assert.NotEmpty(start.Issues);
        Assert.Equal(0, rig.Admin.Calls);
    }

    [Fact]
    public async Task Start_WhenTheServiceRejectsThePlan_ReturnsTheIssues()
    {
        await using var rig = new Rig(serviceUp: true);
        rig.Admin.Override = new ApplyOutcome([new NetLens.Core.Changes.ValidationIssue(0, NetLens.Core.Models.Severity.Error, Msg.Of("F.IdBad"))], [], null, 0);

        var start = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Rejected, start.Outcome);
        Assert.Equal("F.IdBad", Assert.Single(start.Issues).Message.Code);
        Assert.False(rig.Controller.IsActive);
    }

    [Fact]
    public async Task Start_WhenATrialIsActive_IsBusy()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Controller.StartAsync(rig.Plan(), 30);
        var calls = rig.Admin.Calls;

        var second = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Busy, second.Outcome);
        Assert.Equal(calls, rig.Admin.Calls);
    }

    [Fact]
    public async Task Start_WhenAnotherTrialRunsInTheService_IsBusy_BeforeUac()
    {
        await using var rig = new Rig(serviceUp: true);
        await rig.Service.ApplyAsync();

        var start = await rig.Controller.StartAsync(rig.Plan(), 30);

        Assert.Equal(TrialStartOutcome.Busy, start.Outcome);
        Assert.Equal(0, rig.Admin.Calls);
    }

    [Theory]
    [InlineData(ServiceErrors.Busy, TrialStartOutcome.Busy)]
    [InlineData(ServiceErrors.Unavailable, TrialStartOutcome.Unavailable)]
    [InlineData(ServiceErrors.Failed, TrialStartOutcome.Failed)]
    [InlineData(ServiceErrors.Forbidden, TrialStartOutcome.Failed)]
    public async Task Start_MapsTheErrorCodesOfTheService(string code, TrialStartOutcome expected)
    {
        await using var rig = new Rig(serviceUp: true);
        rig.Admin.Override = new ErrorResponse(code);

        Assert.Equal(expected, (await rig.Controller.StartAsync(rig.Plan(), 30)).Outcome);
    }

    // ---------- Other admin commands ----------

    [Fact]
    public async Task RemoveAll_Works_WritesTheJournal_AndIsBusyDuringATrial()
    {
        await using var rig = new Rig(serviceUp: true);

        var done = await rig.Controller.RemoveAllAsync();

        Assert.Equal(AdminOutcome.Done, done.Outcome);
        Assert.Equal(1, rig.Service.Engine.RemoveAlls);
        Assert.Equal([ChangeStatus.Applied, ChangeStatus.Confirmed], rig.Statuses);

        await rig.Controller.StartAsync(rig.Plan(), 30);
        Assert.Equal(AdminOutcome.Busy, (await rig.Controller.RemoveAllAsync()).Outcome);
    }

    [Fact]
    public async Task RemoveAll_WhenTheServiceIsNotThere_DoesNotAskForUac()
    {
        await using var rig = new Rig(serviceUp: false);
        Assert.Equal(AdminOutcome.Unavailable, (await rig.Controller.RemoveAllAsync()).Outcome);
        Assert.Equal(0, rig.Admin.Calls);
    }

    [Fact]
    public async Task RemoveAll_WhenTheUserDeclinesUac_WritesNoJournal()
    {
        await using var rig = new Rig(serviceUp: true);
        rig.Admin.Decline = true;
        Assert.Equal(AdminOutcome.Cancelled, (await rig.Controller.RemoveAllAsync()).Outcome);
        Assert.Empty(rig.Statuses);
    }

    [Fact]
    public async Task SetMonitoring_PassesTheValue_AndHandlesTheOtherOutcomes()
    {
        await using var rig = new Rig(serviceUp: true);
        Assert.Equal(AdminOutcome.Done, (await rig.Controller.SetMonitoringAsync(true)).Outcome);
        Assert.True(rig.Admin.LastMonitoring);

        rig.Admin.Decline = true;
        Assert.Equal(AdminOutcome.Cancelled, (await rig.Controller.SetMonitoringAsync(false)).Outcome);

        rig.Admin.Decline = false;
        rig.Admin.Override = new ErrorResponse(ServiceErrors.Failed);
        Assert.Equal(AdminOutcome.Failed, (await rig.Controller.SetMonitoringAsync(false)).Outcome);

        await using var none = new Rig(serviceUp: false);
        Assert.Equal(AdminOutcome.Unavailable, (await none.Controller.SetMonitoringAsync(true)).Outcome);
        Assert.Null(none.Admin.LastMonitoring);
    }

    // ---------- The text of the dialog ----------

    private static WfpRuleInput Input(string remote = "", string localPort = "", string remotePort = "", string program = "") =>
        new("Block TLS", FirewallDirection.Outbound, FirewallAction.Block, WfpProtocol.Tcp, string.Empty, remote, localPort, remotePort, program, null);

    [Fact]
    public void Builder_BuildsARuleFromText()
    {
        var rule = WfpRuleBuilder.TryBuild(Input("198.51.100.0/24", remotePort: "443", program: @"  C:\Tools\a.exe "), out var error);

        Assert.Null(error);
        Assert.Equal("Block TLS", rule!.Name);
        Assert.Equal(new WfpAddress(IPAddress.Parse("198.51.100.0"), 24), rule.RemoteAddress);
        Assert.Equal(new WfpPortRange(443, 443), rule.RemotePort);
        Assert.Equal(@"C:\Tools\a.exe", rule.ProgramPath);
        Assert.Null(rule.LocalAddress);
        Assert.NotEqual(Guid.Empty, rule.Id);
    }

    [Theory]
    [InlineData("203.0.113.5", 32)]
    [InlineData("2001:db8::1", 128)]
    [InlineData("2001:db8::/32", 32)]
    public void Builder_AHostAddressGetsTheFullPrefix(string text, int prefix)
    {
        var rule = WfpRuleBuilder.TryBuild(Input(text), out _);
        Assert.Equal(prefix, rule!.RemoteAddress!.PrefixLength);
    }

    [Fact]
    public void Builder_ReadsPortRanges_AndEmptyTextMeansNoCondition()
    {
        var rule = WfpRuleBuilder.TryBuild(Input(localPort: " 1000 - 2000 "), out _);
        Assert.Equal(new WfpPortRange(1000, 2000), rule!.LocalPort);
        Assert.Null(rule.RemotePort);
        Assert.Null(rule.ProgramPath);
    }

    [Theory]
    [InlineData("not an address")]
    [InlineData("10.0.0.0/x")]
    [InlineData("10.0.0.0/24/1")]
    [InlineData("10.0.0.0/-1")]
    public void Builder_RefusesABadAddress(string text)
    {
        Assert.Null(WfpRuleBuilder.TryBuild(Input(text), out var error));
        Assert.Equal("F.AddrBad", error!.Code);
    }

    [Theory]
    [InlineData("abc")]
    [InlineData("1-2-3")]
    [InlineData("-5")]
    [InlineData("80-")]
    public void Builder_RefusesABadPort(string text)
    {
        Assert.Null(WfpRuleBuilder.TryBuild(Input(remotePort: text), out var error));
        Assert.Equal("F.PortRange", error!.Code);
    }

    [Fact]
    public void Builder_TheMeaningIsChecked_ByThePlanner()
    {
        var rule = WfpRuleBuilder.TryBuild(Input("10.0.0.1/24", remotePort: "70000"), out _)!;
        var plan = FirewallChangePlanner.Plan(WfpSnapshot.Empty(DateTimeOffset.UnixEpoch), [new AddWfpRule(rule)]);
        Assert.True(plan.HasErrors);
    }

    // ---------- Banner and filter ----------

    [Fact]
    public void ThirdPartyFirewall_ListsOnlyActiveProductsThatAreNotWindowsFirewall()
    {
        FirewallProduct[] products =
        [
            new("Windows Firewall", true, true),
            new("Bitdefender Firewall", true, false),
            new("bitdefender firewall", true, false),
            new("Old Firewall", false, false),
            new("  ", true, false),
        ];

        Assert.Equal(["Bitdefender Firewall"], ThirdPartyFirewall.ActiveNames(products));
        Assert.Empty(ThirdPartyFirewall.ActiveNames(null));
        Assert.Empty(ThirdPartyFirewall.ActiveNames([]));
    }

    [Fact]
    public void DropFilter_MatchesProgramAddressAndPort()
    {
        var item = new FirewallDropEvent(DateTimeOffset.UnixEpoch, false, 6, IPAddress.Parse("192.168.1.5"), 50000, IPAddress.Parse("203.0.113.9"), 443, @"\device\harddiskvolume3\tools\Chrome.exe", 1);

        Assert.True(DropFilter.Matches(item, null));
        Assert.True(DropFilter.Matches(item, "  "));
        Assert.True(DropFilter.Matches(item, "chrome"));
        Assert.True(DropFilter.Matches(item, "203.0.113"));
        Assert.True(DropFilter.Matches(item, "192.168.1.5"));
        Assert.True(DropFilter.Matches(item, "443"));
        Assert.True(DropFilter.Matches(item, "50000"));
        Assert.False(DropFilter.Matches(item, "44"));
        Assert.False(DropFilter.Matches(item, "firefox"));
        Assert.False(DropFilter.Matches(item with { ApplicationPath = null, RemoteAddress = null }, "chrome"));
    }
}
