using System.IO.Pipes;
using System.Security.Principal;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

/// <summary>The bridge in the helper, the client of the user pipe, and the checks of the service file.</summary>
public sealed class WfpUiCoreTests
{
    private sealed class FakeBridge(Func<ServiceMessage, ServiceMessage> answer) : IWfpServiceBridge
    {
        public List<ServiceMessage> Received { get; } = [];

        public Task<ServiceMessage> SendAsync(ServiceMessage request, CancellationToken cancellationToken)
        {
            Received.Add(request);
            return Task.FromResult(answer(request));
        }
    }

    /// <summary>A stream that discards writes and gives the bytes of the script on reads.</summary>
    private sealed class ScriptedStream(byte[] script) : Stream
    {
        private readonly MemoryStream _reads = new(script);

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => _reads.Read(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
        }
    }

    private sealed class ThrowingBridge : IWfpServiceBridge
    {
        public Task<ServiceMessage> SendAsync(ServiceMessage request, CancellationToken cancellationToken) => throw new IOException("injected");
    }

    /// <summary>A helper host on a real pipe, with the bridge that the test gives.</summary>
    private static async Task<(ServiceMessage Answer, int Exit)> RunHelperAsync(HelperMessage request, IWfpServiceBridge? bridge)
    {
        var name = HelperPipe.NewName();
        await using var server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var accept = server.WaitForConnectionAsync();
        await client.ConnectAsync(5000);
        await accept;
        var host = new HelperHost(() => throw new InvalidOperationException("The WFP path must not read the network."), new FakeBackend(), wfpBridge: bridge)
            .RunAsync(server, CancellationToken.None);

        await using var helperClient = new HelperClient(client);
        var answer = await helperClient.SendWfpAsync(request, CancellationToken.None);
        return (answer, await host.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    // ---------- Helper bridge ----------

    [Fact]
    public async Task Helper_ForwardsAnApplyRequest_AndReturnsTheOutcomeWithTheToken()
    {
        var bridge = new FakeBridge(_ => new ApplyOutcome([], ["Block"], "tok", 30));

        var (answer, exit) = await RunHelperAsync(new WfpApplyRequest(WfpServiceTests.AddOne(), 30), bridge);

        Assert.Equal(HelperHost.ExitOk, exit);
        var outcome = Assert.IsType<ApplyOutcome>(answer);
        Assert.Equal("tok", outcome.ConfirmToken);
        var sent = Assert.IsType<ApplyWfpPlanRequest>(Assert.Single(bridge.Received));
        Assert.Equal(30, sent.AutoRollbackSeconds);
        Assert.Equal(WfpServiceTests.AddOne().Count, sent.Operations.Count);
    }

    [Fact]
    public async Task Helper_ForwardsRemoveAllAndTheMonitoringSwitch()
    {
        var bridge = new FakeBridge(_ => new OkResponse());

        Assert.IsType<OkResponse>((await RunHelperAsync(new WfpRemoveAllRequest(), bridge)).Answer);
        Assert.IsType<OkResponse>((await RunHelperAsync(new WfpSetMonitoringRequest(true), bridge)).Answer);

        Assert.IsType<RemoveAllNetLensObjectsRequest>(bridge.Received[0]);
        Assert.True(Assert.IsType<SetDropMonitoringRequest>(bridge.Received[1]).Enabled);
    }

    [Fact]
    public async Task Helper_PassesOnlyThreeTypesOfAnswer()
    {
        var bridge = new FakeBridge(_ => new RulesResponse([]));

        var (answer, _) = await RunHelperAsync(new WfpRemoveAllRequest(), bridge);

        Assert.Equal(ServiceErrors.Failed, Assert.IsType<ErrorResponse>(answer).Code);
    }

    [Fact]
    public async Task Helper_WhenTheBridgeFails_GivesAShortCode()
    {
        var (answer, exit) = await RunHelperAsync(new WfpRemoveAllRequest(), new ThrowingBridge());

        Assert.Equal(HelperHost.ExitOk, exit);
        Assert.Equal(ServiceErrors.Failed, Assert.IsType<ErrorResponse>(answer).Code);
    }

    [Fact]
    public async Task Helper_WithoutABridge_SaysTheServiceIsUnavailable()
    {
        var (answer, _) = await RunHelperAsync(new WfpRemoveAllRequest(), null);

        Assert.Equal(ServiceErrors.Unavailable, Assert.IsType<ErrorResponse>(answer).Code);
    }

    [Fact]
    public async Task HelperClient_RefusesAMessageThatIsNotACommandForTheService()
    {
        await using var client = new HelperClient(new MemoryStream());
        await Assert.ThrowsAsync<ArgumentException>(() => client.SendWfpAsync(new ConfirmRequest(), CancellationToken.None));
    }

    [Theory]
    [MemberData(nameof(WfpHelperMessages))]
    public async Task HelperProtocol_RoundTripsTheWfpMessages(HelperMessage message)
    {
        using var stream = new MemoryStream();
        await HelperProtocol.WriteAsync(stream, message, CancellationToken.None);
        stream.Position = 0;
        Assert.Equal(message.GetType(), (await HelperProtocol.ReadAsync(stream, CancellationToken.None))!.GetType());
    }

    public static TheoryData<HelperMessage> WfpHelperMessages() => new()
    {
        new WfpApplyRequest(WfpServiceTests.AddOne(), 30),
        new WfpRemoveAllRequest(),
        new WfpSetMonitoringRequest(false),
        new WfpServiceAnswer(new ApplyOutcome([], [], "t", 5)),
        new WfpServiceAnswer(new ErrorResponse(ServiceErrors.Busy)),
    };

    // ---------- Bridge to the control pipe ----------

    [Fact]
    public void IsServiceImage_AcceptsOnlyTheServiceFileInTheGivenFolder()
    {
        var folder = Path.Combine(Path.GetTempPath(), "NetLensApp");
        Assert.True(WfpServiceAdminBridge.IsServiceImage(Path.Combine(folder, "NetLens.Service.exe"), folder));
        Assert.True(WfpServiceAdminBridge.IsServiceImage(Path.Combine(folder, "netlens.service.EXE"), folder + Path.DirectorySeparatorChar));
        Assert.False(WfpServiceAdminBridge.IsServiceImage(Path.Combine(folder, "evil.exe"), folder));
        Assert.False(WfpServiceAdminBridge.IsServiceImage(Path.Combine(Path.GetTempPath(), "Other", "NetLens.Service.exe"), folder));
        Assert.False(WfpServiceAdminBridge.IsServiceImage(Path.Combine(folder, "sub", "..", "..", "NetLens.Service.exe"), folder));
        Assert.False(WfpServiceAdminBridge.IsServiceImage(null, folder));
        Assert.False(WfpServiceAdminBridge.IsServiceImage(string.Empty, folder));
    }

    private static async Task<(Task Run, CancellationTokenSource Stop, string Name)> StartServerAsync(
        WfpServiceTests.Fixture f, DropMonitor monitor, ServiceAccess access)
    {
        var name = "NetLensTest" + Guid.NewGuid().ToString("N");
        var server = new ServicePipeServer(name, WfpServiceTests.CurrentUserSecurity, new ServiceRequestHandler(f.Coordinator, monitor, access));
        var stop = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await Task.Yield();
        return (server.RunAsync(stop.Token), stop, name);
    }

    private static Func<CancellationToken, Task<Stream?>> Connector(string name) => async ct =>
    {
        var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, ct);
        return pipe;
    };

    [Fact]
    public async Task AdminBridge_SendsACommand_AndReturnsTheAnswer_AndSaysUnavailableWithoutAPipe()
    {
        using var f = new WfpServiceTests.Fixture();
        using var monitor = new DropMonitor(() => new WfpServiceTests.FakeSource());
        var (run, stop, name) = await StartServerAsync(f, monitor, ServiceAccess.Admin);

        var bridge = new WfpServiceAdminBridge(Connector(name));
        var outcome = Assert.IsType<ApplyOutcome>(await bridge.SendAsync(new ApplyWfpPlanRequest(WfpServiceTests.AddOne(), 30), CancellationToken.None));
        Assert.NotNull(outcome.ConfirmToken);
        Assert.True(f.Coordinator.GetTrialState().Active);

        var none = new WfpServiceAdminBridge(_ => Task.FromResult<Stream?>(null));
        Assert.Equal(ServiceErrors.Unavailable, Assert.IsType<ErrorResponse>(await none.SendAsync(new RemoveAllNetLensObjectsRequest(), CancellationToken.None)).Code);

        await stop.CancelAsync();
        await run.WaitAsync(TimeSpan.FromSeconds(10));
        stop.Dispose();
    }

    // ---------- Client of the user pipe ----------

    [Theory]
    [InlineData(false, WfpServiceState.NotInstalled)]
    [InlineData(true, WfpServiceState.Stopped)]
    public async Task Client_WithoutAPipe_GivesAStateAndNoException(bool installed, WfpServiceState expected)
    {
        var client = new WfpServiceClient(_ => Task.FromResult<Stream?>(null), () => installed);

        var (state, status) = await client.GetStatusAsync(CancellationToken.None);
        Assert.Equal(expected, state);
        Assert.Null(status);
        Assert.Equal(expected, (await client.GetRulesAsync(CancellationToken.None)).State);
        var keep = await client.KeepAsync("token", CancellationToken.None);
        Assert.Equal(expected, keep.State);
        Assert.Null(keep.Message);
        Assert.Equal(expected, (await client.RollbackAsync("token", CancellationToken.None)).State);
    }

    [Fact]
    public async Task Client_WhenTheConnectFails_GivesAStateAndNoException()
    {
        var client = new WfpServiceClient(_ => throw new TimeoutException(), () => true);
        Assert.Equal(WfpServiceState.Stopped, (await client.GetStatusAsync(CancellationToken.None)).State);

        var denied = new WfpServiceClient(_ => throw new UnauthorizedAccessException(), () => true);
        Assert.Equal(WfpServiceState.Stopped, (await denied.GetStatusAsync(CancellationToken.None)).State);
    }

    [Fact]
    public async Task Client_WhenTheServiceClosesWithoutAnAnswer_GivesStopped()
    {
        var client = new WfpServiceClient(_ => Task.FromResult<Stream?>(new ScriptedStream([])), () => true);
        Assert.Equal(WfpServiceState.Stopped, (await client.GetStatusAsync(CancellationToken.None)).State);
    }

    [Fact]
    public async Task Client_WhenTheServiceSendsBadData_GivesStopped()
    {
        var bad = new ScriptedStream([0xFF, 0xFF, 0xFF, 0x7F]);
        var client = new WfpServiceClient(_ => Task.FromResult<Stream?>(bad), () => true);
        Assert.Equal(WfpServiceState.Stopped, (await client.GetStatusAsync(CancellationToken.None)).State);
    }

    [Fact]
    public async Task Client_ThrowsOnlyWhenTheCallerCancels()
    {
        using var cts = new CancellationTokenSource();
        await cts.CancelAsync();
        var client = new WfpServiceClient(_ => Task.FromResult<Stream?>(null), () => false);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
        {
            await foreach (var unused in client.SubscribeDropsAsync(cts.Token))
            {
                _ = unused;
            }

            cts.Token.ThrowIfCancellationRequested();
        });
    }

    [Fact]
    public async Task Client_RunsTheWholeTrial_ApplyThenKeep_WithoutASecondAdminCall()
    {
        using var f = new WfpServiceTests.Fixture();
        using var monitor = new DropMonitor(() => new WfpServiceTests.FakeSource());
        var admin = await StartServerAsync(f, monitor, ServiceAccess.Admin);
        var user = await StartServerAsync(f, monitor, ServiceAccess.User);
        var bridge = new WfpServiceAdminBridge(Connector(admin.Name));
        var client = new WfpServiceClient(Connector(user.Name), () => true);

        var outcome = Assert.IsType<ApplyOutcome>(await bridge.SendAsync(new ApplyWfpPlanRequest(WfpServiceTests.AddOne(), 30), CancellationToken.None));

        var (state, status) = await client.GetStatusAsync(CancellationToken.None);
        Assert.Equal(WfpServiceState.Running, state);
        Assert.True(status!.TransactionActive);

        var wrong = await client.KeepAsync("wrong", CancellationToken.None);
        Assert.Equal(ServiceErrors.BadToken, Assert.IsType<ErrorResponse>(wrong.Message).Code);

        var kept = await client.KeepAsync(outcome.ConfirmToken!, CancellationToken.None);
        Assert.IsType<OkResponse>(kept.Message);
        var (_, rules) = await client.GetRulesAsync(CancellationToken.None);
        Assert.Equal([WfpServiceTests.Rule(WfpServiceTests.RuleOne)], rules);

        foreach (var server in new[] { admin, user })
        {
            await server.Stop.CancelAsync();
            await server.Run.WaitAsync(TimeSpan.FromSeconds(10));
            server.Stop.Dispose();
        }
    }

    [Fact]
    public async Task Client_Rollback_EndsTheTrial()
    {
        using var f = new WfpServiceTests.Fixture();
        using var monitor = new DropMonitor(() => new WfpServiceTests.FakeSource());
        var user = await StartServerAsync(f, monitor, ServiceAccess.User);
        var client = new WfpServiceClient(Connector(user.Name), () => true);
        var outcome = await f.ApplyAsync();

        Assert.IsType<OkResponse>((await client.RollbackAsync(outcome.ConfirmToken!, CancellationToken.None)).Message);

        Assert.Equal(1, f.Engine.Aborts);
        await user.Stop.CancelAsync();
        await user.Run.WaitAsync(TimeSpan.FromSeconds(10));
        user.Stop.Dispose();
    }

    [Fact]
    public async Task Client_ReadsDropEvents_UntilTheCallerCancels()
    {
        using var f = new WfpServiceTests.Fixture();
        WfpServiceTests.FakeSource? source = null;
        using var monitor = new DropMonitor(() => source = new WfpServiceTests.FakeSource());
        monitor.SetEnabled(true);
        var user = await StartServerAsync(f, monitor, ServiceAccess.User);
        var client = new WfpServiceClient(Connector(user.Name), () => true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var received = new List<FirewallDropEvent>();
        var reader = Task.Run(async () =>
        {
            await foreach (var item in client.SubscribeDropsAsync(cts.Token))
            {
                received.Add(item);
                if (received.Count == 2)
                {
                    break;
                }
            }
        });

        for (var i = 0; i < 50 && !reader.IsCompleted; i++)
        {
            source!.Publish(new FirewallDropEvent(DateTimeOffset.UnixEpoch, false, 6, null, 0, null, i + 1, null, 0));
            await Task.Delay(50);
        }

        await reader.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(2, received.Count);
        await user.Stop.CancelAsync();
        await user.Run.WaitAsync(TimeSpan.FromSeconds(10));
        user.Stop.Dispose();
    }

    [Fact]
    public async Task Client_DropSubscription_EndsWhenTheServiceDoesNotAnswer()
    {
        var client = new WfpServiceClient(_ => Task.FromResult<Stream?>(null), () => false);
        var count = 0;
        await foreach (var unused in client.SubscribeDropsAsync(CancellationToken.None))
        {
            _ = unused;
            count++;
        }

        Assert.Equal(0, count);
    }
}
