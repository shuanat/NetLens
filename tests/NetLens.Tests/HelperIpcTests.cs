using System.IO.Pipes;
using NetLens.Core;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class HelperProtocolTests
{
    private static async Task<HelperMessage?> RoundTrip(HelperMessage message)
    {
        using var ms = new MemoryStream();
        await HelperProtocol.WriteAsync(ms, message, CancellationToken.None);
        ms.Position = 0;
        return await HelperProtocol.ReadAsync(ms, CancellationToken.None);
    }

    [Fact]
    public async Task AllOperationTypes_SurviveRoundTrip()
    {
        NetworkOperation[] ops =
        [
            new AddRouteOperation(7, IPAddress.Parse("10.1.0.0"), 16, IPAddress.Parse("192.168.1.1"), 10, true),
            new UpdateRouteOperation(7, IPAddress.Parse("10.1.0.0"), 16, IPAddress.Parse("192.168.1.1"), 20, false),
            new DeleteRouteOperation(7, IPAddress.Parse("fe80::"), 64, IPAddress.IPv6Any, false),
            new SetInterfaceMetricOperation(7, AddressFamily.InterNetwork, null),
            new SetInterfaceMtuOperation(7, AddressFamily.InterNetworkV6, 1400),
            new SetDnsServersOperation(7, [IPAddress.Parse("1.1.1.1")]),
            new SetStaticIpOperation(7, [new(IPAddress.Parse("192.168.1.5"), 24)], IPAddress.Parse("192.168.1.1")),
            new EnableDhcpOperation(ulong.MaxValue),
        ];

        var back = Assert.IsType<ApplyRequest>(await RoundTrip(new ApplyRequest(ops, 30)));

        Assert.Equal(30, back.AutoRollbackSeconds);
        Assert.Equal(ops.Length, back.Operations.Count);
        for (var i = 0; i < ops.Length; i++)
        {
            Assert.Equal(ops[i].GetType(), back.Operations[i].GetType());
            Assert.Equal(ops[i].InterfaceLuid, back.Operations[i].InterfaceLuid);
        }

        var addBack = Assert.IsType<AddRouteOperation>(back.Operations[0]);
        Assert.Equal(IPAddress.Parse("10.1.0.0"), addBack.Destination);
        Assert.True(addBack.IsPersistent);
    }

    [Fact]
    public async Task ResultMessage_SurvivesRoundTrip()
    {
        var result = new ExecutionResult(ExecutionState.AutoRolledBack, 2, Msg.Of("E.OpFailed", 1, "boom"), [Msg.Of("E.InvalidPlan")], true);
        var back = Assert.IsType<FinalResult>(await RoundTrip(new FinalResult(result)));
        Assert.Equal(result.State, back.Result.State);
        Assert.Equal(result.ApplyError!.Args, back.Result.ApplyError!.Args);
        Assert.Equal("E.OpFailed", back.Result.ApplyError.Code);
        Assert.True(back.Result.RollbackIncomplete);
    }

    [Fact]
    public async Task CleanEnd_ReturnsNull() =>
        Assert.Null(await HelperProtocol.ReadAsync(new MemoryStream(), CancellationToken.None));

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(HelperProtocol.MaxMessageBytes + 1)]
    public async Task BadLength_IsRefused_BeforeAllocation(int length)
    {
        var bytes = BitConverter.GetBytes(length);
        await Assert.ThrowsAsync<InvalidDataException>(() => HelperProtocol.ReadAsync(new MemoryStream(bytes), CancellationToken.None));
    }

    [Fact]
    public async Task CutMessage_Throws()
    {
        var bytes = BitConverter.GetBytes(100).Concat(new byte[10]).ToArray();
        await Assert.ThrowsAsync<EndOfStreamException>(() => HelperProtocol.ReadAsync(new MemoryStream(bytes), CancellationToken.None));
    }

    [Theory]
    [InlineData("{\"type\":\"unknown\"}")]
    [InlineData("{\"type\":\"confirm\",\"extra\":1}")]
    [InlineData("{\"type\":\"apply\",\"operations\":[{\"op\":\"run\",\"command\":\"calc\"}],\"autoRollbackSeconds\":10}")]
    [InlineData("not json")]
    public async Task BadJson_ThrowsInvalidData(string json)
    {
        var payload = Encoding.UTF8.GetBytes(json);
        var bytes = BitConverter.GetBytes(payload.Length).Concat(payload).ToArray();
        await Assert.ThrowsAsync<InvalidDataException>(() => HelperProtocol.ReadAsync(new MemoryStream(bytes), CancellationToken.None));
    }

    [Fact]
    public void PipeNames_AreCheckedStrictly()
    {
        Assert.True(HelperPipe.IsValidName(HelperPipe.NewName()));
        Assert.NotEqual(HelperPipe.NewName(), HelperPipe.NewName());
        Assert.False(HelperPipe.IsValidName(null));
        Assert.False(HelperPipe.IsValidName("..\\evil"));
        Assert.False(HelperPipe.IsValidName(new string('A', 63)));
        Assert.False(HelperPipe.IsValidName(new string('g', 64)));
    }

    [Fact]
    public void PipeSecurity_GrantsOnlyClientAdministratorsAndSystem()
    {
        var client = WindowsIdentity.GetCurrent().User!;
        var rules = HelperPipe.CreateSecurity(client).GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>().Select(r => r.IdentityReference.Value).ToHashSet();

        Assert.Equal(3, rules.Count);
        Assert.Contains(client.Value, rules);
        Assert.Contains("S-1-5-32-544", rules);
        Assert.Contains("S-1-5-18", rules);
    }
}

public class HelperHostTests
{
    private static NetworkSnapshot State() => Make.Snapshot([Make.Adapter(1, dns: ["8.8.8.8"])]);

    private static readonly NetworkOperation[] GoodOps =
    [
        new SetInterfaceMtuOperation(1, AddressFamily.InterNetwork, 1400),
        new SetDnsServersOperation(1, [IPAddress.Parse("1.1.1.1")]),
    ];

    private sealed class Rig : IAsyncDisposable
    {
        private readonly NamedPipeServerStream server;
        public HelperClient Client { get; }
        public FakeBackend Backend { get; } = new();
        public FakeTimeProvider Time { get; } = new();
        public Task<int> HostTask { get; private set; } = Task.FromResult(-1);
        public NamedPipeClientStream ClientStream { get; }

        public Rig()
        {
            var name = HelperPipe.NewName();
            server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
            ClientStream = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            var accept = server.WaitForConnectionAsync();
            ClientStream.ConnectAsync(5000).GetAwaiter().GetResult();
            accept.GetAwaiter().GetResult();
            Client = new HelperClient(ClientStream);
        }

        public void StartHost() => HostTask = new HelperHost(State, Backend, Time).RunAsync(server, CancellationToken.None);

        public async ValueTask DisposeAsync()
        {
            await ClientStream.DisposeAsync();
            await server.DisposeAsync();
        }
    }

    [Fact]
    public async Task ServerProcessId_IsTheProcessThatOwnsThePipe()
    {
        await using var rig = new Rig();
        Assert.Equal((uint)Environment.ProcessId, HelperClient.ServerProcessId(rig.ClientStream));
    }

    [Fact]
    public async Task Confirm_KeepsChange()
    {
        await using var rig = new Rig();
        rig.StartHost();

        var applied = Assert.IsType<Applied>(await rig.Client.ApplyAsync(GoodOps, TimeSpan.FromSeconds(30), CancellationToken.None));
        Assert.Equal(ExecutionState.AwaitingConfirmation, applied.State);
        Assert.Equal(2, applied.PreviewCommands.Count);
        await rig.Client.ConfirmAsync(CancellationToken.None);

        var result = await rig.Client.WaitForResultAsync(CancellationToken.None);
        Assert.Equal(ExecutionState.Confirmed, result.State);
        Assert.Equal(0, await rig.HostTask);
        Assert.Equal(2, rig.Backend.Calls.Count);
    }

    [Fact]
    public async Task ExplicitRollback_UndoesChange()
    {
        await using var rig = new Rig();
        rig.StartHost();
        await rig.Client.ApplyAsync(GoodOps, TimeSpan.FromSeconds(30), CancellationToken.None);

        await rig.Client.RollbackAsync(CancellationToken.None);

        Assert.Equal(ExecutionState.RolledBack, (await rig.Client.WaitForResultAsync(CancellationToken.None)).State);
        Assert.Equal(4, rig.Backend.Calls.Count);
    }

    [Fact]
    public async Task Timer_RollsBack_AndClientGetsResult()
    {
        await using var rig = new Rig();
        rig.StartHost();
        await rig.Client.ApplyAsync(GoodOps, TimeSpan.FromSeconds(30), CancellationToken.None);

        rig.Time.Advance(TimeSpan.FromSeconds(30));

        Assert.Equal(ExecutionState.AutoRolledBack, (await rig.Client.WaitForResultAsync(CancellationToken.None)).State);
        Assert.Equal(4, rig.Backend.Calls.Count);
    }

    [Fact]
    public async Task ClientDisconnectsBeforeConfirm_HelperRollsBack_AndOnlyThenReturns()
    {
        await using var rig = new Rig();
        rig.StartHost();
        await rig.Client.ApplyAsync(GoodOps, TimeSpan.FromSeconds(30), CancellationToken.None);

        await rig.ClientStream.DisposeAsync();

        Assert.Equal(0, await rig.HostTask.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Equal(4, rig.Backend.Calls.Count);
    }

    [Fact]
    public async Task InvalidOperations_AreRejected_WithoutAnyWrite()
    {
        await using var rig = new Rig();
        rig.StartHost();

        var answer = await rig.Client.ApplyAsync([new SetInterfaceMtuOperation(1, AddressFamily.InterNetwork, 10)], TimeSpan.FromSeconds(30), CancellationToken.None);

        Assert.IsType<PlanRejected>(answer);
        Assert.Equal(1, await rig.HostTask);
        Assert.Empty(rig.Backend.Calls);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(100000)]
    public async Task RollbackTimeOutsideRange_IsRejected(int seconds)
    {
        await using var rig = new Rig();
        rig.StartHost();

        var answer = await rig.Client.ApplyAsync(GoodOps, TimeSpan.FromSeconds(seconds), CancellationToken.None);

        Assert.IsType<PlanRejected>(answer);
        Assert.Empty(rig.Backend.Calls);
    }

    [Fact]
    public async Task FirstMessageNotApply_EndsWithProtocolError()
    {
        await using var rig = new Rig();
        rig.StartHost();

        await rig.Client.ConfirmAsync(CancellationToken.None);

        Assert.Equal(HelperHost.ExitProtocolError, await rig.HostTask.WaitAsync(TimeSpan.FromSeconds(10)));
        Assert.Empty(rig.Backend.Calls);
    }

    [Fact]
    public async Task ClientCannotSendRollbackOperations()
    {
        // The request type has no field for rollback operations. A message with one is refused.
        var json = "{\"type\":\"apply\",\"operations\":[],\"autoRollbackSeconds\":10,\"rollbackOperations\":[]}";
        var payload = Encoding.UTF8.GetBytes(json);
        var bytes = BitConverter.GetBytes(payload.Length).Concat(payload).ToArray();
        await Assert.ThrowsAsync<InvalidDataException>(() => HelperProtocol.ReadAsync(new MemoryStream(bytes), CancellationToken.None));
    }

    [Fact]
    public async Task AcceptClient_AcceptsTheExpectedProcess()
    {
        var name = HelperPipe.NewName();
        await using var server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var accept = HelperPipe.AcceptClientAsync(server, (uint)Environment.ProcessId, limit.Token);
        await client.ConnectAsync(5000, limit.Token);
        await accept;
        Assert.True(server.IsConnected);
    }

    [Fact]
    public async Task AcceptClient_RefusesAnotherProcess_AndKeepsWaiting()
    {
        // This test process connects, but the helper expects another process ID. The helper must disconnect it and not talk to it.
        var name = HelperPipe.NewName();
        await using var server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var accept = HelperPipe.AcceptClientAsync(server, (uint)Environment.ProcessId + 1, limit.Token);
        await client.ConnectAsync(5000);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => accept);
        Assert.False(server.IsConnected);
    }

    [Fact]
    public async Task ClientProcessId_IsTheProcessOfTheClient()
    {
        var name = HelperPipe.NewName();
        await using var server = HelperPipe.CreateServer(name, WindowsIdentity.GetCurrent().User!);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        var wait = server.WaitForConnectionAsync();
        await client.ConnectAsync(5000);
        await wait;
        Assert.Equal((uint)Environment.ProcessId, HelperPipe.ClientProcessId(server));
    }
}
