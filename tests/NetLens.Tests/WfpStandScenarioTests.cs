using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;
using NetLens.Core.Models;

namespace NetLens.Tests;

/// <summary>
/// Scenarios for the test stand. They use the installed NetLens service and write to the real WFP.
/// They do nothing unless NETLENS_DESTRUCTIVE=1, NETLENS_STAND=1, and the process runs as administrator.
/// Run them only on the test virtual machine, never on a work machine.
/// </summary>
[Trait("Category", "Destructive")]
public sealed class WfpStandScenarioTests
{
    private static readonly IPAddress BlockedTarget = IPAddress.Parse("1.1.1.1");
    private static readonly IPAddress OtherTarget = IPAddress.Parse("1.0.0.1");

    private static bool Enabled()
    {
        if (Environment.GetEnvironmentVariable("NETLENS_DESTRUCTIVE") != "1" || Environment.GetEnvironmentVariable("NETLENS_STAND") != "1")
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static WfpServiceAdminBridge Admin() => new(async ct =>
    {
        var pipe = new NamedPipeClientStream(".", ServiceSecurity.AdminPipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(5000, ct);
        return pipe;
    });

    private static WfpRule Rule(string name, FirewallAction action, IPAddress? remote, int? port, FirewallDirection direction = FirewallDirection.Outbound) =>
        new(
            Guid.NewGuid(),
            name,
            direction,
            action,
            WfpProtocol.Tcp, // The validator needs one condition, so "block all" means all TCP.
            null,
            remote is null ? null : new WfpAddress(remote, 32),
            null,
            port is null ? null : new WfpPortRange(port.Value, port.Value),
            null,
            null);

    private static async Task<string> ApplyAndKeepAsync(WfpRule rule, bool keep)
    {
        var reply = await Admin().SendAsync(new ApplyWfpPlanRequest([new AddWfpRule(rule)], 300), CancellationToken.None);
        var outcome = Assert.IsType<ApplyOutcome>(reply);
        Assert.DoesNotContain(outcome.Issues, i => i.Severity == Severity.Error);
        var token = Assert.IsType<string>(outcome.ConfirmToken);
        if (keep)
        {
            var kept = await new WfpServiceClient().KeepAsync(token, CancellationToken.None);
            Assert.IsType<OkResponse>(kept.Message);
        }

        return token;
    }

    private static async Task RemoveAllAsync() =>
        Assert.IsType<OkResponse>(await Admin().SendAsync(new RemoveAllNetLensObjectsRequest(), CancellationToken.None));

    /// <summary>Tries a TCP connection. Returns null when it connects, else the socket error. A block gives AccessDenied at once.</summary>
    private static async Task<SocketError?> ConnectAsync(IPAddress address, int port, int timeoutMs = 4000)
    {
        using var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        using var cts = new CancellationTokenSource(timeoutMs);
        try
        {
            await socket.ConnectAsync(new IPEndPoint(address, port), cts.Token);
            return null;
        }
        catch (SocketException ex)
        {
            return ex.SocketErrorCode;
        }
        catch (OperationCanceledException)
        {
            return SocketError.TimedOut;
        }
    }

    private static (int Exit, string Output) Run(string file, string arguments)
    {
        var info = new ProcessStartInfo(file, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        using var process = Process.Start(info)!;
        var text = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, text);
    }

    private static string System32(string file) => Path.Combine(Environment.SystemDirectory, file);

    private static string WfpDump()
    {
        var path = Path.Combine(Path.GetTempPath(), "wfp-" + Guid.NewGuid().ToString("N") + ".xml");
        Run(System32("netsh.exe"), $"wfp show state file=\"{path}\"");
        var text = File.ReadAllText(path);
        File.Delete(path);
        return text;
    }

    private static int References(string dump)
    {
        var key = WfpIdentity.ProviderKey.ToString();
        var count = 0;
        for (var at = dump.IndexOf(key, StringComparison.OrdinalIgnoreCase); at >= 0; at = dump.IndexOf(key, at + key.Length, StringComparison.OrdinalIgnoreCase))
        {
            count++;
        }

        return count;
    }

    private static bool DumpHasNetLens(string dump) =>
        dump.Contains(WfpIdentity.ProviderKey.ToString(), StringComparison.OrdinalIgnoreCase)
        || dump.Contains(WfpIdentity.SubLayerKey.ToString(), StringComparison.OrdinalIgnoreCase);

    [Fact]
    public async Task T23_BlockAllRule_KeepsLoopbackAndLocalDnsOpen()
    {
        if (!Enabled())
        {
            return;
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        try
        {
            await ApplyAndKeepAsync(Rule("stand block all", FirewallAction.Block, null, null), keep: true);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            Assert.Null(await ConnectAsync(IPAddress.Loopback, port));
            var addresses = await Dns.GetHostAddressesAsync("example.com");
            Assert.NotEmpty(addresses);
        }
        finally
        {
            await RemoveAllAsync();
        }
    }

    [Fact]
    public async Task R12_NetLensAllow_DoesNotWeakenAWindowsFirewallBlock_AndNetLensBlockWorks()
    {
        if (!Enabled())
        {
            return;
        }

        const string winRule = "NetLensStandBlock";
        var netsh = System32("netsh.exe");
        Run(netsh, $"advfirewall firewall add rule name={winRule} dir=out action=block protocol=TCP remoteip={BlockedTarget} remoteport=443");
        try
        {
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            await ApplyAndKeepAsync(Rule("stand allow", FirewallAction.Allow, BlockedTarget, 443), keep: true);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            await ApplyAndKeepAsync(Rule("stand block", FirewallAction.Block, OtherTarget, 443), keep: true);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(OtherTarget, 443));
        }
        finally
        {
            Run(netsh, $"advfirewall firewall delete rule name={winRule}");
            await RemoveAllAsync();
        }
    }

    [Fact]
    public async Task T21_TrialRule_IsRemovedByTheKernelWhenTheServiceIsKilled()
    {
        if (!Enabled())
        {
            return;
        }

        try
        {
            await ApplyAndKeepAsync(Rule("stand trial", FirewallAction.Block, null, null), keep: false);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            Assert.True(References(WfpDump()) > 2);
            foreach (var process in Process.GetProcessesByName("NetLens.Service"))
            {
                process.Kill();
                process.WaitForExit();
            }

            SocketError? result = SocketError.AccessDenied;
            for (var i = 0; i < 10 && result == SocketError.AccessDenied; i++)
            {
                await Task.Delay(500);
                result = await ConnectAsync(BlockedTarget, 443);
            }

            Assert.NotEqual(SocketError.AccessDenied, result);
            // The provider and the sublayer are persistent, so two references to the provider key stay: the provider and the sublayer.
            // Every filter of NetLens adds one more reference.
            var left = References(WfpDump());
            Assert.True(left == 2, "The dump has " + left + " references to the provider key. Two are expected: the provider and the sublayer.");
        }
        finally
        {
            Run(System32("sc.exe"), "start NetLensService");
            await Task.Delay(3000);
        }
    }

    [Fact]
    public async Task F36_DropEventAppears_AndStopRestoresTheAuditPolicy()
    {
        if (!Enabled())
        {
            return;
        }

        const string audit = "Filtering Platform Packet Drop";
        var auditpol = System32("auditpol.exe");
        var before = Run(auditpol, $"/get /subcategory:\"{audit}\"").Output;
        try
        {
            Assert.IsType<OkResponse>(await Admin().SendAsync(new SetDropMonitoringRequest(true), CancellationToken.None));
            await ApplyAndKeepAsync(Rule("stand drop", FirewallAction.Block, BlockedTarget, 443), keep: true);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var found = Task.Run(async () =>
            {
                await foreach (var item in new WfpServiceClient().SubscribeDropsAsync(cts.Token))
                {
                    if (Equals(item.RemoteAddress, BlockedTarget) && item.RemotePort == 443)
                    {
                        return true;
                    }
                }

                return false;
            });
            await Task.Delay(1500);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            Assert.True(await found);
        }
        finally
        {
            await Admin().SendAsync(new SetDropMonitoringRequest(false), CancellationToken.None);
            await RemoveAllAsync();
        }

        Assert.Equal(before, Run(auditpol, $"/get /subcategory:\"{audit}\"").Output);
    }

    [Fact]
    public async Task F36_StoppingTheServiceDuringMonitoring_RestoresTheAuditPolicy()
    {
        if (!Enabled())
        {
            return;
        }

        const string audit = "Filtering Platform Packet Drop";
        var auditpol = System32("auditpol.exe");
        var before = Run(auditpol, $"/get /subcategory:\"{audit}\"").Output;
        try
        {
            Assert.IsType<OkResponse>(await Admin().SendAsync(new SetDropMonitoringRequest(true), CancellationToken.None));
            Assert.NotEqual(before, Run(auditpol, $"/get /subcategory:\"{audit}\"").Output);
            Run(System32("sc.exe"), "stop NetLensService");
            await Task.Delay(5000);
            Assert.Equal(before, Run(auditpol, $"/get /subcategory:\"{audit}\"").Output);
        }
        finally
        {
            Run(System32("sc.exe"), "start NetLensService");
            await Task.Delay(3000);
        }
    }

    [Fact]
    public async Task T23_CriticalGroup_HasDhcpRdpAndIcmpV6_AfterAKeptRule()
    {
        if (!Enabled())
        {
            return;
        }

        try
        {
            await ApplyAndKeepAsync(Rule("stand critical", FirewallAction.Block, null, null), keep: true);
            var api = new NativeWfpApi();
            using var session = api.Open(dynamic: false);
            var critical = session.EnumFilters()
                .Select(f => WfpJson.DeserializeRule(f.ProviderData))
                .Where(r => CriticalWhitelistBuilder.IsCriticalId(r.Id))
                .ToList();
            Assert.All(critical, r => Assert.Equal(FirewallAction.Allow, r.Action));
            Assert.Contains(critical, r => r.Protocol == WfpProtocol.Udp && r.LocalPort == new WfpPortRange(68, 68) && r.RemotePort == new WfpPortRange(67, 67));
            Assert.Contains(critical, r => r.Protocol == WfpProtocol.Tcp && r.Direction == FirewallDirection.Inbound && r.LocalPort == new WfpPortRange(3389, 3389));
            Assert.Contains(critical, r => r.Protocol == WfpProtocol.IcmpV6);
            Assert.Contains(critical, r => r.RemoteAddress is { } a && IPAddress.IsLoopback(a.Address));
        }
        finally
        {
            await RemoveAllAsync();
        }
    }

    [Fact]
    public async Task F36_KillDuringMonitoring_RestoresTheAuditPolicyAtTheNextStart()
    {
        if (!Enabled())
        {
            return;
        }

        const string audit = "Filtering Platform Packet Drop";
        var auditpol = System32("auditpol.exe");
        var before = Run(auditpol, $"/get /subcategory:\"{audit}\"").Output;
        try
        {
            Assert.IsType<OkResponse>(await Admin().SendAsync(new SetDropMonitoringRequest(true), CancellationToken.None));
            foreach (var process in Process.GetProcessesByName("NetLens.Service"))
            {
                process.Kill();
                process.WaitForExit();
            }

            Assert.NotEqual(before, Run(auditpol, $"/get /subcategory:\"{audit}\"").Output); // The kill left the audit on.
            Run(System32("sc.exe"), "start NetLensService");
            await Task.Delay(4000);
            Assert.Equal(before, Run(auditpol, $"/get /subcategory:\"{audit}\"").Output);
        }
        finally
        {
            Run(System32("sc.exe"), "start NetLensService");
            await Task.Delay(2000);
        }
    }

    [Fact]
    public async Task Persist_KeptRule_SurvivesAServiceRestart()
    {
        if (!Enabled())
        {
            return;
        }

        try
        {
            await ApplyAndKeepAsync(Rule("stand persist", FirewallAction.Block, BlockedTarget, 443), keep: true);
            Run(System32("sc.exe"), "stop NetLensService");
            await Task.Delay(4000);
            Assert.Equal(SocketError.AccessDenied, await ConnectAsync(BlockedTarget, 443));
            Run(System32("sc.exe"), "start NetLensService");
            await Task.Delay(4000);
            var (state, rules) = await new WfpServiceClient().GetRulesAsync(CancellationToken.None);
            Assert.Equal(WfpServiceState.Running, state);
            Assert.Contains(rules!, r => r.Name == "stand persist");
        }
        finally
        {
            await RemoveAllAsync();
        }
    }

    [Fact]
    public async Task T22_RemoveAllThenUninstall_LeavesNoObjects()
    {
        if (!Enabled())
        {
            return;
        }

        await ApplyAndKeepAsync(Rule("stand clean", FirewallAction.Block, OtherTarget, 443), keep: true);
        await RemoveAllAsync();
        Assert.False(DumpHasNetLens(WfpDump()));
        var uninstall = Run(Path.Combine(AppContext.BaseDirectory, "..", "app", "NetLens.Service.exe"), "--uninstall");
        Assert.Equal(0, uninstall.Exit);
        Assert.False(DumpHasNetLens(WfpDump()));
        Assert.False(File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetLens", "wfp-state.json")));
        Assert.Contains("1060", Run(System32("sc.exe"), "query NetLensService").Output, StringComparison.Ordinal);
    }
}
