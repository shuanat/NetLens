using System.Net;
using System.Security.Principal;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

/// <summary>
/// These tests write to the real Windows Filtering Platform. Run them only on a clean test machine.
/// They do nothing unless the environment variable NETLENS_DESTRUCTIVE is 1 and the process runs as administrator.
/// </summary>
[Trait("Category", "Destructive")]
public sealed class WfpNativeDestructiveTests
{
    private static bool Enabled()
    {
        if (Environment.GetEnvironmentVariable("NETLENS_DESTRUCTIVE") != "1")
        {
            return false;
        }

        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    [Fact]
    public async Task TrialAbort_KeepsTheStoreEmpty_AndCommitThenRemoveAll_LeavesNothing()
    {
        if (!Enabled())
        {
            return;
        }

        var rule = new WfpRule(
            Guid.NewGuid(),
            "NetLens test",
            FirewallDirection.Outbound,
            FirewallAction.Block,
            WfpProtocol.Tcp,
            null,
            new WfpAddress(IPAddress.Parse("198.51.100.1"), 32),
            null,
            new WfpPortRange(44444, 44444),
            null,
            null);
        using var engine = new WfpEngine(new NativeWfpApi());
        try
        {
            await engine.ApplyDynamicAsync([rule], CriticalWhitelistBuilder.Build([]));
            await engine.AbortDynamicAsync();
            Assert.Empty(await engine.ReadPersistentRulesAsync());

            await engine.ApplyDynamicAsync([rule], CriticalWhitelistBuilder.Build([]));
            await engine.CommitPersistentAsync();
            Assert.Equal([rule], await engine.ReadPersistentRulesAsync());
        }
        finally
        {
            await engine.RemoveAllNetLensObjectsAsync();
        }

        Assert.Empty(await engine.ReadPersistentRulesAsync());
    }
}
