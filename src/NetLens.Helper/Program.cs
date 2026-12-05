using System.Security.Principal;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Export;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Reading;

namespace NetLens.Helper;

/// <summary>
/// The helper runs with administrator rights. The UI starts it after the user confirms a plan.
/// It handles one change, then it exits. Exit codes: 0 ok, 1 plan rejected, 2 no administrator rights,
/// 3 bad arguments, 4 no client, 5 protocol error, 6 network read error.
/// </summary>
internal static class Program
{
    private const int ExitNotAdministrator = 2;
    private const int ExitBadArguments = 3;
    private const int ExitNoClient = 4;

    private static async Task<int> Main(string[] args)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            return ExitNotAdministrator;
        }

        if (!TryParse(args, out var pipeName, out var clientSid, out var clientProcessId))
        {
            return ExitBadArguments;
        }

        await using var pipe = HelperPipe.CreateServer(pipeName, clientSid);
        try
        {
            using var wait = new CancellationTokenSource(HelperPipe.ConnectTimeout);
            await HelperPipe.AcceptClientAsync(pipe, clientProcessId, wait.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return ExitNoClient;
        }

        var builder = new NetworkSnapshotBuilder(
            new IpHelperAdapterReader(),
            new PersistentAwareRouteReader(new IpHelperRouteReader(), new CimPersistentRouteSource()));
        var host = new HelperHost(builder.Capture, new WindowsMutationBackend(), wfpBridge: new WfpServiceAdminBridge());
        return await host.RunAsync(pipe, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>The arguments are exactly: --pipe NAME --client-sid SID --client-pid PID. Anything else is refused.</summary>
    private static bool TryParse(string[] args, out string pipeName, out SecurityIdentifier clientSid, out uint clientProcessId)
    {
        pipeName = string.Empty;
        clientSid = null!;
        clientProcessId = 0;
        if (args is not ["--pipe", var name, "--client-sid", var sid, "--client-pid", var pid]
            || !HelperPipe.IsValidName(name)
            || !uint.TryParse(pid, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out clientProcessId)
            || clientProcessId == 0)
        {
            return false;
        }

        try
        {
            clientSid = new SecurityIdentifier(sid);
        }
        catch (ArgumentException)
        {
            return false;
        }

        pipeName = name;
        return true;
    }
}
