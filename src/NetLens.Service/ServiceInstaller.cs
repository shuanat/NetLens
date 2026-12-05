using System.Diagnostics;
using System.ServiceProcess;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Service;

/// <summary>Installs and removes the service with <c>sc.exe</c>. All arguments are constants or the path of this program.</summary>
internal static class ServiceInstaller
{
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(30);

    public static int Install()
    {
        var path = Environment.ProcessPath;
        if (string.IsNullOrEmpty(path) || path.Contains('"', StringComparison.Ordinal))
        {
            Console.Error.WriteLine("The path of the program is not valid.");
            return 1;
        }

        ServiceSecurity.EnsureDataDirectory(ServiceSecurity.DataDirectory);
        var name = ServiceSecurity.ServiceName;
        var code = Sc($"create {name} binPath= \"{path}\" start= auto obj= LocalSystem DisplayName= \"NetLens Service\"");
        if (code != 0)
        {
            return code;
        }

        _ = Sc($"description {name} \"Applies and keeps the firewall rules of NetLens.\"");
        _ = Sc($"failure {name} reset= 86400 actions= restart/5000");
        using var controller = new ServiceController(name);
        controller.Start();
        controller.WaitForStatus(ServiceControllerStatus.Running, StopTimeout);
        return 0;
    }

    /// <summary>Stops the service, deletes all WFP objects of NetLens (T-22), then deletes the service and the state file.</summary>
    public static async Task<int> UninstallAsync()
    {
        var name = ServiceSecurity.ServiceName;
        try
        {
            using var controller = new ServiceController(name);
            if (controller.Status != ServiceControllerStatus.Stopped)
            {
                controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, StopTimeout);
            }
        }
        catch (InvalidOperationException)
        {
            // The service is not installed. The cleanup of the WFP objects still runs.
        }

        using (var engine = new WfpEngine(new NativeWfpApi()))
        {
            await engine.RemoveAllNetLensObjectsAsync().ConfigureAwait(false);
        }

        new WfpStateStore(ServiceSecurity.StatePath).Delete();
        var code = Sc($"delete {name}");
        return code is 0 or 1060 ? 0 : code; // 1060: the service does not exist.
    }

    private static int Sc(string arguments)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"), arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
        };
        using var process = Process.Start(info) ?? throw new InvalidOperationException("sc.exe did not start.");
        process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        return process.ExitCode;
    }
}
