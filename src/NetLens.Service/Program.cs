using System.Security.Principal;
using System.ServiceProcess;

namespace NetLens.Service;

/// <summary>
/// Without arguments the program runs as a Windows service. Arguments: --install, --uninstall, --console.
/// Exit codes: 0 ok, 2 no administrator rights, 3 bad arguments.
/// </summary>
internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 0)
        {
            ServiceBase.Run(new NetLensWindowsService());
            return 0;
        }

        if (args.Length != 1 || args[0] is not ("--install" or "--uninstall" or "--console"))
        {
            Console.Error.WriteLine("Use one argument: --install, --uninstall, or --console.");
            return 3;
        }

        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.Error.WriteLine("Administrator rights are necessary.");
            return 2;
        }

        switch (args[0])
        {
            case "--install":
                return ServiceInstaller.Install();
            case "--uninstall":
                return await ServiceInstaller.UninstallAsync().ConfigureAwait(false);
            default:
                return await RunConsoleAsync().ConfigureAwait(false);
        }
    }

    private static async Task<int> RunConsoleAsync()
    {
        using var runtime = await ServiceRuntime.StartAsync().ConfigureAwait(false);
        Console.WriteLine("NetLens.Service runs in the console. Press Ctrl+C to stop.");
        using (var done = new ManualResetEventSlim())
        {
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                done.Set();
            };
            done.Wait();
        }

        await runtime.StopAsync().ConfigureAwait(false);
        return 0;
    }
}
