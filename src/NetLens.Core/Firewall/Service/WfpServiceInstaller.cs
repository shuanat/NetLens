using System.ComponentModel;
using System.Diagnostics;

namespace NetLens.Core.Firewall.Service;

/// <summary>Installs or removes NetLens.Service with the UAC prompt. The UI uses it for the buttons of the service bar.</summary>
public interface IWfpServiceInstaller
{
    /// <summary>
    /// Runs <c>NetLens.Service.exe</c> with <c>--install</c> or <c>--uninstall</c> and waits for it.
    /// Returns the exit code, or null when the user declined the UAC prompt.
    /// </summary>
    Task<int?> RunAsync(string argument, CancellationToken cancellationToken);
}

public sealed class ElevatedServiceInstaller : IWfpServiceInstaller
{
    public const string Install = "--install";
    public const string Uninstall = "--uninstall";

    private const int ErrorCancelledByUser = 1223;

    /// <summary>The file must be in the folder of the program. The program never searches PATH.</summary>
    public static string ServicePath => Path.Combine(AppContext.BaseDirectory, WfpServiceAdminBridge.ServiceFileName);

    public static bool IsAllowedArgument(string? argument) => argument is Install or Uninstall;

    public async Task<int?> RunAsync(string argument, CancellationToken cancellationToken)
    {
        if (!IsAllowedArgument(argument))
        {
            throw new ArgumentException("Only --install and --uninstall are allowed.", nameof(argument));
        }

        var path = ServicePath;
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The service file is missing.", path);
        }

        // The service runs as SYSTEM and loads files from this folder. A folder that normal users can change gives them SYSTEM rights.
        if (argument == Install && ServiceSecurity.IsWritableByUsers(new DirectoryInfo(AppContext.BaseDirectory).GetAccessControl()))
        {
            throw new InvalidOperationException("Normal users can change the folder of the program. Move the program to a folder that only administrators can change, for example Program Files, and try again.");
        }

        var info = new ProcessStartInfo(path, argument)
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = AppContext.BaseDirectory,
        };
        try
        {
            using var process = Process.Start(info) ?? throw new InvalidOperationException("Windows did not start the service program.");
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            return process.ExitCode;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelledByUser)
        {
            return null;
        }
    }
}
