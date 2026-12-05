using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using NetLens.Core.Changes.Ipc;

namespace NetLens.Core.Firewall.Service;

/// <summary>Sends one command to the control pipe of NetLens.Service. <c>NetLens.Helper</c> uses it after the UAC prompt.</summary>
public interface IWfpServiceBridge
{
    Task<ServiceMessage> SendAsync(ServiceMessage request, CancellationToken cancellationToken);
}

/// <summary>
/// The bridge to the pipe <c>NetLensServiceAdmin</c>. The helper runs with administrator rights, so it checks who owns the pipe:
/// the server process must run the file <c>NetLens.Service.exe</c> in the folder of the helper. This stops a process
/// that makes the pipe before the service starts.
/// </summary>
public sealed class WfpServiceAdminBridge : IWfpServiceBridge
{
    public const string ServiceFileName = "NetLens.Service.exe";
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan AnswerTimeout = TimeSpan.FromSeconds(60);

    private readonly Func<CancellationToken, Task<Stream?>> _connect;

    public WfpServiceAdminBridge()
        : this(ConnectAdminPipeAsync)
    {
    }

    /// <summary>Tests use this constructor with their own stream. A null stream means that the service is not available.</summary>
    public WfpServiceAdminBridge(Func<CancellationToken, Task<Stream?>> connect) => _connect = connect;

    /// <summary>True when the path is the service file in the folder of the program.</summary>
    public static bool IsServiceImage(string? imagePath, string baseDirectory) =>
        !string.IsNullOrEmpty(imagePath)
        && string.Equals(Path.GetFullPath(imagePath), Path.GetFullPath(Path.Combine(baseDirectory, ServiceFileName)), StringComparison.OrdinalIgnoreCase);

    public async Task<ServiceMessage> SendAsync(ServiceMessage request, CancellationToken cancellationToken)
    {
        var stream = await _connect(cancellationToken).ConfigureAwait(false);
        if (stream is null)
        {
            return new ErrorResponse(ServiceErrors.Unavailable);
        }

        await using (stream.ConfigureAwait(false))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(AnswerTimeout);
            await ServiceProtocol.WriteAsync(stream, request, timeout.Token).ConfigureAwait(false);
            return await ServiceProtocol.ReadAsync(stream, timeout.Token).ConfigureAwait(false)
                ?? throw new EndOfStreamException("The service closed the connection.");
        }
    }

    private static async Task<Stream?> ConnectAdminPipeAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(@"\\.\pipe\" + ServiceSecurity.AdminPipeName))
        {
            return null;
        }

        var pipe = new NamedPipeClientStream(".", ServiceSecurity.AdminPipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, cancellationToken).ConfigureAwait(false);
            var pid = HelperClient.ServerProcessId(pipe);
            string? image = null;
            try
            {
                using var process = Process.GetProcessById((int)pid);
                image = process.MainModule?.FileName;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // The process ended or cannot be read. The check below fails.
            }

            if (pid == 0 || !IsServiceImage(image, AppContext.BaseDirectory))
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            return pipe;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException)
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            return null;
        }
    }
}
