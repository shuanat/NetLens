using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.Principal;
using NetLens.Core.Firewall.Service;
using Windows.Win32;

namespace NetLens.Core.Changes.Ipc;

/// <summary>The UI side of the helper. One object handles one change.</summary>
public sealed class HelperClient : IAsyncDisposable
{
    private const int ErrorCancelledByUser = 1223;
    private readonly Stream stream;

    /// <summary>Use an open stream. Tests use this. The UI uses <see cref="LaunchAsync"/>.</summary>
    public HelperClient(Stream stream) => this.stream = stream ?? throw new ArgumentNullException(nameof(stream));

    /// <summary>The helper must be in the folder of the application. The program never searches PATH.</summary>
    public static string HelperPath => Path.Combine(AppContext.BaseDirectory, "NetLens.Helper.exe");

    /// <summary>Start the helper with the UAC prompt and connect to its pipe. Throws <see cref="OperationCanceledException"/> if the user declines UAC.</summary>
    public static async Task<HelperClient> LaunchAsync(CancellationToken cancellationToken)
    {
        var path = HelperPath;
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("The helper file is missing.", path);
        }

        using var identity = WindowsIdentity.GetCurrent();
        var name = HelperPipe.NewName();
        var info = new ProcessStartInfo(path)
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = AppContext.BaseDirectory,
            Arguments = $"--pipe {name} --client-sid {identity.User!.Value} --client-pid {Environment.ProcessId}",
        };

        int helperProcessId;
        try
        {
            using var process = Process.Start(info);
            helperProcessId = process?.Id ?? throw new InvalidOperationException("Windows did not return the helper process. The program cannot check the pipe.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelledByUser)
        {
            throw new OperationCanceledException("The user declined the administrator prompt.", ex);
        }

        // The UAC prompt can take time. The helper itself waits only 15 seconds, and it starts to wait after the prompt.
        var pipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)HelperPipe.ConnectTimeout.TotalMilliseconds, cancellationToken).ConfigureAwait(false);

            // Another process of the same user could create a pipe with this name first. Check who the server is.
            if (ServerProcessId(pipe) != (uint)helperProcessId)
            {
                throw new InvalidOperationException("The pipe does not belong to the helper that the program started.");
            }
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return new HelperClient(pipe);
    }

    public static unsafe uint ServerProcessId(NamedPipeClientStream pipe)
    {
        uint id = 0;
        var handle = pipe.SafePipeHandle;
        var ok = PInvoke.GetNamedPipeServerProcessId(new Windows.Win32.Foundation.HANDLE(handle.DangerousGetHandle()), &id);
        return ok ? id : 0;
    }

    /// <summary>Send the operations. The answer is <see cref="Applied"/> or <see cref="PlanRejected"/>.</summary>
    public async Task<HelperMessage> ApplyAsync(IReadOnlyList<NetworkOperation> operations, TimeSpan? autoRollbackAfter, CancellationToken cancellationToken)
    {
        await HelperProtocol.WriteAsync(stream, new ApplyRequest(operations, autoRollbackAfter is { } t ? (int)Math.Ceiling(t.TotalSeconds) : null), cancellationToken).ConfigureAwait(false);
        return await HelperProtocol.ReadAsync(stream, cancellationToken).ConfigureAwait(false)
            ?? throw new EndOfStreamException("The helper closed the connection.");
    }

    /// <summary>
    /// Sends one command for the service. The helper forwards it to the control pipe and answers with <see cref="WfpServiceAnswer"/>.
    /// The helper ends after the answer, so one helper handles one command.
    /// </summary>
    public async Task<ServiceMessage> SendWfpAsync(HelperMessage request, CancellationToken cancellationToken)
    {
        if (request is not (WfpApplyRequest or WfpRemoveAllRequest or WfpSetMonitoringRequest))
        {
            throw new ArgumentException("This message is not a command for the service.", nameof(request));
        }

        await HelperProtocol.WriteAsync(stream, request, cancellationToken).ConfigureAwait(false);
        return await HelperProtocol.ReadAsync(stream, cancellationToken).ConfigureAwait(false) is WfpServiceAnswer answer
            ? answer.Message
            : throw new EndOfStreamException("The helper closed the connection before it sent the answer.");
    }

    public Task ConfirmAsync(CancellationToken cancellationToken) => HelperProtocol.WriteAsync(stream, new ConfirmRequest(), cancellationToken);

    public Task RollbackAsync(CancellationToken cancellationToken) => HelperProtocol.WriteAsync(stream, new RollbackRequest(), cancellationToken);

    /// <summary>Wait for the final result. It arrives after Confirm, Rollback, or the automatic rollback.</summary>
    public async Task<ExecutionResult> WaitForResultAsync(CancellationToken cancellationToken)
    {
        var message = await HelperProtocol.ReadAsync(stream, cancellationToken).ConfigureAwait(false);
        return message is FinalResult result
            ? result.Result
            : throw new EndOfStreamException("The helper closed the connection before it sent the result.");
    }

    /// <summary>Closing the connection before Confirm makes the helper roll back.</summary>
    public ValueTask DisposeAsync() => stream.DisposeAsync();
}
