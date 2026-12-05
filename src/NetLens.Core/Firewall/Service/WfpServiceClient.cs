using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using Microsoft.Win32;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Core.Firewall.Service;

/// <summary>The state of NetLens.Service as a normal user can see it.</summary>
public enum WfpServiceState
{
    /// <summary>The service is not installed. The program works in the portable mode.</summary>
    NotInstalled,

    /// <summary>The service is installed, but its pipe does not answer.</summary>
    Stopped,

    Running,
}

/// <summary>
/// The answer of a call. <see cref="Message"/> is null when the service did not answer.
/// </summary>
public sealed record ServiceReply(WfpServiceState State, ServiceMessage? Message);

/// <summary>
/// The client of the user pipe <c>NetLensServiceUser</c>. It needs no administrator rights (N-01).
/// No call throws because the service is missing or stops (N-06): the result tells the state. Only cancellation throws.
/// </summary>
public sealed class WfpServiceClient
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan AnswerTimeout = TimeSpan.FromSeconds(15);

    private readonly Func<CancellationToken, Task<Stream?>> _connect;
    private readonly Func<bool> _isInstalled;

    public WfpServiceClient()
        : this(ConnectUserPipeAsync, IsServiceInstalled)
    {
    }

    /// <summary>Tests use this constructor. A null stream means that the pipe is not there.</summary>
    public WfpServiceClient(Func<CancellationToken, Task<Stream?>> connect, Func<bool> isInstalled)
    {
        _connect = connect;
        _isInstalled = isInstalled;
    }

    /// <summary>The service is installed when its key is in the registry. Users can read this key.</summary>
    public static bool IsServiceInstalled()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + ServiceSecurity.ServiceName);
        return key is not null;
    }

    public async Task<(WfpServiceState State, StatusResponse? Status)> GetStatusAsync(CancellationToken cancellationToken)
    {
        var reply = await CallAsync(new GetStatusRequest(), cancellationToken).ConfigureAwait(false);
        return (reply.State, reply.Message as StatusResponse);
    }

    public async Task<(WfpServiceState State, IReadOnlyList<WfpRule>? Rules)> GetRulesAsync(CancellationToken cancellationToken)
    {
        var reply = await CallAsync(new GetRulesRequest(), cancellationToken).ConfigureAwait(false);
        return (reply.State, (reply.Message as RulesResponse)?.Rules);
    }

    /// <summary>Keeps the trial rules. The token comes from <see cref="ApplyOutcome"/>. No second UAC prompt is necessary.</summary>
    public Task<ServiceReply> KeepAsync(string confirmToken, CancellationToken cancellationToken) =>
        CallAsync(new KeepRequest(confirmToken), cancellationToken);

    public Task<ServiceReply> RollbackAsync(string confirmToken, CancellationToken cancellationToken) =>
        CallAsync(new RollbackWfpRequest(confirmToken), cancellationToken);

    /// <summary>
    /// Reads drop events until the token is cancelled or the service closes the connection.
    /// When the service is not there, the sequence ends at once.
    /// </summary>
    public async IAsyncEnumerable<FirewallDropEvent> SubscribeDropsAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var stream = await TryConnectAsync(cancellationToken).ConfigureAwait(false);
        if (stream is null)
        {
            yield break;
        }

        await using (stream.ConfigureAwait(false))
        {
            if (!await TryWriteAsync(stream, new SubscribeDropsRequest(), cancellationToken).ConfigureAwait(false))
            {
                yield break;
            }

            while (true)
            {
                var message = await TryReadAsync(stream, cancellationToken).ConfigureAwait(false);
                if (message is not DropEventMessage drop)
                {
                    yield break; // The service stopped, sent an error, or sent something else.
                }

                yield return drop.Event;
            }
        }
    }

    private async Task<ServiceReply> CallAsync(ServiceMessage request, CancellationToken cancellationToken)
    {
        var stream = await TryConnectAsync(cancellationToken).ConfigureAwait(false);
        if (stream is null)
        {
            return new ServiceReply(_isInstalled() ? WfpServiceState.Stopped : WfpServiceState.NotInstalled, null);
        }

        await using (stream.ConfigureAwait(false))
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(AnswerTimeout);
            ServiceMessage? message = null;
            try
            {
                message = await TryWriteAsync(stream, request, timeout.Token).ConfigureAwait(false)
                    ? await TryReadAsync(stream, timeout.Token).ConfigureAwait(false)
                    : null;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // The service did not answer in time. The result tells that the service is not usable.
            }

            cancellationToken.ThrowIfCancellationRequested();
            return new ServiceReply(message is null ? WfpServiceState.Stopped : WfpServiceState.Running, message);
        }
    }

    private async Task<Stream?> TryConnectAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _connect(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static async Task<bool> TryWriteAsync(Stream stream, ServiceMessage request, CancellationToken cancellationToken)
    {
        try
        {
            await ServiceProtocol.WriteAsync(stream, request, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            return false;
        }
    }

    private static async Task<ServiceMessage?> TryReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            return await ServiceProtocol.ReadAsync(stream, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or ObjectDisposedException)
        {
            return null;
        }
    }

    private static async Task<Stream?> ConnectUserPipeAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(@"\\.\pipe\" + ServiceSecurity.UserPipeName))
        {
            return null; // The connect call would wait for the full time when the pipe does not exist.
        }

        var pipe = new NamedPipeClientStream(".", ServiceSecurity.UserPipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        try
        {
            await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, cancellationToken).ConfigureAwait(false);
            return pipe;
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
