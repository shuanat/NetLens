using System.IO.Pipes;

namespace NetLens.Core.Firewall.Service;

/// <summary>Accepts clients on one named pipe. Each client has its own task. The server keeps no client path or client data.</summary>
public sealed class ServicePipeServer
{
    public const int MaxInstances = 8;
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromSeconds(30);

    private readonly string _name;
    private readonly Func<PipeSecurity> _security;
    private readonly ServiceRequestHandler _handler;
    private NamedPipeServerStream? _first;

    public ServicePipeServer(string name, Func<PipeSecurity> security, ServiceRequestHandler handler)
    {
        _name = name;
        _security = security;
        _handler = handler;
    }

    /// <summary>
    /// Makes the first instance of the pipe and fails if another process already uses the name.
    /// A process that holds the name before the service starts could answer the clients in place of the service.
    /// The service must call this before <see cref="RunAsync"/>.
    /// </summary>
    public void Claim() => _first = Create(PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance);

    private NamedPipeServerStream Create(PipeOptions options) =>
        NamedPipeServerStreamAcl.Create(_name, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte, options, inBufferSize: 0, outBufferSize: 0, _security());

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var clients = new List<Task>();
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = Interlocked.Exchange(ref _first, null) ?? Create(PipeOptions.Asynchronous);
            }
            catch (IOException)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200), cancellationToken).ConfigureAwait(false);
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch (IOException)
            {
                // A client connected and left at once. This must not stop the server for all other clients.
                await pipe.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            clients.RemoveAll(t => t.IsCompleted);
            clients.Add(ServeAsync(pipe, cancellationToken));
        }

        await Task.WhenAll(clients).ConfigureAwait(false);
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken cancellationToken)
    {
        await using (pipe.ConfigureAwait(false))
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    using var read = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    read.CancelAfter(IdleTimeout);
                    var request = await ServiceProtocol.ReadAsync(pipe, read.Token).ConfigureAwait(false);
                    if (request is null)
                    {
                        return;
                    }

                    await foreach (var response in _handler.HandleAsync(request, cancellationToken).ConfigureAwait(false))
                    {
                        await ServiceProtocol.WriteAsync(pipe, response, cancellationToken).ConfigureAwait(false);
                    }
                }
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidDataException or ObjectDisposedException)
            {
                // The client left, sent bad data, or was idle. The server closes this connection only.
            }
        }
    }
}
