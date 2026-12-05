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

    public ServicePipeServer(string name, Func<PipeSecurity> security, ServiceRequestHandler handler)
    {
        _name = name;
        _security = security;
        _handler = handler;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var clients = new List<Task>();
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(
                    _name, PipeDirection.InOut, MaxInstances, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
                    inBufferSize: 0, outBufferSize: 0, _security());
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
