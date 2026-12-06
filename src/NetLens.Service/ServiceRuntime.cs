using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;
using NetLens.Core.Reading;

namespace NetLens.Service;

/// <summary>Builds the parts of the service and runs the two pipes. The Windows service and the console mode use the same class.</summary>
internal sealed class ServiceRuntime : IDisposable
{
    private static readonly TimeSpan StopTimeout = TimeSpan.FromSeconds(10);

    private readonly CancellationTokenSource _stop = new();
    private readonly WfpEngine _engine;
    private readonly WfpTransactionCoordinator _coordinator;
    private readonly DropMonitor _monitor;
    private readonly List<Task> _servers = [];

    private ServiceRuntime(WfpEngine engine, WfpTransactionCoordinator coordinator, DropMonitor monitor)
    {
        _engine = engine;
        _coordinator = coordinator;
        _monitor = monitor;
    }

    public static async Task<ServiceRuntime> StartAsync()
    {
        ServiceSecurity.EnsureDataDirectory(ServiceSecurity.DataDirectory);
        var engine = new WfpEngine(new NativeWfpApi());
        var adapters = new IpHelperAdapterReader();
        var coordinator = new WfpTransactionCoordinator(engine, new WfpStateStore(ServiceSecurity.StatePath), TimeProvider.System, adapters.ReadAdapters);
        var monitor = new DropMonitor(() => new WfpDropEventSource(auditRecoveryFile: ServiceSecurity.AuditRecoveryPath));
        var runtime = new ServiceRuntime(engine, coordinator, monitor);
        try
        {
            // A kill, a crash, or a power loss can end the service while the audit is on. The audit setting then comes back here.
            // A failure here must not stop the firewall service. The file stays, so the next start tries again.
            try
            {
                PacketDropAuditScope.RecoverAfterCrash(new NativeAuditPolicy(), ServiceSecurity.AuditRecoveryPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or WfpException)
            {
                ServiceLog.Write(ServiceSecurity.LogPath, "restore of the audit policy", ex);
            }

            await coordinator.InitializeAsync().ConfigureAwait(false);
            runtime.Listen(ServiceSecurity.AdminPipeName, ServiceSecurity.CreateAdminPipeSecurity, ServiceAccess.Admin);
            runtime.Listen(ServiceSecurity.UserPipeName, ServiceSecurity.CreateUserPipeSecurity, ServiceAccess.User);
        }
        catch
        {
            await runtime.StopAsync().ConfigureAwait(false);
            throw;
        }

        return runtime;
    }

    /// <summary>
    /// Stops the pipes, ends an active trial, and closes the audit scope (it restores the system audit policy).
    /// A trial that ends here leaves the persistent filters as they were.
    /// </summary>
    public async Task StopAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        try
        {
            await Task.WhenAll(_servers).WaitAsync(StopTimeout).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
        {
            // The pipes close when the process ends.
        }

        await _coordinator.StopAsync().ConfigureAwait(false);
        _monitor.Dispose();
        _engine.Dispose();
        _coordinator.Dispose();
    }

    public void Dispose() => _stop.Dispose();

    private void Listen(string name, Func<System.IO.Pipes.PipeSecurity> security, ServiceAccess access)
    {
        var handler = new ServiceRequestHandler(_coordinator, _monitor, access, ex => ServiceLog.Write(ServiceSecurity.LogPath, "request on pipe " + name, ex));
        var server = new ServicePipeServer(name, security, handler);
        server.Claim(); // The start fails if another process already holds the name of the pipe.
        _servers.Add(server.RunAsync(_stop.Token));
    }
}
