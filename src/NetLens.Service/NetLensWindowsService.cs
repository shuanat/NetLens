using System.ServiceProcess;
using NetLens.Core.Firewall.Service;

namespace NetLens.Service;

/// <summary>The Windows service. It runs as LocalSystem.</summary>
internal sealed class NetLensWindowsService : ServiceBase
{
    private ServiceRuntime? _runtime;

    public NetLensWindowsService()
    {
        ServiceName = ServiceSecurity.ServiceName;
        CanStop = true;
        CanShutdown = true;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            _runtime = ServiceRuntime.StartAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            ServiceLog.Write(ServiceSecurity.LogPath, "start of the service", ex);
            throw;
        }
    }

    protected override void OnStop() => StopRuntime();

    protected override void OnShutdown() => StopRuntime();

    private void StopRuntime()
    {
        var runtime = Interlocked.Exchange(ref _runtime, null);
        if (runtime is not null)
        {
            runtime.StopAsync().GetAwaiter().GetResult();
            runtime.Dispose();
        }
    }
}
