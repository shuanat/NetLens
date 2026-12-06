using System.Net;
using System.Threading.Channels;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.WindowsFilteringPlatform;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>
/// Reads the drop events of the Windows Filtering Platform. The native callback only writes to a bounded buffer.
/// The source turns the packet drop audit on while it runs and restores the earlier setting when it stops.
/// </summary>
public sealed unsafe class WfpDropEventSource : IFirewallEventSource
{
    private const uint DirectionInbound = 0x3945;

    private readonly DropEventBuffer _buffer = new();
    private readonly IAuditPolicy _audit;
    private readonly string? _auditRecoveryFile;
    private readonly FWPM_NET_EVENT_CALLBACK4 _callback; // The field keeps the delegate alive for the native code.
    private FwpmEngineClose0SafeHandle? _engine;
    private HANDLE _subscription;
    private PacketDropAuditScope? _auditScope;

    public WfpDropEventSource(IAuditPolicy? audit = null, string? auditRecoveryFile = null)
    {
        _audit = audit ?? new NativeAuditPolicy();
        _auditRecoveryFile = auditRecoveryFile;
        _callback = OnEvent;
    }

    public ChannelReader<FirewallDropEvent> Events => _buffer.Reader;

    public void Start()
    {
        if (_engine is not null)
        {
            throw new InvalidOperationException("The source is already started.");
        }

        _auditScope = new PacketDropAuditScope(_audit, _auditRecoveryFile);
        try
        {
            FWPM_ENGINE_HANDLE raw;
            NativeWfpApi.Check(PInvoke.FwpmEngineOpen0(default, 0xFFFFFFFF, null, null, &raw), "FwpmEngineOpen0");
            _engine = new FwpmEngineClose0SafeHandle(raw, ownsHandle: true);

            var subscription = default(FWPM_NET_EVENT_SUBSCRIPTION0);
            HANDLE handle;
            NativeWfpApi.Check(PInvoke.FwpmNetEventSubscribe4(raw, &subscription, _callback, null, &handle), "FwpmNetEventSubscribe4");
            _subscription = handle;
        }
        catch
        {
            Stop();
            throw;
        }
    }

    public void Dispose()
    {
        Stop();
        _buffer.Complete();
    }

    private void Stop()
    {
        if (_engine is { IsClosed: false } engine)
        {
            if (!_subscription.IsNull)
            {
                _ = PInvoke.FwpmNetEventUnsubscribe0(new FWPM_ENGINE_HANDLE(engine.DangerousGetHandle()), _subscription);
                _subscription = default;
            }

            engine.Dispose();
        }

        _engine = null;
        _auditScope?.Dispose();
        _auditScope = null;
    }

    private void OnEvent(void* context, FWPM_NET_EVENT5* item)
    {
        try
        {
            if (item == null || item->type != FWPM_NET_EVENT_TYPE.FWPM_NET_EVENT_TYPE_CLASSIFY_DROP)
            {
                return;
            }

            var header = item->header;
            var drop = item->Anonymous.classifyDrop;
            var v4 = header.ipVersion == FWP_IP_VERSION.FWP_IP_VERSION_V4;
            var local = Address(v4, header.Anonymous1.localAddrV4, header.Anonymous1.localAddrV6);
            var remote = Address(v4, header.Anonymous2.remoteAddrV4, header.Anonymous2.remoteAddrV6);
            string? app = null;
            if (header.appId.size >= 2 && header.appId.data != null)
            {
                app = new string((char*)header.appId.data, 0, (int)(header.appId.size / 2)).TrimEnd('\0');
            }

            var time = DateTimeOffset.FromFileTime((((long)header.timeStamp.dwHighDateTime) << 32) | (uint)header.timeStamp.dwLowDateTime);
            _buffer.Publish(new FirewallDropEvent(
                time.ToUniversalTime(),
                drop != null && drop->msFwpDirection == DirectionInbound,
                header.ipProtocol,
                local,
                header.localPort,
                remote,
                header.remotePort,
                app,
                drop != null ? drop->filterId : 0));
        }
        catch
        {
            // An exception must not leave a native callback. A lost event is better than a crash of the service.
        }
    }

    private static IPAddress? Address(bool v4, uint v4Value, FWP_BYTE_ARRAY16 v6Value)
    {
        if (v4)
        {
            return new IPAddress([(byte)(v4Value >> 24), (byte)(v4Value >> 16), (byte)(v4Value >> 8), (byte)v4Value]);
        }

        return new IPAddress(v6Value.byteArray16.AsSpan());
    }
}
