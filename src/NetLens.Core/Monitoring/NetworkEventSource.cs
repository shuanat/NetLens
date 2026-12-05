using System.Threading.Channels;
using NetLens.Core.Native;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.IpHelper;

namespace NetLens.Core.Monitoring;

/// <summary>
/// Subscribes to the notifications of the operating system about routes, interfaces, and addresses (F-23).
/// The native callback only copies a small event into a bounded channel.
/// A reader task keeps the events in a ring buffer and raises <see cref="Changed"/> after a quiet time.
/// </summary>
public sealed class NetworkEventSource : IDisposable
{
    public const int HistoryCapacity = 1000;
    public static readonly TimeSpan DefaultQuietTime = TimeSpan.FromMilliseconds(400);

    private readonly TimeProvider time;
    private readonly Channel<NetworkOsEvent> channel =
        Channel.CreateBounded<NetworkOsEvent>(new BoundedChannelOptions(256)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });
    private readonly RingBuffer<NetworkOsEvent> history = new(HistoryCapacity);
    private readonly Debouncer debouncer;
    private readonly SignificantChangeDetector detector = new();
    private readonly List<HANDLE> handles = [];

    // The fields keep the delegates alive until CancelMibChangeNotify2 ends.
    private PIPFORWARD_CHANGE_CALLBACK? routeCallback;
    private PIPINTERFACE_CHANGE_CALLBACK? interfaceCallback;
    private PUNICAST_IPADDRESS_CHANGE_CALLBACK? addressCallback;

    private Task? reader;
    private bool disposed;

    public NetworkEventSource(TimeProvider? time = null, TimeSpan? quietTime = null)
    {
        this.time = time ?? TimeProvider.System;
        debouncer = new Debouncer(this.time, quietTime ?? DefaultQuietTime, () => Changed?.Invoke());
    }

    /// <summary>Raised after a burst of events ends. Call it from any thread. Read the network again in the handler.</summary>
    public event Action? Changed;

    /// <summary>Raised for each event. The flag says if the event is significant (F-24).</summary>
    public event Action<NetworkOsEvent, bool>? EventRecorded;

    public IReadOnlyList<NetworkOsEvent> History => history.ToArray();

    public void ClearHistory() => history.Clear();

    /// <summary>Start the 3 subscriptions. Call it one time.</summary>
    public unsafe void Start()
    {
        ObjectDisposedException.ThrowIf(disposed, this);
        if (routeCallback is not null)
        {
            throw new InvalidOperationException("The source is already started.");
        }

        StartReader();
        routeCallback = OnRoute;
        interfaceCallback = OnInterface;
        addressCallback = OnAddress;
        try
        {
            HANDLE h;
            Check(PInvoke.NotifyRouteChange2(0, routeCallback, null, false, &h));
            handles.Add(h);
            Check(PInvoke.NotifyIpInterfaceChange(0, interfaceCallback, null, false, &h));
            handles.Add(h);
            Check(PInvoke.NotifyUnicastIpAddressChange(0, addressCallback, null, false, &h));
            handles.Add(h);
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;

        // Cancel first. CancelMibChangeNotify2 waits for running callbacks, so this thread must not hold a lock they need.
        foreach (var h in handles)
        {
            PInvoke.CancelMibChangeNotify2(h);
        }

        handles.Clear();
        channel.Writer.TryComplete();
        reader?.Wait(TimeSpan.FromSeconds(5));
        debouncer.Dispose();
        routeCallback = null;
        interfaceCallback = null;
        addressCallback = null;
    }

    /// <summary>Start only the reader task, with no subscription. <see cref="Start"/> calls it. The tests call it alone.</summary>
    internal void StartReader() => reader ??= Task.Run(ReadLoopAsync);

    /// <summary>Put an event in the stream as if the operating system sent it. The tests use it.</summary>
    internal void Publish(NetworkOsEvent e) => channel.Writer.TryWrite(e);

    private static void Check(WIN32_ERROR status)
    {
        if (status != WIN32_ERROR.NO_ERROR)
        {
            throw new InvalidOperationException($"A change notification call returned {(uint)status}.");
        }
    }

    private async Task ReadLoopAsync()
    {
        await foreach (var e in channel.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            var significant = detector.IsSignificant(e);
            if (e.Change == NetworkOsChange.Initial)
            {
                continue;
            }

            history.Add(e);
            debouncer.Signal();
            try
            {
                EventRecorded?.Invoke(e, significant);
            }
            catch (Exception)
            {
                // A faulty handler must not stop the stream of events.
            }
        }
    }

    // The 3 callbacks run on a thread of the system. They must be fast and must not call IP Helper functions.
    private unsafe void OnRoute(void* context, MIB_IPFORWARD_ROW2* row, MIB_NOTIFICATION_TYPE type)
    {
        if (row is null)
        {
            return;
        }

        var (address, _) = SockAddrHelper.Parse(row->DestinationPrefix.Prefix);
        channel.Writer.TryWrite(new NetworkOsEvent(
            time.GetUtcNow(), NetworkOsEventKind.Route, (NetworkOsChange)type,
            row->InterfaceLuid.Value, (ushort)row->DestinationPrefix.Prefix.si_family, address,
            row->DestinationPrefix.PrefixLength, null));
    }

    private unsafe void OnInterface(void* context, MIB_IPINTERFACE_ROW* row, MIB_NOTIFICATION_TYPE type)
    {
        if (row is null)
        {
            return;
        }

        channel.Writer.TryWrite(new NetworkOsEvent(
            time.GetUtcNow(), NetworkOsEventKind.Interface, (NetworkOsChange)type,
            row->InterfaceLuid.Value, (ushort)row->Family, null, 0, row->Connected));
    }

    private unsafe void OnAddress(void* context, MIB_UNICASTIPADDRESS_ROW* row, MIB_NOTIFICATION_TYPE type)
    {
        if (row is null)
        {
            return;
        }

        var (address, _) = SockAddrHelper.Parse(row->Address);
        channel.Writer.TryWrite(new NetworkOsEvent(
            time.GetUtcNow(), NetworkOsEventKind.Address, (NetworkOsChange)type,
            row->InterfaceLuid.Value, (ushort)row->Address.si_family, address,
            row->OnLinkPrefixLength, null));
    }
}
