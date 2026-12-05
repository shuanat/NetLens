using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class MonitoringEventTests
{
    private static NetworkOsEvent Route(byte prefix, NetworkOsChange change = NetworkOsChange.Added) =>
        new(DateTimeOffset.UnixEpoch, NetworkOsEventKind.Route, change, 1, 2, null, prefix, null);

    private static NetworkOsEvent Iface(NetworkOsChange change, bool connected, ulong luid = 1) =>
        new(DateTimeOffset.UnixEpoch, NetworkOsEventKind.Interface, change, luid, 2, null, 0, connected);

    [Fact]
    public void RingBuffer_KeepsTheNewestItems_OldestFirst()
    {
        var buffer = new RingBuffer<int>(3);
        for (var i = 1; i <= 5; i++)
        {
            buffer.Add(i);
        }

        Assert.Equal([3, 4, 5], buffer.ToArray());
        Assert.Equal(3, buffer.Count);
        buffer.Clear();
        Assert.Empty(buffer.ToArray());
    }

    [Fact]
    public void Debouncer_CallsOnce_AfterTheQuietTime()
    {
        var time = new ManualTime();
        var calls = 0;
        using var debouncer = new Debouncer(time, TimeSpan.FromMilliseconds(400), () => calls++);

        debouncer.Signal();
        time.Advance(TimeSpan.FromMilliseconds(300));
        debouncer.Signal(); // Restarts the wait.
        time.Advance(TimeSpan.FromMilliseconds(300));
        Assert.Equal(0, calls);

        time.Advance(TimeSpan.FromMilliseconds(100));
        Assert.Equal(1, calls);
        time.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(1, calls);
    }

    [Fact]
    public void Detector_DefaultRouteIsSignificant_OtherRouteIsNot()
    {
        var detector = new SignificantChangeDetector();
        Assert.True(detector.IsSignificant(Route(0)));
        Assert.False(detector.IsSignificant(Route(24)));
    }

    [Fact]
    public void Detector_InterfaceConnectedFlagChange_IsSignificantOnlyWhenItChanges()
    {
        var detector = new SignificantChangeDetector();
        Assert.False(detector.IsSignificant(Iface(NetworkOsChange.Initial, connected: true)));
        Assert.False(detector.IsSignificant(Iface(NetworkOsChange.Changed, connected: true)));
        Assert.True(detector.IsSignificant(Iface(NetworkOsChange.Changed, connected: false)));
        Assert.True(detector.IsSignificant(Iface(NetworkOsChange.Removed, connected: false)));
    }

    [Fact]
    public void Source_BurstOfEvents_GivesOneChangedAfterTheQuietTime()
    {
        var time = new ManualTime();
        using var source = new NetworkEventSource(time, TimeSpan.FromMilliseconds(400));
        var changed = 0;
        var seen = new CountdownEvent(5);
        source.Changed += () => Interlocked.Increment(ref changed);
        source.EventRecorded += (_, _) => seen.Signal();
        source.StartReaderForTests();

        for (var i = 0; i < 5; i++)
        {
            source.Publish(Route(24));
        }

        Assert.True(seen.Wait(TimeSpan.FromSeconds(5)));
        time.Advance(TimeSpan.FromMilliseconds(500));
        Assert.Equal(1, changed);
        Assert.Equal(5, source.History.Count);
    }

    [Fact]
    public void Source_History_NeverGrowsBeyondTheCapacity()
    {
        var time = new ManualTime();
        using var source = new NetworkEventSource(time);
        var seen = new CountdownEvent(1);
        source.EventRecorded += (e, _) =>
        {
            if (e.PrefixLength == 99)
            {
                seen.Signal();
            }
        };
        source.StartReaderForTests();

        for (var i = 0; i < NetworkEventSource.HistoryCapacity + 300; i++)
        {
            source.Publish(Route(i == NetworkEventSource.HistoryCapacity + 299 ? (byte)99 : (byte)24));
        }

        Assert.True(seen.Wait(TimeSpan.FromSeconds(5)));
        Assert.True(source.History.Count <= NetworkEventSource.HistoryCapacity);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Source_StartAndDispose_AreCleanAndFast()
    {
        var source = new NetworkEventSource();
        source.Start();
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        source.Dispose();
        source.Dispose(); // A second call does nothing.
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3), $"Dispose took {stopwatch.Elapsed}.");
        Assert.Throws<ObjectDisposedException>(source.Start);
    }
}
