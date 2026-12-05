namespace NetLens.Core.Monitoring;

/// <summary>Speed of one interface between two readings. Bytes and packets for each second.</summary>
public readonly record struct TrafficSample(DateTimeOffset Time, double RxBytesPerSecond, double TxBytesPerSecond, double RxPacketsPerSecond, double TxPacketsPerSecond);

/// <summary>
/// Turns counters into speed (F-20). The caller calls <see cref="Sample"/> about one time each second.
/// The sampler keeps a ring buffer of fixed size for each interface.
/// </summary>
public sealed class TrafficSampler
{
    public const int HistoryCapacity = 300;

    private readonly IInterfaceCounterReader reader;
    private readonly TimeProvider time;
    private readonly Dictionary<ulong, (InterfaceCounters Counters, DateTimeOffset Time)> previous = [];
    private readonly Dictionary<ulong, RingBuffer<TrafficSample>> history = [];
    private readonly object gate = new();

    public TrafficSampler(IInterfaceCounterReader reader, TimeProvider? time = null)
    {
        this.reader = reader;
        this.time = time ?? TimeProvider.System;
    }

    /// <summary>Read the counters now and add one sample for each interface.</summary>
    public void Sample()
    {
        var counters = reader.Read();
        var now = time.GetUtcNow();
        lock (gate)
        {
            var seen = new HashSet<ulong>();
            foreach (var c in counters)
            {
                seen.Add(c.InterfaceLuid);
                if (!history.TryGetValue(c.InterfaceLuid, out var buffer))
                {
                    buffer = new RingBuffer<TrafficSample>(HistoryCapacity);
                    history[c.InterfaceLuid] = buffer;
                }

                if (previous.TryGetValue(c.InterfaceLuid, out var p))
                {
                    buffer.Add(Calculate(p.Counters, p.Time, c, now));
                }
                else if (buffer.Count == 0)
                {
                    // A new interface has no earlier reading: its first speed is 0.
                    buffer.Add(new TrafficSample(now, 0, 0, 0, 0));
                }

                // After ResetBaseline the buffer keeps its history, and this reading only sets a new start.
                previous[c.InterfaceLuid] = (c, now);
            }

            // An interface that went away loses its old reading, so a new interface with the same LUID starts at 0.
            foreach (var luid in previous.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                previous.Remove(luid);
                history.Remove(luid);
            }
        }
    }

    /// <summary>
    /// Forget the last readings but keep the history. Call it before a long pause ends,
    /// so the first speed does not average the counters over the whole pause.
    /// </summary>
    public void ResetBaseline()
    {
        lock (gate)
        {
            previous.Clear();
        }
    }

    public IReadOnlyList<TrafficSample> History(ulong interfaceLuid)
    {
        lock (gate)
        {
            return history.TryGetValue(interfaceLuid, out var buffer) ? buffer.ToArray() : [];
        }
    }

    public IReadOnlyList<ulong> Interfaces
    {
        get
        {
            lock (gate)
            {
                return [.. history.Keys];
            }
        }
    }

    internal static TrafficSample Calculate(InterfaceCounters before, DateTimeOffset beforeTime, InterfaceCounters after, DateTimeOffset afterTime)
    {
        var seconds = (afterTime - beforeTime).TotalSeconds;
        if (seconds <= 0)
        {
            return new TrafficSample(afterTime, 0, 0, 0, 0);
        }

        return new TrafficSample(
            afterTime,
            Rate(before.InOctets, after.InOctets, seconds),
            Rate(before.OutOctets, after.OutOctets, seconds),
            Rate(before.InUcastPackets, after.InUcastPackets, seconds),
            Rate(before.OutUcastPackets, after.OutUcastPackets, seconds));
    }

    // A counter that goes down means that the adapter reset it. The speed is 0 then, never a huge value from an underflow.
    private static double Rate(ulong before, ulong after, double seconds) => after < before ? 0 : (after - before) / seconds;
}
