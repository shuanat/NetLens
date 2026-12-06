namespace NetLens.Core.Monitoring;

/// <summary>The receive and send rate of one interface, in bytes for each second.</summary>
public readonly record struct LinkRate(double RxBytesPerSecond, double TxBytesPerSecond);

/// <summary>
/// The RX/TX rate of one interface for the health strip (UI-03). The caller gives the counters about one time each second.
/// It keeps only the last reading, not a history.
/// </summary>
public sealed class LinkRateMeter
{
    private ulong luid;
    private InterfaceCounters? last;
    private DateTimeOffset lastTime;

    /// <summary>
    /// Adds a reading. Returns null for the first reading of an interface, after a change of the interface,
    /// and when the counters go back (a reset of the adapter).
    /// </summary>
    public LinkRate? Add(IReadOnlyList<InterfaceCounters> counters, ulong interfaceLuid, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(counters);
        var current = counters.Cast<InterfaceCounters?>().FirstOrDefault(c => c!.Value.InterfaceLuid == interfaceLuid);
        var previous = interfaceLuid == luid ? last : null;
        var previousTime = lastTime;
        luid = interfaceLuid;
        last = current;
        lastTime = now;

        if (current is not { } c || previous is not { } p)
        {
            return null;
        }

        var seconds = (now - previousTime).TotalSeconds;
        if (seconds <= 0 || c.InOctets < p.InOctets || c.OutOctets < p.OutOctets)
        {
            return null;
        }

        return new LinkRate((c.InOctets - p.InOctets) / seconds, (c.OutOctets - p.OutOctets) / seconds);
    }
}
