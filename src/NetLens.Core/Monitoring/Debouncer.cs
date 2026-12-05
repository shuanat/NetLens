namespace NetLens.Core.Monitoring;

/// <summary>Calls the action once, after no signal came for the quiet time. Each signal restarts the wait.</summary>
public sealed class Debouncer : IDisposable
{
    private readonly ITimer timer;
    private readonly Action action;
    private readonly TimeSpan quietTime;

    public Debouncer(TimeProvider time, TimeSpan quietTime, Action action)
    {
        this.quietTime = quietTime;
        this.action = action;
        timer = time.CreateTimer(_ => action(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public void Signal() => timer.Change(quietTime, Timeout.InfiniteTimeSpan);

    public void Dispose() => timer.Dispose();
}
