namespace NetLens.Core.Monitoring;

/// <summary>
/// Limits how often a refresh runs. The first request after a quiet time runs at once.
/// A request that comes too soon after the last run waits, and one run replaces all requests that wait.
/// </summary>
public sealed class RefreshThrottle : IDisposable
{
    private readonly TimeProvider time;
    private readonly TimeSpan minInterval;
    private readonly Action run;
    private readonly ITimer timer;
    private readonly object gate = new();
    private DateTimeOffset? lastRun;
    private bool waiting;
    private bool disposed;

    public RefreshThrottle(TimeProvider time, TimeSpan minInterval, Action run)
    {
        this.time = time;
        this.minInterval = minInterval;
        this.run = run;
        timer = time.CreateTimer(_ => Fire(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public void Request()
    {
        lock (gate)
        {
            if (disposed || waiting)
            {
                return;
            }

            var wait = lastRun is { } last ? last + minInterval - time.GetUtcNow() : TimeSpan.Zero;
            if (wait > TimeSpan.Zero)
            {
                waiting = true;
                timer.Change(wait, Timeout.InfiniteTimeSpan);
                return;
            }

            lastRun = time.GetUtcNow();
        }

        run();
    }

    public void Dispose()
    {
        lock (gate)
        {
            disposed = true;
        }

        timer.Dispose();
    }

    private void Fire()
    {
        lock (gate)
        {
            if (disposed)
            {
                return;
            }

            waiting = false;
            lastRun = time.GetUtcNow();
        }

        run();
    }
}
