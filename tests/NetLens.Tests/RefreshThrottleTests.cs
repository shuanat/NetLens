using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class RefreshThrottleTests
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);

    [Fact]
    public void FirstRequest_RunsAtOnce()
    {
        var time = new ManualTime();
        var runs = 0;
        using var throttle = new RefreshThrottle(time, Interval, () => runs++);

        throttle.Request();

        Assert.Equal(1, runs);
    }

    [Fact]
    public void RequestsInAStorm_GiveOneLateRun_NotOneForEachRequest()
    {
        var time = new ManualTime();
        var runs = 0;
        using var throttle = new RefreshThrottle(time, Interval, () => runs++);

        throttle.Request();
        time.Advance(TimeSpan.FromMilliseconds(500));
        throttle.Request();
        throttle.Request();
        throttle.Request();
        Assert.Equal(1, runs);

        time.Advance(TimeSpan.FromMilliseconds(1400));
        Assert.Equal(1, runs);
        time.Advance(TimeSpan.FromMilliseconds(200));
        Assert.Equal(2, runs);
        time.Advance(TimeSpan.FromSeconds(10));
        Assert.Equal(2, runs);
    }

    [Fact]
    public void RequestAfterQuietTime_RunsAtOnceAgain()
    {
        var time = new ManualTime();
        var runs = 0;
        using var throttle = new RefreshThrottle(time, Interval, () => runs++);

        throttle.Request();
        time.Advance(TimeSpan.FromSeconds(5));
        throttle.Request();

        Assert.Equal(2, runs);
    }

    [Fact]
    public void Dispose_CancelsTheWaitingRun()
    {
        var time = new ManualTime();
        var runs = 0;
        var throttle = new RefreshThrottle(time, Interval, () => runs++);
        throttle.Request();
        throttle.Request();

        throttle.Dispose();
        time.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal(1, runs);
        throttle.Request();
        Assert.Equal(1, runs);
    }
}
