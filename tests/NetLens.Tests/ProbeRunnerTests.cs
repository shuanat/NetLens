using System.Net;
using NetLens.Core.Models;
using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class ProbeRunnerTests
{
    private sealed class FakeTransport : IPingTransport
    {
        private int calls;

        public Func<string, int, PingResult> Reply { get; set; } = (_, _) => new PingResult(10, "Success");

        public int Calls => Volatile.Read(ref calls);

        public Task<PingResult> PingAsync(string host, TimeSpan timeout, CancellationToken cancellationToken)
        {
            var n = Interlocked.Increment(ref calls);
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(Reply(host, n));
        }
    }

    [Fact]
    public void NewRunner_IsStopped_AndSendsNothing()
    {
        var transport = new FakeTransport();
        using var runner = new ProbeRunner(transport);
        runner.AddTarget(new ProbeTarget("A", "192.0.2.1"));

        Thread.Sleep(100);

        Assert.False(runner.IsRunning);
        Assert.Equal(0, transport.Calls);
    }

    [Fact]
    public async Task Statistics_CountLossAndRtt()
    {
        var transport = new FakeTransport
        {
            Reply = (_, n) => n switch
            {
                1 => new PingResult(10, "Success"),
                2 => new PingResult(null, "TimedOut"),
                3 => new PingResult(30, "Success"),
                _ => new PingResult(20, "Success"),
            },
        };
        using var runner = new ProbeRunner(transport);
        runner.AddTarget(new ProbeTarget("A", "192.0.2.1"));

        for (var i = 0; i < 4; i++)
        {
            await runner.RunOnceAsync(TimeSpan.FromSeconds(1), CancellationToken.None);
        }

        var s = runner.Stats("192.0.2.1");
        Assert.Equal(4, s.Sent);
        Assert.Equal(3, s.Received);
        Assert.Equal(25, s.LossPercent);
        Assert.Equal(10, s.MinMs);
        Assert.Equal(30, s.MaxMs);
        Assert.Equal(20, s.AvgMs);
        Assert.Equal(20, s.LastMs);
    }

    [Fact]
    public async Task Window_KeepsOnlyTheLastResults()
    {
        var transport = new FakeTransport();
        using var runner = new ProbeRunner(transport);
        runner.AddTarget(new ProbeTarget("A", "192.0.2.1"));

        for (var i = 0; i < ProbeRunner.WindowSize + 20; i++)
        {
            await runner.RunOnceAsync(TimeSpan.FromSeconds(1), CancellationToken.None);
        }

        Assert.Equal(ProbeRunner.WindowSize, runner.Stats("192.0.2.1").Sent);
    }

    [Fact]
    public void AddTarget_RefusesBadHostsDuplicatesAndTooMany()
    {
        using var runner = new ProbeRunner(new FakeTransport());

        Assert.False(runner.AddTarget(new ProbeTarget("x", "")));
        Assert.False(runner.AddTarget(new ProbeTarget("x", "bad host;rm")));
        Assert.True(runner.AddTarget(new ProbeTarget("x", "example.com")));
        Assert.False(runner.AddTarget(new ProbeTarget("y", "EXAMPLE.com")));
        for (var i = 2; i <= ProbeRunner.MaxTargets; i++)
        {
            Assert.True(runner.AddTarget(new ProbeTarget("t", $"192.0.2.{i}")));
        }

        Assert.False(runner.AddTarget(new ProbeTarget("t", "192.0.2.200")));
    }

    [Fact]
    public async Task StartAndStop_PingsNowAndStopsCleanly()
    {
        var transport = new FakeTransport();
        using var runner = new ProbeRunner(transport);
        runner.AddTarget(new ProbeTarget("A", "192.0.2.1"));
        var first = new TaskCompletionSource();
        runner.Updated += () => first.TrySetResult();

        runner.Start();
        await first.Task.WaitAsync(TimeSpan.FromSeconds(5));
        runner.Stop();
        var calls = transport.Calls;
        await Task.Delay(1300);

        Assert.False(runner.IsRunning);
        Assert.Equal(calls, transport.Calls);
    }

    [Fact]
    public async Task Stop_CancelsAPingThatIsWaiting()
    {
        var transport = new HangingTransport();
        using var runner = new ProbeRunner(transport);
        runner.AddTarget(new ProbeTarget("A", "192.0.2.1"));
        runner.Start();
        await transport.Started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        runner.Stop();

        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(3));
    }

    [Fact]
    public void Presets_ListGatewaysAndDnsOnce()
    {
        var gw = IPAddress.Parse("192.0.2.1");
        var dns = IPAddress.Parse("192.0.2.53");
        var adapters = new[] { Adapter("A", [gw], [dns]), Adapter("B", [gw], [dns]) };

        var presets = ProbeRunner.Presets(adapters);

        Assert.Equal(["192.0.2.1", "192.0.2.53"], presets.Select(p => p.Host));
    }

    private static AdapterInfo Adapter(string name, IPAddress[] gateways, IPAddress[] dns) =>
        new(1, 1, name, name, 6, "Up", "", 0, null, null, [], gateways, dns);

    private sealed class HangingTransport : IPingTransport
    {
        public TaskCompletionSource Started { get; } = new();

        public async Task<PingResult> PingAsync(string host, TimeSpan timeout, CancellationToken cancellationToken)
        {
            Started.TrySetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return default;
        }
    }
}
