using System.Net;
using System.Net.NetworkInformation;
using NetLens.Core.Models;

namespace NetLens.Core.Monitoring;

/// <summary>Result of one ping. <see cref="RttMs"/> is null when there was no answer.</summary>
public readonly record struct PingResult(long? RttMs, string Status);

/// <summary>Thin layer over the ICMP ping. It lets the tests use a fake.</summary>
public interface IPingTransport
{
    Task<PingResult> PingAsync(string host, TimeSpan timeout, CancellationToken cancellationToken);
}

public sealed class SystemPingTransport : IPingTransport
{
    public async Task<PingResult> PingAsync(string host, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var ping = new Ping();
        try
        {
            var reply = await ping.SendPingAsync(host, timeout, null, null, cancellationToken).ConfigureAwait(false);
            return reply.Status == IPStatus.Success
                ? new PingResult(reply.RoundtripTime, "Success")
                : new PingResult(null, reply.Status.ToString());
        }
        catch (PingException ex)
        {
            // Example: the name does not resolve. This is a lost probe, not a failure of the program.
            return new PingResult(null, ex.InnerException?.GetType().Name ?? "PingException");
        }
    }
}

public sealed record ProbeTarget(string Label, string Host);

/// <summary>Statistics of one target over the last results.</summary>
public sealed record ProbeStats(int Sent, int Received, long? LastMs, long? MinMs, double? AvgMs, long? MaxMs, string LastStatus)
{
    public double LossPercent => Sent == 0 ? 0 : 100.0 * (Sent - Received) / Sent;

    public static ProbeStats From(IReadOnlyList<PingResult> results)
    {
        var rtts = results.Where(r => r.RttMs is not null).Select(r => r.RttMs!.Value).ToList();
        return new ProbeStats(
            results.Count,
            rtts.Count,
            results.Count > 0 ? results[^1].RttMs : null,
            rtts.Count > 0 ? rtts.Min() : null,
            rtts.Count > 0 ? rtts.Average() : null,
            rtts.Count > 0 ? rtts.Max() : null,
            results.Count > 0 ? results[^1].Status : string.Empty);
    }
}

/// <summary>
/// Pings a list of targets (F-21). It is stopped at start and sends nothing until <see cref="Start"/> runs (N-05).
/// </summary>
public sealed class ProbeRunner : IDisposable
{
    public const int WindowSize = 100;
    public static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(2);
    public const int MaxTargets = 20;

    private readonly IPingTransport transport;
    private readonly TimeProvider time;
    private readonly object gate = new();
    private readonly List<ProbeTarget> targets = [];
    private readonly Dictionary<string, RingBuffer<PingResult>> windows = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? cts;
    private Task? loop;

    public ProbeRunner(IPingTransport transport, TimeProvider? time = null)
    {
        this.transport = transport;
        this.time = time ?? TimeProvider.System;
    }

    /// <summary>Raised after each round of pings. Call it from any thread.</summary>
    public event Action? Updated;

    public bool IsRunning
    {
        get
        {
            lock (gate)
            {
                return cts is not null;
            }
        }
    }

    public IReadOnlyList<ProbeTarget> Targets
    {
        get
        {
            lock (gate)
            {
                return [.. targets];
            }
        }
    }

    /// <summary>Default gateways and DNS servers of the adapters that have a gateway or an address. The user chooses which to add.</summary>
    public static IReadOnlyList<ProbeTarget> Presets(IEnumerable<AdapterInfo> adapters)
    {
        var list = new List<ProbeTarget>();
        foreach (var a in adapters)
        {
            list.AddRange(a.Gateways.Select(g => new ProbeTarget($"Gateway ({a.Name})", g.ToString())));
            list.AddRange(a.DnsServers.Select(d => new ProbeTarget($"DNS ({a.Name})", d.ToString())));
        }

        return [.. list.DistinctBy(t => t.Host, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Check that the text is an IP address or a host name that is safe to hand to the ping.</summary>
    public static bool IsValidHost(string? host) =>
        !string.IsNullOrWhiteSpace(host) && host.Length <= 253 &&
        (IPAddress.TryParse(host, out _) || Uri.CheckHostName(host) == UriHostNameType.Dns);

    public bool AddTarget(ProbeTarget target)
    {
        if (!IsValidHost(target.Host))
        {
            return false;
        }

        lock (gate)
        {
            if (targets.Count >= MaxTargets || windows.ContainsKey(target.Host))
            {
                return false;
            }

            targets.Add(target);
            windows[target.Host] = new RingBuffer<PingResult>(WindowSize);
            return true;
        }
    }

    public void RemoveTarget(string host)
    {
        lock (gate)
        {
            targets.RemoveAll(t => string.Equals(t.Host, host, StringComparison.OrdinalIgnoreCase));
            windows.Remove(host);
        }
    }

    public ProbeStats Stats(string host)
    {
        lock (gate)
        {
            return windows.TryGetValue(host, out var w) ? ProbeStats.From(w.ToArray()) : ProbeStats.From([]);
        }
    }

    /// <summary>Start to ping. The first round runs at once. A round starts each <paramref name="interval"/> (1 s or more).</summary>
    public void Start(TimeSpan? interval = null, TimeSpan? timeout = null)
    {
        lock (gate)
        {
            if (cts is not null)
            {
                return;
            }

            var every = interval is { } i && i > MinInterval ? i : MinInterval;
            cts = new CancellationTokenSource();
            var token = cts.Token;
            loop = Task.Run(() => LoopAsync(every, timeout ?? DefaultTimeout, token));
        }
    }

    public void Stop()
    {
        Task? running;
        lock (gate)
        {
            cts?.Cancel();
            cts = null;
            running = loop;
            loop = null;
        }

        try
        {
            running?.Wait(TimeSpan.FromSeconds(5));
        }
        catch (AggregateException)
        {
            // The loop ended by cancellation.
        }
    }

    /// <summary>Ping each target one time. The pings run at the same time.</summary>
    public async Task RunOnceAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        ProbeTarget[] snapshot;
        lock (gate)
        {
            snapshot = [.. targets];
        }

        var results = await Task.WhenAll(snapshot.Select(async t =>
            (t.Host, Result: await transport.PingAsync(t.Host, timeout, cancellationToken).ConfigureAwait(false)))).ConfigureAwait(false);

        lock (gate)
        {
            foreach (var (host, result) in results)
            {
                if (windows.TryGetValue(host, out var w))
                {
                    w.Add(result);
                }
            }
        }

        Updated?.Invoke();
    }

    public void Dispose() => Stop();

    private async Task LoopAsync(TimeSpan interval, TimeSpan timeout, CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                await RunOnceAsync(timeout, token).ConfigureAwait(false);
                await Task.Delay(interval, time, token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Stop was called.
        }
    }
}
