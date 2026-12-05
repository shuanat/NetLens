using System.Runtime.CompilerServices;
using System.Threading.Channels;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Core.Firewall.Service;

/// <summary>
/// Starts and stops the drop event source. It sends each event to all subscribers.
/// Each subscriber has its own bounded buffer, so a slow client cannot block the source or the other clients.
/// </summary>
public sealed class DropMonitor : IDisposable
{
    private readonly Func<IFirewallEventSource> _factory;
    private readonly object _gate = new();
    private readonly List<Channel<FirewallDropEvent>> _subscribers = [];
    private IFirewallEventSource? _source;
    private CancellationTokenSource? _stop;
    private Task? _pump;

    public DropMonitor(Func<IFirewallEventSource> factory)
    {
        _factory = factory;
    }

    public bool IsEnabled
    {
        get
        {
            lock (_gate)
            {
                return _source is not null;
            }
        }
    }

    /// <summary>Turns the monitoring on or off. The source restores the audit policy when it stops.</summary>
    public void SetEnabled(bool enabled)
    {
        lock (_gate)
        {
            if (enabled == (_source is not null))
            {
                return;
            }

            if (!enabled)
            {
                StopLocked();
                return;
            }

            var source = _factory();
            try
            {
                source.Start();
            }
            catch
            {
                source.Dispose();
                throw;
            }

            _source = source;
            _stop = new CancellationTokenSource();
            _pump = Task.Run(() => PumpAsync(source, _stop.Token));
        }
    }

    public async IAsyncEnumerable<FirewallDropEvent> SubscribeAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var channel = Channel.CreateBounded<FirewallDropEvent>(new BoundedChannelOptions(DropEventBuffer.Capacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });
        lock (_gate)
        {
            _subscribers.Add(channel);
        }

        try
        {
            await foreach (var item in channel.Reader.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                yield return item;
            }
        }
        finally
        {
            lock (_gate)
            {
                _subscribers.Remove(channel);
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            StopLocked();
            foreach (var channel in _subscribers)
            {
                channel.Writer.TryComplete();
            }
        }
    }

    private void StopLocked()
    {
        _stop?.Cancel();
        _source?.Dispose(); // This closes the audit scope. It restores the system policy.
        _source = null;
        _stop?.Dispose();
        _stop = null;
        _pump = null;
    }

    private async Task PumpAsync(IFirewallEventSource source, CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var item in source.Events.ReadAllAsync(cancellationToken).ConfigureAwait(false))
            {
                Channel<FirewallDropEvent>[] targets;
                lock (_gate)
                {
                    targets = [.. _subscribers];
                }

                foreach (var target in targets)
                {
                    target.Writer.TryWrite(item);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The monitoring stopped.
        }
    }
}
