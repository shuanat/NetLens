using System.Net;
using System.Threading.Channels;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>A packet or a connection that the Windows Filtering Platform dropped.</summary>
public sealed record FirewallDropEvent(
    DateTimeOffset TimeUtc,
    bool Inbound,
    byte IpProtocol,
    IPAddress? LocalAddress,
    int LocalPort,
    IPAddress? RemoteAddress,
    int RemotePort,
    string? ApplicationPath,
    ulong FilterId);

/// <summary>A source of drop events. The service reads <see cref="Events"/>. Dispose stops the source.</summary>
public interface IFirewallEventSource : IDisposable
{
    ChannelReader<FirewallDropEvent> Events { get; }

    void Start();
}

/// <summary>
/// A bounded buffer between a native callback and a reader. The callback only writes here and never waits.
/// When the buffer is full, the oldest event goes away.
/// </summary>
public sealed class DropEventBuffer
{
    public const int Capacity = 1000;

    private readonly Channel<FirewallDropEvent> _channel = Channel.CreateBounded<FirewallDropEvent>(
        new BoundedChannelOptions(Capacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true });

    public ChannelReader<FirewallDropEvent> Reader => _channel.Reader;

    public void Publish(FirewallDropEvent item) => _channel.Writer.TryWrite(item);

    public void Complete() => _channel.Writer.TryComplete();
}

/// <summary>Reads and writes the audit policy "Filtering Platform Packet Drop". A fake implementation makes the scope testable.</summary>
public interface IAuditPolicy
{
    /// <summary>Returns the policy now, or null when the program cannot read it.</summary>
    AuditSetting? Query();

    void Apply(AuditSetting setting);
}

/// <summary>
/// Turns the audit of dropped packets on and restores the earlier setting on Dispose.
/// The program does not change the setting when it cannot read the earlier setting.
/// </summary>
public sealed class PacketDropAuditScope : IDisposable
{
    private readonly IAuditPolicy _policy;
    private readonly AuditSetting? _original;
    private bool _disposed;

    public PacketDropAuditScope(IAuditPolicy policy)
    {
        _policy = policy;
        _original = policy.Query();
        if (_original is { } original && (original & AuditSetting.Success) == 0)
        {
            _policy.Apply(original | AuditSetting.Success);
        }
        else
        {
            _original = null; // Nothing changed, so there is nothing to restore.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_original is { } original)
        {
            _policy.Apply(original);
        }
    }
}
