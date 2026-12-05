using System.Net;

namespace NetLens.Core.Monitoring;

public enum NetworkOsEventKind
{
    Route,
    Interface,
    Address,
}

/// <summary>Kind of change that the operating system reports. Values equal MIB_NOTIFICATION_TYPE.</summary>
public enum NetworkOsChange
{
    Changed = 0,
    Added = 1,
    Removed = 2,
    Initial = 3,
}

/// <summary>Small copy of one operating system notification. It holds no native pointer.</summary>
public sealed record NetworkOsEvent(
    DateTimeOffset Time,
    NetworkOsEventKind Kind,
    NetworkOsChange Change,
    ulong InterfaceLuid,
    ushort Family,
    IPAddress? Address,
    byte PrefixLength,
    bool? Connected)
{
    /// <summary>The route that matches all destinations: prefix length 0.</summary>
    public bool IsDefaultRoute => Kind == NetworkOsEventKind.Route && PrefixLength == 0;
}
