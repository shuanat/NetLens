using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>The route that the OS chose (the result of GetBestRoute2).</summary>
public sealed record OsRoute(
    IPAddress Destination,
    int PrefixLength,
    IPAddress NextHop,
    ulong InterfaceLuid,
    uint InterfaceIndex,
    IPAddress SourceAddress);

public interface IOsRouteLookup
{
    /// <summary>Ask the OS for the best route. Returns null if there is no route (no path to the address).</summary>
    OsRoute? Lookup(IPAddress destination);
}
