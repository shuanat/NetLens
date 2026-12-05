using System.Net;

namespace NetLens.Core.Models;

/// <summary>The result of the question "where does the packet to address X go".</summary>
/// <param name="Destination">The address that the user asked about.</param>
/// <param name="Found">True if the OS found a route (if not, the OS has no path to the network or host).</param>
/// <param name="Selected">The route that the OS chose (the truth, R-02). Null if the table does not have it.</param>
/// <param name="SourceAddress">The source address that the OS selects.</param>
/// <param name="InterfaceIndex">The interface of the chosen route.</param>
/// <param name="Candidates">The routes that cover the address, in the order of the own estimate (prefix length, then total metric).</param>
/// <param name="Reason">Explanation of the choice. The UI translates it.</param>
/// <param name="MatchesOsDecision">True if the first candidate of the own estimate is the choice of the OS.</param>
public sealed record RouteDecision(
    IPAddress Destination,
    bool Found,
    RouteEntry? Selected,
    IPAddress? SourceAddress,
    uint? InterfaceIndex,
    IReadOnlyList<RouteEntry> Candidates,
    Msg Reason,
    bool MatchesOsDecision);
