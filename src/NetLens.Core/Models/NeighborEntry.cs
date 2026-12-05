using System.Net;

namespace NetLens.Core.Models;

/// <summary>State of a neighbor. The values equal NL_NEIGHBOR_STATE.</summary>
public enum NeighborState
{
    Unreachable = 0,
    Incomplete = 1,
    Probe = 2,
    Delay = 3,
    Stale = 4,
    Reachable = 5,
    Permanent = 6,
}

/// <summary>One entry of the ARP table (IPv4) or the neighbor table (IPv6). The key to the adapter is InterfaceLuid.</summary>
public sealed record NeighborEntry(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    IPAddress Address,
    string MacAddress,
    NeighborState State,
    bool IsRouter);
