using NetLens.Core.Models;

namespace NetLens.Core.Reading;

public interface INeighborReader
{
    /// <summary>Reads the ARP table (IPv4) and the neighbor table (IPv6).</summary>
    IReadOnlyList<NeighborEntry> ReadNeighbors();
}
