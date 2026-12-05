using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>
/// A named set of network settings (F-16): the settings of some adapters (metric, MTU, DNS, IP address or DHCP) and the routes on them.
/// The profile has the same data as a snapshot. The program applies it with the plan of a restore, so the preview, the snapshot, the journal, and the rollback work.
/// </summary>
public sealed record NetworkProfile(
    int SchemaVersion,
    string Name,
    DateTimeOffset CreatedAtUtc,
    IReadOnlyList<AdapterInfo> Adapters,
    IReadOnlyList<RouteEntry> Routes)
{
    public const int CurrentSchemaVersion = 1;

    /// <summary>Makes a profile from the current state. It keeps the chosen adapters and the routes on them. Routes that Windows owns (protocol Local) are not kept.</summary>
    public static NetworkProfile FromSnapshot(NetworkSnapshot snapshot, string name, IReadOnlyCollection<ulong> adapterLuids, DateTimeOffset createdAtUtc)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(adapterLuids);
        return new NetworkProfile(
            CurrentSchemaVersion,
            name,
            createdAtUtc,
            [.. snapshot.Adapters.Where(a => adapterLuids.Contains(a.InterfaceLuid))],
            [.. snapshot.Routes.Where(r => adapterLuids.Contains(r.InterfaceLuid) && r.Protocol != ProtocolLocal)]);
    }

    internal const int ProtocolLocal = 2;
}
