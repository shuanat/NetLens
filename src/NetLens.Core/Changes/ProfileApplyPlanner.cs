using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>The operations that apply a profile, and the adapters of the profile that this computer does not have.</summary>
public sealed record ProfileApplyResult(IReadOnlyList<NetworkOperation> Operations, IReadOnlyList<Msg> Warnings);

/// <summary>
/// Builds the operations that move the adapters of a profile from the current state to the state of the profile.
/// The planner only makes a list. The user still sees the preview and confirms it (N-02).
/// </summary>
public static class ProfileApplyPlanner
{
    public static ProfileApplyResult Build(NetworkSnapshot current, NetworkProfile profile)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(profile);

        var warnings = new List<Msg>();
        var adapters = current.Adapters.ToList();
        var routes = current.Routes.ToList();

        foreach (var wanted in profile.Adapters)
        {
            // The adapter of the profile is the adapter with the same LUID, or else the only adapter with the same name.
            var match = current.Adapters.FirstOrDefault(a => a.InterfaceLuid == wanted.InterfaceLuid)
                ?? OnlyByName(current.Adapters, wanted.Name);
            if (match is null)
            {
                warnings.Add(Msg.Of("PR.AdapterMissing", wanted.Name));
                continue;
            }

            var index = adapters.FindIndex(a => a.InterfaceLuid == match.InterfaceLuid);
            adapters[index] = wanted with { InterfaceLuid = match.InterfaceLuid, InterfaceIndex = match.InterfaceIndex };

            // Only the routes on this adapter change. The routes that Windows owns stay as they are.
            routes.RemoveAll(r => r.InterfaceLuid == match.InterfaceLuid && r.Protocol != NetworkProfile.ProtocolLocal);
            routes.AddRange(profile.Routes
                .Where(r => r.InterfaceLuid == wanted.InterfaceLuid && r.Protocol != NetworkProfile.ProtocolLocal)
                .Select(r => r with { InterfaceLuid = match.InterfaceLuid, InterfaceIndex = match.InterfaceIndex }));
        }

        var target = current with { Adapters = adapters, Routes = routes };
        return new ProfileApplyResult(SnapshotRestorePlanner.Build(current, target), warnings);
    }

    private static AdapterInfo? OnlyByName(IReadOnlyList<AdapterInfo> adapters, string name)
    {
        var same = adapters.Where(a => a.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Take(2).ToList();
        return same.Count == 1 ? same[0] : null;
    }
}
