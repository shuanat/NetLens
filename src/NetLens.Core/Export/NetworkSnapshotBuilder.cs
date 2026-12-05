using NetLens.Core.Analysis;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Core.Export;

public sealed class NetworkSnapshotBuilder(IAdapterReader adapters, IRouteReader routes, TimeProvider? time = null)
{
    private readonly TimeProvider clock = time ?? TimeProvider.System;

    public NetworkSnapshot Capture()
    {
        var a = adapters.ReadAdapters();
        var r = routes.ReadRoutes();
        return new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion,
            clock.GetUtcNow(),
            Environment.MachineName,
            a,
            r,
            ConflictDetector.Analyze(a, r));
    }
}
