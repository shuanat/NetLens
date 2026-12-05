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

    /// <summary>
    /// Reads adapters and routes on their own: if one read fails, the other still runs (N-06).
    /// A failed part gives an empty list and an error message.
    /// </summary>
    public (NetworkSnapshot Snapshot, IReadOnlyList<Msg> Errors) CaptureTolerant()
    {
        var errors = new List<Msg>();
        var a = Try("B.Adapters", adapters.ReadAdapters, errors);
        var r = Try("B.Routes", routes.ReadRoutes, errors);
        var snapshot = new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion,
            clock.GetUtcNow(),
            Environment.MachineName,
            a,
            r,
            ConflictDetector.Analyze(a, r));
        return (snapshot, errors);
    }

    private static IReadOnlyList<T> Try<T>(string what, Func<IReadOnlyList<T>> read, List<Msg> errors)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.Net.NetworkInformation.NetworkInformationException)
        {
            errors.Add(Msg.Of(what, ex.Message));
            return [];
        }
    }
}
