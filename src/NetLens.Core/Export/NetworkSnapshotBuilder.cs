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
    /// Читает адаптеры и маршруты независимо: сбой одного чтения не отменяет другое (N-06).
    /// Для упавшей части возвращается пустой список и сообщение об ошибке.
    /// </summary>
    public (NetworkSnapshot Snapshot, IReadOnlyList<string> Errors) CaptureTolerant()
    {
        var errors = new List<string>();
        var a = Try("Адаптеры", adapters.ReadAdapters, errors);
        var r = Try("Маршруты", routes.ReadRoutes, errors);
        var snapshot = new NetworkSnapshot(
            NetworkSnapshot.CurrentSchemaVersion,
            clock.GetUtcNow(),
            Environment.MachineName,
            a,
            r,
            ConflictDetector.Analyze(a, r));
        return (snapshot, errors);
    }

    private static IReadOnlyList<T> Try<T>(string what, Func<IReadOnlyList<T>> read, List<string> errors)
    {
        try
        {
            return read();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or System.Net.NetworkInformation.NetworkInformationException)
        {
            errors.Add($"{what}: {ex.Message}");
            return [];
        }
    }
}
