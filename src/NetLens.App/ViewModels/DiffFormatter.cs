using NetLens.App.Localization;
using NetLens.Core.Changes;

namespace NetLens.App.ViewModels;

/// <summary>
/// Turns a <see cref="SnapshotDiffResult"/> into lines of text in the language of the user.
/// Each line starts with + (added), - (removed), or ~ (changed), so the color is not the only sign.
/// </summary>
public static class DiffFormatter
{
    public static IReadOnlyList<string> Lines(SnapshotDiffResult diff, IReadOnlyDictionary<ulong, string> adapterNames)
    {
        string Name(ulong luid) => adapterNames.TryGetValue(luid, out var n) ? n : luid.ToString(System.Globalization.CultureInfo.InvariantCulture);
        var lines = new List<string>();
        lines.AddRange(diff.RoutesAdded.Select(r => "+ " + Loc.Format("DiffRouteAdded", r.DestinationPrefix, r.NextHop, Name(r.InterfaceLuid))));
        lines.AddRange(diff.RoutesRemoved.Select(r => "- " + Loc.Format("DiffRouteRemoved", r.DestinationPrefix, r.NextHop, Name(r.InterfaceLuid))));
        lines.AddRange(diff.RoutesChanged.Select(c => "~ " + Loc.Format("DiffRouteChanged", c.After.DestinationPrefix, c.After.NextHop, c.Before.RouteMetric, c.After.RouteMetric)));
        lines.AddRange(diff.AdaptersAdded.Select(a => "+ " + Loc.Format("DiffAdapterAdded", a.Name)));
        lines.AddRange(diff.AdaptersRemoved.Select(a => "- " + Loc.Format("DiffAdapterRemoved", a.Name)));
        foreach (var adapter in diff.AdaptersChanged)
        {
            lines.AddRange(adapter.Changes.Select(c => "~ " + Loc.Format("DiffAdapterChange", adapter.Name, c.Property, c.Before ?? "-", c.After ?? "-")));
        }

        return lines;
    }
}
