using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>
/// Builds the title and the details of a finding in any language. The caller gives a function
/// that finds the template for a code (<see cref="CoreMessages.EnglishFormat"/> or a translation).
/// </summary>
public static class FindingText
{
    public const string DefaultMulti = "F06-DEFAULT-MULTI";
    public const string RouteInactive = "F06-ROUTE-INACTIVE";
    public const string Overlap = "F06-OVERLAP";
    public const string OverlapVirtual = "F06-OVERLAP-VIRTUAL";

    public static string Title(Finding finding, Func<string, IReadOnlyList<string>, string> format)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentNullException.ThrowIfNull(format);
        var a = finding.Args;
        return finding.Code switch
        {
            DefaultMulti when a is { Count: >= 2 } => format("F.DefaultMulti.Title", [a[0]]),
            RouteInactive when a is { Count: 4 } => format("F.Inactive.Title", [a[0]]),
            Overlap or OverlapVirtual when a is { Count: 6 } => format("F.Overlap.Title", []),
            _ => finding.Title,
        };
    }

    public static string Details(Finding finding, Func<string, IReadOnlyList<string>, string> format)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentNullException.ThrowIfNull(format);
        var a = finding.Args;
        switch (finding.Code)
        {
            case DefaultMulti when a is { Count: >= 2 }:
                var lines = new List<string>();
                for (var i = 2; i + 2 < a.Count; i += 3)
                {
                    lines.Add(format("F.DefaultMulti.Line", [a[i], a[i + 1], a[i + 2]]));
                }

                return format("F.DefaultMulti.Details", [string.Join("; ", lines), a[1]]);
            case RouteInactive when a is { Count: 4 }:
                var more = int.TryParse(a[3], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) && n > 0
                    ? format("F.Inactive.More", [a[3]])
                    : string.Empty;
                return format("F.Inactive.Details", [a[1], a[2], more]);
            case Overlap or OverlapVirtual when a is { Count: 6 }:
                return format("F.Overlap.Details", a);
            default:
                return finding.Details;
        }
    }

    /// <summary>A finding with English text and the values for other languages.</summary>
    public static Finding Create(string code, Severity severity, IReadOnlyList<string> args, IReadOnlyList<ulong> luids)
    {
        var draft = new Finding(code, severity, string.Empty, string.Empty, luids, args);
        return draft with
        {
            Title = Title(draft, CoreMessages.EnglishFormat),
            Details = Details(draft, CoreMessages.EnglishFormat),
        };
    }
}
