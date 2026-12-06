namespace NetLens.App.ViewModels;

/// <summary>The kinds of banners, from the highest priority to the lowest.</summary>
public enum BannerKind
{
    ChangeCountdown,
    TrialCountdown,
    ReadErrors,
    ChangeResult,
}

/// <summary>The rules of the banner zone. This file has no WPF types, so the tests can use it.</summary>
public static class BannerRules
{
    /// <summary>The zone shows this number of banners or less. The other banners go into the line "+N more".</summary>
    public const int MaxVisible = 2;

    /// <summary>
    /// Puts the banners in the order of priority and finds how many to show.
    /// A countdown is always visible, also if there are more than <see cref="MaxVisible"/> countdowns.
    /// </summary>
    public static (IReadOnlyList<BannerKind> Visible, int More) Layout(IEnumerable<BannerKind> banners, bool expanded)
    {
        var ordered = banners.Distinct().Order().ToList();
        var countdowns = ordered.Count(IsCountdown);
        var shown = expanded ? ordered.Count : Math.Min(ordered.Count, Math.Max(MaxVisible, countdowns));
        return (ordered.Take(shown).ToList(), ordered.Count - shown);
    }

    public static bool IsCountdown(BannerKind kind) => kind is BannerKind.ChangeCountdown or BannerKind.TrialCountdown;

    /// <summary>The user can close read errors and the change result. A countdown stays until the change ends.</summary>
    public static bool CanClose(BannerKind kind) => !IsCountdown(kind);

    /// <summary>
    /// A screen reader says the countdown at 30 s and at 10 s, not every second. The zone says it at the start too.
    /// The check uses the last value, so a late tick (31 s, then 29 s) does not skip the message.
    /// </summary>
    public static bool ShouldAnnounce(int before, int now) => (before > 30 && now <= 30) || (before > 10 && now <= 10);
}
