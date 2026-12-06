using NetLens.App.Localization;
using NetLens.Core.Analysis;
using NetLens.Core.Changes;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;

namespace NetLens.App.ViewModels;

/// <summary>
/// A badge with its text, tooltip, and icon in the language of the window. The badge template reads the same
/// properties as <see cref="BadgeItem"/>. Make the badge again when the language changes.
/// </summary>
public sealed record Badge(BadgeTone Tone, string Glyph, string Text, string Tip)
{
    // Segoe Fluent Icons: Accept, Blocked, Warning, Info, Shield, Stopwatch, Undo.
    private const string Accept = "";
    private const string Blocked = "";
    private const string Warning = "";
    private const string Info = "";
    private const string Shield = "";
    private const string Stopwatch = "";
    private const string Undo = "";

    /// <summary>The action of a firewall rule: Allow or Block.</summary>
    public static Badge Action(FirewallAction action) => action == FirewallAction.Block
        ? new(BadgeTone.Critical, Blocked, Loc.Instance["FwBlock"], Loc.Instance["TipBadgeBlock"])
        : new(BadgeTone.Success, Accept, Loc.Instance["FwAllow"], Loc.Instance["TipBadgeAllow"]);

    /// <summary>The firewall estimate of the packet path.</summary>
    public static Badge Verdict(FirewallVerdictKind kind) => kind switch
    {
        FirewallVerdictKind.Allowed => new(BadgeTone.Success, Accept, Loc.Instance["FwAllow"], Loc.Instance["TipBadgeVerdictAllow"]),
        FirewallVerdictKind.Blocked => new(BadgeTone.Critical, Blocked, Loc.Instance["FwBlock"], Loc.Instance["TipBadgeVerdictBlock"]),
        _ => new(BadgeTone.Caution, Warning, Loc.Instance["PktFwUnknown"], Loc.Instance["TipBadgeVerdictUnknown"]),
    };

    /// <summary>The result is an estimate of NetLens, not a decision of Windows (R-13).</summary>
    public static Badge Estimate() => new(BadgeTone.Outline, Info, Loc.Instance["BadgeEstimate"], Loc.Instance["TipBadgeEstimate"]);

    /// <summary>A rule in a trial. The user did not keep it yet. The countdown is in the banner.</summary>
    public static Badge Trial() => new(BadgeTone.Caution, Stopwatch, Loc.Instance["BadgeTrial"], Loc.Instance["TipBadgeTrial"]);

    /// <summary>The state of the NetLens service.</summary>
    public static Badge Service(WfpServiceState state) => state switch
    {
        WfpServiceState.Running => new(BadgeTone.Success, Shield, Loc.Instance["SvcShortRunning"], Loc.Instance["TipBadgeService"]),
        WfpServiceState.Stopped => new(BadgeTone.Caution, Shield, Loc.Instance["SvcShortStopped"], Loc.Instance["TipBadgeService"]),
        _ => new(BadgeTone.Neutral, Shield, Loc.Instance["SvcShortNotInstalled"], Loc.Instance["TipBadgeService"]),
    };

    /// <summary>The result of a change in the journal. A rollback is not a success and not an error.</summary>
    public static Badge Journal(ChangeStatus status, string text) => status switch
    {
        ChangeStatus.Applied or ChangeStatus.Confirmed => new(BadgeTone.Success, Accept, text, Loc.Instance["TipJournalDone"]),
        ChangeStatus.RolledBack or ChangeStatus.AutoRolledBack => new(BadgeTone.Neutral, Undo, text, Loc.Instance["TipJournalRolledBack"]),
        _ => new(BadgeTone.Critical, Warning, text, Loc.Instance["TipJournalFailed"]),
    };
}
