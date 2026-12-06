using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.Windows.Data;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;

namespace NetLens.App.ViewModels;

public sealed class FirewallRuleRow(FirewallRule rule)
{
    public FirewallRule Rule { get; } = rule;

    public string Name => Rule.DisplayName;
    public string Group => Rule.Group ?? string.Empty;
    public string Direction => Loc.Instance[Rule.Direction == FirewallDirection.Inbound ? "FwIn" : "FwOut"];
    public string Action => Loc.Instance[Rule.Action == FirewallAction.Block ? "FwBlock" : "FwAllow"];
    public bool Enabled => Rule.Enabled;
    public Badge ActionBadge => Badge.Action(Rule.Action);
    public string Profiles => ProfileText(Rule.Profiles);
    public string Protocol => Rule.Protocol;
    public string LocalPorts => Join(Rule.LocalPorts);
    public string RemotePorts => Join(Rule.RemotePorts);
    public string RemoteAddresses => Join(Rule.RemoteAddresses);
    public string Program => Rule.ProgramPath ?? Rule.Service ?? Rule.Package ?? Loc.Instance["FwAny"];

    internal static string ProfileText(FirewallProfiles p) =>
        p == FirewallProfiles.All ? Loc.Instance["FwAll"]
        : string.Join(", ", new[]
        {
            p.HasFlag(FirewallProfiles.Domain) ? Loc.Instance["FwDomain"] : null,
            p.HasFlag(FirewallProfiles.Private) ? Loc.Instance["FwPrivate"] : null,
            p.HasFlag(FirewallProfiles.Public) ? Loc.Instance["FwPublic"] : null,
        }.Where(s => s is not null));

    private static string Join(IReadOnlyList<string> values) => values.Count == 0 ? Loc.Instance["FwAny"] : string.Join(", ", values);
}

/// <summary>The tab "Firewall" (F-30). The rules load when the tab opens, in the background, so the start of the program stays fast.</summary>
public sealed class FirewallViewModel : ViewModelBase
{
    // The packet panel reuses a read that is not older than this.
    private static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(30);

    private readonly IFirewallReader reader;
    private readonly TimeProvider time;
    private FirewallSnapshot? data;
    private DateTimeOffset readAt;
    private Task<(FirewallSnapshot? Snapshot, string? Problem)>? running;
    private bool isTabActive;
    private string search = string.Empty;
    private int directionIndex;
    private int actionIndex;
    private int profileIndex;
    private bool enabledOnly;
    private FirewallRuleRow? selected;
    private string? error;
    private readonly ISecurityCenterReader? securityCenter;
    private IReadOnlyList<string> thirdParty = [];
    private bool thirdPartyChecked;

    public FirewallViewModel(IFirewallReader reader, TimeProvider? time = null, ISecurityCenterReader? securityCenter = null)
    {
        this.reader = reader;
        this.securityCenter = securityCenter;
        this.time = time ?? TimeProvider.System;
        RulesView = CollectionViewSource.GetDefaultView(Rows);
        RulesView.Filter = Matches;
        RefreshCommand = new RelayCommand(async () => { _ = await ReadAsync(); });
        ClearFiltersCommand = new RelayCommand(() =>
        {
            ClearFilters();
            return Task.CompletedTask;
        });
        Loc.Instance.PropertyChanged += (_, _) =>
        {
            Rebuild();
            OnPropertyChanged(nameof(ThirdPartyText));
        };
    }

    /// <summary>The sub tab "NetLens rules (WFP)". The main view model sets it.</summary>
    public WfpRulesViewModel? Wfp { get; set; }

    /// <summary>The sub tab "Packet drops". The main view model sets it.</summary>
    public WfpDropsViewModel? Drops { get; set; }

    /// <summary>The names of the other firewalls that are on (R-13). Empty text means that there is none or that the program cannot tell.</summary>
    public string ThirdPartyText => thirdParty.Count == 0 ? string.Empty : Loc.Format("FwThirdParty", string.Join(", ", thirdParty));

    public bool HasThirdParty => thirdParty.Count > 0;

    private async Task LoadThirdPartyAsync()
    {
        if (securityCenter is null || thirdPartyChecked)
        {
            return;
        }

        thirdPartyChecked = true;
        var names = await Task.Run(() =>
        {
            try
            {
                return ThirdPartyFirewall.ActiveNames(securityCenter.ReadFirewallProducts());
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                return []; // The check is a hint only. A failure is not an error of the program (N-06).
            }
        });
        thirdParty = names;
        OnPropertyChanged(nameof(ThirdPartyText));
        OnPropertyChanged(nameof(HasThirdParty));
    }

    public ObservableCollection<FirewallRuleRow> Rows { get; } = [];
    public ObservableCollection<string> ProfileLines { get; } = [];
    public ICollectionView RulesView { get; }
    public RelayCommand RefreshCommand { get; }
    public RelayCommand ClearFiltersCommand { get; }

    public bool IsTabActive
    {
        get => isTabActive;
        set
        {
            if (Set(ref isTabActive, value) && value)
            {
                _ = LoadThirdPartyAsync();
                if (data is null && running is null)
                {
                    _ = ReadAsync();
                }
            }
        }
    }

    /// <summary>The rule that the user selected, or that a link from the packet path selected.</summary>
    public FirewallRuleRow? Selected { get => selected; set => Set(ref selected, value); }

    /// <summary>Selects a rule by its Id and clears the filters that hide it. Returns false if the rule is not in the list.</summary>
    public bool Select(string ruleId)
    {
        var row = Rows.FirstOrDefault(r => r.Rule.Id == ruleId);
        if (row is null)
        {
            return false;
        }

        if (!RulesView.Cast<object>().Contains(row))
        {
            ClearFilters();
        }

        Selected = row;
        return true;
    }

    /// <summary>Clears the search text and the filters. The list shows all rules again.</summary>
    public void ClearFilters()
    {
        search = string.Empty;
        directionIndex = actionIndex = profileIndex = 0;
        enabledOnly = false;
        foreach (var name in new[] { nameof(Search), nameof(DirectionIndex), nameof(ActionIndex), nameof(ProfileIndex), nameof(EnabledOnly) })
        {
            OnPropertyChanged(name);
        }

        Apply();
    }

    public string Search { get => search; set { if (Set(ref search, value)) { Apply(); } } }
    public int DirectionIndex { get => directionIndex; set { if (Set(ref directionIndex, value)) { Apply(); } } }
    public int ActionIndex { get => actionIndex; set { if (Set(ref actionIndex, value)) { Apply(); } } }
    public int ProfileIndex { get => profileIndex; set { if (Set(ref profileIndex, value)) { Apply(); } } }
    public bool EnabledOnly { get => enabledOnly; set { if (Set(ref enabledOnly, value)) { Apply(); } } }

    public string? Error { get => error; private set { if (Set(ref error, value)) { OnPropertyChanged(nameof(HasError)); OnPropertyChanged(nameof(IsLoading)); } } }
    public bool IsLoading => data is null && error is null;
    public bool HasError => error is not null;
    public string CountText => Loc.Format("FwCount", RulesView.Cast<object>().Count(), Rows.Count);
    public bool IsLoaded => data is not null;

    /// <summary>True if the read worked, there are rules, and the filters hide all of them.</summary>
    public bool IsFilteredEmpty => data is not null && Rows.Count > 0 && !RulesView.Cast<object>().Any();

    /// <summary>The rules for the packet panel. Gives the last read when it is fresh, else reads again. Null when the read fails.</summary>
    public Task<FirewallSnapshot?> GetSnapshotAsync() =>
        data is not null && time.GetUtcNow() - readAt < MaxAge ? Task.FromResult<FirewallSnapshot?>(data) : ReadAsync();

    private async Task<FirewallSnapshot?> ReadAsync()
    {
        if (running is { } active)
        {
            return (await active).Snapshot;
        }

        var task = Task.Run(() => TryRead());
        running = task;
        var result = await task;
        running = null;
        if (result.Snapshot is { } snap)
        {
            data = snap;
            readAt = time.GetUtcNow();
            Error = null;
            Rebuild();
        }
        else
        {
            Error = Loc.Format("FwReadError", result.Problem ?? string.Empty);
        }

        return result.Snapshot;
    }

    // A read can fail in many ways (CIM, registry, native). The banner shows it and the program goes on (N-06).
    private (FirewallSnapshot? Snapshot, string? Problem) TryRead()
    {
        try
        {
            return (reader.Read(), null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return (null, ex.Message);
        }
    }

    private void Rebuild()
    {
        if (data is null)
        {
            return;
        }

        var keep = selected?.Rule.Id;
        Rows.Clear();
        foreach (var rule in data.Rules.OrderBy(r => r.DisplayName, StringComparer.CurrentCultureIgnoreCase))
        {
            Rows.Add(new FirewallRuleRow(rule));
        }

        Selected = keep is null ? null : Rows.FirstOrDefault(r => r.Rule.Id == keep);

        ProfileLines.Clear();
        foreach (var p in data.Profiles)
        {
            ProfileLines.Add(Loc.Format(
                "FwProfileLine",
                FirewallRuleRow.ProfileText(p.Profile),
                Loc.Instance[p.Enabled ? "FwOn" : "FwOffState"],
                ActionText(p.DefaultInbound, FirewallAction.Block),
                ActionText(p.DefaultOutbound, FirewallAction.Allow),
                data.ActiveProfiles.HasFlag(p.Profile) ? Loc.Instance["FwActive"] : string.Empty));
        }

        Apply();
    }

    private static string ActionText(FirewallAction action, FirewallAction windowsDefault) =>
        action == FirewallAction.NotConfigured
            ? Loc.Format("FwDefaultIs", Loc.Instance[windowsDefault == FirewallAction.Block ? "FwBlock" : "FwAllow"])
            : Loc.Instance[action == FirewallAction.Block ? "FwBlock" : "FwAllow"];

    private void Apply()
    {
        RulesView.Refresh();
        OnPropertyChanged(nameof(CountText));
        OnPropertyChanged(nameof(IsFilteredEmpty));
        OnPropertyChanged(nameof(IsLoaded));
        OnPropertyChanged(nameof(IsLoading));
    }

    private bool Matches(object item)
    {
        if (item is not FirewallRuleRow row)
        {
            return false;
        }

        var r = row.Rule;
        var profile = profileIndex switch { 1 => FirewallProfiles.Domain, 2 => FirewallProfiles.Private, 3 => FirewallProfiles.Public, _ => FirewallProfiles.None };
        return (!enabledOnly || r.Enabled)
            && (directionIndex == 0 || r.Direction == (directionIndex == 1 ? FirewallDirection.Inbound : FirewallDirection.Outbound))
            && (actionIndex == 0 || r.Action == (actionIndex == 1 ? FirewallAction.Allow : FirewallAction.Block))
            && (profile == FirewallProfiles.None || r.Profiles.HasFlag(profile))
            && (search.Length == 0 || new[] { row.Name, row.Group, row.Program, row.LocalPorts, row.RemotePorts, row.RemoteAddresses, r.Protocol }
                .Any(t => t.Contains(search.Trim(), StringComparison.CurrentCultureIgnoreCase)));
    }
}
