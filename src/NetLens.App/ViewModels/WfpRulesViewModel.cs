using System.Collections.ObjectModel;
using System.Windows.Threading;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

/// <summary>What the preview of a firewall change shows. A trial always has the timer.</summary>
public sealed record WfpPreview(IReadOnlyList<string> Lines, IReadOnlyList<ValidationIssue> Issues, bool HasErrors, IReadOnlyList<string> Notes, bool ShowTimer);

/// <summary>The windows that the firewall rules of NetLens need. The main window implements it.</summary>
public interface IWfpDialogs
{
    /// <summary>Asks for the text of a new rule. Returns null if the user cancels.</summary>
    WfpRuleInput? AskNewRule(IReadOnlyList<AdapterInfo> adapters);

    /// <summary>Shows the preview. Returns null if the user cancels.</summary>
    PreviewDecision? ShowWfpPreview(WfpPreview preview);

    bool Confirm(string titleKey, string text);
}

public sealed class WfpRuleRow(WfpRule rule, IReadOnlyDictionary<ulong, string> adapterNames, bool inTrial = false)
{
    public WfpRule Rule { get; } = rule;

    public string Name => Rule.Name;
    public string Direction => Loc.Instance[Rule.Direction == FirewallDirection.Inbound ? "FwIn" : "FwOut"];
    public string Action => Loc.Instance[Rule.Action == FirewallAction.Block ? "FwBlock" : "FwAllow"];
    public bool Enabled => Rule.Enabled;

    /// <summary>The action. The Trial badge also shows while the rule is in a trial.</summary>
    public IReadOnlyList<Badge> Badges => inTrial ? [Badge.Action(Rule.Action), Badge.Trial()] : [Badge.Action(Rule.Action)];

    public string Protocol => Rule.Protocol switch
    {
        WfpProtocol.Tcp => "TCP",
        WfpProtocol.Udp => "UDP",
        WfpProtocol.IcmpV4 => "ICMPv4",
        WfpProtocol.IcmpV6 => "ICMPv6",
        _ => Loc.Instance["FwAny"],
    };

    public string LocalAddress => Address(Rule.LocalAddress);
    public string RemoteAddress => Address(Rule.RemoteAddress);
    public string LocalPort => Port(Rule.LocalPort);
    public string RemotePort => Port(Rule.RemotePort);
    public string Program => Rule.ProgramPath ?? Loc.Instance["FwAny"];

    public string Adapter => Rule.InterfaceLuid is { } luid
        ? adapterNames.TryGetValue(luid, out var name) ? name : luid.ToString(System.Globalization.CultureInfo.InvariantCulture)
        : Loc.Instance["AnyAdapter"];

    private static string Address(WfpAddress? a) => a is null ? Loc.Instance["FwAny"] : $"{a.Address}/{a.PrefixLength}";

    private static string Port(WfpPortRange? p) =>
        p is null ? Loc.Instance["FwAny"] : p.Low == p.High ? p.Low.ToString(System.Globalization.CultureInfo.InvariantCulture) : $"{p.Low}-{p.High}";
}

/// <summary>
/// The sub tab "NetLens rules (WFP)" (F-31). It shows the state of the service and the rules of NetLens.
/// Each change goes through the preview, UAC, the countdown, and the journal. The logic is in <see cref="WfpTrialController"/>.
/// </summary>
public sealed class WfpRulesViewModel : ViewModelBase, IDisposable
{
    private readonly WfpServiceClient client;
    private readonly WfpTrialController trial;
    private readonly IWfpServiceInstaller installer;
    private readonly Func<IReadOnlyList<AdapterInfo>> adapters;
    private readonly DispatcherTimer countdown = new() { Interval = TimeSpan.FromSeconds(1) };
    private IReadOnlyList<WfpRule> rules = [];
    private WfpServiceState state = WfpServiceState.NotInstalled;
    private StatusResponse? status;
    private WfpRuleRow? selected;
    private bool isTabActive;
    private bool isBusy;
    private bool bannerVisible;
    private string bannerText = string.Empty;
    private int countdownSeconds;
    private string resultText = string.Empty;
    private bool resultIsWarning;
    private bool ticking;
    private HashSet<Guid> trialRuleIds = [];

    public WfpRulesViewModel(WfpServiceClient client, WfpTrialController trial, IWfpServiceInstaller installer, Func<IReadOnlyList<AdapterInfo>> adapters)
    {
        this.client = client;
        this.trial = trial;
        this.installer = installer;
        this.adapters = adapters;
        countdown.Tick += async (_, _) => await TickAsync();
        RefreshCommand = new RelayCommand(RefreshAsync);
        InstallCommand = new RelayCommand(() => RunInstallerAsync(ElevatedServiceInstaller.Install), () => !isBusy && state == WfpServiceState.NotInstalled);
        UninstallCommand = new RelayCommand(() => RunInstallerAsync(ElevatedServiceInstaller.Uninstall), () => !isBusy && state != WfpServiceState.NotInstalled && !trial.IsActive);
        AddRuleCommand = new RelayCommand(AddRuleAsync, CanChange);
        ToggleCommand = new RelayCommand(ToggleAsync, () => CanChange() && selected is not null);
        DeleteCommand = new RelayCommand(DeleteAsync, () => CanChange() && selected is not null);
        RemoveAllCommand = new RelayCommand(RemoveAllAsync, () => !isBusy && state == WfpServiceState.Running && !trial.IsActive);
        ConfirmCommand = new RelayCommand(() => EndAsync(keep: true), CanEnd);
        RollbackCommand = new RelayCommand(() => EndAsync(keep: false), CanEnd);
        Loc.Instance.PropertyChanged += (_, _) => Rebuild();
    }

    public IWfpDialogs? Dialogs { get; set; }

    public ObservableCollection<WfpRuleRow> Rows { get; } = [];

    public RelayCommand RefreshCommand { get; }
    public RelayCommand InstallCommand { get; }
    public RelayCommand UninstallCommand { get; }
    public RelayCommand AddRuleCommand { get; }
    public RelayCommand ToggleCommand { get; }
    public RelayCommand DeleteCommand { get; }
    public RelayCommand RemoveAllCommand { get; }
    public RelayCommand ConfirmCommand { get; }
    public RelayCommand RollbackCommand { get; }

    public WfpRuleRow? Selected
    {
        get => selected;
        set
        {
            if (Set(ref selected, value))
            {
                ToggleCommand.RaiseCanExecuteChanged();
                DeleteCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool IsTabActive
    {
        get => isTabActive;
        set
        {
            if (Set(ref isTabActive, value) && value)
            {
                _ = RefreshAsync();
            }
        }
    }

    public string StatusText => state switch
    {
        WfpServiceState.NotInstalled => Loc.Instance["SvcNotInstalled"],
        WfpServiceState.Stopped => Loc.Instance["SvcStopped"],
        _ => Loc.Format("SvcRunning", status?.RuleCount ?? rules.Count),
    };

    /// <summary>The state of the service after the last read. The health strip shows it.</summary>
    public WfpServiceState State => state;

    public Badge ServiceBadge => Badge.Service(state);

    /// <summary>The Trial badge of the page. It shows while a trial runs, also a trial of another window.</summary>
    public IReadOnlyList<Badge> TrialPageBadge => bannerVisible ? [Badge.Trial()] : [];

    public bool IsRunning => state == WfpServiceState.Running;
    public bool BannerVisible { get => bannerVisible; private set { if (Set(ref bannerVisible, value)) { OnPropertyChanged(nameof(TrialPageBadge)); } } }
    public string BannerText { get => bannerText; private set => Set(ref bannerText, value); }

    /// <summary>The seconds to the end of the trial. The banner zone uses it for the screen reader.</summary>
    public int CountdownSeconds { get => countdownSeconds; private set => Set(ref countdownSeconds, value); }
    public string ResultText { get => resultText; private set { if (Set(ref resultText, value)) { OnPropertyChanged(nameof(HasResult)); } } }
    public bool ResultIsWarning { get => resultIsWarning; private set => Set(ref resultIsWarning, value); }
    public bool HasResult => ResultText.Length > 0;

    public void Dispose() => countdown.Stop();

    public async Task RefreshAsync()
    {
        var (newState, newStatus) = await client.GetStatusAsync(CancellationToken.None);
        IReadOnlyList<WfpRule>? newRules = null;
        if (newState == WfpServiceState.Running)
        {
            (newState, newRules) = await client.GetRulesAsync(CancellationToken.None);
        }

        state = newState;
        status = newStatus;
        rules = newRules ?? [];
        Rebuild();
        if (newStatus?.TransactionActive == true && !trial.IsActive)
        {
            // A trial from another window or an earlier run. This window has no token, so it can only show the time.
            BannerVisible = true;
            CountdownSeconds = newStatus.SecondsLeft;
            BannerText = Loc.Format("SvcForeignTrial", newStatus.SecondsLeft);
        }
        else if (!trial.IsActive)
        {
            BannerVisible = false;
        }
    }

    private void Rebuild()
    {
        var names = adapters().GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);
        var keep = selected?.Rule.Id;
        if (!trial.IsActive)
        {
            trialRuleIds = [];
        }

        Rows.Clear();
        foreach (var rule in rules.OrderBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            Rows.Add(new WfpRuleRow(rule, names, trialRuleIds.Contains(rule.Id)));
        }

        Selected = keep is { } id ? Rows.FirstOrDefault(r => r.Rule.Id == id) : null;
        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(State));
        OnPropertyChanged(nameof(ServiceBadge));
        OnPropertyChanged(nameof(TrialPageBadge));
        RaiseAll();
    }

    private bool CanChange() => !isBusy && state == WfpServiceState.Running && !trial.IsActive;

    private void RaiseAll()
    {
        foreach (var command in new[] { InstallCommand, UninstallCommand, AddRuleCommand, ToggleCommand, DeleteCommand, RemoveAllCommand, ConfirmCommand, RollbackCommand })
        {
            command.RaiseCanExecuteChanged();
        }
    }

    private void Report(string text, bool warning)
    {
        ResultText = text;
        ResultIsWarning = warning;
    }

    private async Task AddRuleAsync()
    {
        if (Dialogs?.AskNewRule(adapters()) is not { } input)
        {
            return;
        }

        var rule = WfpRuleBuilder.TryBuild(input, out var error);
        if (rule is null)
        {
            Report(Loc.Format("WfpInputError", Loc.Instance.Translate(error!)), warning: true);
            return;
        }

        await RunPlanAsync([new AddWfpRule(rule)]);
    }

    private Task ToggleAsync() =>
        selected is { } row ? RunPlanAsync([new ToggleWfpRule(row.Rule.Id, !row.Rule.Enabled)]) : Task.CompletedTask;

    private Task DeleteAsync() =>
        selected is { } row ? RunPlanAsync([new RemoveWfpRule(row.Rule.Id)]) : Task.CompletedTask;

    /// <summary>Plans again, shows the preview (F-12), starts the trial (UAC), and starts the countdown.</summary>
    private async Task RunPlanAsync(IReadOnlyList<WfpOperation> operations)
    {
        if (Dialogs is null)
        {
            return;
        }

        var known = adapters().Select(a => a.InterfaceLuid).ToHashSet();
        var plan = FirewallChangePlanner.Plan(new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, DateTimeOffset.UtcNow, rules, null), operations, known);
        var lines = new List<string>();
        lines.AddRange(plan.Diff.Added.Select(r => "+ " + FirewallChangePlanner.Describe(r)));
        lines.AddRange(plan.Diff.Removed.Select(r => "- " + FirewallChangePlanner.Describe(r)));
        lines.AddRange(plan.Diff.Changed.Select(c => "~ " + FirewallChangePlanner.Describe(c.After)));
        var notes = new[] { Loc.Instance["WfpNoteCritical"], Loc.Instance["WfpNoteKeep"] };
        var decision = Dialogs.ShowWfpPreview(new WfpPreview(lines, plan.Issues, plan.HasErrors, notes, ShowTimer: true));
        if (decision is null || plan.HasErrors)
        {
            return;
        }

        var seconds = (int)(decision.AutoRollbackAfter ?? ChangeViewModel.DefaultAutoRollback).TotalSeconds;
        SetBusy(true);
        Report(Loc.Instance["ChangeRunning"], warning: false);
        try
        {
            var start = await trial.StartAsync(plan, seconds);
            switch (start.Outcome)
            {
                case TrialStartOutcome.Started:
                    trialRuleIds = [.. operations.OfType<AddWfpRule>().Select(o => o.Rule.Id), .. operations.OfType<ToggleWfpRule>().Select(o => o.RuleId)];
                    Report(string.Empty, warning: false);
                    UpdateBanner();
                    BannerVisible = true;
                    countdown.Start();
                    break;
                case TrialStartOutcome.Cancelled:
                    Report(Loc.Instance["ChangeCancelled"], warning: false);
                    break;
                case TrialStartOutcome.Rejected:
                    Report(Loc.Format("ChangeRejected", string.Join(" ", start.Issues.Select(i => Loc.Instance.Translate(i.Message)))), warning: true);
                    break;
                default:
                    Report(Loc.Format("ChangeFailed", start.Message is { } m ? Loc.Instance.Translate(m) : string.Empty), warning: true);
                    break;
            }
        }
        finally
        {
            SetBusy(false);
        }

        await RefreshAsync();
    }

    private bool CanEnd() => !isBusy && trial.IsActive;

    private async Task EndAsync(bool keep)
    {
        SetBusy(true);
        try
        {
            var end = keep ? await trial.KeepAsync() : await trial.RollbackAsync();
            await ShowEndAsync(end);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task TickAsync()
    {
        if (ticking)
        {
            return;
        }

        ticking = true;
        try
        {
            if (!trial.IsActive)
            {
                countdown.Stop();
                return;
            }

            UpdateBanner();
            if (trial.SecondsLeft == 0 && await trial.PollAsync() is { } end)
            {
                await ShowEndAsync(end);
            }
        }
        finally
        {
            ticking = false;
        }
    }

    private async Task ShowEndAsync(TrialEnd end)
    {
        if (end.Outcome == TrialEndOutcome.Failed)
        {
            // The trial may still run. The buttons stay, so the user can try again or roll back.
            Report(Loc.Format("ResultFailed", end.Message is { } m ? Loc.Instance.Translate(m) : string.Empty), warning: true);
            return;
        }

        countdown.Stop();
        BannerVisible = false;
        var text = end.Outcome switch
        {
            TrialEndOutcome.Confirmed => Loc.Instance["WfpResultKept"],
            TrialEndOutcome.RolledBack => Loc.Instance["ResultRolledBack"],
            _ => Loc.Instance["ResultAutoRolledBack"],
        };
        if (trial.JournalError is { } journal)
        {
            text += " " + Loc.Format("JournalWriteError", journal);
        }

        Report(text, warning: end.Outcome == TrialEndOutcome.AutoRolledBack && end.Message is not null);
        await RefreshAsync();
    }

    private void UpdateBanner()
    {
        CountdownSeconds = trial.SecondsLeft;
        BannerText = Loc.Format("WfpBannerAwaiting", trial.SecondsLeft);
    }

    private async Task RemoveAllAsync()
    {
        if (Dialogs is null)
        {
            return;
        }

        var plan = FirewallChangePlanner.Plan(new WfpSnapshot(WfpSnapshot.CurrentSchemaVersion, DateTimeOffset.UtcNow, rules, null), [new ClearAllNetLensWfp()]);
        var lines = plan.Diff.Removed.Select(r => "- " + FirewallChangePlanner.Describe(r)).Prepend(Loc.Instance["WfpRemoveAllLine"]).ToList();
        var decision = Dialogs.ShowWfpPreview(new WfpPreview(lines, plan.Issues, plan.HasErrors, [Loc.Instance["WfpNoteRemoveAll"]], ShowTimer: false));
        if (decision is null)
        {
            return;
        }

        SetBusy(true);
        try
        {
            var result = await trial.RemoveAllAsync();
            Report(result.Outcome switch
            {
                AdminOutcome.Done => Loc.Instance["WfpRemovedAll"],
                AdminOutcome.Cancelled => Loc.Instance["ChangeCancelled"],
                _ => Loc.Format("ChangeFailed", result.Message is { } m ? Loc.Instance.Translate(m) : string.Empty),
            }, warning: result.Outcome is not (AdminOutcome.Done or AdminOutcome.Cancelled));
        }
        finally
        {
            SetBusy(false);
        }

        await RefreshAsync();
    }

    private async Task RunInstallerAsync(string argument)
    {
        if (Dialogs?.Confirm(argument == ElevatedServiceInstaller.Install ? "SvcInstallTitle" : "SvcUninstallTitle",
                Loc.Instance[argument == ElevatedServiceInstaller.Install ? "SvcInstallAsk" : "SvcUninstallAsk"]) != true)
        {
            return;
        }

        SetBusy(true);
        try
        {
            int? code;
            try
            {
                code = await installer.RunAsync(argument, CancellationToken.None);
            }
            catch (Exception ex) when (ex is System.IO.FileNotFoundException or InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                Report(Loc.Format("SvcFileError", ex.Message), warning: true);
                return;
            }

            Report(code switch
            {
                null => Loc.Instance["ChangeCancelled"],
                0 => Loc.Instance[argument == ElevatedServiceInstaller.Install ? "SvcInstalled" : "SvcUninstalled"],
                _ => Loc.Format("SvcExitCode", code),
            }, warning: code is not (null or 0));
        }
        finally
        {
            SetBusy(false);
        }

        await RefreshAsync();
    }

    private void SetBusy(bool value)
    {
        isBusy = value;
        RaiseAll();
    }
}
