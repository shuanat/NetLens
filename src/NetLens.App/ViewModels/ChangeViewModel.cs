using System.Windows.Threading;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

public sealed record PromptField(string LabelKey, string DefaultValue = "");

public sealed record ChangePreview(ChangePlan Plan, IReadOnlyList<string> DiffLines);

/// <summary>The user pressed Apply. <paramref name="AutoRollbackAfter"/> is null if the user turned the timer off.</summary>
public sealed record PreviewDecision(TimeSpan? AutoRollbackAfter);

/// <summary>The windows that the change flow needs. The main window implements it.</summary>
public interface IChangeDialogs
{
    /// <summary>Ask the user for text values. Returns null if the user cancels.</summary>
    IReadOnlyList<string>? Prompt(string titleKey, IReadOnlyList<PromptField> fields);

    /// <summary>Ask a yes or no question. Returns true when the user chooses yes.</summary>
    bool Confirm(string titleKey, string text);

    /// <summary>Show the preview (F-12). Returns null if the user cancels.</summary>
    PreviewDecision? ShowPreview(ChangePreview preview);
}

/// <summary>
/// The flow of one change in the UI: preview, confirmation (N-02), snapshot, helper, countdown, and journal.
/// Only one change can run at a time.
/// </summary>
public sealed class ChangeViewModel : ViewModelBase
{
    public static readonly TimeSpan DefaultAutoRollback = TimeSpan.FromSeconds(30);

    private readonly SnapshotStore snapshots;
    private readonly ChangeJournal journal;
    private readonly Func<NetworkSnapshot?> currentSnapshot;
    private readonly Func<Task> refresh;
    private readonly DispatcherTimer countdown = new() { Interval = TimeSpan.FromSeconds(1) };
    private ChangeSession? session;
    private bool isBusy;
    private bool bannerVisible;
    private int? countdownSeconds;
    private string bannerText = string.Empty;
    private string resultText = string.Empty;
    private bool resultIsWarning;

    public ChangeViewModel(SnapshotStore snapshots, ChangeJournal journal, Func<NetworkSnapshot?> currentSnapshot, Func<Task> refresh)
    {
        this.snapshots = snapshots;
        this.journal = journal;
        this.currentSnapshot = currentSnapshot;
        this.refresh = refresh;
        countdown.Tick += (_, _) => UpdateBanner();
        ConfirmCommand = new RelayCommand(() => session?.ConfirmAsync() ?? Task.CompletedTask);
        RollbackCommand = new RelayCommand(() => session?.RollbackAsync() ?? Task.CompletedTask);
    }

    public IChangeDialogs? Dialogs { get; set; }

    public RelayCommand ConfirmCommand { get; }
    public RelayCommand RollbackCommand { get; }

    /// <summary>Raised on the UI thread when a change ends, so the journal view can reload.</summary>
    public event Action? Finished;

    /// <summary>Raised when <see cref="IsBusy"/> changes, so the other commands can update.</summary>
    public event Action? BusyChanged;

    public bool IsBusy
    {
        get => isBusy;
        private set
        {
            if (Set(ref isBusy, value))
            {
                BusyChanged?.Invoke();
            }
        }
    }

    public bool BannerVisible { get => bannerVisible; private set => Set(ref bannerVisible, value); }

    /// <summary>The seconds to the auto-rollback, or null if the change has no timer. The banner zone uses it for the screen reader.</summary>
    public int? CountdownSeconds { get => countdownSeconds; private set => Set(ref countdownSeconds, value); }
    public string BannerText { get => bannerText; private set => Set(ref bannerText, value); }
    public string ResultText { get => resultText; private set { if (Set(ref resultText, value)) { OnPropertyChanged(nameof(HasResult)); } } }
    public bool ResultIsWarning { get => resultIsWarning; private set => Set(ref resultIsWarning, value); }
    public bool HasResult => ResultText.Length > 0;

    public void Report(string text, bool warning)
    {
        ResultText = text;
        ResultIsWarning = warning;
    }

    /// <summary>The user closed the result banner.</summary>
    public void DismissResult() => ResultText = string.Empty;

    public async Task RunAsync(IReadOnlyList<NetworkOperation> operations)
    {
        if (IsBusy)
        {
            Report(Loc.Instance["ChangeBusy"], warning: true);
            return;
        }

        var before = currentSnapshot();
        if (before is null || Dialogs is null)
        {
            Report(Loc.Instance["ErrNoSnapshot"], warning: true);
            return;
        }

        var plan = ChangePlanner.Plan(before, operations);
        var names = before.Adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);
        var decision = Dialogs.ShowPreview(new ChangePreview(plan, DiffFormatter.Lines(plan.ExpectedDiff, names)));
        if (decision is null || plan.HasErrors)
        {
            return;
        }

        IsBusy = true;
        Report(Loc.Instance["ChangeRunning"], warning: false);
        try
        {
            var next = new ChangeSession(snapshots, journal, HelperClient.LaunchAsync);
            session = next;
            var start = await next.StartAsync(before, plan, decision.AutoRollbackAfter, CancellationToken.None);
            switch (start.Outcome)
            {
                case SessionStartOutcome.Cancelled:
                    Report(Loc.Instance["ChangeCancelled"], warning: false);
                    return;
                case SessionStartOutcome.Rejected:
                    Report(Loc.Format("ChangeRejected", string.Join(" ", start.Issues.Select(i => Loc.Instance.Translate(i.Message)))), warning: true);
                    return;
                case SessionStartOutcome.Failed:
                    Report(Loc.Format("ChangeFailed", start.Message is { } sm ? Loc.Instance.Translate(sm) : string.Empty), warning: true);
                    return;
            }

            if (next.State == ExecutionState.AwaitingConfirmation)
            {
                UpdateBanner();
                BannerVisible = true;
                countdown.Start();
            }

            var result = await next.Completion;
            countdown.Stop();
            BannerVisible = false;
            ShowResult(result, next.JournalError);
        }
        finally
        {
            countdown.Stop();
            BannerVisible = false;
            IsBusy = false;
            session = null;
        }

        await refresh();
        Finished?.Invoke();
    }

    private void UpdateBanner()
    {
        if (session?.AutoRollbackAt is { } at)
        {
            var seconds = Math.Max(0, (int)Math.Ceiling((at - DateTimeOffset.UtcNow).TotalSeconds));
            CountdownSeconds = seconds;
            BannerText = Loc.Format("BannerAwaiting", seconds);
        }
        else
        {
            CountdownSeconds = null;
            BannerText = Loc.Instance["BannerAwaitingNoTimer"];
        }
    }

    private void ShowResult(ExecutionResult result, string? journalError)
    {
        var text = result.State switch
        {
            ExecutionState.Confirmed => Loc.Instance["ResultConfirmed"],
            ExecutionState.RolledBack => Loc.Instance["ResultRolledBack"],
            ExecutionState.AutoRolledBack => Loc.Instance["ResultAutoRolledBack"],
            _ => Loc.Format("ResultFailed", result.ApplyError is { } ae ? Loc.Instance.Translate(ae) : string.Empty),
        };
        var warning = result.State is ExecutionState.Failed;
        if (result.RollbackIncomplete)
        {
            text += " " + Loc.Format("RollbackIncomplete", string.Join(" ", result.RollbackErrors.Select(Loc.Instance.Translate)));
            warning = true;
        }

        if (journalError is not null)
        {
            text += " " + Loc.Format("JournalWriteError", journalError);
            warning = true;
        }

        Report(text, warning);
    }
}
