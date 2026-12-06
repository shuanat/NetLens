using System.Collections.ObjectModel;
using System.Globalization;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

public sealed class JournalRow(JournalEntry entry)
{
    public string Time => entry.TimestampUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public string Operation => entry.Operation;
    public string Snapshot => entry.SnapshotBeforeId ?? string.Empty;
    public string Error => Loc.Instance.TranslateStored(entry.Error);
    public Badge ResultBadge => Badge.Journal(entry.Status, Status);

    public string Status => Loc.Instance[entry.Status switch
    {
        ChangeStatus.Applied => "StatusApplied",
        ChangeStatus.Confirmed => "StatusConfirmed",
        ChangeStatus.RolledBack => "StatusRolledBack",
        ChangeStatus.AutoRolledBack => "StatusAutoRolledBack",
        _ => "StatusFailed",
    }];
}

/// <summary>A finding with text in the language of the window.</summary>
public sealed class FindingRow(Finding finding, Action<ulong>? showAdapter = null)
{
    private RelayCommand? showAdapterCommand;

    public Severity Severity => finding.Severity;
    public string Title => FindingText.Title(finding, Loc.Instance.Translate);
    public string Details => FindingText.Details(finding, Loc.Instance.Translate);

    /// <summary>True if the finding names an adapter, so "Show adapter" can open it.</summary>
    public bool HasAdapter => showAdapter is not null && finding.RelatedInterfaceLuids.Count > 0;

    /// <summary>Opens the Adapters page and selects the first adapter of the finding.</summary>
    public RelayCommand ShowAdapterCommand => showAdapterCommand ??= new(() =>
    {
        if (HasAdapter)
        {
            showAdapter!(finding.RelatedInterfaceLuids[0]);
        }

        return Task.CompletedTask;
    });
}

public sealed class SnapshotRow(SnapshotInfo info)
{
    public SnapshotInfo Info { get; } = info;
    public string Id => Info.Id;
    public string Time => Info.CreatedAtUtc.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public long Size => Info.SizeBytes;
}

/// <summary>The tab "Journal and snapshots". A restore builds a plan and uses the same preview and confirmation as every other change (N-02).</summary>
public sealed class JournalViewModel : ViewModelBase
{
    private readonly ChangeJournal journal;
    private readonly SnapshotStore snapshots;
    private readonly ChangeViewModel change;
    private readonly Func<NetworkSnapshot?> currentSnapshot;
    private SnapshotRow? selectedSnapshot;
    private string skippedText = string.Empty;

    public JournalViewModel(ChangeJournal journal, SnapshotStore snapshots, ChangeViewModel change, Func<NetworkSnapshot?> currentSnapshot)
    {
        this.journal = journal;
        this.snapshots = snapshots;
        this.change = change;
        this.currentSnapshot = currentSnapshot;
        ReloadCommand = new RelayCommand(ReloadAsync);
        RestoreCommand = new RelayCommand(RestoreAsync, () => SelectedSnapshot is not null && !change.IsBusy);
        change.BusyChanged += RestoreCommand.RaiseCanExecuteChanged;
        change.Finished += () => ReloadCommand.Execute(null);
        Loc.Instance.PropertyChanged += (_, _) => Rebuild();
    }

    public ObservableCollection<JournalRow> Entries { get; } = [];
    public ObservableCollection<SnapshotRow> Snapshots { get; } = [];
    public RelayCommand ReloadCommand { get; }
    public RelayCommand RestoreCommand { get; }

    public SnapshotRow? SelectedSnapshot
    {
        get => selectedSnapshot;
        set
        {
            if (Set(ref selectedSnapshot, value))
            {
                RestoreCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string SkippedText { get => skippedText; private set => Set(ref skippedText, value); }

    private List<JournalEntry> lastEntries = [];

    private async Task ReloadAsync()
    {
        var (entries, skipped, infos) = await Task.Run(() =>
        {
            var read = journal.ReadAll();
            var latest = journal.LatestPerChange();
            return (latest.OrderByDescending(e => e.TimestampUtc).ToList(), read.SkippedLines, snapshots.List());
        });

        lastEntries = entries;
        Rebuild();
        SkippedText = skipped > 0 ? Loc.Format("SkippedLines", skipped) : string.Empty;
        var keep = SelectedSnapshot?.Id;
        Snapshots.Clear();
        foreach (var info in infos)
        {
            Snapshots.Add(new SnapshotRow(info));
        }

        SelectedSnapshot = Snapshots.FirstOrDefault(s => s.Id == keep);
    }

    /// <summary>Build the rows again, so the status text follows the language.</summary>
    private void Rebuild()
    {
        Entries.Clear();
        foreach (var e in lastEntries)
        {
            Entries.Add(new JournalRow(e));
        }
    }

    private async Task RestoreAsync()
    {
        var current = currentSnapshot();
        if (SelectedSnapshot is not { } row || current is null)
        {
            change.Report(Loc.Instance["ErrNoSnapshot"], warning: true);
            return;
        }

        var (target, error) = await Task.Run<(NetworkSnapshot?, string?)>(() => snapshots.TryLoad(row.Id, out var snap, out var err) ? (snap, null) : (null, err));
        if (target is null)
        {
            change.Report(Loc.Format("RestoreLoadError", error ?? row.Id), warning: true);
            return;
        }

        var operations = SnapshotRestorePlanner.Build(current, target);
        if (operations.Count == 0)
        {
            change.Report(Loc.Instance["RestoreNothing"], warning: false);
            return;
        }

        await change.RunAsync(operations);
    }
}
