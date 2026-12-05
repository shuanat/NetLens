using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.App.ViewModels;

public sealed class ProfileRow(ProfileInfo info)
{
    public string Name => info.Name;
    public string Time => info.ModifiedAtUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
    public long Size => info.SizeBytes;
}

/// <summary>
/// Network profiles (F-35): a saved state of some adapters. Applying a profile builds a plan and uses the same preview,
/// confirmation, snapshot, and journal as every other change (N-02).
/// </summary>
public sealed class ProfilesViewModel : ViewModelBase
{
    private readonly ProfileStore store;
    private readonly ChangeViewModel change;
    private readonly Func<NetworkSnapshot?> currentSnapshot;
    private readonly Func<IReadOnlyCollection<ulong>> adapterLuids;
    private ProfileRow? selected;

    public ProfilesViewModel(ProfileStore store, ChangeViewModel change, Func<NetworkSnapshot?> currentSnapshot, Func<IReadOnlyCollection<ulong>> adapterLuids)
    {
        this.store = store;
        this.change = change;
        this.currentSnapshot = currentSnapshot;
        this.adapterLuids = adapterLuids;
        CreateCommand = new RelayCommand(CreateAsync, () => !change.IsBusy);
        ApplyCommand = new RelayCommand(ApplyAsync, () => Selected is not null && !change.IsBusy);
        DeleteCommand = new RelayCommand(DeleteAsync, () => Selected is not null);
        ReloadCommand = new RelayCommand(ReloadAsync);
        change.BusyChanged += () => { CreateCommand.RaiseCanExecuteChanged(); ApplyCommand.RaiseCanExecuteChanged(); };
    }

    public ObservableCollection<ProfileRow> Profiles { get; } = [];
    public RelayCommand CreateCommand { get; }
    public RelayCommand ApplyCommand { get; }
    public RelayCommand DeleteCommand { get; }
    public RelayCommand ReloadCommand { get; }

    public ProfileRow? Selected
    {
        get => selected;
        set
        {
            if (Set(ref selected, value))
            {
                ApplyCommand.RaiseCanExecuteChanged();
                DeleteCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public async Task ReloadAsync()
    {
        var keep = Selected?.Name;
        IReadOnlyList<ProfileInfo> list;
        try
        {
            list = await Task.Run(store.List);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            change.Report(Loc.Format("ProfileLoadError", ex.Message), warning: true);
            return;
        }

        Profiles.Clear();
        foreach (var info in list)
        {
            Profiles.Add(new ProfileRow(info));
        }

        Selected = Profiles.FirstOrDefault(p => p.Name == keep);
    }

    private async Task CreateAsync()
    {
        var current = currentSnapshot();
        if (current is null)
        {
            change.Report(Loc.Instance["ErrNoSnapshot"], warning: true);
            return;
        }

        if (change.Dialogs?.Prompt("ProfileCreate", [new("FieldProfileName")]) is not { } values)
        {
            return;
        }

        var name = values[0].Trim();
        if (!ProfileStore.IsValidName(name))
        {
            change.Report(Loc.Format("ProfileNameBad", name), warning: true);
            return;
        }

        var luids = adapterLuids();
        var profile = NetworkProfile.FromSnapshot(current, name, luids, DateTimeOffset.UtcNow);
        try
        {
            await Task.Run(() => store.Save(profile));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException or ArgumentException)
        {
            change.Report(Loc.Format("ProfileSaveError", ex.Message), warning: true);
            return;
        }

        change.Report(Loc.Format("ProfileSaved", name, luids.Count), warning: false);
        await ReloadAsync();
    }

    private async Task ApplyAsync()
    {
        var current = currentSnapshot();
        if (Selected is not { } row || current is null)
        {
            change.Report(Loc.Instance["ErrNoProfile"], warning: true);
            return;
        }

        var (profile, error) = await Task.Run<(NetworkProfile?, string?)>(() => store.TryLoad(row.Name, out var p, out var err) ? (p, null) : (null, err));
        if (profile is null)
        {
            change.Report(Loc.Format("ProfileLoadError", error ?? row.Name), warning: true);
            return;
        }

        ProfileApplyResult result;
        try
        {
            result = ProfileApplyPlanner.Build(current, profile);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NullReferenceException)
        {
            // A file that was edited by hand can hold values that the planner cannot use. This is not a crash of the program.
            change.Report(Loc.Format("ProfileLoadError", ex.Message), warning: true);
            return;
        }

        if (result.Warnings.Count > 0)
        {
            change.Report(string.Join(" ", result.Warnings.Select(Loc.Instance.Translate)), warning: true);
        }

        if (result.Operations.Count == 0)
        {
            if (result.Warnings.Count == 0)
            {
                change.Report(Loc.Instance["RestoreNothing"], warning: false);
            }

            return;
        }

        await change.RunAsync(result.Operations);
    }

    private async Task DeleteAsync()
    {
        if (Selected is not { } row || change.Dialogs?.Confirm("ProfileDeleteTitle", Loc.Format("ProfileDeleteConfirm", row.Name)) != true)
        {
            return;
        }

        try
        {
            await Task.Run(() => store.Delete(row.Name));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            change.Report(Loc.Format("ProfileSaveError", ex.Message), warning: true);
        }

        await ReloadAsync();
    }
}
