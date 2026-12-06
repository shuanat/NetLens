using System.Collections.ObjectModel;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed class NrptRow(NrptRule rule)
{
    public NrptRule Rule { get; } = rule;
    public string Name => string.IsNullOrEmpty(Rule.DisplayName) ? Rule.Name : Rule.DisplayName;
    public string Namespaces => string.Join(", ", Rule.Namespaces);
    public string Servers => string.Join(", ", Rule.NameServers);
    public bool DirectAccess => Rule.DirectAccessEnabled;
}

/// <summary>
/// The sub-tab "NRPT" (F-33): the DNS rules by name suffix. The packet panel uses the same read.
/// The rows exist only while the sub-tab is open. The packet panel keeps the rules for a short time.
/// </summary>
public sealed class NrptViewModel : ViewModelBase
{
    private static readonly TimeSpan MaxAge = TimeSpan.FromSeconds(30);

    private readonly INrptReader reader;
    private readonly TimeProvider time = TimeProvider.System;
    private IReadOnlyList<NrptRule>? rules;
    private DateTimeOffset readAt;
    private string? error;
    private bool loaded;
    private bool requested;
    private NrptRow? selected;
    private string? wanted;

    public NrptViewModel(INrptReader reader)
    {
        this.reader = reader;
        RefreshCommand = new RelayCommand(async () => { _ = await ReadAsync(); });
    }

    public ObservableCollection<NrptRow> Rows { get; } = [];

    /// <summary>The rule that the user selected, or that a link from the packet path selected.</summary>
    public NrptRow? Selected { get => selected; set => Set(ref selected, value); }

    /// <summary>Selects a rule by its name. The sub-tab can still read its rows, so the name waits for the read.</summary>
    public void Select(string ruleName)
    {
        wanted = ruleName;
        ApplyWanted();
    }

    private void ApplyWanted()
    {
        if (wanted is not { } name || !loaded)
        {
            return; // The sub-tab did not finish its read. The name stays.
        }

        wanted = null;
        Selected = Rows.FirstOrDefault(r => r.Rule.Name == name);
    }
    public RelayCommand RefreshCommand { get; }
    public string? Error { get => error; private set { if (Set(ref error, value)) { OnPropertyChanged(nameof(HasError)); } } }
    public bool HasError => error is not null;
    public bool IsEmpty => loaded && !HasError && Rows.Count == 0;

    public void EnsureLoaded()
    {
        if (!requested)
        {
            requested = true;
            RefreshCommand.Execute(null);
        }
    }

    /// <summary>Removes the rows when the sub-tab closes. The sub-tab reads again when it opens.</summary>
    public void Release()
    {
        if (!requested)
        {
            return;
        }

        requested = false;
        loaded = false;
        wanted = null;
        Selected = null;
        Rows.Clear();
        OnPropertyChanged(nameof(IsEmpty));
    }

    /// <summary>The rules for the packet panel. Null when the read fails.</summary>
    public async Task<IReadOnlyList<NrptRule>?> GetRulesAsync() =>
        rules is not null && time.GetUtcNow() - readAt < MaxAge ? rules : await ReadAsync();

    private async Task<IReadOnlyList<NrptRule>?> ReadAsync()
    {
        try
        {
            var read = await Task.Run(reader.ReadRules);
            rules = read;
            readAt = time.GetUtcNow();
            Rows.Clear();
            if (requested)
            {
                foreach (var r in read)
                {
                    Rows.Add(new NrptRow(r));
                }
            }

            Error = null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            rules = null;
            Error = Loc.Instance.Translate(Core.Msg.Of("B.Nrpt", ex.Message));
        }

        loaded = requested; // A read for the packet panel does not show the empty state on a closed sub-tab.
        OnPropertyChanged(nameof(IsEmpty));
        ApplyWanted();
        return rules;
    }
}
