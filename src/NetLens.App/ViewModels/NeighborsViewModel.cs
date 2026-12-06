using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed class NeighborRow(NeighborEntry entry, string adapter)
{
    public NeighborEntry Entry { get; } = entry;
    public string Address => Entry.Address.ToString();
    public string Mac => Entry.MacAddress;
    public string State => Loc.Instance["NbState" + (int)Entry.State];
    public bool IsRouter => Entry.IsRouter;
    public string Adapter { get; } = adapter;
}

/// <summary>
/// The sub-tab "Neighbors (ARP/NDP)" (F-32). It reads when the user opens it or presses Refresh.
/// When the sub-tab closes, the rows go away. The sub-tab reads again when it opens.
/// </summary>
public sealed class NeighborsViewModel : ViewModelBase
{
    private readonly INeighborReader reader;
    private readonly Func<IReadOnlyDictionary<ulong, string>> adapterNames;
    private string filter = string.Empty;
    private string? error;
    private bool loaded;

    public NeighborsViewModel(INeighborReader reader, Func<IReadOnlyDictionary<ulong, string>> adapterNames)
    {
        this.reader = reader;
        this.adapterNames = adapterNames;
        View = CollectionViewSource.GetDefaultView(Rows);
        View.Filter = o => o is NeighborRow r
            && (filter.Length == 0 || new[] { r.Address, r.Mac, r.Adapter, r.State }.Any(t => t.Contains(filter.Trim(), StringComparison.CurrentCultureIgnoreCase)));
        RefreshCommand = new RelayCommand(LoadAsync);
        Loc.Instance.PropertyChanged += (_, _) => { View.Refresh(); OnPropertyChanged(nameof(CountText)); };
    }

    public ObservableCollection<NeighborRow> Rows { get; } = [];
    public ICollectionView View { get; }
    public RelayCommand RefreshCommand { get; }

    public string Filter { get => filter; set { if (Set(ref filter, value)) { View.Refresh(); OnPropertyChanged(nameof(CountText)); } } }
    public string? Error { get => error; private set { if (Set(ref error, value)) { OnPropertyChanged(nameof(HasError)); } } }
    public bool HasError => error is not null;
    public string CountText => Loc.Format("NbCount", View.Cast<object>().Count(), Rows.Count);

    /// <summary>Reads once, when the sub-tab opens for the first time.</summary>
    public void EnsureLoaded()
    {
        if (!loaded)
        {
            loaded = true;
            RefreshCommand.Execute(null);
        }
    }

    /// <summary>Removes the rows when the sub-tab closes.</summary>
    public void Release()
    {
        if (!loaded)
        {
            return;
        }

        loaded = false;
        Rows.Clear();
        View.Refresh();
        OnPropertyChanged(nameof(CountText));
    }

    private async Task LoadAsync()
    {
        var names = adapterNames();
        try
        {
            var entries = await Task.Run(reader.ReadNeighbors);
            if (!loaded)
            {
                return; // The sub-tab closed during the read.
            }

            Rows.Clear();
            foreach (var e in entries.OrderBy(e => e.InterfaceIndex).ThenBy(e => e.Address.ToString(), StringComparer.Ordinal))
            {
                Rows.Add(new NeighborRow(e, names.GetValueOrDefault(e.InterfaceLuid, e.InterfaceIndex.ToString(System.Globalization.CultureInfo.InvariantCulture))));
            }

            Error = null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Error = Loc.Instance.Translate(Core.Msg.Of("B.Neighbors", ex.Message));
        }

        View.Refresh();
        OnPropertyChanged(nameof(CountText));
    }
}
