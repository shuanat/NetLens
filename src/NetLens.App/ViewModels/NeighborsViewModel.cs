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
    private bool readDone;
    private NeighborRow? selected;
    private (ulong Luid, System.Net.IPAddress Address)? wanted;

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

    /// <summary>The entry that the user selected, or that a link from the packet path selected.</summary>
    public NeighborRow? Selected { get => selected; set => Set(ref selected, value); }

    /// <summary>
    /// Selects the entry of a next hop. The sub-tab can still read its rows, so the key waits for the read.
    /// Does nothing if the entry does not exist. The key is dropped when a finished read has no such entry.
    /// </summary>
    public void Select(ulong luid, System.Net.IPAddress address)
    {
        wanted = (luid, address);
        ApplyWanted();
    }

    private void ApplyWanted()
    {
        if (wanted is not { } w)
        {
            return;
        }

        // Compare the address bytes. A link-local address can have a scope on one side and none on the other.
        var wantedBytes = w.Address.GetAddressBytes();
        var row = Rows.FirstOrDefault(r => r.Entry.InterfaceLuid == w.Luid && r.Entry.Address.GetAddressBytes().AsSpan().SequenceEqual(wantedBytes));
        if (row is null && !readDone)
        {
            return; // The read did not finish. The key stays.
        }

        wanted = null;
        if (row is not null)
        {
            filter = string.Empty;
            OnPropertyChanged(nameof(Filter));
            View.Refresh();
            OnPropertyChanged(nameof(CountText));
            Selected = row;
        }
    }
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
        readDone = false;
        wanted = null;
        Selected = null;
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
            wanted = null;
        }

        // The read finished, with rows or with an error. A key that has no row now has none to wait for.
        readDone = true;
        View.Refresh();
        OnPropertyChanged(nameof(CountText));
        ApplyWanted();
    }
}
