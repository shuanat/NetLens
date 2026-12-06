using System.ComponentModel;
using System.Windows.Data;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.App.Navigation;

namespace NetLens.App.ViewModels;

/// <summary>A page in the sidebar: an icon, a name, and a tooltip with one sentence about the page.</summary>
public sealed class PageItem(PageId id, string glyph, string nameKey, string tipKey) : ViewModelBase
{
    public PageId Id { get; } = id;
    public string Glyph { get; } = glyph;
    public string Name => Loc.Instance[nameKey];
    public string Tip => Loc.Instance[tipKey];
    public string GroupName => Loc.Instance["Group" + Pages.GroupOf(Id)];

    internal void OnLanguageChanged()
    {
        OnPropertyChanged(nameof(Name));
        OnPropertyChanged(nameof(Tip));
        OnPropertyChanged(nameof(GroupName));
    }
}

/// <summary>
/// The sidebar (UI-02). It sets <c>IsTabActive</c> of the view models, so only the open page reads data and runs a timer.
/// </summary>
public sealed class NavigationViewModel : ViewModelBase
{
    /// <summary>At window widths less than this value, the sidebar shows only the icons.</summary>
    public const double CompactWidth = 1100;

    private readonly FirewallViewModel firewall;
    private readonly MonitorViewModel monitor;
    private PageItem selected;
    private bool isCompact;
    private bool? narrow;

    public NavigationViewModel(FirewallViewModel firewall, MonitorViewModel monitor)
    {
        this.firewall = firewall;
        this.monitor = monitor;
        Items =
        [
            new(PageId.Adapters, "", "TabAdapters", "TipAdapters"),
            new(PageId.Routes, "", "TabRoutes", "TipRoutes"),
            new(PageId.PacketPath, "", "PagePacketPath", "TipPacketPath"),
            new(PageId.Map, "", "TabMap", "TipMap"),
            new(PageId.WindowsFirewall, "", "PageWindowsFirewall", "TipWindowsFirewall"),
            new(PageId.NetLensRules, "", "FwSubNetLens", "TipNetLensRules"),
            new(PageId.PacketDrops, "", "FwSubDrops", "TipPacketDrops"),
            new(PageId.Traffic, "", "MonTraffic", "TipTraffic"),
            new(PageId.Probes, "", "MonProbes", "TipProbes"),
            new(PageId.Connections, "", "MonConnections", "TipConnections"),
            new(PageId.Events, "", "MonEvents", "TipEvents"),
            new(PageId.Neighbors, "", "MonNeighbors", "TipNeighbors"),
            new(PageId.Nrpt, "", "PageNrpt", "TipNrpt"),
            new(PageId.Journal, "", "JournalHeader", "TipJournal"),
            new(PageId.Snapshots, "", "SnapshotsHeader", "TipSnapshots"),
            new(PageId.Profiles, "", "ProfilesHeader", "TipProfiles"),
        ];
        selected = Items[0];
        View = new ListCollectionView(Items);
        View.GroupDescriptions.Add(new PropertyGroupDescription(nameof(PageItem.GroupName)));
        ToggleCompactCommand = new RelayCommand(() =>
        {
            IsCompact = !IsCompact;
            return Task.CompletedTask;
        });
        Loc.Instance.PropertyChanged += (_, _) =>
        {
            foreach (var item in Items)
            {
                item.OnLanguageChanged();
            }

            // The group names are in the new language only after the view groups the items again.
            View.Refresh();
            OnPropertyChanged(nameof(SelectedPage));
        };
    }

    public List<PageItem> Items { get; }

    /// <summary>The items in groups, for the sidebar list.</summary>
    public ListCollectionView View { get; }

    public RelayCommand ToggleCompactCommand { get; }

    /// <summary>The open page. The ListBox writes null when its items change. The page stays open then.</summary>
    public PageItem SelectedPage
    {
        get => selected;
        set
        {
            if (value is not null && Set(ref selected, value))
            {
                Activate(value.Id);
                OnPropertyChanged(nameof(SelectedIndex));
            }
        }
    }

    /// <summary>The index of the open page in the page host.</summary>
    public int SelectedIndex => (int)selected.Id;

    /// <summary>True if the sidebar shows only the icons.</summary>
    public bool IsCompact { get => isCompact; set => Set(ref isCompact, value); }

    public void Open(PageId page) => SelectedPage = Items[(int)page];

    /// <summary>
    /// The window calls this when its width changes. The sidebar becomes compact when the window becomes narrow,
    /// and opens when it becomes wide. Between these changes the user can open or close it with the button.
    /// </summary>
    public void OnWidthChanged(double width)
    {
        var isNarrow = width < CompactWidth;
        if (isNarrow != narrow)
        {
            narrow = isNarrow;
            IsCompact = isNarrow;
        }
    }

    // First turn off the pages that close, then set the section, then turn on the page that opens.
    // So the monitor timer never reads for a section that is not open.
    private void Activate(PageId page)
    {
        var a = Pages.Activation(page);
        if (!a.Wfp && firewall.Wfp is { } wfp)
        {
            wfp.IsTabActive = false;
        }

        if (!a.Firewall)
        {
            firewall.IsTabActive = false;
        }

        if (!a.Monitor)
        {
            monitor.IsTabActive = false;
        }
        else
        {
            monitor.SectionIndex = a.MonitorSection;
        }

        firewall.IsTabActive = a.Firewall;
        if (firewall.Wfp is { } w)
        {
            w.IsTabActive = a.Wfp;
        }

        monitor.IsTabActive = a.Monitor;
    }
}
