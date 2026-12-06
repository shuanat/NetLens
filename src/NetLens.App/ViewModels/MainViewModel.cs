using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Data;
using System.Net.Sockets;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.App.Navigation;
using NetLens.App.Themes;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Analysis;
using NetLens.Core.Export;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Models;
using NetLens.Core.Monitoring;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed class MainViewModel : ViewModelBase, IDisposable
{
    private readonly NetworkSnapshotBuilder builder;
    private readonly IOsRouteLookup osLookup;
    private NetworkSnapshot? snapshot;
    private IReadOnlyList<Msg> readErrors = [];
    private readonly List<string> exportErrors = [];
    private string statusKey = "StatusNoData";
    private object[] statusArgs = [];
    private string routeFilterText = string.Empty;
    private FamilyFilter familyFilter;
    private AdapterChoice selectedAdapterChoice;
    private bool showServiceAdapters;
    private Dictionary<ulong, string> adapterNames = [];
    private AdapterRow? selectedAdapter;
    private RouteRow? selectedRoute;
    private MainInternetResult? mainInternet;
    private string adapterFilterText = string.Empty;
    private bool showCards = true;
    private bool isInspectorOpen;

    public MainViewModel(
        IAdapterReader adapterReader, IRouteReader routeReader, IOsRouteLookup osLookup,
        IFirewallReader firewallReader, INeighborReader neighborReader, INrptReader nrptReader, NetworkEventSource? events = null,
        INameResolver? nameResolver = null)
    {
        builder = new NetworkSnapshotBuilder(adapterReader, routeReader);
        this.osLookup = osLookup;
        Firewall = new FirewallViewModel(firewallReader, securityCenter: new CimSecurityCenterReader());
        Neighbors = new NeighborsViewModel(neighborReader, () => adapterNames);
        Nrpt = new NrptViewModel(nrptReader);
        PacketPath = new PacketPathViewModel(
            routeReader, osLookup, () => adapterNames, luid => Adapters.FirstOrDefault(a => a.Info.InterfaceLuid == luid), () => snapshot,
            Firewall.GetSnapshotAsync, Nrpt.GetRulesAsync)
        {
            OpenNode = OpenPathNode,
        };
        AdapterChoices.Add(new AdapterChoice(null, Loc.Instance["AllAdapters"]));
        selectedAdapterChoice = AdapterChoices[0];
        AdaptersView = CollectionViewSource.GetDefaultView(Adapters);
        AdaptersView.Filter = IsAdapterShown;

        // The cards have their own order: the main internet adapter, then adapters that are up, then the others, each by name.
        AdapterCardsView = new ListCollectionView(Adapters) { Filter = IsAdapterShown };
        AdapterCardsView.SortDescriptions.Add(new SortDescription(nameof(AdapterRow.CardGroup), ListSortDirection.Ascending));
        AdapterCardsView.SortDescriptions.Add(new SortDescription(nameof(AdapterRow.Name), ListSortDirection.Ascending));
        RoutesView = CollectionViewSource.GetDefaultView(Routes);
        RoutesView.Filter = o => o is RouteRow r
            && RouteFilter.Matches(r.Route, RouteFilterText, FamilyFilter, SelectedAdapterChoice.Luid, r.Adapter);
        RefreshCommand = new RelayCommand(RefreshAllAsync);
        ExportJsonCommand = new RelayCommand(() => ExportAsync(json: true), () => snapshot is not null);
        ExportTextCommand = new RelayCommand(() => ExportAsync(json: false), () => snapshot is not null);

        Change = new ChangeViewModel(new SnapshotStore(SnapshotStore.DefaultDirectory), new ChangeJournal(ChangeJournal.DefaultPath), () => snapshot, RefreshAsync);
        Journal = new JournalViewModel(new ChangeJournal(ChangeJournal.DefaultPath), new SnapshotStore(SnapshotStore.DefaultDirectory), Change, () => snapshot);
        AddRouteCommand = Action(AddRouteAsync, needsSnapshot: true);
        DeleteRouteCommand = Action(DeleteRouteAsync, needsSnapshot: true);
        ChangeRouteMetricCommand = Action(ChangeRouteMetricAsync, needsSnapshot: true);
        SetInterfaceMetricCommand = Action(SetInterfaceMetricAsync, needsSnapshot: true);
        SetMtuCommand = Action(SetMtuAsync, needsSnapshot: true);
        SetDnsCommand = Action(SetDnsAsync, needsSnapshot: true);
        SetStaticIpCommand = Action(SetStaticIpAsync, needsSnapshot: true);
        EnableDhcpCommand = Action(EnableDhcpAsync, needsSnapshot: true);
        Change.BusyChanged += () =>
        {
            foreach (var c in ChangeCommands)
            {
                c.RaiseCanExecuteChanged();
            }
        };
        Monitor = new MonitorViewModel(
            new TrafficSampler(new IpHelperCounterReader()), new ProbeRunner(new SystemPingTransport()), new ConnectionReader(), events,
            () => adapterNames, () => snapshot);
        var wfpClient = new WfpServiceClient();
        var wfpTrial = new WfpTrialController(wfpClient, new HelperAdminChannel(), new ChangeJournal(ChangeJournal.DefaultPath));
        Firewall.Wfp = new WfpRulesViewModel(wfpClient, wfpTrial, new ElevatedServiceInstaller(), () => snapshot?.Adapters ?? []);
        Firewall.Drops = new WfpDropsViewModel(wfpClient, wfpTrial);
        Profiles = new ProfilesViewModel(new ProfileStore(ProfileStore.DefaultDirectory), Change, () => snapshot, ProfileAdapters);
        Navigation = new NavigationViewModel(Firewall, Monitor);
        Health = new HealthViewModel(new IpHelperCounterReader(), OpenPage) { Wfp = Firewall.Wfp };
        Banners = new BannerZoneViewModel(Change, Firewall.Wfp, Errors);
        Omnibox = new OmniboxViewModel(PacketPath, nameResolver ?? new SystemNameResolver(), Navigation.Open);
        LanguageItems = [.. Loc.Languages.Select(l => new OptionItem(() => l.NativeName, () => Loc.Instance.Code == l.Code, () => Loc.Instance.SetLanguage(l.Code)))];
        ThemeItems = [.. Enum.GetValues<ThemeChoice>().Select(c => new OptionItem(() => Loc.Instance["Theme" + c], () => ThemeManager.Choice == c, () =>
        {
            ThemeManager.Set(c);
            foreach (var item in ThemeItems!)
            {
                item.Refresh();
            }
        }))];
        Monitor.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is not (nameof(MonitorViewModel.SectionIndex) or nameof(MonitorViewModel.IsTabActive)))
            {
                return;
            }

            // Only the open sub-tab keeps its rows.
            var open = Monitor.IsTabActive ? Monitor.SectionIndex : -1;
            if (open == NeighborsSection)
            {
                Neighbors.EnsureLoaded();
            }
            else
            {
                Neighbors.Release();
            }

            if (open == NrptSection)
            {
                Nrpt.EnsureLoaded();
            }
            else
            {
                Nrpt.Release();
            }
        };
        Change.BusyChanged += RefreshAfterBusy;
        if (events is not null)
        {
            refreshThrottle = new RefreshThrottle(TimeProvider.System, TimeSpan.FromSeconds(2),
                () => System.Windows.Application.Current?.Dispatcher.BeginInvoke(OnSystemChanged));
            events.Changed += refreshThrottle.Request;
        }

        CopyAdapterCommand = Sync(CopyAdapter);
        OpenRouteAdapterCommand = Sync(() =>
        {
            if (SelectedRoute is { } r)
            {
                ShowAdapter(r.Route.InterfaceLuid);
            }
        });
        CheckRouteCommand = Sync(() =>
        {
            if (SelectedRoute is { } r)
            {
                Omnibox.Text = RouteOrder.SampleAddress(r.Route).ToString();
                Omnibox.SubmitCommand.Execute(null);
            }
        });
        ClearAdapterFilterCommand = Sync(() => AdapterFilterText = string.Empty);
        ClearRouteFilterCommand = Sync(() =>
        {
            RouteFilterText = string.Empty;
            FamilyFilter = default;
            SelectedAdapterChoice = AdapterChoices[0];
        });

        Loc.Instance.PropertyChanged += (_, _) => OnLanguageChanged();
    }

    private static RelayCommand Sync(Action action) => new(() =>
    {
        action();
        return Task.CompletedTask;
    });

    public MonitorViewModel Monitor { get; }
    public FirewallViewModel Firewall { get; }
    public NeighborsViewModel Neighbors { get; }
    public NrptViewModel Nrpt { get; }
    public ProfilesViewModel Profiles { get; }
    public NavigationViewModel Navigation { get; }
    public HealthViewModel Health { get; }
    public BannerZoneViewModel Banners { get; }
    public OmniboxViewModel Omnibox { get; }

    /// <summary>The items of the menu "More &gt; Language".</summary>
    public IReadOnlyList<OptionItem> LanguageItems { get; }

    /// <summary>The items of the menu "More &gt; Theme": System, Light, Dark (UI-01).</summary>
    public IReadOnlyList<OptionItem> ThemeItems { get; }

    // The order of the sub-tabs of the monitoring tab.
    private const int NeighborsSection = 4;
    private const int NrptSection = 5;

    /// <summary>The map of the network (F-08). Null before the first read.</summary>
    public NetworkMap? Map { get => map; private set => Set(ref map, value); }

    private NetworkMap? map;

    // A profile holds the selected adapter. With no selection it holds every adapter that has an IP stack, except loopback.
    private IReadOnlyCollection<ulong> ProfileAdapters() =>
        SelectedAdapter is { } a ? [a.Info.InterfaceLuid]
        : [.. Adapters.Where(r => !r.IsService && AdapterClassifier.Classify(r.Info) != AdapterCategory.Loopback).Select(r => r.Info.InterfaceLuid)];

    public void Dispose()
    {
        refreshThrottle?.Dispose();
        Health.Dispose();
        Monitor.Dispose();
        Firewall.Wfp?.Dispose();
        Firewall.Drops?.Dispose();
    }

    // The first change after a quiet time refreshes at once. A storm of changes gives one refresh in 2 s.
    private readonly RefreshThrottle? refreshThrottle;
    private bool autoRefreshing;
    private bool autoRefreshPending;

    // The system reported a change (N-03). A refresh waits while a change runs, so it never hides the result of the change.
    private void OnSystemChanged()
    {
        if (Change.IsBusy || autoRefreshing)
        {
            autoRefreshPending = true;
            return;
        }

        _ = AutoRefreshAsync();
    }

    private void RefreshAfterBusy()
    {
        if (!Change.IsBusy && autoRefreshPending && !autoRefreshing)
        {
            _ = AutoRefreshAsync();
        }
    }

    private async Task AutoRefreshAsync()
    {
        autoRefreshing = true;
        autoRefreshPending = false;
        var adapterLuid = SelectedAdapter?.Info.InterfaceLuid;
        var route = SelectedRoute?.Route;
        try
        {
            await RefreshAsync();
            SelectedAdapter = Adapters.FirstOrDefault(a => a.Info.InterfaceLuid == adapterLuid);
            SelectedRoute = route is null ? null : Routes.FirstOrDefault(r => r.Route.IsSameRoute(route));
        }
        finally
        {
            autoRefreshing = false;
        }

        if (autoRefreshPending && !Change.IsBusy)
        {
            _ = AutoRefreshAsync();
        }
    }

    public ChangeViewModel Change { get; }
    public JournalViewModel Journal { get; }

    public RelayCommand AddRouteCommand { get; }
    public RelayCommand DeleteRouteCommand { get; }
    public RelayCommand ChangeRouteMetricCommand { get; }
    public RelayCommand SetInterfaceMetricCommand { get; }
    public RelayCommand SetMtuCommand { get; }
    public RelayCommand SetDnsCommand { get; }
    public RelayCommand SetStaticIpCommand { get; }
    public RelayCommand EnableDhcpCommand { get; }

    /// <summary>The adapter that the user selected in the cards or the table. A different adapter opens the inspector.</summary>
    public AdapterRow? SelectedAdapter
    {
        get => selectedAdapter;
        set
        {
            var old = selectedAdapter?.Info.InterfaceLuid;
            if (Set(ref selectedAdapter, value))
            {
                if (value is not null && value.Info.InterfaceLuid != old)
                {
                    IsInspectorOpen = true;
                }

                OnPropertyChanged(nameof(AdapterInspectorVisible));
            }
        }
    }

    /// <summary>The route that the user selected in the route table. A different route opens the inspector.</summary>
    public RouteRow? SelectedRoute
    {
        get => selectedRoute;
        set
        {
            var old = selectedRoute?.Route;
            if (Set(ref selectedRoute, value))
            {
                if (value is not null && (old is null || !value.Route.IsSameRoute(old)))
                {
                    IsInspectorOpen = true;
                }

                RaiseRouteInspector();
            }
        }
    }

    public RelayCommand CopyAdapterCommand { get; }
    public RelayCommand OpenRouteAdapterCommand { get; }
    public RelayCommand CheckRouteCommand { get; }
    public RelayCommand ClearAdapterFilterCommand { get; }
    public RelayCommand ClearRouteFilterCommand { get; }

    /// <summary>The adapters in the order of the cards.</summary>
    public ListCollectionView AdapterCardsView { get; }

    /// <summary>True for the cards, false for the table. The selected adapter stays.</summary>
    public bool ShowCards
    {
        get => showCards;
        set
        {
            if (Set(ref showCards, value))
            {
                OnPropertyChanged(nameof(ShowTable));
            }
        }
    }

    public bool ShowTable { get => !ShowCards; set => ShowCards = !value; }

    /// <summary>The search text of the Adapters page: name, description, address, or MAC address.</summary>
    public string AdapterFilterText
    {
        get => adapterFilterText;
        set
        {
            if (Set(ref adapterFilterText, value ?? string.Empty))
            {
                RefreshAdapterViews();
            }
        }
    }

    /// <summary>True while the inspector is open. Ctrl+I opens and closes it. Esc and the Close button close it.</summary>
    public bool IsInspectorOpen
    {
        get => isInspectorOpen;
        set
        {
            if (Set(ref isInspectorOpen, value))
            {
                OnPropertyChanged(nameof(AdapterInspectorVisible));
                RaiseRouteInspector();
            }
        }
    }

    public bool AdapterInspectorVisible => IsInspectorOpen && SelectedAdapter is not null;
    public bool RouteInspectorVisible => IsInspectorOpen && SelectedRoute is not null;

    /// <summary>The next hop of the selected route. An on-link route shows the words "on-link".</summary>
    public string SelectedRouteNextHop => SelectedRoute?.Route.NextHop is not { } hop ? string.Empty
        : hop.Equals(System.Net.IPAddress.Any) || hop.Equals(System.Net.IPAddress.IPv6Any) ? Loc.Instance["PacketOnLink"]
        : hop.ToString();

    public string SelectedRouteProtocol => SelectedRoute is { } r ? RouteOrder.ProtocolName(r.Route.Protocol) : string.Empty;

    public string SelectedRouteStore => SelectedRoute?.Route.IsPersistent switch
    {
        true => Loc.Instance["StorePersistent"],
        false => Loc.Instance["StoreActive"],
        null => Loc.Instance["StoreUnknown"],
    };

    /// <summary>"Why this order": the place of the selected route among the routes to the same prefix, by total metric.</summary>
    public string SelectedRouteWhy
    {
        get
        {
            if (SelectedRoute?.Route is not { } r || snapshot is null)
            {
                return string.Empty;
            }

            var rank = RouteOrder.Rank(r, snapshot.Routes);
            string Name(RouteEntry e) => adapterNames.GetValueOrDefault(e.InterfaceLuid, e.InterfaceIndex.ToString(CultureInfo.InvariantCulture));
            if (rank.Count == 1)
            {
                return Loc.Format("WhyOnly", r.DestinationPrefix);
            }

            if (rank.Position == 0)
            {
                return Loc.Instance["WhyUnknown"];
            }

            if (rank.Better is { } better)
            {
                return Loc.Format("WhyLater", Name(better), better.TotalMetric!, r.TotalMetric!, rank.Position, rank.Count);
            }

            var text = rank.Ties > 0 ? Loc.Format("WhyTie", rank.Ties, r.TotalMetric!) : Loc.Format("WhyFirst", r.TotalMetric!, rank.Count);
            return rank.Next is { } next ? text + " " + Loc.Format("WhyFirstNext", Name(next), next.TotalMetric!) : text;
        }
    }

    private void RaiseRouteInspector()
    {
        foreach (var name in new[] { nameof(RouteInspectorVisible), nameof(SelectedRouteNextHop), nameof(SelectedRouteProtocol), nameof(SelectedRouteStore), nameof(SelectedRouteWhy) })
        {
            OnPropertyChanged(name);
        }
    }

    private bool IsAdapterShown(object o) => o is AdapterRow r && (ShowServiceAdapters || !r.IsService) && r.Matches(AdapterFilterText);

    private void RefreshAdapterViews()
    {
        AdaptersView.Refresh();
        AdapterCardsView.Refresh();
        OnPropertyChanged(nameof(HasAdapters));
        OnPropertyChanged(nameof(HasAdapterFilter));
    }

    private void RefreshRoutesView()
    {
        RoutesView.Refresh();
        OnPropertyChanged(nameof(RoutesFilteredOut));
    }

    /// <summary>Makes the adapter rows again (after a read or a language change) and keeps the selected adapter.</summary>
    private void RebuildAdapters()
    {
        var keep = SelectedAdapter?.Info.InterfaceLuid;
        var findings = snapshot?.Findings ?? [];
        Replace(Adapters, (snapshot?.Adapters ?? []).OrderBy(a => a.InterfaceIndex).Select(a => new AdapterRow(a, mainInternet, findings)));

        // The field, not the property: a refresh must not open an inspector that the user closed.
        selectedAdapter = keep is null ? null : Adapters.FirstOrDefault(r => r.Info.InterfaceLuid == keep);
        OnPropertyChanged(nameof(SelectedAdapter));
        OnPropertyChanged(nameof(AdapterInspectorVisible));
        RefreshAdapterViews();
    }

    private void CopyAdapter()
    {
        if (SelectedAdapter is not { } a)
        {
            return;
        }

        try
        {
            System.Windows.Clipboard.SetText(TextSnapshotFormatter.FormatAdapter(a.Info));
            SetStatus("StatusCopied");
        }
        catch (System.Runtime.InteropServices.ExternalException ex)
        {
            // Another program can hold the clipboard.
            SetStatus("StatusCopyFailed", ex.Message);
        }
    }

    /// <summary>Opens a page from the health strip. An adapter LUID selects the adapter on Adapters or Traffic.</summary>
    private void OpenPage(PageId page, ulong? luid)
    {
        if (page == PageId.Adapters && luid is { } a)
        {
            ShowAdapter(a);
            return;
        }

        if (page == PageId.Traffic && luid is { } t && Monitor.TrafficAdapters.FirstOrDefault(c => c.Luid == t) is { } choice)
        {
            Monitor.SelectedTrafficAdapter = choice;
        }

        Navigation.Open(page);
    }

    /// <summary>Opens Adapters and selects the adapter. A service adapter becomes visible, so the selection is not hidden.</summary>
    private void ShowAdapter(ulong luid)
    {
        Health.IsFindingsOpen = false;
        Navigation.Open(PageId.Adapters);
        if (Adapters.FirstOrDefault(r => r.Info.InterfaceLuid == luid) is not { } row)
        {
            return;
        }

        if (row.IsService)
        {
            ShowServiceAdapters = true;
        }

        SelectedAdapter = row;
    }

    /// <summary>Opens the page of a node of the packet path and selects the item of the node.</summary>
    private void OpenPathNode(PathNode node)
    {
        switch (node.Step)
        {
            case PathStep.Adapter when node.InterfaceLuid is { } luid:
                ShowAdapter(luid);
                break;
            case PathStep.Route when node.Route is { } route:
                ShowRoute(route);
                break;
            case PathStep.NextHop when node.Address is { } hop && node.InterfaceLuid is { } hopLuid:
                Navigation.Open(PageId.Neighbors);
                Neighbors.Select(hopLuid, hop);
                break;
            case PathStep.Firewall:
                Navigation.Open(PageId.WindowsFirewall);
                if (node.Firewall?.Rule is { } rule)
                {
                    Firewall.Select(rule.Id);
                }

                break;
            case PathStep.DnsRule when node.DnsRule is { } match:
                Navigation.Open(PageId.Nrpt);
                Nrpt.Select(match.Rule.Name);
                break;
        }
    }

    /// <summary>Opens Routes and selects the route. It clears a filter that hides the route.</summary>
    private void ShowRoute(RouteEntry route)
    {
        Navigation.Open(PageId.Routes);
        var row = Routes.FirstOrDefault(r => r.Route.IsSameRoute(route));
        if (row is null)
        {
            return;
        }

        if (!RoutesView.Cast<object>().Contains(row))
        {
            RouteFilterText = string.Empty;
            FamilyFilter = default;
            SelectedAdapterChoice = AdapterChoices[0];
        }

        SelectedRoute = row;
    }

    private IEnumerable<RelayCommand> ChangeCommands =>
        [AddRouteCommand, DeleteRouteCommand, ChangeRouteMetricCommand, SetInterfaceMetricCommand, SetMtuCommand, SetDnsCommand, SetStaticIpCommand, EnableDhcpCommand];

    private RelayCommand Action(Func<Task> run, bool needsSnapshot) =>
        new(run, () => !Change.IsBusy && (!needsSnapshot || snapshot is not null));

    private void OnLanguageChanged()
    {
        AdapterChoices[0] = new AdapterChoice(null, Loc.Instance["AllAdapters"]);
        if (SelectedAdapterChoice.Luid is null)
        {
            selectedAdapterChoice = AdapterChoices[0];
            OnPropertyChanged(nameof(SelectedAdapterChoice));
        }

        OnPropertyChanged(nameof(StatusText));
        OnPropertyChanged(nameof(FindingsHeader));
        foreach (var item in LanguageItems.Concat(ThemeItems))
        {
            item.Refresh();
        }

        if (snapshot is { } snap)
        {
            Replace(Findings, snap.Findings.Select(f => new FindingRow(f, ShowAdapter)));
            RebuildErrors();
            RebuildAdapters();
        }

        RaiseRouteInspector();
    }

    private void SetStatus(string key, params object[] args)
    {
        statusKey = key;
        statusArgs = args;
        OnPropertyChanged(nameof(StatusText));
    }

    private bool NeedAdapter(out AdapterRow adapter)
    {
        adapter = SelectedAdapter!;
        if (adapter is null)
        {
            Change.Report(Loc.Instance["ErrSelectAdapter"], warning: true);
            return false;
        }

        return true;
    }

    private bool NeedRoute(out RouteRow route)
    {
        route = SelectedRoute!;
        if (route is null)
        {
            Change.Report(Loc.Instance["ErrSelectRoute"], warning: true);
            return false;
        }

        return true;
    }

    /// <summary>Report the first error of the parsed values. Returns true if all values are good.</summary>
    private bool Check(params (InputError Error, string? Argument)[] results)
    {
        foreach (var (error, argument) in results)
        {
            if (error != InputError.None)
            {
                var key = error switch { InputError.BadAddress => "ErrBadAddress", InputError.BadPrefix => "ErrBadPrefix", _ => "ErrBadNumber" };
                Change.Report(Loc.Format(key, argument ?? string.Empty), warning: true);
                return false;
            }
        }

        return true;
    }

    private static bool IsYes(string text) =>
        Loc.Instance["YesWords"].Split(';').Contains(text.Trim(), StringComparer.CurrentCultureIgnoreCase);

    private async Task AddRouteAsync()
    {
        if (!NeedAdapter(out var adapter) || Change.Dialogs?.Prompt("AddRoute",
            [new("FieldDestination"), new("FieldNextHop"), new("FieldMetric", "5"), new("FieldPersistent")]) is not { } v)
        {
            return;
        }

        var destination = OperationInput.AddressWithPrefix(v[0]);
        var nextHop = OperationInput.Address(v[1]);
        var metric = OperationInput.Number(v[2]);
        if (!Check((destination.Error, destination.Argument), (nextHop.Error, nextHop.Argument), (metric.Error, metric.Argument)))
        {
            return;
        }

        await Change.RunAsync([new AddRouteOperation(adapter.Info.InterfaceLuid, destination.Value!.Address, destination.Value.PrefixLength, nextHop.Value!, metric.Value, IsYes(v[3]))]);
    }

    private async Task DeleteRouteAsync()
    {
        if (NeedRoute(out var route))
        {
            var r = route.Route;
            await Change.RunAsync([new DeleteRouteOperation(r.InterfaceLuid, r.Destination, r.PrefixLength, r.NextHop, r.IsPersistent == true)]);
        }
    }

    private async Task ChangeRouteMetricAsync()
    {
        if (!NeedRoute(out var route) || Change.Dialogs?.Prompt("ChangeRouteMetric", [new("FieldMetric", route.RouteMetric.ToString(CultureInfo.InvariantCulture))]) is not { } v)
        {
            return;
        }

        var metric = OperationInput.Number(v[0]);
        if (Check((metric.Error, metric.Argument)))
        {
            var r = route.Route;
            await Change.RunAsync([new UpdateRouteOperation(r.InterfaceLuid, r.Destination, r.PrefixLength, r.NextHop, metric.Value, r.IsPersistent == true)]);
        }
    }

    private async Task SetInterfaceMetricAsync()
    {
        if (!NeedAdapter(out var adapter) || Change.Dialogs?.Prompt("SetInterfaceMetric", [new("FieldMetricAuto", adapter.Ipv4Metric?.ToString(CultureInfo.InvariantCulture) ?? string.Empty)]) is not { } v)
        {
            return;
        }

        var metric = OperationInput.OptionalNumber(v[0]);
        if (Check((metric.Error, metric.Argument)))
        {
            await Change.RunAsync([new SetInterfaceMetricOperation(adapter.Info.InterfaceLuid, AddressFamily.InterNetwork, metric.Value)]);
        }
    }

    private async Task SetMtuAsync()
    {
        if (!NeedAdapter(out var adapter) || Change.Dialogs?.Prompt("SetMtu", [new("FieldMtu", adapter.Info.Ipv4?.Mtu.ToString(CultureInfo.InvariantCulture) ?? string.Empty)]) is not { } v)
        {
            return;
        }

        var mtu = OperationInput.Number(v[0]);
        if (Check((mtu.Error, mtu.Argument)))
        {
            await Change.RunAsync([new SetInterfaceMtuOperation(adapter.Info.InterfaceLuid, AddressFamily.InterNetwork, mtu.Value)]);
        }
    }

    private async Task SetDnsAsync()
    {
        if (!NeedAdapter(out var adapter) || Change.Dialogs?.Prompt("SetDns", [new("FieldDns", adapter.Dns)]) is not { } v)
        {
            return;
        }

        var servers = OperationInput.AddressList(v[0]);
        if (Check((servers.Error, servers.Argument)))
        {
            await Change.RunAsync([new SetDnsServersOperation(adapter.Info.InterfaceLuid, servers.Value!)]);
        }
    }

    private async Task SetStaticIpAsync()
    {
        if (!NeedAdapter(out var adapter))
        {
            return;
        }

        var v4 = adapter.Info.Addresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork).Select(a => $"{a.Address}/{a.PrefixLength}");
        var gateway = adapter.Info.Gateways.FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork)?.ToString() ?? string.Empty;
        if (Change.Dialogs?.Prompt("SetStaticIp", [new("FieldAddresses", string.Join(", ", v4)), new("FieldGateway", gateway)]) is not { } v)
        {
            return;
        }

        var addresses = OperationInput.AddressPrefixList(v[0]);
        var gw = OperationInput.OptionalAddress(v[1]);
        if (Check((addresses.Error, addresses.Argument), (gw.Error, gw.Argument)))
        {
            await Change.RunAsync([new SetStaticIpOperation(adapter.Info.InterfaceLuid, addresses.Value!, gw.Value)]);
        }
    }

    private async Task EnableDhcpAsync()
    {
        if (NeedAdapter(out var adapter))
        {
            await Change.RunAsync([new EnableDhcpOperation(adapter.Info.InterfaceLuid)]);
        }
    }

    /// <summary>The view calls this. Input: the suggested name and the filter. Output: the chosen path or null.</summary>
    public Func<string, string, string?>? PickSavePath { get; set; }

    public PacketPathViewModel PacketPath { get; }
    public ObservableCollection<AdapterRow> Adapters { get; } = [];
    public ObservableCollection<RouteRow> Routes { get; } = [];
    public ObservableCollection<FindingRow> Findings { get; } = [];
    public ObservableCollection<string> Errors { get; } = [];
    public ObservableCollection<AdapterChoice> AdapterChoices { get; } = [];
    public ICollectionView AdaptersView { get; }
    public ICollectionView RoutesView { get; }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand ExportJsonCommand { get; }
    public RelayCommand ExportTextCommand { get; }

    public string StatusText => Loc.Format(statusKey, statusArgs);

    public bool HasFindings => Findings.Count > 0;
    public bool HasErrors => Errors.Count > 0;
    public bool HasAdapters => AdaptersView.Cast<object>().Any();
    public bool HasAdapterFilter => AdapterFilterText.Trim().Length > 0;
    public bool HasRoutes => Routes.Count > 0;

    /// <summary>True if there are routes, but the filter hides all of them.</summary>
    public bool RoutesFilteredOut => HasRoutes && !RoutesView.Cast<object>().Any();
    public string FindingsHeader => Loc.Format("FindingsHeader", Findings.Count);

    public bool ShowServiceAdapters
    {
        get => showServiceAdapters;
        set
        {
            if (Set(ref showServiceAdapters, value))
            {
                RefreshAdapterViews();
            }
        }
    }

    public string RouteFilterText
    {
        get => routeFilterText;
        set
        {
            if (Set(ref routeFilterText, value))
            {
                RefreshRoutesView();
            }
        }
    }

    public FamilyFilter FamilyFilter
    {
        get => familyFilter;
        set
        {
            if (Set(ref familyFilter, value))
            {
                OnPropertyChanged(nameof(FamilyIndex));
                RefreshRoutesView();
            }
        }
    }

    public AdapterChoice SelectedAdapterChoice
    {
        get => selectedAdapterChoice;
        set
        {
            // The ComboBox writes null when the user clears the list. Ignore it, so the choice stays.
            if (value is not null && Set(ref selectedAdapterChoice, value))
            {
                RefreshRoutesView();
            }
        }
    }

    /// <summary>The index of the family filter in the list: All, IPv4, IPv6.</summary>
    public int FamilyIndex
    {
        get => (int)FamilyFilter;
        set => FamilyFilter = Enum.IsDefined((FamilyFilter)value) ? (FamilyFilter)value : default;
    }

    // The Refresh button and F5 also read the state of the NetLens service. A refresh after a system event does not.
    private async Task RefreshAllAsync()
    {
        await RefreshAsync();

        // Only the Refresh button shows closed read errors again. An automatic refresh must not bring them back.
        Banners.OnRefreshed();
        if (Firewall.Wfp is { } wfp)
        {
            await wfp.RefreshAsync();
        }
    }

    private async Task RefreshAsync()
    {
        SetStatus("StatusReading");
        var (snap, errors, main) = await Task.Run(() =>
        {
            var (s, e) = builder.CaptureTolerant();
            var m = MainInternet.Find(osLookup, s.Adapters);
            return (s, e, m);
        });
        mainInternet = main;
        Apply(snap, main.Error is { } mainError ? [.. errors, mainError] : errors);
        Health.SetMain(main);
        Health.FindingCount = Findings.Count;
        SetStatus("StatusSnapshot", snap.CapturedAtUtc.ToLocalTime(), snap.Adapters.Count, snap.Routes.Count);
        ExportJsonCommand.RaiseCanExecuteChanged();
        ExportTextCommand.RaiseCanExecuteChanged();
        foreach (var c in ChangeCommands)
        {
            c.RaiseCanExecuteChanged();
        }
    }

    /// <summary>The list of errors: the read errors and the export errors, in the current language.</summary>
    private void RebuildErrors()
    {
        Sync(Errors, [.. readErrors.Select(Loc.Instance.Translate), .. exportErrors.Select(m => Loc.Format("ExportError", m))]);
        OnPropertyChanged(nameof(HasErrors));
    }

    // The same list again changes nothing. A Clear would remove the banner and add it again, and the screen reader would say it again.
    private static void Sync(ObservableCollection<string> target, IReadOnlyList<string> items)
    {
        for (var i = 0; i < Math.Min(target.Count, items.Count); i++)
        {
            if (target[i] != items[i])
            {
                target[i] = items[i];
            }
        }

        while (target.Count > items.Count)
        {
            target.RemoveAt(target.Count - 1);
        }

        for (var i = target.Count; i < items.Count; i++)
        {
            target.Add(items[i]);
        }
    }

    private void Apply(NetworkSnapshot snap, IReadOnlyList<Msg> errors)
    {
        snapshot = snap;
        readErrors = errors;
        exportErrors.Clear();
        adapterNames = snap.Adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);

        var keepLuid = SelectedAdapterChoice.Luid;
        var keepRoute = SelectedRoute?.Route;
        RebuildAdapters();
        Replace(Routes, snap.Routes.Select(r => new RouteRow(
            r, adapterNames.GetValueOrDefault(r.InterfaceLuid, r.InterfaceIndex.ToString(CultureInfo.InvariantCulture)), AdapterBadges.IsMainInternetRoute(r, mainInternet))));

        // The field, not the property: a refresh must not open an inspector that the user closed.
        // A new metric gives a new entry. The key keeps the selection of the same route.
        selectedRoute = keepRoute is null ? null : Routes.FirstOrDefault(r => r.Route.IsSameRoute(keepRoute));
        OnPropertyChanged(nameof(SelectedRoute));
        Replace(Findings, snap.Findings.Select(f => new FindingRow(f, ShowAdapter)));
        RebuildErrors();
        Map = NetworkMapBuilder.Build(snap);

        var choices = new List<AdapterChoice> { new(null, Loc.Instance["AllAdapters"]) };
        choices.AddRange(snap.Routes.Select(r => r.InterfaceLuid).Distinct()
            .Select(l => new AdapterChoice(l, adapterNames.GetValueOrDefault(l, l.ToString(CultureInfo.InvariantCulture))))
            .OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase));
        Replace(AdapterChoices, choices);
        selectedAdapterChoice = AdapterChoices.FirstOrDefault(c => c.Luid == keepLuid) ?? AdapterChoices[0];
        OnPropertyChanged(nameof(SelectedAdapterChoice));

        OnPropertyChanged(nameof(HasRoutes));
        RefreshRoutesView();
        RaiseRouteInspector();
        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasErrors));
        OnPropertyChanged(nameof(FindingsHeader));
    }

    private static void Replace<T>(ObservableCollection<T> target, IEnumerable<T> items)
    {
        target.Clear();
        foreach (var item in items)
        {
            target.Add(item);
        }
    }

    private async Task ExportAsync(bool json)
    {
        if (snapshot is null || PickSavePath is null)
        {
            return;
        }

        var stamp = snapshot.CapturedAtUtc.ToLocalTime().ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var path = json
            ? PickSavePath($"netlens-{stamp}.json", Loc.Instance["FilterJson"])
            : PickSavePath($"netlens-{stamp}.txt", Loc.Instance["FilterText"]);
        if (path is null)
        {
            return;
        }

        var snap = snapshot;
        try
        {
            await Task.Run(() => File.WriteAllText(path, json ? SnapshotJson.Serialize(snap) : TextSnapshotFormatter.Format(snap)));
            SetStatus("StatusSaved", path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            exportErrors.Add(ex.Message);
            RebuildErrors();
        }
    }
}
