using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Data;
using System.Windows.Threading;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Models;
using NetLens.Core.Monitoring;

namespace NetLens.App.ViewModels;

/// <summary>
/// The monitoring tab (stage 3). Traffic and connections update only while the tab is open (N-04).
/// The probes send nothing until the user clicks Start (N-05).
/// </summary>
public sealed class MonitorViewModel : ViewModelBase, IDisposable
{
    private const int ConnectionEveryTicks = 2;
    private const int EventRows = NetworkEventSource.HistoryCapacity;

    private readonly TrafficSampler sampler;
    private readonly ProbeRunner probes;
    private readonly IConnectionReader connectionReader;
    private readonly NetworkEventSource? events;
    private readonly Func<IReadOnlyDictionary<ulong, string>> adapterNames;
    private readonly Func<NetworkSnapshot?> snapshot;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly Dictionary<string, ProbeRow> probeRows = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, ConnectionRow> connectionRows = [];
    private bool isTabActive;
    private int sectionIndex;
    private int tick;
    private bool ticking;
    private AdapterChoice? selectedTrafficAdapter;
    private IReadOnlyList<TrafficSample> samples = [];
    private string hostText = string.Empty;
    private ProbeRow? selectedProbe;
    private string probeError = string.Empty;
    private string connectionFilter = string.Empty;
    private bool connectionsPaused;
    private string connectionError = string.Empty;
    private string eventsError = string.Empty;

    public MonitorViewModel(
        TrafficSampler sampler, ProbeRunner probes, IConnectionReader connectionReader, NetworkEventSource? events,
        Func<IReadOnlyDictionary<ulong, string>> adapterNames, Func<NetworkSnapshot?> snapshot)
    {
        this.sampler = sampler;
        this.probes = probes;
        this.connectionReader = connectionReader;
        this.events = events;
        this.adapterNames = adapterNames;
        this.snapshot = snapshot;

        timer.Tick += async (_, _) => await TickAsync();
        ConnectionsView = CollectionViewSource.GetDefaultView(Connections);
        ConnectionsView.Filter = o => o is ConnectionRow r && r.Matches(ConnectionFilter);

        AddGatewaysCommand = Sync(() => AddPresets(a => a.Gateways, "Gateway"));
        AddDnsCommand = Sync(() => AddPresets(a => a.DnsServers, "DNS"));
        AddHostCommand = Sync(AddHost, () => HostText.Trim().Length > 0);
        RemoveProbeCommand = Sync(RemoveSelectedProbe, () => SelectedProbe is not null);
        ToggleProbesCommand = Sync(ToggleProbes, () => IsProbing || probes.Targets.Count > 0);
        TogglePauseCommand = Sync(() => ConnectionsPaused = !ConnectionsPaused);
        ClearEventsCommand = Sync(ClearEvents);

        probes.Updated += () => Post(RefreshProbes);
        if (events is not null)
        {
            events.EventRecorded += (e, important) => Post(() => AddEvent(e, important));
        }

        Loc.Instance.PropertyChanged += (_, _) => OnLanguageChanged();
    }

    public ObservableCollection<AdapterChoice> TrafficAdapters { get; } = [];
    public ObservableCollection<ProbeRow> Probes { get; } = [];
    public ObservableCollection<ConnectionRow> Connections { get; } = [];
    public ICollectionView ConnectionsView { get; }
    public ObservableCollection<EventRow> Events { get; } = [];

    public RelayCommand AddGatewaysCommand { get; }
    public RelayCommand AddDnsCommand { get; }
    public RelayCommand AddHostCommand { get; }
    public RelayCommand RemoveProbeCommand { get; }
    public RelayCommand ToggleProbesCommand { get; }
    public RelayCommand TogglePauseCommand { get; }
    public RelayCommand ClearEventsCommand { get; }

    /// <summary>True while the user has the monitoring tab open. The polling timer runs only then.</summary>
    public bool IsTabActive
    {
        get => isTabActive;
        set
        {
            if (Set(ref isTabActive, value))
            {
                if (value)
                {
                    tick = 0;
                    sampler.ResetBaseline();
                    timer.Start();
                    _ = TickAsync();
                }
                else
                {
                    timer.Stop();
                }
            }
        }
    }

    public int SectionIndex { get => sectionIndex; set { if (Set(ref sectionIndex, value)) { tick = 0; } } }

    public AdapterChoice? SelectedTrafficAdapter
    {
        get => selectedTrafficAdapter;
        set
        {
            if (Set(ref selectedTrafficAdapter, value))
            {
                RefreshTraffic();
            }
        }
    }

    public IReadOnlyList<TrafficSample> Samples { get => samples; private set => Set(ref samples, value); }

    public bool HasTraffic => Samples.Count > 1;
    public bool NoTraffic => !HasTraffic;
    public string ReceiveText => Describe("MonReceive", s => s.RxBytesPerSecond);
    public string SendText => Describe("MonSend", s => s.TxBytesPerSecond);

    public string HostText
    {
        get => hostText;
        set
        {
            if (Set(ref hostText, value))
            {
                AddHostCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public ProbeRow? SelectedProbe
    {
        get => selectedProbe;
        set
        {
            if (Set(ref selectedProbe, value))
            {
                RemoveProbeCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ProbeError { get => probeError; private set { if (Set(ref probeError, value)) { OnPropertyChanged(nameof(HasProbeError)); } } }
    public bool HasProbeError => ProbeError.Length > 0;
    public bool IsProbing => probes.IsRunning;
    public string ToggleProbesText => Loc.Instance[IsProbing ? "ProbeStop" : "ProbeStart"];

    public string ConnectionFilter
    {
        get => connectionFilter;
        set
        {
            if (Set(ref connectionFilter, value))
            {
                ConnectionsView.Refresh();
                OnPropertyChanged(nameof(ConnectionCountText));
            }
        }
    }

    public bool ConnectionsPaused
    {
        get => connectionsPaused;
        set
        {
            if (Set(ref connectionsPaused, value))
            {
                OnPropertyChanged(nameof(PauseText));
            }
        }
    }

    public string PauseText => Loc.Instance[ConnectionsPaused ? "ConnResume" : "ConnPause"];
    public string ConnectionCountText => Loc.Format("ConnCount", ConnectionsView.Cast<object>().Count());
    public string ConnectionError { get => connectionError; private set { if (Set(ref connectionError, value)) { OnPropertyChanged(nameof(HasConnectionError)); } } }
    public bool HasConnectionError => ConnectionError.Length > 0;

    public string EventsError { get => eventsError; set { if (Set(ref eventsError, value)) { OnPropertyChanged(nameof(HasEventsError)); } } }
    public bool HasEventsError => EventsError.Length > 0;
    public bool NoEvents => Events.Count == 0;

    public void Dispose()
    {
        timer.Stop();
        probes.Dispose();
    }

    private static RelayCommand Sync(Action action, Func<bool>? canExecute = null) =>
        new(() =>
        {
            action();
            return Task.CompletedTask;
        }, canExecute);

    private static void Post(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.HasShutdownStarted)
        {
            return;
        }

        dispatcher.BeginInvoke(action);
    }

    private async Task TickAsync()
    {
        if (ticking || !IsTabActive)
        {
            return;
        }

        ticking = true;
        try
        {
            tick++;
            await Task.Run(sampler.Sample);
            UpdateTrafficAdapters();
            RefreshTraffic();

            if (SectionIndex == 2 && !ConnectionsPaused && (tick - 1) % ConnectionEveryTicks == 0)
            {
                await ReadConnectionsAsync();
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException)
        {
            // A failed counter read must not stop the monitor. The next tick tries again.
        }
        finally
        {
            ticking = false;
        }
    }

    private void UpdateTrafficAdapters()
    {
        var names = adapterNames();
        var wanted = sampler.Interfaces.Where(names.ContainsKey).OrderBy(l => names[l], StringComparer.CurrentCultureIgnoreCase).ToList();
        if (wanted.SequenceEqual(TrafficAdapters.Select(a => a.Luid!.Value)))
        {
            return;
        }

        var keep = SelectedTrafficAdapter?.Luid;
        TrafficAdapters.Clear();
        foreach (var l in wanted)
        {
            TrafficAdapters.Add(new AdapterChoice(l, names[l]));
        }

        // Without a choice by the user, show the adapter that has a default gateway.
        var firstWithGateway = snapshot()?.Adapters.FirstOrDefault(a => a.Gateways.Count > 0 && names.ContainsKey(a.InterfaceLuid))?.InterfaceLuid;
        SelectedTrafficAdapter = TrafficAdapters.FirstOrDefault(a => a.Luid == keep)
            ?? TrafficAdapters.FirstOrDefault(a => a.Luid == firstWithGateway)
            ?? TrafficAdapters.FirstOrDefault();
    }

    private void RefreshTraffic()
    {
        Samples = SelectedTrafficAdapter?.Luid is { } luid ? sampler.History(luid) : [];
        OnPropertyChanged(nameof(NoTraffic));
        OnPropertyChanged(nameof(ReceiveText));
        OnPropertyChanged(nameof(SendText));
    }

    private string Describe(string key, Func<TrafficSample, double> speed)
    {
        if (Samples.Count == 0)
        {
            return Loc.Instance[key];
        }

        return $"{Loc.Instance[key]}: {SpeedFormat.Format(speed(Samples[^1]))} ({Loc.Instance["MonPeak"]} {SpeedFormat.Format(Samples.Max(speed))})";
    }

    private void AddPresets(Func<AdapterInfo, IEnumerable<System.Net.IPAddress>> pick, string label)
    {
        ProbeError = string.Empty;
        foreach (var a in snapshot()?.Adapters ?? [])
        {
            foreach (var address in pick(a))
            {
                TryAdd(new ProbeTarget($"{label} ({a.Name})", address.ToString()), report: false);
            }
        }
    }

    private void AddHost()
    {
        var host = HostText.Trim();
        if (TryAdd(new ProbeTarget(host, host), report: true))
        {
            HostText = string.Empty;
        }
    }

    private bool TryAdd(ProbeTarget target, bool report)
    {
        if (!probes.AddTarget(target))
        {
            if (report)
            {
                ProbeError = Loc.Instance["ErrProbeTarget"];
            }

            return false;
        }

        ProbeError = string.Empty;
        var row = new ProbeRow(target);
        probeRows[target.Host] = row;
        Probes.Add(row);
        ToggleProbesCommand.RaiseCanExecuteChanged();
        return true;
    }

    private void RemoveSelectedProbe()
    {
        if (SelectedProbe is not { } row)
        {
            return;
        }

        probes.RemoveTarget(row.Host);
        probeRows.Remove(row.Host);
        Probes.Remove(row);
        ToggleProbesCommand.RaiseCanExecuteChanged();
    }

    private void ToggleProbes()
    {
        if (IsProbing)
        {
            probes.Stop();
        }
        else
        {
            probes.Start();
        }

        OnPropertyChanged(nameof(IsProbing));
        OnPropertyChanged(nameof(ToggleProbesText));
    }

    private void RefreshProbes()
    {
        foreach (var (host, row) in probeRows)
        {
            row.Apply(probes.Stats(host));
        }
    }

    private async Task ReadConnectionsAsync()
    {
        try
        {
            var list = await Task.Run(connectionReader.Read);
            ConnectionError = string.Empty;
            SyncConnections(list);
        }
        catch (InvalidOperationException ex)
        {
            ConnectionError = Loc.Format("ConnError", ex.Message);
        }
    }

    // Update the rows in place, so the scroll position, the selection, and the sort order stay.
    private void SyncConnections(IReadOnlyList<ConnectionInfo> list)
    {
        var next = new Dictionary<string, ConnectionInfo>();
        foreach (var c in list)
        {
            next[ConnectionRow.KeyOf(c)] = c;
        }

        for (var i = Connections.Count - 1; i >= 0; i--)
        {
            if (!next.ContainsKey(Connections[i].Key))
            {
                connectionRows.Remove(Connections[i].Key);
                Connections.RemoveAt(i);
            }
        }

        foreach (var (key, info) in next)
        {
            if (connectionRows.TryGetValue(key, out var row))
            {
                row.Update(info);
            }
            else
            {
                row = new ConnectionRow(info);
                connectionRows[key] = row;
                Connections.Add(row);
            }
        }

        OnPropertyChanged(nameof(ConnectionCountText));
    }

    private void AddEvent(NetworkOsEvent e, bool important)
    {
        Events.Insert(0, new EventRow(e, important, AdapterNameOf));
        while (Events.Count > EventRows)
        {
            Events.RemoveAt(Events.Count - 1);
        }

        OnPropertyChanged(nameof(NoEvents));
    }

    private string AdapterNameOf(ulong luid) =>
        adapterNames().TryGetValue(luid, out var name) ? name : luid.ToString(System.Globalization.CultureInfo.InvariantCulture);

    private void ClearEvents()
    {
        events?.ClearHistory();
        Events.Clear();
        OnPropertyChanged(nameof(NoEvents));
    }

    private void OnLanguageChanged()
    {
        foreach (var row in Events)
        {
            row.Refresh();
        }

        OnPropertyChanged(nameof(ToggleProbesText));
        OnPropertyChanged(nameof(PauseText));
        OnPropertyChanged(nameof(ConnectionCountText));
        OnPropertyChanged(nameof(ReceiveText));
        OnPropertyChanged(nameof(SendText));
    }
}
