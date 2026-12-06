using System.Windows.Threading;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.App.Navigation;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Monitoring;

namespace NetLens.App.ViewModels;

/// <summary>The state of an item of the health strip. The view gives each state a color and an icon.</summary>
public enum HealthState
{
    Loading,
    Good,
    Caution,
    Neutral,
    Error,
}

/// <summary>
/// The health strip (UI-03): the main internet adapter, its DNS servers, the NetLens service, the RX/TX rate, and the warnings.
/// It reads only local data and sends no network traffic (N-05). One timer of 1 s reads the counters of one adapter.
/// </summary>
public sealed class HealthViewModel : ViewModelBase, IDisposable
{
    private const string Loading = "...";
    private const int ShownDnsServers = 2;

    private readonly IInterfaceCounterReader counters;
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly LinkRateMeter meter = new();
    private WfpRulesViewModel? wfp;
    private MainInternetResult? main;
    private bool reading;
    private bool rateFailed;
    private LinkRate? rate;
    private int findingCount;
    private bool isFindingsOpen;

    public HealthViewModel(IInterfaceCounterReader counters, Action<PageId, ulong?> open)
    {
        this.counters = counters;
        timer.Tick += async (_, _) => await TickAsync();
        timer.Start();
        OpenMainCommand = Command(() => open(PageId.Adapters, MainLuid));
        OpenServiceCommand = Command(() => open(PageId.NetLensRules, null));
        OpenTrafficCommand = Command(() => open(PageId.Traffic, MainLuid));
        ToggleFindingsCommand = Command(() => IsFindingsOpen = !IsFindingsOpen);
        Loc.Instance.PropertyChanged += (_, _) => RaiseAll();
    }

    public RelayCommand OpenMainCommand { get; }
    public RelayCommand OpenServiceCommand { get; }
    public RelayCommand OpenTrafficCommand { get; }
    public RelayCommand ToggleFindingsCommand { get; }

    /// <summary>The service view model. The strip shows its state and reads it again only at start, at Refresh, and after a service action.</summary>
    public WfpRulesViewModel? Wfp
    {
        get => wfp;
        set
        {
            wfp = value;
            if (wfp is not null)
            {
                wfp.PropertyChanged += (_, e) =>
                {
                    if (e.PropertyName == nameof(WfpRulesViewModel.State))
                    {
                        ServiceKnown = true;
                        OnPropertyChanged(nameof(ServiceText));
                        OnPropertyChanged(nameof(ServiceState));
                        OnPropertyChanged(nameof(ServiceName));
                    }
                };
            }
        }
    }

    private bool ServiceKnown { get; set; }

    private MainRoute? Primary => main?.Primary;

    private ulong? MainLuid => Primary?.Adapter.InterfaceLuid;

    public HealthState MainState => main switch
    {
        null => HealthState.Loading,
        { Error: not null } => HealthState.Error,
        { Primary: null } => HealthState.Caution,
        _ => HealthState.Good,
    };

    public string MainText => MainState switch
    {
        HealthState.Loading => Loading,
        HealthState.Error => Loc.Instance["HealthNotAvailable"],
        HealthState.Caution => Loc.Instance["HealthNoRoute"],
        _ => Primary!.Gateway is { } gateway
            ? Loc.Format("HealthVia", Primary.Adapter.Name, gateway)
            : Primary.Adapter.Name,
    };

    /// <summary>True if Windows has an IPv4 internet route through the main adapter.</summary>
    public bool HasIPv4 => main?.IPv4 is { } r && r.Adapter.InterfaceLuid == MainLuid;

    /// <summary>True if Windows has an IPv6 internet route through the main adapter.</summary>
    public bool HasIPv6 => main?.IPv6 is { } r && r.Adapter.InterfaceLuid == MainLuid;

    public string DnsText
    {
        get
        {
            if (main is null)
            {
                return Loading;
            }

            if (Primary is not { } p)
            {
                return Loc.Instance["HealthNotAvailable"];
            }

            var servers = p.Adapter.DnsServers;
            if (servers.Count == 0)
            {
                return Loc.Instance["HealthNoDns"];
            }

            var text = string.Join(", ", servers.Take(ShownDnsServers).Select(s => s.ToString()));
            return servers.Count > ShownDnsServers ? text + " " + Loc.Format("HealthMore", servers.Count - ShownDnsServers) : text;
        }
    }

    public HealthState ServiceState => !ServiceKnown || wfp is null ? HealthState.Loading : wfp.State switch
    {
        WfpServiceState.Running => HealthState.Good,
        WfpServiceState.Stopped => HealthState.Caution,
        _ => HealthState.Neutral,
    };

    public string ServiceText => ServiceState switch
    {
        HealthState.Loading => Loading,
        HealthState.Good => Loc.Instance["SvcShortRunning"],
        HealthState.Caution => Loc.Instance["SvcShortStopped"],
        _ => Loc.Instance["SvcShortNotInstalled"],
    };

    public string RxText => Loc.Format("HealthRx", RateText(r => r.RxBytesPerSecond));
    public string TxText => Loc.Format("HealthTx", RateText(r => r.TxBytesPerSecond));

    public int FindingCount
    {
        get => findingCount;
        set
        {
            if (Set(ref findingCount, value))
            {
                OnPropertyChanged(nameof(HasFindings));
                OnPropertyChanged(nameof(FindingsText));
                if (value == 0)
                {
                    IsFindingsOpen = false;
                }
            }
        }
    }

    // The names for the screen reader: the label and the value of each item, because the buttons have no plain text.
    public string MainName => Loc.Instance["HealthMainLabel"] + " " + MainText + (HasIPv4 ? " IPv4" : string.Empty) + (HasIPv6 ? " IPv6" : string.Empty);
    public string DnsName => Loc.Instance["HealthDnsLabel"] + " " + DnsText;
    public string ServiceName => Loc.Instance["HealthServiceLabel"] + " " + ServiceText;
    public string RateName => RxText + ", " + TxText;

    public bool HasFindings => FindingCount > 0;
    public string FindingsText => Loc.Format("FindingsHeader", FindingCount);

    /// <summary>True while the findings flyout is open.</summary>
    public bool IsFindingsOpen { get => isFindingsOpen; set => Set(ref isFindingsOpen, value); }

    /// <summary>The result of the main route lookup after a refresh. The lookup runs with the snapshot read, not on the UI thread.</summary>
    public void SetMain(MainInternetResult result)
    {
        var oldLuid = MainLuid;
        main = result;
        if (MainLuid != oldLuid)
        {
            rate = null;
            rateFailed = false;
        }

        RaiseAll();
    }

    public void Dispose() => timer.Stop();

    private string RateText(Func<LinkRate, double> part) =>
        rateFailed ? Loc.Instance["HealthNotAvailable"]
        : rate is { } r ? SpeedFormat.Format(part(r))
        : Loading;

    private async Task TickAsync()
    {
        if (reading || MainLuid is not { } luid)
        {
            return;
        }

        reading = true;
        try
        {
            var list = await Task.Run(counters.Read);
            rateFailed = false;
            if (meter.Add(list, luid, DateTimeOffset.UtcNow) is { } r)
            {
                rate = r;
            }
        }
        catch (InvalidOperationException)
        {
            // GetIfTable2 failed. The strip shows "Not available" and tries again at the next tick.
            rateFailed = true;
        }
        finally
        {
            reading = false;
        }

        OnPropertyChanged(nameof(RxText));
        OnPropertyChanged(nameof(TxText));
        OnPropertyChanged(nameof(RateName));
    }

    private void RaiseAll()
    {
        foreach (var name in new[] { nameof(MainState), nameof(MainText), nameof(HasIPv4), nameof(HasIPv6), nameof(DnsText),
            nameof(ServiceState), nameof(ServiceText), nameof(RxText), nameof(TxText), nameof(FindingsText),
            nameof(MainName), nameof(DnsName), nameof(ServiceName), nameof(RateName) })
        {
            OnPropertyChanged(name);
        }
    }

    private static RelayCommand Command(Action action) => new(() =>
    {
        action();
        return Task.CompletedTask;
    });
}
