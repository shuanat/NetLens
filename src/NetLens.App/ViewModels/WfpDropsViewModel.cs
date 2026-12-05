using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Windows.Data;
using System.Windows.Threading;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.App.ViewModels;

public sealed class DropRow(FirewallDropEvent item)
{
    public FirewallDropEvent Event { get; } = item;

    public string Time => Event.TimeUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.CurrentCulture);
    public string Direction => Loc.Instance[Event.Inbound ? "FwIn" : "FwOut"];

    public string Protocol => Event.IpProtocol switch
    {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMPv4",
        58 => "ICMPv6",
        var other => other.ToString(CultureInfo.InvariantCulture),
    };

    public string Local => Endpoint(Event.LocalAddress, Event.LocalPort);
    public string Remote => Endpoint(Event.RemoteAddress, Event.RemotePort);
    public string Program => Event.ApplicationPath ?? string.Empty;
    public string FilterId => Event.FilterId.ToString(CultureInfo.InvariantCulture);

    private static string Endpoint(System.Net.IPAddress? address, int port) =>
        address is null ? string.Empty : port == 0 ? address.ToString() : $"{address}:{port}";
}

/// <summary>
/// The sub tab "Packet drops" (F-33). It is off by default (N-05). Start turns on the audit in the service (UAC) and reads the events.
/// The list keeps the last 1000 events. The reader thread does not touch the list: a timer on the UI thread moves a batch of events.
/// </summary>
public sealed class WfpDropsViewModel : ViewModelBase, IDisposable
{
    public const int Capacity = DropEventBuffer.Capacity;
    private const int MaxBatch = 200;

    private readonly WfpServiceClient client;
    private readonly WfpTrialController trial;
    private readonly ConcurrentQueue<FirewallDropEvent> incoming = new();
    private readonly DispatcherTimer pump = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private CancellationTokenSource? subscription;
    private bool isMonitoring;
    private bool isBusy;
    private string filterText = string.Empty;
    private string statusText;

    public WfpDropsViewModel(WfpServiceClient client, WfpTrialController trial)
    {
        this.client = client;
        this.trial = trial;
        statusText = Loc.Instance["DropOffInfo"];
        View = CollectionViewSource.GetDefaultView(Items);
        View.Filter = o => o is DropRow row && DropFilter.Matches(row.Event, filterText);
        pump.Tick += (_, _) => Drain();
        StartCommand = new RelayCommand(StartAsync, () => !isBusy && !isMonitoring);
        StopCommand = new RelayCommand(StopAsync, () => !isBusy && isMonitoring);
        ClearCommand = new RelayCommand(() =>
        {
            Items.Clear();
            OnPropertyChanged(nameof(CountText));
            return Task.CompletedTask;
        });
    }

    public ObservableCollection<DropRow> Items { get; } = [];

    public System.ComponentModel.ICollectionView View { get; }

    public RelayCommand StartCommand { get; }
    public RelayCommand StopCommand { get; }
    public RelayCommand ClearCommand { get; }

    public bool IsMonitoring => isMonitoring;
    public string StatusText { get => statusText; private set => Set(ref statusText, value); }
    public string CountText => Loc.Format("DropCount", View.Cast<object>().Count(), Capacity);

    public string FilterText
    {
        get => filterText;
        set
        {
            if (Set(ref filterText, value))
            {
                View.Refresh();
                OnPropertyChanged(nameof(CountText));
            }
        }
    }

    public void Dispose()
    {
        pump.Stop();
        subscription?.Cancel();
    }

    private async Task StartAsync()
    {
        SetBusy(true);
        try
        {
            var result = await trial.SetMonitoringAsync(true);
            if (result.Outcome != AdminOutcome.Done)
            {
                StatusText = result.Outcome == AdminOutcome.Cancelled
                    ? Loc.Instance["ChangeCancelled"]
                    : Loc.Format("ChangeFailed", result.Message is { } m ? Loc.Instance.Translate(m) : string.Empty);
                return;
            }

            isMonitoring = true;
            subscription = new CancellationTokenSource();
            _ = ReadAsync(subscription.Token);
            pump.Start();
            StatusText = Loc.Instance["DropOnInfo"];
            OnPropertyChanged(nameof(IsMonitoring));
        }
        finally
        {
            SetBusy(false);
        }
    }

    private async Task StopAsync()
    {
        SetBusy(true);
        try
        {
            subscription?.Cancel();
            pump.Stop();
            Drain();
            var result = await trial.SetMonitoringAsync(false);
            isMonitoring = false;
            StatusText = result.Outcome is AdminOutcome.Done or AdminOutcome.Unavailable
                ? Loc.Instance["DropOffInfo"]
                : Loc.Instance["DropStopFailed"];
            OnPropertyChanged(nameof(IsMonitoring));
        }
        finally
        {
            SetBusy(false);
        }
    }

    /// <summary>Reads the stream on a background thread. The thread only fills the queue.</summary>
    private async Task ReadAsync(CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var item in client.SubscribeDropsAsync(cancellationToken))
            {
                incoming.Enqueue(item);
                while (incoming.Count > Capacity * 2 && incoming.TryDequeue(out _))
                {
                    // The UI is slow. The oldest events go away first.
                }
            }
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (!cancellationToken.IsCancellationRequested)
        {
            // The service closed the stream. The service stopped, or the connection failed.
            await System.Windows.Application.Current.Dispatcher.InvokeAsync(() =>
            {
                isMonitoring = false;
                pump.Stop();
                Drain();
                StatusText = Loc.Instance["DropStreamEnded"];
                OnPropertyChanged(nameof(IsMonitoring));
                RaiseCommands();
            });
        }
    }

    private void Drain()
    {
        var added = 0;
        while (added < MaxBatch && incoming.TryDequeue(out var item))
        {
            Items.Add(new DropRow(item));
            added++;
        }

        while (Items.Count > Capacity)
        {
            Items.RemoveAt(0);
        }

        if (added > 0)
        {
            OnPropertyChanged(nameof(CountText));
        }
    }

    private void SetBusy(bool value)
    {
        isBusy = value;
        RaiseCommands();
    }

    private void RaiseCommands()
    {
        StartCommand.RaiseCanExecuteChanged();
        StopCommand.RaiseCanExecuteChanged();
    }
}
