using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Data;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Export;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed class MainViewModel : ViewModelBase
{
    private readonly NetworkSnapshotBuilder builder;
    private NetworkSnapshot? snapshot;
    private string statusText = "Данные ещё не загружены";
    private string routeFilterText = string.Empty;
    private FamilyFilter familyFilter;
    private AdapterChoice selectedAdapterChoice;
    private bool showServiceAdapters;
    private Dictionary<ulong, string> adapterNames = [];

    public MainViewModel(IAdapterReader adapterReader, IRouteReader routeReader, IOsRouteLookup osLookup)
    {
        builder = new NetworkSnapshotBuilder(adapterReader, routeReader);
        PacketPath = new PacketPathViewModel(routeReader, osLookup, () => adapterNames);
        selectedAdapterChoice = AdapterChoices[0];
        AdaptersView = CollectionViewSource.GetDefaultView(Adapters);
        AdaptersView.Filter = o => ShowServiceAdapters || o is AdapterRow { IsService: false };
        RoutesView = CollectionViewSource.GetDefaultView(Routes);
        RoutesView.Filter = o => o is RouteRow r
            && RouteFilter.Matches(r.Route, RouteFilterText, FamilyFilter, SelectedAdapterChoice.Luid, r.Adapter);
        RefreshCommand = new RelayCommand(RefreshAsync);
        ExportJsonCommand = new RelayCommand(() => ExportAsync(json: true), () => snapshot is not null);
        ExportTextCommand = new RelayCommand(() => ExportAsync(json: false), () => snapshot is not null);
    }

    /// <summary>Вызывается представлением: (предложенное имя, фильтр) → выбранный путь или null.</summary>
    public Func<string, string, string?>? PickSavePath { get; set; }

    public PacketPathViewModel PacketPath { get; }
    public ObservableCollection<AdapterRow> Adapters { get; } = [];
    public ObservableCollection<RouteRow> Routes { get; } = [];
    public ObservableCollection<Finding> Findings { get; } = [];
    public ObservableCollection<string> Errors { get; } = [];
    public ObservableCollection<AdapterChoice> AdapterChoices { get; } = [new AdapterChoice(null, "Все адаптеры")];
    public ICollectionView AdaptersView { get; }
    public ICollectionView RoutesView { get; }

    public RelayCommand RefreshCommand { get; }
    public RelayCommand ExportJsonCommand { get; }
    public RelayCommand ExportTextCommand { get; }

    public string StatusText { get => statusText; private set => Set(ref statusText, value); }

    public bool HasFindings => Findings.Count > 0;
    public bool HasErrors => Errors.Count > 0;
    public bool HasAdapters => AdaptersView.Cast<object>().Any();
    public bool HasRoutes => Routes.Count > 0;
    public string FindingsHeader => string.Create(CultureInfo.CurrentCulture, $"Предупреждения: {Findings.Count}");

    public bool ShowServiceAdapters
    {
        get => showServiceAdapters;
        set
        {
            if (Set(ref showServiceAdapters, value))
            {
                AdaptersView.Refresh();
                OnPropertyChanged(nameof(HasAdapters));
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
                RoutesView.Refresh();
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
                RoutesView.Refresh();
            }
        }
    }

    public AdapterChoice SelectedAdapterChoice
    {
        get => selectedAdapterChoice;
        set
        {
            // ComboBox пишет null при очистке списка: игнорируем, чтобы не терять выбор.
            if (value is not null && Set(ref selectedAdapterChoice, value))
            {
                RoutesView.Refresh();
            }
        }
    }

    public IReadOnlyList<FamilyFilter> FamilyOptions { get; } = Enum.GetValues<FamilyFilter>();

    private async Task RefreshAsync()
    {
        StatusText = "Чтение…";
        var (snap, errors) = await Task.Run(builder.CaptureTolerant);
        Apply(snap, errors);
        StatusText = string.Create(CultureInfo.CurrentCulture, $"Снимок: {snap.CapturedAtUtc.ToLocalTime():T}, адаптеров {snap.Adapters.Count}, маршрутов {snap.Routes.Count}");
        ExportJsonCommand.RaiseCanExecuteChanged();
        ExportTextCommand.RaiseCanExecuteChanged();
    }

    private void Apply(NetworkSnapshot snap, IReadOnlyList<string> errors)
    {
        snapshot = snap;
        adapterNames = snap.Adapters.GroupBy(a => a.InterfaceLuid).ToDictionary(g => g.Key, g => g.First().Name);

        var keepLuid = SelectedAdapterChoice.Luid;
        Replace(Adapters, snap.Adapters.OrderBy(a => a.InterfaceIndex).Select(a => new AdapterRow(a)));
        Replace(Routes, snap.Routes.Select(r => new RouteRow(r, adapterNames.GetValueOrDefault(r.InterfaceLuid, r.InterfaceIndex.ToString(CultureInfo.InvariantCulture)))));
        Replace(Findings, snap.Findings);
        Replace(Errors, errors);

        var choices = new List<AdapterChoice> { new(null, "Все адаптеры") };
        choices.AddRange(snap.Routes.Select(r => r.InterfaceLuid).Distinct()
            .Select(l => new AdapterChoice(l, adapterNames.GetValueOrDefault(l, l.ToString(CultureInfo.InvariantCulture))))
            .OrderBy(c => c.Name, StringComparer.CurrentCultureIgnoreCase));
        Replace(AdapterChoices, choices);
        selectedAdapterChoice = AdapterChoices.FirstOrDefault(c => c.Luid == keepLuid) ?? AdapterChoices[0];
        OnPropertyChanged(nameof(SelectedAdapterChoice));

        AdaptersView.Refresh();
        RoutesView.Refresh();
        OnPropertyChanged(nameof(HasFindings));
        OnPropertyChanged(nameof(HasErrors));
        OnPropertyChanged(nameof(HasAdapters));
        OnPropertyChanged(nameof(HasRoutes));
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
            ? PickSavePath($"netlens-{stamp}.json", "JSON (*.json)|*.json")
            : PickSavePath($"netlens-{stamp}.txt", "Текст (*.txt)|*.txt");
        if (path is null)
        {
            return;
        }

        var snap = snapshot;
        try
        {
            await Task.Run(() => File.WriteAllText(path, json ? SnapshotJson.Serialize(snap) : TextSnapshotFormatter.Format(snap)));
            StatusText = $"Сохранено: {path}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Errors.Add($"Экспорт: {ex.Message}");
            OnPropertyChanged(nameof(HasErrors));
        }
    }
}
