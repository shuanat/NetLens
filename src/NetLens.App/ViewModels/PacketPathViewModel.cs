using System.Collections.ObjectModel;
using System.Globalization;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed record CandidateRow(string Destination, string NextHop, string Adapter, uint? TotalMetric, bool IsOsChoice);

/// <summary>The panel "Where does the packet go" (F-05).</summary>
public sealed class PacketPathViewModel : ViewModelBase
{
    private readonly RouteResolver resolver;
    private readonly Func<IReadOnlyDictionary<ulong, string>> adapterNames;
    private string destinationText = string.Empty;
    private Core.Msg? hintMessage;
    private string? hintText;
    private bool hasResult;
    private string summary = string.Empty;
    private string adapterText = string.Empty;
    private string sourceText = string.Empty;
    private Core.Msg? reasonMessage;
    private string reason = string.Empty;
    private bool mismatch;

    public PacketPathViewModel(IRouteReader routes, IOsRouteLookup os, Func<IReadOnlyDictionary<ulong, string>> adapterNames)
    {
        resolver = new RouteResolver(routes, os);
        this.adapterNames = adapterNames;
        CheckCommand = new RelayCommand(CheckAsync);
    }

    public RelayCommand CheckCommand { get; }
    public ObservableCollection<CandidateRow> Candidates { get; } = [];

    public string DestinationText { get => destinationText; set => Set(ref destinationText, value); }
    public string? Hint { get => hintMessage is { } m ? Loc.Instance.Translate(m) : hintText; private set { hintText = value; hintMessage = null; OnPropertyChanged(nameof(Hint)); OnPropertyChanged(nameof(HasHint)); } }
    public bool HasHint => hintMessage is not null || hintText is not null;
    public bool HasResult { get => hasResult; private set => Set(ref hasResult, value); }
    public string Summary { get => summary; private set => Set(ref summary, value); }
    public string AdapterText { get => adapterText; private set => Set(ref adapterText, value); }
    public string SourceText { get => sourceText; private set => Set(ref sourceText, value); }
    public string Reason => reasonMessage is { } m ? Loc.Instance.Translate(m) : reason;

    /// <summary>The choice of the OS is not the same as the own estimate (R-02).</summary>
    public bool Mismatch { get => mismatch; private set => Set(ref mismatch, value); }

    private async Task CheckAsync()
    {
        if (!AddressInput.TryParse(DestinationText, out var address, out var problem))
        {
            hintMessage = problem;
            hintText = null;
            OnPropertyChanged(nameof(Hint));
            OnPropertyChanged(nameof(HasHint));
            HasResult = false;
            return;
        }

        Hint = null;
        RouteDecision decision;
        try
        {
            decision = await Task.Run(() => resolver.Resolve(address!));
        }
        catch (InvalidOperationException ex)
        {
            Hint = Loc.Format("PacketRouteFailed", ex.Message);
            HasResult = false;
            return;
        }

        Show(decision);
    }

    private void Show(RouteDecision d)
    {
        var names = adapterNames();
        string Name(ulong luid, uint index) =>
            names.TryGetValue(luid, out var n) ? Loc.Format("PacketIface", n, index) : Loc.Format("PacketIfaceOnly", index);

        Candidates.Clear();
        foreach (var c in d.Candidates)
        {
            Candidates.Add(new CandidateRow(
                c.DestinationPrefix,
                c.NextHop.ToString(),
                names.GetValueOrDefault(c.InterfaceLuid, c.InterfaceIndex.ToString(CultureInfo.InvariantCulture)),
                c.TotalMetric,
                ReferenceEquals(c, d.Selected)));
        }

        Summary = !d.Found
            ? Loc.Instance["PacketNoRoute"]
            : d.Selected is { } s
                ? Loc.Format("PacketVia", s.DestinationPrefix, IsOnLink(s) ? Loc.Instance["PacketOnLink"] : s.NextHop.ToString())
                : Loc.Instance["PacketNotInTable"];
        AdapterText = d.Selected is { } sel ? Name(sel.InterfaceLuid, sel.InterfaceIndex) : (d.InterfaceIndex is { } i ? Loc.Format("PacketIfaceOnly", i) : "—");
        SourceText = d.SourceAddress?.ToString() ?? "—";
        reasonMessage = d.Reason;
        OnPropertyChanged(nameof(Reason));
        Mismatch = d.Found && !d.MatchesOsDecision;
        HasResult = true;
    }

    private static bool IsOnLink(RouteEntry r) => r.NextHop.Equals(System.Net.IPAddress.Any) || r.NextHop.Equals(System.Net.IPAddress.IPv6Any);
}
