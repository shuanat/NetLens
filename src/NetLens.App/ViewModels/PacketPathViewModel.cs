using System.Collections.ObjectModel;
using System.Globalization;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall;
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

    private readonly Func<NetworkSnapshot?> snapshot;
    private readonly Func<Task<FirewallSnapshot?>> firewall;
    private readonly Func<Task<IReadOnlyList<NrptRule>?>> nrpt;
    private string portText = string.Empty;
    private int protocolIndex;
    private string programPath = string.Empty;
    private string domainText = string.Empty;
    private FirewallVerdict? verdict;
    private bool hasFirewall;
    private bool firewallUnavailable;
    private NrptMatch? nrptMatch;
    private bool hasNrpt;
    private bool nrptUnavailable;

    public PacketPathViewModel(
        IRouteReader routes, IOsRouteLookup os, Func<IReadOnlyDictionary<ulong, string>> adapterNames,
        Func<NetworkSnapshot?> snapshot, Func<Task<FirewallSnapshot?>> firewall, Func<Task<IReadOnlyList<NrptRule>?>> nrpt)
    {
        resolver = new RouteResolver(routes, os);
        this.adapterNames = adapterNames;
        this.snapshot = snapshot;
        this.firewall = firewall;
        this.nrpt = nrpt;
        CheckCommand = new RelayCommand(CheckAsync);
        BrowseCommand = new RelayCommand(() =>
        {
            if (PickProgramPath?.Invoke() is { } path)
            {
                ProgramPath = path;
            }

            return Task.CompletedTask;
        });
        Loc.Instance.PropertyChanged += (_, _) => RaiseEstimate();
    }

    /// <summary>The view sets this. It shows the file dialog and gives the path, or null.</summary>
    public Func<string?>? PickProgramPath { get; set; }

    public RelayCommand BrowseCommand { get; }
    public string PortText { get => portText; set => Set(ref portText, value); }
    public int ProtocolIndex { get => protocolIndex; set => Set(ref protocolIndex, value); }
    public string ProgramPath { get => programPath; set => Set(ref programPath, value); }
    public string DomainText { get => domainText; set => Set(ref domainText, value); }

    public bool HasFirewall { get => hasFirewall; private set => Set(ref hasFirewall, value); }
    public bool FirewallUnavailable { get => firewallUnavailable; private set => Set(ref firewallUnavailable, value); }
    public FirewallVerdictKind? FirewallKind => verdict?.Kind;

    public string FirewallText => verdict is null ? string.Empty : Loc.Instance[verdict.Kind switch
    {
        FirewallVerdictKind.Allowed => "PktFwAllowed",
        FirewallVerdictKind.Blocked => "PktFwBlocked",
        _ => "PktFwUnknown",
    }];

    public string FirewallRuleText => verdict is null ? string.Empty
        : verdict.Rule is { } r ? (string.IsNullOrEmpty(r.Group) ? r.DisplayName : $"{r.DisplayName} ({r.Group})")
        : Loc.Instance["PktFwDefault"];

    public ObservableCollection<string> FirewallReasons { get; } = [];

    public bool HasNrpt { get => hasNrpt; private set => Set(ref hasNrpt, value); }
    public bool NrptUnavailable { get => nrptUnavailable; private set => Set(ref nrptUnavailable, value); }

    public string NrptText => nrptMatch is not { } m ? Loc.Instance["PktNrptNone"]
        : m.IsExemption ? Loc.Format("PktNrptExempt", m.MatchedNamespace)
        : Loc.Format("PktNrptMatch", m.MatchedNamespace, string.Join(", ", m.Servers));

    private void RaiseEstimate()
    {
        FirewallReasons.Clear();
        foreach (var reason in verdict?.Reasons ?? [])
        {
            FirewallReasons.Add(Loc.Instance.Translate(reason));
        }

        OnPropertyChanged(nameof(FirewallText));
        OnPropertyChanged(nameof(FirewallRuleText));
        OnPropertyChanged(nameof(NrptText));
        OnPropertyChanged(nameof(FirewallKind));
    }

    /// <summary>The facts about this computer that a firewall rule can name: the local subnets, the gateways, and the DNS servers.</summary>
    internal static FirewallContext ContextOf(NetworkSnapshot? snap) => snap is null ? FirewallContext.Empty : new(
        [.. snap.Adapters.SelectMany(a => a.Addresses).Where(a => !PrefixMath.IsSpecial(a.Address))
            .Select(a => (PrefixMath.Network(a.Address, a.PrefixLength), a.PrefixLength)).Distinct()],
        [.. snap.Adapters.SelectMany(a => a.Gateways).Distinct()],
        [.. snap.Adapters.SelectMany(a => a.DnsServers).Distinct()]);

    private async Task EstimateAsync(System.Net.IPAddress address, int? port)
    {
        var fw = await firewall();
        FirewallUnavailable = fw is null;
        verdict = null;
        if (fw is not null)
        {
            var protocol = protocolIndex switch
            {
                1 => "UDP",
                2 => address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? "ICMPv6" : "ICMPv4",
                _ => "TCP",
            };
            var path = programPath.Trim();
            var query = new FirewallQuery(FirewallDirection.Outbound, protocol, address, RemotePort: protocolIndex == 2 ? null : port, ProgramPath: path.Length == 0 ? null : path);
            var context = ContextOf(snapshot());
            verdict = await Task.Run(() => FirewallEvaluator.Evaluate(fw, query, context));
        }

        HasFirewall = verdict is not null;
        RaiseEstimate();
    }

    private async Task NrptEstimateAsync()
    {
        nrptMatch = null;
        var name = domainText.Trim();
        HasNrpt = name.Length > 0;
        if (name.Length > 0)
        {
            var rules = await nrpt();
            NrptUnavailable = rules is null;
            nrptMatch = rules is null ? null : NrptEvaluator.Find(rules, name);
        }

        OnPropertyChanged(nameof(NrptText));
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

        int? port = null;
        if (PortText.Trim().Length > 0)
        {
            if (!int.TryParse(PortText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed is < 1 or > 65535)
            {
                Hint = Loc.Format("PktPortBad", PortText.Trim());
                HasResult = false;
                return;
            }

            port = parsed;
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
        await EstimateAsync(address!, port);
        await NrptEstimateAsync();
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
