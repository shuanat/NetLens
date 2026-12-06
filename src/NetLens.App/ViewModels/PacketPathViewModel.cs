using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Windows;
using NetLens.App.Localization;
using NetLens.App.Mvvm;
using NetLens.Core.Analysis;
using NetLens.Core.Firewall;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.App.ViewModels;

public sealed record CandidateRow(string Destination, string NextHop, string Adapter, uint? TotalMetric, bool IsOsChoice);

/// <summary>One node of the path chain, with its text in the language of the window.</summary>
public sealed class PathNodeView
{
    public PathNodeView(PathNode node, string title, string value, string? detail, bool valueIsData, IReadOnlyList<object> badges, string spoken, Action? open)
    {
        Node = node;
        Title = title;
        Value = value;
        Detail = detail ?? string.Empty;
        ValueIsData = valueIsData;
        Badges = badges;
        Spoken = spoken;
        OpenCommand = open is null ? null : new RelayCommand(() => { open(); return Task.CompletedTask; });
    }

    public PathNode Node { get; }
    public string Title { get; }
    public string Value { get; }
    public string Detail { get; }
    public bool HasDetail => Detail.Length > 0;
    public bool ValueIsData { get; }
    public IReadOnlyList<object> Badges { get; }

    /// <summary>The text of the node for the screen reader and for "Copy path".</summary>
    public string Spoken { get; }

    public bool Available => Node.Available;
    public bool DashedIn => Node.DashedIn;

    /// <summary>The first node of a row has no arrow before it.</summary>
    public bool IsFirst { get; init; }

    /// <summary>Null for a node without an action (the destination, the name, a node without data).</summary>
    public RelayCommand? OpenCommand { get; }
    public bool CanOpen => OpenCommand is not null;

    /// <summary>The name of the button for the screen reader: the title, the value, the details, and the badges.</summary>
    public string AutomationName => string.Join(", ", new[] { $"{Title}: {Value}", HasDetail ? Detail : null }.Concat(Badges.Select(b => b switch { Badge x => x.Text, BadgeItem y => y.Text, _ => null })).OfType<string>());
}

/// <summary>The page "Packet path" (F-05): the path chain of a packet and the details under it.</summary>
public sealed class PacketPathViewModel : ViewModelBase
{
    private const string Pending = "...";

    private readonly RouteResolver resolver;
    private readonly Func<IReadOnlyDictionary<ulong, string>> adapterNames;
    private readonly Func<ulong, AdapterRow?> adapterOf;
    private readonly Func<NetworkSnapshot?> snapshot;
    private readonly Func<Task<FirewallSnapshot?>> firewall;
    private readonly Func<Task<IReadOnlyList<NrptRule>?>> nrpt;
    private string destinationText = string.Empty;
    private Core.Msg? hintMessage;
    private string? hintText;
    private bool hasResult;
    private bool isLoading;
    private bool isVertical;
    private RouteDecision? decision;
    private string portText = string.Empty;
    private int protocolIndex;
    private string programPath = string.Empty;
    private string domainText = string.Empty;
    private FirewallVerdict? verdict;
    private NrptMatch? nrptMatch;
    private bool nrptFailed;
    private (IPAddress Address, int? Port, string Program, string Name, int Protocol)? query;

    public PacketPathViewModel(
        IRouteReader routes, IOsRouteLookup os, Func<IReadOnlyDictionary<ulong, string>> adapterNames, Func<ulong, AdapterRow?> adapterOf,
        Func<NetworkSnapshot?> snapshot, Func<Task<FirewallSnapshot?>> firewall, Func<Task<IReadOnlyList<NrptRule>?>> nrpt)
    {
        resolver = new RouteResolver(routes, os);
        this.adapterNames = adapterNames;
        this.adapterOf = adapterOf;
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
        CopyPathCommand = new RelayCommand(CopyPath);
        Loc.Instance.PropertyChanged += (_, _) => ShowAll();
    }

    /// <summary>The view sets this. It shows the file dialog and gives the path, or null.</summary>
    public Func<string?>? PickProgramPath { get; set; }

    /// <summary>The main view model sets this. It opens the page of a node and selects the item.</summary>
    public Action<PathNode>? OpenNode { get; set; }

    /// <summary>The click on the source node. The view puts the focus in the program field.</summary>
    public event EventHandler? ProgramFieldRequested;

    public RelayCommand CheckCommand { get; }
    public RelayCommand BrowseCommand { get; }
    public RelayCommand CopyPathCommand { get; }

    public string DestinationText { get => destinationText; set => Set(ref destinationText, value); }
    public string PortText { get => portText; set => Set(ref portText, value); }
    public int ProtocolIndex { get => protocolIndex; set => Set(ref protocolIndex, value); }
    public string ProgramPath { get => programPath; set => Set(ref programPath, value); }
    public string DomainText { get => domainText; set => Set(ref domainText, value); }

    public string? Hint { get => hintMessage is { } m ? Loc.Instance.Translate(m) : hintText; private set { hintText = value; hintMessage = null; OnPropertyChanged(nameof(Hint)); OnPropertyChanged(nameof(HasHint)); } }
    public bool HasHint => hintMessage is not null || hintText is not null;

    /// <summary>True after a check. The chain shows the result, or the result with nodes without data.</summary>
    public bool HasResult { get => hasResult; private set { if (Set(ref hasResult, value)) { OnPropertyChanged(nameof(NotRun)); OnPropertyChanged(nameof(ShowChain)); } } }

    /// <summary>True while the program reads the route and the rules. The nodes show "...".</summary>
    public bool IsLoading { get => isLoading; private set { if (Set(ref isLoading, value)) { OnPropertyChanged(nameof(NotRun)); OnPropertyChanged(nameof(ShowChain)); } } }

    public bool NotRun => !HasResult && !IsLoading;
    public bool ShowChain => HasResult || IsLoading;

    /// <summary>The main path: the decision of Windows.</summary>
    public ObservableCollection<PathNodeView> Chain { get; } = [];

    /// <summary>The route that NetLens selects if Windows selected a different one. Otherwise null.</summary>
    public PathNodeView? EstimateNode { get; private set; }

    /// <summary>True if the estimate of NetLens and the decision of Windows do not agree (R-02).</summary>
    public bool Disagrees => EstimateNode is not null;

    /// <summary>The name and the DNS rule. Empty if no DNS rule matches.</summary>
    public ObservableCollection<PathNodeView> DnsBranch { get; } = [];

    public bool HasDnsBranch => DnsBranch.Count > 0;

    /// <summary>True if a DNS rule matches the name. The note "A DNS rule changes where the name goes" shows only then.</summary>
    public bool HasDnsMatch => DnsBranch.Count == 2 && DnsBranch[1].Available;

    /// <summary>True at window widths less than 1100 px: the chain goes from the top to the bottom.</summary>
    public bool IsVertical { get => isVertical; set => Set(ref isVertical, value); }

    /// <summary>The text equivalent of the chain for the screen reader. "Copy path" copies the same text.</summary>
    public string PathText { get; private set; } = string.Empty;

    /// <summary>The explanation of the route choice.</summary>
    public string Reason => decision?.Reason is { } m ? Loc.Instance.Translate(m) : string.Empty;

    public bool HasReason => !IsLoading && decision is not null;
    public bool HasFirewall => !IsLoading && verdict is not null;

    /// <summary>The expander "Firewall reasons" is open when the estimate is Block or Unknown.</summary>
    public bool FirewallReasonsOpen => verdict?.Kind is FirewallVerdictKind.Blocked or FirewallVerdictKind.Unknown;

    public string FirewallRuleText => verdict is null ? string.Empty
        : verdict.Rule is { } r ? (string.IsNullOrEmpty(r.Group) ? r.DisplayName : $"{r.DisplayName} ({r.Group})")
        : Loc.Instance["PktFwDefault"];

    public ObservableCollection<string> FirewallReasons { get; } = [];

    public ObservableCollection<CandidateRow> Candidates { get; } = [];
    public string CandidatesTitle => Loc.Format("PathCandidates", Candidates.Count);
    public bool HasCandidates => !IsLoading && Candidates.Count > 0;

    /// <summary>The facts about this computer that a firewall rule can name: the local subnets, the gateways, and the DNS servers.</summary>
    internal static FirewallContext ContextOf(NetworkSnapshot? snap) => snap is null ? FirewallContext.Empty : new(
        [.. snap.Adapters.SelectMany(a => a.Addresses).Where(a => !PrefixMath.IsSpecial(a.Address))
            .Select(a => (PrefixMath.Network(a.Address, a.PrefixLength), a.PrefixLength)).Distinct()],
        [.. snap.Adapters.SelectMany(a => a.Gateways).Distinct()],
        [.. snap.Adapters.SelectMany(a => a.DnsServers).Distinct()]);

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
        query = (address!, port, ProgramPath.Trim(), DomainText.Trim(), ProtocolIndex);
        IsLoading = true;
        ShowLoading();
        try
        {
            try
            {
                decision = await Task.Run(() => resolver.Resolve(address!));
            }
            catch (InvalidOperationException ex)
            {
                // The chain shows the route nodes without data. The firewall and DNS estimates still run.
                decision = null;
                Hint = Loc.Format("PacketRouteFailed", ex.Message);
            }

            verdict = await EstimateAsync(address!, port);
            (nrptMatch, nrptFailed) = await NrptEstimateAsync();
        }
        finally
        {
            IsLoading = false;
        }

        HasResult = true;
        ShowAll();
    }

    private async Task<FirewallVerdict?> EstimateAsync(IPAddress address, int? port)
    {
        var fw = await firewall();
        if (fw is null)
        {
            return null;
        }

        var protocol = protocolIndex switch
        {
            1 => "UDP",
            2 => address.AddressFamily == AddressFamily.InterNetworkV6 ? "ICMPv6" : "ICMPv4",
            _ => "TCP",
        };
        var path = programPath.Trim();
        var q = new FirewallQuery(FirewallDirection.Outbound, protocol, address, RemotePort: protocolIndex == 2 ? null : port, ProgramPath: path.Length == 0 ? null : path);
        var context = ContextOf(snapshot());
        return await Task.Run(() => FirewallEvaluator.Evaluate(fw, q, context));
    }

    private async Task<(NrptMatch? Match, bool Failed)> NrptEstimateAsync()
    {
        var name = domainText.Trim();
        if (name.Length == 0)
        {
            return (null, false);
        }

        var rules = await nrpt();
        return rules is null ? (null, true) : (NrptEvaluator.Find(rules, name), false);
    }

    // The nodes of the main path with "..." while the program reads.
    private void ShowLoading()
    {
        Chain.Clear();
        var steps = new[] { PathStep.Source, PathStep.Adapter, PathStep.Route, PathStep.NextHop, PathStep.Firewall, PathStep.Destination };
        for (var i = 0; i < steps.Length; i++)
        {
            Chain.Add(new PathNodeView(new PathNode(steps[i]), Title(steps[i]), Pending, null, false, [], Pending, null) { IsFirst = i == 0 });
        }

        EstimateNode = null;
        DnsBranch.Clear();
        PathText = string.Empty;
        RaiseResult();
    }

    // Makes the chain and the details again, for example after a change of the language.
    private void ShowAll()
    {
        if (!HasResult || query is not { } q)
        {
            return;
        }

        var chain = PathChainBuilder.Build(new PathInput(q.Address, q.Port, q.Program, decision, verdict, q.Name, nrptMatch, nrptFailed));
        Chain.Clear();
        foreach (var node in chain.Main)
        {
            Chain.Add(View(node, isFirst: Chain.Count == 0));
        }

        EstimateNode = chain.EstimateRoute is { } e ? View(e, isFirst: false, estimate: true) : null;
        DnsBranch.Clear();
        foreach (var node in chain.DnsBranch)
        {
            DnsBranch.Add(View(node, isFirst: DnsBranch.Count == 0));
        }

        var parts = Chain.Select(n => n.Spoken).Concat(EstimateNode is { } en ? [en.Spoken] : []).Concat(DnsBranch.Select(n => n.Spoken));
        PathText = Loc.Format("PathSpoken", string.Join(", ", parts.Where(p => p.Length > 0)));

        FirewallReasons.Clear();
        foreach (var reason in verdict?.Reasons ?? [])
        {
            FirewallReasons.Add(Loc.Instance.Translate(reason));
        }

        ShowCandidates();
        RaiseResult();
    }

    private void RaiseResult()
    {
        foreach (var name in new[]
        {
            nameof(EstimateNode), nameof(Disagrees), nameof(HasDnsBranch), nameof(HasDnsMatch), nameof(PathText), nameof(Reason), nameof(HasReason),
            nameof(HasFirewall), nameof(FirewallReasonsOpen), nameof(FirewallRuleText), nameof(CandidatesTitle), nameof(HasCandidates),
        })
        {
            OnPropertyChanged(name);
        }
    }

    private void ShowCandidates()
    {
        var names = adapterNames();
        Candidates.Clear();
        foreach (var c in decision?.Candidates ?? [])
        {
            Candidates.Add(new CandidateRow(
                c.DestinationPrefix,
                c.NextHop.ToString(),
                names.GetValueOrDefault(c.InterfaceLuid, c.InterfaceIndex.ToString(CultureInfo.InvariantCulture)),
                c.TotalMetric,
                ReferenceEquals(c, decision!.Selected)));
        }
    }

    private static string Title(PathStep step) => Loc.Instance[step switch
    {
        PathStep.Source => "PathSource",
        PathStep.Adapter => "PathAdapter",
        PathStep.Route => "PathRoute",
        PathStep.NextHop => "PathNextHop",
        PathStep.Firewall => "PathFirewall",
        PathStep.Destination => "PathDestination",
        PathStep.Name => "PathName",
        _ => "PathDnsRule",
    }];

    private PathNodeView View(PathNode node, bool isFirst, bool estimate = false)
    {
        var title = estimate ? Loc.Instance["PathEstimateRoute"] : Title(node.Step);
        if (!node.Available)
        {
            var gap = Loc.Instance[node.Gap switch
            {
                PathGap.NoRoute => "PathGapNoRoute",
                PathGap.NotInTable => "PathGapNotInTable",
                PathGap.RouteLookup => "PathGapRouteLookup",
                PathGap.FirewallRules => "PathGapFirewall",
                _ => "PathGapDns",
            }];
            return new PathNodeView(node, title, Loc.Instance["PathNotAvailable"], gap, false, [], Loc.Format("PathSpokenMissing", title, gap), null) { IsFirst = isFirst };
        }

        Action open = () => OpenNode?.Invoke(node);
        switch (node.Step)
        {
            case PathStep.Source:
            {
                var program = node.Text is { } p ? System.IO.Path.GetFileName(p) : Loc.Instance["PathAnyProgram"];
                var source = node.Address?.ToString() ?? "—";
                return new PathNodeView(node, title, program, source, false, [], node.Text is null ? string.Empty : Loc.Format("PathSpokenProgram", program),
                    () => ProgramFieldRequested?.Invoke(this, EventArgs.Empty)) { IsFirst = isFirst };
            }

            case PathStep.Adapter:
            {
                var row = node.InterfaceLuid is { } luid ? adapterOf(luid) : null;
                var name = row?.Name ?? Loc.Format("PacketIfaceOnly", node.InterfaceIndex ?? 0);
                var badges = row?.Badges.Where(b => b.Kind is BadgeKind.MainInternetV4 or BadgeKind.MainInternetV6 or BadgeKind.Vpn or BadgeKind.Virtual).Cast<object>().ToList() ?? [];
                return new PathNodeView(node, title, name, Loc.Format("PathIndex", node.InterfaceIndex ?? 0), false, badges, name, row is null ? null : open) { IsFirst = isFirst };
            }

            case PathStep.Route:
            {
                var r = node.Route!;
                var metrics = Loc.Format("PathMetrics", r.RouteMetric, Text(r.InterfaceMetric), Text(r.TotalMetric));
                return new PathNodeView(node, title, r.DestinationPrefix, metrics, true, [],
                    Loc.Format(estimate ? "PathSpokenEstimate" : "PathSpokenRoute", r.DestinationPrefix), open) { IsFirst = isFirst };
            }

            case PathStep.NextHop:
                return node.OnLink
                    ? new PathNodeView(node, title, Loc.Instance["PathOnLink"], null, false, [], Loc.Instance["PathSpokenOnLink"], null) { IsFirst = isFirst }
                    : new PathNodeView(node, title, node.Address!.ToString(), null, true, [], Loc.Format("PathSpokenGateway", node.Address), open) { IsFirst = isFirst };

            case PathStep.Firewall:
            {
                var badge = Badge.Verdict(node.Firewall!.Kind);
                return new PathNodeView(node, title, FirewallRuleText, null, false, [badge, Badge.Estimate()], Loc.Format("PathSpokenFirewall", badge.Text), open) { IsFirst = isFirst };
            }

            case PathStep.Destination:
            {
                var address = node.Address!;
                var text = node.Port is { } port
                    ? (address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{address}]:{port}" : $"{address}:{port}")
                    : address.ToString();
                var protocol = query?.Protocol switch { 1 => "UDP", 2 => "ICMP", _ => "TCP" };
                var spoken = node.Port is { } sp ? Loc.Format("PathSpokenPort", address, sp) : Loc.Format("PathSpokenDestination", address);
                return new PathNodeView(node, title, text, protocol, true, [], spoken, null) { IsFirst = isFirst };
            }

            case PathStep.Name:
                return new PathNodeView(node, title, node.Text!, null, true, [], Loc.Format("PathSpokenName", node.Text!), null) { IsFirst = isFirst };

            default:
            {
                var m = node.DnsRule!;
                var detail = m.IsExemption ? Loc.Instance["PathDnsExempt"] : string.Join(", ", m.Servers);
                return new PathNodeView(node, title, m.MatchedNamespace, detail, true, [], Loc.Format("PathSpokenDns", m.MatchedNamespace), open) { IsFirst = isFirst };
            }
        }
    }

    private static string Text(uint? value) => value?.ToString(CultureInfo.InvariantCulture) ?? "—";

    private Task CopyPath()
    {
        if (PathText.Length == 0)
        {
            return Task.CompletedTask;
        }

        try
        {
            Clipboard.SetText(PathText);
            Hint = null;
        }
        catch (ExternalException ex)
        {
            // Another program holds the clipboard. Nothing else changes.
            Hint = Loc.Format("StatusCopyFailed", ex.Message);
        }

        return Task.CompletedTask;
    }
}
