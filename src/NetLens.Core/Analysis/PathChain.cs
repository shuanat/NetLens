using System.Net;
using NetLens.Core.Firewall;
using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>The steps of the path of a packet, from the left to the right. Name and DnsRule are the steps of the DNS branch.</summary>
public enum PathStep
{
    Source,
    Adapter,
    Route,
    NextHop,
    Firewall,
    Destination,
    Name,
    DnsRule,
}

/// <summary>Why a node of the path has no data.</summary>
public enum PathGap
{
    /// <summary>The node has its data.</summary>
    None,

    /// <summary>Windows has no route to the address.</summary>
    NoRoute,

    /// <summary>Windows used a route that is not in the route table that the program read.</summary>
    NotInTable,

    /// <summary>The route lookup failed.</summary>
    RouteLookup,

    /// <summary>The program cannot read the firewall rules.</summary>
    FirewallRules,

    /// <summary>The program cannot read the DNS rules (NRPT).</summary>
    DnsRules,
}

/// <summary>One node of the path. Each node sets only the values of its step.</summary>
public sealed record PathNode(PathStep Step)
{
    public PathGap Gap { get; init; }

    public bool Available => Gap == PathGap.None;

    /// <summary>True if the arrow to this node is a dashed line. The node before it has no data, or the node is the estimate of the program.</summary>
    public bool DashedIn { get; init; }

    public RouteEntry? Route { get; init; }
    public ulong? InterfaceLuid { get; init; }
    public uint? InterfaceIndex { get; init; }

    /// <summary>The source address, the gateway, or the destination.</summary>
    public IPAddress? Address { get; init; }

    /// <summary>True for the next hop of a route to a directly connected network.</summary>
    public bool OnLink { get; init; }

    public int? Port { get; init; }

    /// <summary>The path of the program (Source) or the DNS name (Name).</summary>
    public string? Text { get; init; }

    public FirewallVerdict? Firewall { get; init; }
    public NrptMatch? DnsRule { get; init; }
}

/// <summary>The data for the path of one packet.</summary>
/// <param name="Decision">The route decision, or null if the route lookup failed.</param>
/// <param name="Firewall">The firewall estimate, or null if the program cannot read the firewall rules.</param>
/// <param name="Name">The DNS name that the user typed, or null.</param>
/// <param name="DnsRule">The DNS rule that matches the name, or null.</param>
/// <param name="DnsRulesFailed">True if the program cannot read the DNS rules.</param>
public sealed record PathInput(
    IPAddress Destination,
    int? Port,
    string? ProgramPath,
    RouteDecision? Decision,
    FirewallVerdict? Firewall,
    string? Name = null,
    NrptMatch? DnsRule = null,
    bool DnsRulesFailed = false);

/// <summary>The path of a packet.</summary>
/// <param name="Main">The decision of Windows: source, adapter, route, next hop, firewall, destination.</param>
/// <param name="EstimateRoute">The route that the program selects if it is not the route of Windows. Otherwise null.</param>
/// <param name="DnsBranch">The name and the DNS rule. Empty if no DNS rule matches the name.</param>
public sealed record PathChain(IReadOnlyList<PathNode> Main, PathNode? EstimateRoute, IReadOnlyList<PathNode> DnsBranch);

/// <summary>Makes the path of a packet from the route decision and the estimates. The decision of Windows is the main path.</summary>
public static class PathChainBuilder
{
    public static PathChain Build(PathInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var d = input.Decision;
        var routeGap = d is null ? PathGap.RouteLookup : !d.Found ? PathGap.NoRoute : PathGap.None;
        var selected = d?.Selected;
        var inTableGap = routeGap != PathGap.None ? routeGap : selected is null ? PathGap.NotInTable : PathGap.None;

        var main = new List<PathNode>
        {
            new(PathStep.Source) { Address = d?.SourceAddress, Text = string.IsNullOrWhiteSpace(input.ProgramPath) ? null : input.ProgramPath.Trim() },
            new(PathStep.Adapter) { Gap = routeGap, InterfaceLuid = selected?.InterfaceLuid, InterfaceIndex = d?.InterfaceIndex },
            new(PathStep.Route) { Gap = inTableGap, Route = selected },
            new(PathStep.NextHop) { Gap = inTableGap, Address = selected?.NextHop, InterfaceLuid = selected?.InterfaceLuid, OnLink = selected is not null && IsOnLink(selected.NextHop) },
            new(PathStep.Firewall) { Gap = input.Firewall is null ? PathGap.FirewallRules : PathGap.None, Firewall = input.Firewall },
            new(PathStep.Destination) { Address = input.Destination, Port = input.Port },
        };

        // A node after a node without data gets a dashed arrow.
        for (var i = 1; i < main.Count; i++)
        {
            if (!main[i - 1].Available)
            {
                main[i] = main[i] with { DashedIn = true };
            }
        }

        var estimate = d is { Found: true, MatchesOsDecision: false, Candidates.Count: > 0 } && selected is not null
            ? new PathNode(PathStep.Route) { Route = d.Candidates[0], DashedIn = true }
            : null;

        var name = input.Name?.Trim();
        IReadOnlyList<PathNode> dns = string.IsNullOrEmpty(name) || (input.DnsRule is null && !input.DnsRulesFailed)
            ? []
            :
            [
                new PathNode(PathStep.Name) { Text = name },
                new PathNode(PathStep.DnsRule) { Gap = input.DnsRule is null ? PathGap.DnsRules : PathGap.None, DnsRule = input.DnsRule },
            ];

        return new PathChain(main, estimate, dns);
    }

    /// <summary>True for 0.0.0.0 and ::, the next hop of a route to a directly connected network.</summary>
    public static bool IsOnLink(IPAddress nextHop)
    {
        ArgumentNullException.ThrowIfNull(nextHop);
        return nextHop.Equals(IPAddress.Any) || nextHop.Equals(IPAddress.IPv6Any);
    }
}
