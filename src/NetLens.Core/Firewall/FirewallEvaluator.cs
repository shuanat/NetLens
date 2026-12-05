using System.Net;
using System.Net.Sockets;
using NetLens.Core.Analysis;

namespace NetLens.Core.Firewall;

/// <summary>Traffic to check. For inbound traffic, give <see cref="LocalPort"/> (the port that listens). For outbound traffic, give <see cref="RemotePort"/>.</summary>
/// <param name="Protocol">TCP, UDP, ICMPv4, ICMPv6, or Any.</param>
/// <param name="ProgramPath">The program, or null when it is not known. Rules for one program do not apply then.</param>
public sealed record FirewallQuery(
    FirewallDirection Direction,
    string Protocol,
    IPAddress RemoteAddress,
    int? RemotePort = null,
    int? LocalPort = null,
    string? ProgramPath = null);

/// <summary>Facts about this computer that a rule can name: LocalSubnet, DefaultGateway, and DNS. Without them, such a rule is "cannot check".</summary>
public sealed record FirewallContext(
    IReadOnlyList<(IPAddress Network, int PrefixLength)> LocalSubnets,
    IReadOnlyList<IPAddress> Gateways,
    IReadOnlyList<IPAddress> DnsServers)
{
    public static FirewallContext Empty { get; } = new([], [], []);
}

public enum FirewallVerdictKind
{
    Allowed,
    Blocked,
    Unknown,
}

/// <summary>The result of the check. It is always an estimate (R-13): group policy, other WFP filters, and antivirus can change the real result.</summary>
/// <param name="Rule">The rule that decides, or null when the default action decides.</param>
/// <param name="Candidates">The rules that match (or can match), the blocking rules first.</param>
/// <param name="Reasons">The explanation as messages that the UI translates.</param>
/// <param name="Profiles">The profiles that the program used.</param>
public sealed record FirewallVerdict(
    FirewallVerdictKind Kind,
    FirewallRule? Rule,
    IReadOnlyList<FirewallRule> Candidates,
    IReadOnlyList<Msg> Reasons,
    FirewallProfiles Profiles)
{
    public bool IsEstimate { get; init; } = true;
}

/// <summary>
/// Explains the result of the rules of Windows Defender Firewall for one kind of traffic (F-31).
/// A block rule wins over an allow rule. When no rule matches, the default action of the profile decides.
/// With many active profiles, the strictest result is the result.
/// </summary>
public static class FirewallEvaluator
{
    private enum Match
    {
        No,
        Maybe,
        Yes,
    }

    public static FirewallVerdict Evaluate(FirewallSnapshot firewall, FirewallQuery query, FirewallContext? context = null)
    {
        ArgumentNullException.ThrowIfNull(firewall);
        ArgumentNullException.ThrowIfNull(query);
        var facts = context ?? FirewallContext.Empty;

        // A computer with no connected network uses the Public profile.
        var active = firewall.ActiveProfiles == FirewallProfiles.None ? FirewallProfiles.Public : firewall.ActiveProfiles;
        FirewallVerdict? worst = null;
        foreach (var profile in new[] { FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public })
        {
            if ((active & profile) == 0)
            {
                continue;
            }

            var result = ForProfile(firewall, query, facts, profile);
            if (worst is null || Strictness(result.Kind) > Strictness(worst.Kind))
            {
                worst = result;
            }
        }

        return worst! with { Profiles = active };
    }

    private static int Strictness(FirewallVerdictKind kind) => kind switch
    {
        FirewallVerdictKind.Blocked => 2,
        FirewallVerdictKind.Unknown => 1,
        _ => 0,
    };

    private static FirewallVerdict ForProfile(FirewallSnapshot firewall, FirewallQuery query, FirewallContext facts, FirewallProfiles profile)
    {
        var state = firewall.Profiles.FirstOrDefault(p => p.Profile == profile);
        if (state is { Enabled: false })
        {
            return new FirewallVerdict(FirewallVerdictKind.Allowed, null, [], [Msg.Of("W.FirewallOff", profile)], profile);
        }

        var yes = new List<FirewallRule>();
        var maybe = new List<FirewallRule>();
        var programSpecific = 0;
        foreach (var rule in firewall.Rules)
        {
            if (!rule.Enabled || rule.Direction != query.Direction || (rule.Profiles & profile) == 0 || rule.Action == FirewallAction.NotConfigured)
            {
                continue;
            }

            var (match, needsProgram) = Check(rule, query, facts);
            if (match == Match.Yes)
            {
                yes.Add(rule);
            }
            else if (match == Match.Maybe)
            {
                maybe.Add(rule);
            }
            else if (needsProgram)
            {
                programSpecific++;
            }
        }

        var candidates = yes.Concat(maybe).OrderByDescending(r => r.Action == FirewallAction.Block).ToList();
        var reasons = new List<Msg>();
        if (programSpecific > 0)
        {
            reasons.Add(Msg.Of("W.ProgramSpecific", programSpecific));
        }

        var certainBlock = yes.FirstOrDefault(r => r.Action == FirewallAction.Block);
        if (certainBlock is not null)
        {
            reasons.Insert(0, Msg.Of("W.Block", certainBlock.DisplayName));
            return new FirewallVerdict(FirewallVerdictKind.Blocked, certainBlock, candidates, reasons, profile);
        }

        var possibleBlock = maybe.FirstOrDefault(r => r.Action == FirewallAction.Block);
        if (possibleBlock is not null)
        {
            reasons.Insert(0, Msg.Of("W.Unknown", possibleBlock.DisplayName));
            return new FirewallVerdict(FirewallVerdictKind.Unknown, possibleBlock, candidates, reasons, profile);
        }

        var allow = yes.FirstOrDefault(r => r.Action == FirewallAction.Allow);
        if (allow is not null)
        {
            reasons.Insert(0, Msg.Of("W.Allow", allow.DisplayName));
            return new FirewallVerdict(FirewallVerdictKind.Allowed, allow, candidates, reasons, profile);
        }

        var defaultAction = DefaultAction(state, query.Direction);
        var possibleAllow = maybe.FirstOrDefault(r => r.Action == FirewallAction.Allow);
        if (possibleAllow is not null && defaultAction == FirewallAction.Block)
        {
            reasons.Insert(0, Msg.Of("W.Unknown", possibleAllow.DisplayName));
            return new FirewallVerdict(FirewallVerdictKind.Unknown, possibleAllow, candidates, reasons, profile);
        }

        var code = (defaultAction, query.Direction) switch
        {
            (FirewallAction.Block, FirewallDirection.Inbound) => "W.DefaultBlockIn",
            (FirewallAction.Block, _) => "W.DefaultBlockOut",
            (_, FirewallDirection.Inbound) => "W.DefaultAllowIn",
            _ => "W.DefaultAllowOut",
        };
        reasons.Insert(0, Msg.Of(code, profile));
        return new FirewallVerdict(
            defaultAction == FirewallAction.Block ? FirewallVerdictKind.Blocked : FirewallVerdictKind.Allowed, null, candidates, reasons, profile);
    }

    // NotConfigured is the default of Windows: block inbound, allow outbound.
    private static FirewallAction DefaultAction(FirewallProfileState? state, FirewallDirection direction)
    {
        var configured = direction == FirewallDirection.Inbound ? state?.DefaultInbound : state?.DefaultOutbound;
        return configured is FirewallAction.Allow or FirewallAction.Block
            ? configured.Value
            : direction == FirewallDirection.Inbound ? FirewallAction.Block : FirewallAction.Allow;
    }

    // The second value is true when the rule did not match only because it is for one program and the program is not known.
    private static (Match Match, bool NeedsProgram) Check(FirewallRule rule, FirewallQuery query, FirewallContext facts)
    {
        var program = ProgramMatch(rule, query);
        if (program == Match.No)
        {
            var otherwise = And(ProtocolMatch(rule, query), PortMatch(rule, query), AddressMatch(rule, query, facts));
            return (Match.No, query.ProgramPath is null && otherwise != Match.No);
        }

        var result = And(
            ProtocolMatch(rule, query),
            PortMatch(rule, query),
            AddressMatch(rule, query, facts),
            program,
            rule.HasUnsupportedConditions || rule.Package is not null ? Match.Maybe : Match.Yes,
            rule.IcmpTypes.Count > 0 && query.Protocol.StartsWith("ICMP", StringComparison.Ordinal) ? Match.Maybe : Match.Yes);
        return (result, false);
    }

    private static Match And(params Match[] parts) =>
        parts.Contains(Match.No) ? Match.No : parts.Contains(Match.Maybe) ? Match.Maybe : Match.Yes;

    private static Match ProtocolMatch(FirewallRule rule, FirewallQuery query)
    {
        if (rule.Protocol == "Any")
        {
            return Match.Yes;
        }

        if (query.Protocol == "Any")
        {
            return Match.Maybe;
        }

        return rule.Protocol.Equals(query.Protocol, StringComparison.OrdinalIgnoreCase) ? Match.Yes : Match.No;
    }

    private static Match PortMatch(FirewallRule rule, FirewallQuery query) =>
        And(Ports(rule.RemotePorts, query.RemotePort), Ports(rule.LocalPorts, query.LocalPort));

    private static Match Ports(IReadOnlyList<string> entries, int? port)
    {
        if (entries.Count == 0)
        {
            return Match.Yes;
        }

        if (port is null)
        {
            return Match.Maybe;
        }

        var result = Match.No;
        foreach (var entry in entries)
        {
            var dash = entry.IndexOf('-', StringComparison.Ordinal);
            if (dash > 0 && int.TryParse(entry[..dash], out var low) && int.TryParse(entry[(dash + 1)..], out var high))
            {
                if (port >= low && port <= high)
                {
                    return Match.Yes;
                }
            }
            else if (int.TryParse(entry, out var single))
            {
                if (port == single)
                {
                    return Match.Yes;
                }
            }
            else
            {
                // A word like RPC or IPHTTPSIn. The program does not know its ports.
                result = Match.Maybe;
            }
        }

        return result;
    }

    private static Match AddressMatch(FirewallRule rule, FirewallQuery query, FirewallContext facts)
    {
        if (rule.RemoteAddresses.Count == 0)
        {
            // A rule can name local addresses too. The program does not know the local address of the traffic.
            return rule.LocalAddresses.Count == 0 ? Match.Yes : Match.Maybe;
        }

        var result = Match.No;
        foreach (var entry in rule.RemoteAddresses)
        {
            switch (AddressEntry(entry, query.RemoteAddress, facts))
            {
                case Match.Yes:
                    return rule.LocalAddresses.Count == 0 ? Match.Yes : Match.Maybe;
                case Match.Maybe:
                    result = Match.Maybe;
                    break;
            }
        }

        return result;
    }

    private static Match AddressEntry(string entry, IPAddress address, FirewallContext facts)
    {
        if (entry.Length == 0)
        {
            return Match.Maybe;
        }

        switch (entry.ToLowerInvariant())
        {
            case "localsubnet":
                return facts.LocalSubnets.Count == 0 ? Match.Maybe
                    : facts.LocalSubnets.Any(s => PrefixMath.Covers(s.Network, s.PrefixLength, address)) ? Match.Yes : Match.No;
            case "defaultgateway":
                return facts.Gateways.Count == 0 ? Match.Maybe : facts.Gateways.Contains(address) ? Match.Yes : Match.No;
            case "dns":
                return facts.DnsServers.Count == 0 ? Match.Maybe : facts.DnsServers.Contains(address) ? Match.Yes : Match.No;
        }

        if (!char.IsAsciiHexDigit(entry[0]) && entry[0] != ':')
        {
            // Another word: Internet, Intranet, DHCP, WINS, and others.
            return Match.Maybe;
        }

        var dash = entry.IndexOf('-', StringComparison.Ordinal);
        if (dash > 0 && IPAddress.TryParse(entry[..dash], out var low) && IPAddress.TryParse(entry[(dash + 1)..], out var high))
        {
            return Same(low, address) && Compare(address, low) >= 0 && Compare(address, high) <= 0 ? Match.Yes : Match.No;
        }

        var slash = entry.IndexOf('/', StringComparison.Ordinal);
        if (slash > 0 && IPAddress.TryParse(entry[..slash], out var network))
        {
            var tail = entry[(slash + 1)..];
            int? length = int.TryParse(tail, out var n) ? n
                : IPAddress.TryParse(tail, out var mask) ? MaskLength(mask) : null;
            if (length is null)
            {
                return Match.Maybe;
            }

            return Same(network, address) && PrefixMath.Covers(network, length.Value, address) ? Match.Yes : Match.No;
        }

        return IPAddress.TryParse(entry, out var single) ? (single.Equals(address) ? Match.Yes : Match.No) : Match.Maybe;
    }

    private static bool Same(IPAddress a, IPAddress b) => a.AddressFamily == b.AddressFamily;

    private static int Compare(IPAddress a, IPAddress b) => a.GetAddressBytes().AsSpan().SequenceCompareTo(b.GetAddressBytes());

    private static int? MaskLength(IPAddress mask)
    {
        var bits = 0;
        var ended = false;
        foreach (var b in mask.GetAddressBytes())
        {
            for (var i = 7; i >= 0; i--)
            {
                var on = (b >> i & 1) == 1;
                if (on && ended)
                {
                    return null;
                }

                if (on)
                {
                    bits++;
                }
                else
                {
                    ended = true;
                }
            }
        }

        return bits;
    }

    private static Match ProgramMatch(FirewallRule rule, FirewallQuery query)
    {
        if (rule.ProgramPath is null)
        {
            // A rule for a service has no program: it can apply to any program.
            return rule.Service is null ? Match.Yes : Match.Maybe;
        }

        if (query.ProgramPath is null)
        {
            return Match.No;
        }

        if (!Normalize(rule.ProgramPath).Equals(Normalize(query.ProgramPath), StringComparison.OrdinalIgnoreCase))
        {
            return Match.No;
        }

        // The same program, but the rule can also name a service. The program cannot know which service sends.
        return rule.Service is null ? Match.Yes : Match.Maybe;
    }

    // %SystemRoot%, %ProgramFiles%, and similar words give the real path. The result is a full path with one kind of separator.
    private static string Normalize(string path)
    {
        var expanded = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"'));
        try
        {
            return Path.GetFullPath(expanded);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException)
        {
            return expanded;
        }
    }
}
