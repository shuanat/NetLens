using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using NetLens.Core.Analysis;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.Core.Firewall;

/// <summary>
/// Checks a firewall operation before the planner accepts it. The check is pure: it reads no system state.
/// It treats every value as untrusted, because an operation can come from a file or from a pipe.
/// </summary>
public static partial class WfpValidator
{
    public const int MaxRules = 200;
    public const int MaxNameLength = 64;
    public const int MaxProgramPathLength = 260;

    // A full path on a drive that ends with .exe. No wildcard, no control character.
    [GeneratedRegex(@"^[A-Za-z]:\\[^*?<>|""\x00-\x1F]+\.exe$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ProgramPattern();

    /// <param name="state">The rules before this operation.</param>
    /// <param name="knownInterfaces">The LUIDs of the adapters that exist. Null means that the check of adapters is off.</param>
    public static IReadOnlyList<ValidationIssue> Validate(
        WfpOperation operation, IReadOnlyList<WfpRule> state, int index, IReadOnlySet<ulong>? knownInterfaces = null)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(state);
        var issues = new List<ValidationIssue>();
        void Error(string code, params object?[] args) => issues.Add(new ValidationIssue(index, Severity.Error, Msg.Of(code, args)));

        switch (operation)
        {
            case AddWfpRule add:
                if (add.Rule is null)
                {
                    Error("F.NameLength", MaxNameLength);
                    break;
                }

                issues.AddRange(ValidateRule(add.Rule, index, knownInterfaces));
                if (state.Any(r => r.Id == add.Rule.Id))
                {
                    Error("F.Duplicate", add.Rule.Id);
                }

                if (state.Count >= MaxRules)
                {
                    Error("F.TooMany", MaxRules);
                }

                break;
            case RemoveWfpRule remove:
                CheckExisting(remove.RuleId);
                break;
            case ToggleWfpRule toggle:
                CheckExisting(toggle.RuleId);
                break;
            case ClearAllNetLensWfp:
                if (state.Count == 0)
                {
                    issues.Add(new ValidationIssue(index, Severity.Warning, Msg.Of("F.NothingToClear")));
                }

                break;
            default:
                Error("F.ActionBad");
                break;
        }

        return issues;

        void CheckExisting(Guid id)
        {
            if (id == Guid.Empty || CriticalWhitelistBuilder.IsCriticalId(id))
            {
                Error("F.IdBad");
            }
            else if (state.All(r => r.Id != id))
            {
                Error("F.Missing", id);
            }
        }
    }

    /// <param name="allowCritical">True only for the rules that <see cref="CriticalWhitelistBuilder"/> builds.</param>
    public static IReadOnlyList<ValidationIssue> ValidateRule(
        WfpRule rule, int index, IReadOnlySet<ulong>? knownInterfaces = null, bool allowCritical = false)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var issues = new List<ValidationIssue>();
        void Error(string code, params object?[] args) => issues.Add(new ValidationIssue(index, Severity.Error, Msg.Of(code, args)));

        if (rule.Id == Guid.Empty || (!allowCritical && CriticalWhitelistBuilder.IsCriticalId(rule.Id)))
        {
            Error("F.IdBad");
        }

        if (string.IsNullOrWhiteSpace(rule.Name) || rule.Name.Length > MaxNameLength || rule.Name.Any(char.IsControl))
        {
            Error("F.NameLength", MaxNameLength);
        }

        if (!Enum.IsDefined(rule.Direction) || rule.Action is not (FirewallAction.Allow or FirewallAction.Block) || !Enum.IsDefined(rule.Protocol))
        {
            Error("F.ActionBad");
        }

        var localFamily = CheckAddress(rule.LocalAddress, Error);
        var remoteFamily = CheckAddress(rule.RemoteAddress, Error);
        if (localFamily is { } lf && remoteFamily is { } rf && lf != rf)
        {
            Error("F.AddrFamily");
        }

        var family = localFamily ?? remoteFamily;
        if (family is { } f && ((rule.Protocol == WfpProtocol.IcmpV4 && f != AddressFamily.InterNetwork)
            || (rule.Protocol == WfpProtocol.IcmpV6 && f != AddressFamily.InterNetworkV6)))
        {
            Error("F.ProtocolFamily", rule.Protocol);
        }

        foreach (var ports in new[] { rule.LocalPort, rule.RemotePort })
        {
            if (ports is null)
            {
                continue;
            }

            if (ports.Low is < 1 or > 65535 || ports.High is < 1 or > 65535 || ports.Low > ports.High)
            {
                Error("F.PortRange", ports.Low, ports.High);
            }

            if (rule.Protocol is not (WfpProtocol.Tcp or WfpProtocol.Udp))
            {
                Error("F.PortProtocol");
            }
        }

        if (rule.ProgramPath is { } path
            && (path.Length > MaxProgramPathLength || !ProgramPattern().IsMatch(path) || path.Contains("..\\", StringComparison.Ordinal)))
        {
            Error("F.ProgramPath", MaxProgramPathLength);
        }

        if (rule.InterfaceLuid is { } luid && knownInterfaces is not null && !knownInterfaces.Contains(luid))
        {
            Error("F.NoInterface", luid);
        }

        var hasCondition = rule.Protocol != WfpProtocol.Any || rule.LocalAddress is not null || rule.RemoteAddress is not null
            || rule.LocalPort is not null || rule.RemotePort is not null || rule.ProgramPath is not null || rule.InterfaceLuid is not null;
        if (!hasCondition)
        {
            Error("F.NoConditions");
        }

        // A block rule for a whole protocol or for all addresses cuts a lot of traffic. The critical allow group still stays.
        var narrow = rule.ProgramPath is not null || rule.InterfaceLuid is not null || rule.LocalPort is not null || rule.RemotePort is not null
            || rule.LocalAddress is { PrefixLength: > 0 } || rule.RemoteAddress is { PrefixLength: > 0 };
        if (hasCondition && rule.Action == FirewallAction.Block && !narrow && !allowCritical)
        {
            issues.Add(new ValidationIssue(index, Severity.Warning, Msg.Of("F.BlockWide")));
        }

        return issues;
    }

    // Returns the address family, or null when there is no address or the address is not valid.
    private static AddressFamily? CheckAddress(WfpAddress? value, Action<string, object?[]> error)
    {
        if (value is null)
        {
            return null;
        }

        var address = value.Address;
        if (address is null || address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
            || (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0))
        {
            error("F.AddrBad", [address?.ToString() ?? string.Empty]);
            return null;
        }

        var max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
        if (value.PrefixLength < 0 || value.PrefixLength > max)
        {
            error("V.PrefixRange", [max]);
            return null;
        }

        if (!PrefixMath.Network(address, value.PrefixLength).Equals(address))
        {
            error("V.HostBits", [address, value.PrefixLength]);
        }

        return address.AddressFamily;
    }
}
