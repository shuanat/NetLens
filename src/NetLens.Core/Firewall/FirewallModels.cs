namespace NetLens.Core.Firewall;

/// <summary>The firewall profiles. The values are the bits of the CIM property Profiles.</summary>
[Flags]
public enum FirewallProfiles
{
    None = 0,
    Domain = 1,
    Private = 2,
    Public = 4,
    All = 7,
}

public enum FirewallDirection
{
    Inbound = 1,
    Outbound = 2,
}

/// <summary>The action of a rule or the default action of a profile. NotConfigured means the default of Windows.</summary>
public enum FirewallAction
{
    NotConfigured = 0,
    Allow = 2,
    Block = 4,
}

/// <summary>
/// A rule of Windows Defender Firewall with its filters. An empty list means "Any".
/// A list can hold words that need more information to check, for example LocalSubnet or RPC.
/// </summary>
/// <param name="Profiles">The profiles of the rule. The CIM value 0 (any profile) is stored as <see cref="FirewallProfiles.All"/>.</param>
/// <param name="Protocol">TCP, UDP, ICMPv4, ICMPv6, a protocol number, or Any.</param>
/// <param name="ProgramPath">The path of the program, or null for any program. Can hold %SystemRoot% and similar.</param>
/// <param name="IcmpTypes">The ICMP types of the rule, for example "8:*". Empty means all types.</param>
/// <param name="HasUnsupportedConditions">The rule also has a condition that the evaluator cannot check: a user, an authentication, or an interface.</param>
/// <param name="IsFromGroupPolicy">The rule comes from group policy, not from the local store.</param>
public sealed record FirewallRule(
    string Id,
    string DisplayName,
    string? Group,
    FirewallDirection Direction,
    FirewallAction Action,
    bool Enabled,
    FirewallProfiles Profiles,
    string Protocol,
    IReadOnlyList<string> LocalAddresses,
    IReadOnlyList<string> RemoteAddresses,
    IReadOnlyList<string> LocalPorts,
    IReadOnlyList<string> RemotePorts,
    string? ProgramPath,
    string? Service,
    string? Package,
    IReadOnlyList<string> IcmpTypes,
    bool HasUnsupportedConditions,
    bool IsFromGroupPolicy);

/// <summary>The state of one profile: the switch, and the default actions.</summary>
public sealed record FirewallProfileState(
    FirewallProfiles Profile,
    bool Enabled,
    FirewallAction DefaultInbound,
    FirewallAction DefaultOutbound);

/// <summary>Everything that one read of the firewall gives.</summary>
/// <param name="ActiveProfiles">The profiles of the connected networks. Empty when no network is connected.</param>
public sealed record FirewallSnapshot(
    IReadOnlyList<FirewallRule> Rules,
    IReadOnlyList<FirewallProfileState> Profiles,
    FirewallProfiles ActiveProfiles);

public interface IFirewallReader
{
    /// <summary>Reads the rules and the profiles of Windows Defender Firewall. It needs no administrator rights.</summary>
    FirewallSnapshot Read();
}
