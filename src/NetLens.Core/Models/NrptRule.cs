namespace NetLens.Core.Models;

/// <summary>A rule of the Name Resolution Policy Table (NRPT).</summary>
/// <param name="Namespaces">For example ".corp.internal", "host.corp.internal", or "." (all names).</param>
/// <param name="NameServers">The DNS servers of the rule. Empty for an exemption.</param>
public sealed record NrptRule(
    string Name,
    string DisplayName,
    IReadOnlyList<string> Namespaces,
    IReadOnlyList<string> NameServers,
    bool DirectAccessEnabled,
    IReadOnlyList<string> DirectAccessDnsServers);
