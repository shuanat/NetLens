using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

/// <summary>The NRPT rule that Windows uses for a name, and the DNS servers of that rule.</summary>
/// <param name="MatchedNamespace">The namespace of the rule that matched, for example ".corp.internal".</param>
/// <param name="Servers">The DNS servers of the rule. Empty for an exemption.</param>
/// <param name="IsExemption">The rule has no servers: Windows uses the normal DNS for this name.</param>
public sealed record NrptMatch(NrptRule Rule, string MatchedNamespace, IReadOnlyList<string> Servers, bool IsExemption);

/// <summary>Finds the NRPT rule for a DNS name. The result is an estimate: group policy and other software can change it (R-10).</summary>
public static class NrptEvaluator
{
    /// <summary>
    /// The most specific match wins: an exact name, then the longest suffix, then "." (all names).
    /// A suffix with a leading dot matches the domain itself and all names below it.
    /// Returns null when no rule matches or the name is empty.
    /// </summary>
    public static NrptMatch? Find(IEnumerable<NrptRule> rules, string? name)
    {
        var host = Normalize(name);
        if (host.Length == 0)
        {
            return null;
        }

        NrptMatch? best = null;
        var bestScore = -1;
        foreach (var rule in rules)
        {
            foreach (var ns in rule.Namespaces)
            {
                var score = Score(Normalize(ns), host);
                if (score > bestScore)
                {
                    bestScore = score;
                    var servers = rule.NameServers.Count > 0 ? rule.NameServers
                        : rule.DirectAccessEnabled ? rule.DirectAccessDnsServers : [];
                    best = new NrptMatch(rule, ns, servers, servers.Count == 0);
                }
            }
        }

        return best;
    }

    // Exact name: 1000 + length. Suffix: its length. "." : 0. No match: -1.
    private static int Score(string ns, string host)
    {
        if (ns.Length == 0 || ns == ".")
        {
            return ns == "." ? 0 : -1;
        }

        if (ns[0] == '.')
        {
            return host.EndsWith(ns, StringComparison.Ordinal) || host == ns[1..] ? ns.Length : -1;
        }

        return host == ns ? 1000 + ns.Length : -1;
    }

    // Lower case, no trailing dot, except for the single dot that means all names.
    private static string Normalize(string? name)
    {
        var text = (name ?? string.Empty).Trim().ToLowerInvariant();
        return text == "." ? text : text.TrimEnd('.');
    }
}
