using Microsoft.Management.Infrastructure;
using Microsoft.Win32;
using NetLens.Core.Cim;

namespace NetLens.Core.Firewall;

/// <summary>
/// Reads the firewall without administrator rights.
/// The rules come from the registry store of the firewall, which a normal user can read: one read, about 100 ms for 1000 rules.
/// The profiles and the connected networks come from two small CIM classes.
/// The CIM filter classes are not used for the rules: on a normal user account they refuse part of the rules with "Access is denied".
/// </summary>
public sealed class FirewallReader : IFirewallReader
{
    private const string LocalRulesKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    private const string PolicyRulesKey = @"SOFTWARE\Policies\Microsoft\WindowsFirewall\FirewallRules";

    public FirewallSnapshot Read()
    {
        var rules = new List<FirewallRule>();
        rules.AddRange(ReadRules(LocalRulesKey, fromGroupPolicy: false));
        rules.AddRange(ReadRules(PolicyRulesKey, fromGroupPolicy: true));

        using var session = CimAccess.OpenSession();
        var profiles = CimAccess.Enumerate(session, "MSFT_NetFirewallProfile").Select(ProfileState).ToList();
        var active = ActiveFrom(CimAccess.Enumerate(session, "MSFT_NetConnectionProfile").Select(i => CimAccess.Number(i, "NetworkCategory")));
        return new FirewallSnapshot(rules, profiles, active);
    }

    // NetworkCategory: 0 Public, 1 Private, 2 Domain.
    internal static FirewallProfiles ActiveFrom(IEnumerable<uint> categories) =>
        categories.Aggregate(FirewallProfiles.None, (all, c) => all | c switch
        {
            1 => FirewallProfiles.Private,
            2 => FirewallProfiles.Domain,
            _ => FirewallProfiles.Public,
        });

    private static List<FirewallRule> ReadRules(string subKey, bool fromGroupPolicy)
    {
        var result = new List<FirewallRule>();
        using var key = Registry.LocalMachine.OpenSubKey(subKey);
        if (key is null)
        {
            return result;
        }

        foreach (var id in key.GetValueNames())
        {
            if (key.GetValue(id) is string value && FirewallRuleParser.Parse(id, value, fromGroupPolicy) is { } rule)
            {
                result.Add(rule with
                {
                    DisplayName = ResourceString.Resolve(rule.DisplayName),
                    Group = rule.Group is null ? null : ResourceString.Resolve(rule.Group),
                });
            }
        }

        return result;
    }

    private static FirewallProfileState ProfileState(CimInstance i) => new(
        CimAccess.Text(i, "Name") switch
        {
            "Domain" => FirewallProfiles.Domain,
            "Private" => FirewallProfiles.Private,
            _ => FirewallProfiles.Public,
        },
        CimAccess.Number(i, "Enabled") == 1,
        Action(CimAccess.Number(i, "DefaultInboundAction")),
        Action(CimAccess.Number(i, "DefaultOutboundAction")));

    private static FirewallAction Action(uint value) => value switch
    {
        2 => FirewallAction.Allow,
        4 => FirewallAction.Block,
        _ => FirewallAction.NotConfigured,
    };
}
