namespace NetLens.Core.Firewall;

/// <summary>
/// Parses one rule of the firewall registry store. The value is text with parts that a vertical bar separates,
/// for example "v2.33|Action=Allow|Active=TRUE|Dir=Out|Protocol=17|RPort=53|App=%SystemRoot%\system32\svchost.exe|Name=...|".
/// The program reads this store because the CIM filter classes refuse a normal user for some rules (see the architecture note).
/// </summary>
internal static class FirewallRuleParser
{
    // The keys that the program understands. Other keys are ignored, unless they are in UnsupportedKeys.
    private static readonly HashSet<string> UnsupportedKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "LUAuth", "LUOwn", "RUAuth", "RMauth", "RMAuth", "Security", "Security2_9", "IF", "IFType", "RA42", "RA62", "LA42", "LA62",
    };

    /// <summary>Returns null when the text is not a rule (no version part, or no direction).</summary>
    public static FirewallRule? Parse(string id, string value, bool fromGroupPolicy)
    {
        var parts = value.Split('|');
        if (parts.Length < 2 || !parts[0].StartsWith('v'))
        {
            return null;
        }

        var action = FirewallAction.NotConfigured;
        FirewallDirection? direction = null;
        var enabled = false;
        var profiles = FirewallProfiles.None;
        var protocol = "Any";
        var name = id;
        string? group = null;
        string? app = null;
        string? service = null;
        string? package = null;
        List<string> localAddresses = [], remoteAddresses = [], localPorts = [], remotePorts = [], icmp = [];
        // The program knows the format of version 2. A rule of another version can use keys with other meaning, so it is "cannot check".
        var unsupported = !parts[0].StartsWith("v2.", StringComparison.Ordinal);

        foreach (var part in parts.Skip(1))
        {
            var eq = part.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                continue;
            }

            var key = part[..eq];
            var text = part[(eq + 1)..];
            switch (key)
            {
                case "Action":
                    action = text.Equals("Allow", StringComparison.OrdinalIgnoreCase) ? FirewallAction.Allow
                        : text.Equals("Block", StringComparison.OrdinalIgnoreCase) ? FirewallAction.Block : FirewallAction.NotConfigured;
                    break;
                case "Active":
                    enabled = text.Equals("TRUE", StringComparison.OrdinalIgnoreCase);
                    break;
                case "Dir":
                    direction = text.Equals("In", StringComparison.OrdinalIgnoreCase) ? FirewallDirection.Inbound
                        : text.Equals("Out", StringComparison.OrdinalIgnoreCase) ? FirewallDirection.Outbound : null;
                    break;
                case "Profile":
                    profiles |= text switch
                    {
                        "Domain" => FirewallProfiles.Domain,
                        "Private" => FirewallProfiles.Private,
                        "Public" => FirewallProfiles.Public,
                        _ => FirewallProfiles.None,
                    };
                    break;
                case "Protocol":
                    protocol = ProtocolName(text);
                    break;
                case "LA4" or "LA6":
                    localAddresses.Add(text);
                    break;
                case "RA4" or "RA6":
                    remoteAddresses.Add(text);
                    break;
                case "LPort" or "LPort2_10" or "LPort2_20":
                    localPorts.Add(text);
                    break;
                case "RPort" or "RPort2_10":
                    remotePorts.Add(text);
                    break;
                case "ICMP4" or "ICMP6":
                    icmp.Add(text);
                    break;
                case "App":
                    app = text;
                    break;
                case "Svc":
                    service = text;
                    break;
                case "PFN":
                    package = text;
                    break;
                case "Name":
                    name = text;
                    break;
                case "EmbedCtxt":
                    group = text;
                    break;
                default:
                    unsupported |= UnsupportedKeys.Contains(key);
                    break;
            }
        }

        if (direction is null)
        {
            return null;
        }

        return new FirewallRule(
            id, name, group, direction.Value, action, enabled,
            profiles == FirewallProfiles.None ? FirewallProfiles.All : profiles,
            protocol,
            NoAny(localAddresses), NoAny(remoteAddresses), NoAny(localPorts), NoAny(remotePorts),
            NoAny(app), NoAny(service), NoAny(package), icmp, unsupported, fromGroupPolicy);
    }

    private static string ProtocolName(string number) => number switch
    {
        "6" => "TCP",
        "17" => "UDP",
        "1" => "ICMPv4",
        "58" => "ICMPv6",
        "256" or "*" or "" => "Any",
        _ => number,
    };

    private static string? NoAny(string? value) =>
        string.IsNullOrWhiteSpace(value) || value == "*" || value.Equals("Any", StringComparison.OrdinalIgnoreCase) ? null : value;

    // A list that holds the word Any means no limit, so it becomes an empty list.
    private static List<string> NoAny(List<string> values) =>
        values.Any(v => NoAny(v) is null) ? [] : values;
}
