using System.Globalization;

namespace NetLens.Core;

/// <summary>
/// A message for the user: a stable code and the values for its placeholders. The UI translates the code.
/// Core never builds text in a human language, except the English text in <see cref="CoreMessages"/> for logs, journal, and exports.
/// </summary>
public sealed record Msg(string Code, IReadOnlyList<string> Args)
{
    private const string ListPrefix = "msg:";
    private const char ItemSeparator = '\u001E';
    private const char ArgSeparator = '\u001F';

    public static Msg Of(string code, params object?[] values) =>
        new(code, [.. values.Select(v => v is IFormattable f ? f.ToString(null, CultureInfo.InvariantCulture) : v?.ToString() ?? string.Empty)]);

    /// <summary>The English text. Use it for logs, tests, and files, not for the window.</summary>
    public string English => Render(CoreMessages.EnglishFormat);

    /// <summary>Build the text with a function that knows the language. The function gets the code and the values.</summary>
    public string Render(Func<string, IReadOnlyList<string>, string> format)
    {
        ArgumentNullException.ThrowIfNull(format);
        return format(Code, Args);
    }

    /// <summary>Write messages in one line of text, for the journal. The text starts with "msg:".</summary>
    public static string EncodeList(IEnumerable<Msg> messages) =>
        ListPrefix + string.Join(ItemSeparator, messages.Select(m => string.Join(ArgSeparator, new[] { m.Code }.Concat(m.Args))));

    /// <summary>Read the text from <see cref="EncodeList"/>. Returns false for any other text.</summary>
    public static bool TryDecodeList(string? text, out IReadOnlyList<Msg> messages)
    {
        messages = [];
        if (text is null || !text.StartsWith(ListPrefix, StringComparison.Ordinal))
        {
            return false;
        }

        messages = [.. text[ListPrefix.Length..].Split(ItemSeparator, StringSplitOptions.RemoveEmptyEntries).Select(item =>
        {
            var parts = item.Split(ArgSeparator);
            return new Msg(parts[0], parts[1..]);
        })];
        return true;
    }
}

/// <summary>The English templates of all messages of Core. The files of the UI have a translation for each code.</summary>
public static class CoreMessages
{
    public static IReadOnlyDictionary<string, string> English { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        // Validation of operations
        ["V.NoAdapter"] = "The interface with LUID {0} does not exist.",
        ["V.Loopback"] = "The loopback interface cannot change.",
        ["V.RouteExists"] = "The route {0}/{1} through {2} exists on this interface.",
        ["V.RouteMissing"] = "The route {0}/{1} through {2} does not exist on this interface.",
        ["V.DefaultRouteDelete"] = "This operation deletes a default route. The computer can lose the path to other networks.",
        ["V.MetricRange"] = "The interface metric must be from 1 to {0}.",
        ["V.MtuRange"] = "The MTU must be from {0} to 65535.",
        ["V.NoStack"] = "The interface has no stack for the address family {0}.",
        ["V.RouteMetricRange"] = "The route metric must be from 0 to {0}.",
        ["V.DestFamily"] = "The destination must be an IPv4 or IPv6 address.",
        ["V.FamilyMismatch"] = "The destination and the next hop must use the same address family.",
        ["V.PrefixRange"] = "The prefix length must be from 0 to {0}.",
        ["V.HostBits"] = "The destination {0} has host bits set for the prefix length {1}.",
        ["V.DestSpecial"] = "The destination cannot be a loopback, multicast, or broadcast address.",
        ["V.HopSpecial"] = "The next hop cannot be a multicast or broadcast address.",
        ["V.DnsMissing"] = "The DNS server list is missing.",
        ["V.DnsCount"] = "The DNS server list can have {0} entries at most.",
        ["V.DnsDuplicate"] = "The DNS server list has the same address more than one time.",
        ["V.DnsBad"] = "{0} is not a valid DNS server address.",
        ["V.NoIpv4"] = "The interface has no IPv4 stack.",
        ["V.StaticCount"] = "A static configuration needs 1 to 8 IPv4 addresses.",
        ["V.StaticBadAddress"] = "{0}/{1} is not a valid IPv4 address with a prefix length from 1 to 32.",
        ["V.StaticUnusable"] = "{0} is not an address that an interface can use.",
        ["V.StaticNetworkAddr"] = "{0} is the network address of its subnet.",
        ["V.StaticBroadcast"] = "{0} is the broadcast address of its subnet.",
        ["V.StaticInUse"] = "The address {0} is in use on the interface {1}.",
        ["V.StaticDuplicate"] = "The static configuration has the same address more than one time.",
        ["V.GatewayBad"] = "{0} is not a valid IPv4 gateway.",
        ["V.GatewayIsAddress"] = "The gateway cannot be one of the addresses of the interface.",
        ["V.GatewayOutside"] = "The gateway {0} is not in a subnet of the interface.",
        ["V.OpUnsupported"] = "The operation type {0} is not supported.",

        // Planning
        ["P.NoOps"] = "The plan has no operations.",
        ["P.TooMany"] = "The plan can have {0} operations at most.",
        ["P.NoRollback"] = "The program cannot restore the old state of this change. Roll back by hand.",

        // Execution
        ["E.InvalidPlan"] = "The plan is not valid.",
        ["E.OpFailed"] = "Operation {0} failed: {1}",
        ["E.NoInverse"] = "Operation {0} has no inverse operation. Undo it by hand.",
        ["E.UndoFailed"] = "Undo of operation {0} failed: {1}",

        // Session and helper
        ["S.SnapshotSave"] = "The program cannot save the snapshot: {0}",
        ["S.HelperStart"] = "The program cannot start the helper: {0}",
        ["S.ConnectionFailed"] = "The connection to the helper failed: {0}",
        ["S.ClosedBeforeResult"] = "The helper closed the connection before it sent the result: {0}",
        ["H.BadRollbackTime"] = "The rollback time is not in the allowed range.",
        ["H.ReadFailed"] = "The helper cannot read the network: {0}",

        // Input and reading
        ["A.AddrEmpty"] = "Enter an IPv4 or IPv6 address, for example 8.8.8.8 or 2001:4860:4860::8888.",
        ["A.AddrBad"] = "This does not look like an IP address. IPv4 format: 192.168.1.10. IPv6 format: fe80::1.",
        ["B.Adapters"] = "Adapters: {0}",
        ["B.Routes"] = "Routes: {0}",
        ["B.Neighbors"] = "Neighbors: {0}",
        ["B.Nrpt"] = "NRPT rules: {0}",
        ["B.MainRoute"] = "Main internet route: {0}",
        ["O.Empty"] = "Type an IP address, an address with a port, or a name. Example: 10.0.0.5:443",
        ["O.Bad"] = "This is not an IP address or a DNS name. Examples: 10.0.0.5, 10.0.0.5:443, [2001:db8::1]:443, example.com",
        ["O.Port"] = "The port must be a number from 1 to 65535. Example: 10.0.0.5:443",
        ["PR.AdapterMissing"] = "The adapter \"{0}\" of the profile is not on this computer. The program skipped it.",
        // Firewall rules of NetLens (WFP)
        ["F.NameLength"] = "The rule name must have 1 to {0} characters and no control characters.",
        ["F.NoConditions"] = "The rule needs at least one condition: a protocol, an address, a port, a program, or an adapter.",
        ["F.AddrBad"] = "{0} is not a valid IP address.",
        ["F.AddrFamily"] = "The local address and the remote address must use the same address family.",
        ["F.ProtocolFamily"] = "The protocol {0} does not fit the address family of the address.",
        ["F.PortRange"] = "The port range {0}-{1} is not valid. A port is from 1 to 65535. The first port is not more than the last port.",
        ["F.PortProtocol"] = "A port condition needs the protocol TCP or UDP.",
        ["F.ProgramPath"] = "The program path must be a full path on a drive. It must end with .exe, have no wildcard characters, and have {0} characters at most.",
        ["F.ActionBad"] = "The direction, the action, or the protocol of the rule is not valid.",
        ["F.IdBad"] = "The rule identifier is empty or reserved for the critical allow rules.",
        ["F.Duplicate"] = "A rule with the identifier {0} exists.",
        ["F.Missing"] = "The rule {0} does not exist.",
        ["F.TooMany"] = "NetLens can hold {0} rules at most.",
        ["F.NoInterface"] = "The adapter with LUID {0} does not exist.",
        ["F.BlockWide"] = "This block rule has a very wide scope. The critical allow rules (loopback, DHCP, DNS, RDP, and ICMPv6) stay allowed.",
        ["F.NothingToClear"] = "NetLens has no firewall rules. The cleanup only removes the empty WFP objects of NetLens.",
        ["F.TrialNote"] = "During the trial, only the new and the enabled rules apply. A removal or a turn off takes effect when you keep the change.",
        ["W.Unavailable"] = "NetLens.Service is not installed or does not run. Install or start the service to change the firewall rules of NetLens.",
        ["W.Busy"] = "A trial of firewall rules is active. Keep it or roll it back first.",
        ["W.Failed"] = "The service could not do this. Check the state of the service and try again.",
        ["W.TrialLost"] = "The trial ended before you answered. The service rolled the change back.",
        ["W.Block"] = "The rule \"{0}\" blocks this traffic. A block rule wins over an allow rule.",
        ["W.Allow"] = "The rule \"{0}\" allows this traffic. No matching rule blocks it.",
        ["W.Unknown"] = "The program cannot decide. The rule \"{0}\" can apply, but it has a condition that the program cannot check (for example a user, a service, a package, an ICMP type, or a name like Internet).",
        ["W.DefaultBlockIn"] = "No rule matches. The profile {0} blocks inbound traffic by default.",
        ["W.DefaultBlockOut"] = "No rule matches. The profile {0} blocks outbound traffic by default.",
        ["W.DefaultAllowIn"] = "No rule matches. The profile {0} allows inbound traffic by default.",
        ["W.DefaultAllowOut"] = "No rule matches. The profile {0} allows outbound traffic by default.",
        ["W.FirewallOff"] = "The firewall is off for the profile {0}. It blocks nothing.",
        ["W.ProgramSpecific"] = "{0} rules that match this traffic are for one program. You gave no program, so the program did not use them.",

        // Route explanation
        ["R.NoRoute"] = "The OS found no route: the network or host cannot be reached.",
        ["R.NotInTable"] = "The OS chose {0}/{1} through interface {2}, but this entry is not in the table that the program read. The table may have changed.",
        ["R.Mismatch"] = "The OS chose {0} (interface {1}), although {2} (interface {3}) was first by prefix and metric. Possible causes: interface state, policy, or a change of the table.",
        ["R.Single"] = "The only matching route is {0}.",
        ["R.LongestPrefix"] = "The OS chose the longest matching prefix /{0} ({1}). The other candidates have a shorter prefix.",
        ["R.EqualPrefix"] = "The prefixes are equal (/{0}). The smaller total metric wins: {1} (route {2} + interface {3}) against {4}.",

        // Findings (F-06)
        ["F.DefaultMulti.Title"] = "Several default routes ({0})",
        ["F.DefaultMulti.Line"] = "{0}: through {1}, total metric {2}",
        ["F.DefaultMulti.Details"] = "{0}. Winner: {1}.",
        ["F.Inactive.Title"] = "Routes through the inactive interface {0}",
        ["F.Inactive.Details"] = "The interface state is {0}, but the table has routes: {1}{2}.",
        ["F.Inactive.More"] = " and {0} more",
        ["F.Overlap.Title"] = "Overlapping subnets",
        ["F.Overlap.Details"] = "{0} [{1}]: {2} overlaps with {3} [{4}]: {5}.",
    };

    public static string EnglishFormat(string code, IReadOnlyList<string> args) =>
        English.TryGetValue(code, out var template)
            ? string.Format(CultureInfo.InvariantCulture, template, [.. args])
            : code;
}
