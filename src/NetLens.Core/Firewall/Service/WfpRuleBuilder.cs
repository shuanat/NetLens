using System.Globalization;
using System.Net;
using NetLens.Core.Analysis;

namespace NetLens.Core.Firewall.Service;

/// <summary>The text that a person types in the dialog of a new rule. Empty text means that the condition is not set.</summary>
public sealed record WfpRuleInput(
    string Name,
    FirewallDirection Direction,
    FirewallAction Action,
    WfpProtocol Protocol,
    string LocalAddress,
    string RemoteAddress,
    string LocalPort,
    string RemotePort,
    string ProgramPath,
    ulong? InterfaceLuid);

/// <summary>
/// Changes the text of the dialog to a rule. The builder only reads the syntax.
/// The validator of the planner checks the meaning (ranges, families, the path of the program).
/// </summary>
public static class WfpRuleBuilder
{
    /// <summary>Returns the rule, or null with a message when the text is not an address, a prefix, or a port.</summary>
    public static WfpRule? TryBuild(WfpRuleInput input, out Msg? error)
    {
        ArgumentNullException.ThrowIfNull(input);
        error = null;
        if (!TryAddress(input.LocalAddress, out var local, out error) || !TryAddress(input.RemoteAddress, out var remote, out error)
            || !TryPort(input.LocalPort, out var localPort, out error) || !TryPort(input.RemotePort, out var remotePort, out error))
        {
            return null;
        }

        var program = input.ProgramPath?.Trim();
        return new WfpRule(
            Guid.NewGuid(),
            (input.Name ?? string.Empty).Trim(),
            input.Direction,
            input.Action,
            input.Protocol,
            local,
            remote,
            localPort,
            remotePort,
            string.IsNullOrEmpty(program) ? null : program,
            input.InterfaceLuid);
    }

    private static bool TryAddress(string? text, out WfpAddress? address, out Msg? error)
    {
        address = null;
        error = null;
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return true;
        }

        var parts = value.Split('/');
        if (parts.Length > 2 || !AddressInput.TryParse(parts[0], out var ip, out _) || ip is null)
        {
            error = Msg.Of("F.AddrBad", value);
            return false;
        }

        var max = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        var prefix = max;
        if (parts.Length == 2 && !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out prefix))
        {
            error = Msg.Of("F.AddrBad", value);
            return false;
        }

        address = new WfpAddress(ip, prefix);
        return true;
    }

    private static bool TryPort(string? text, out WfpPortRange? range, out Msg? error)
    {
        range = null;
        error = null;
        var value = text?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            return true;
        }

        var parts = value.Split('-');
        if (parts.Length > 2
            || !int.TryParse(parts[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var low)
            || (parts.Length == 2 ? !int.TryParse(parts[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var high) : (high = low) < 0))
        {
            error = Msg.Of("F.PortRange", parts[0].Trim(), parts.Length == 2 ? parts[1].Trim() : parts[0].Trim());
            return false;
        }

        range = new WfpPortRange(low, high);
        return true;
    }
}

/// <summary>Finds the products that may stop the rules of Windows Firewall (R-13).</summary>
public static class ThirdPartyFirewall
{
    /// <summary>The names of the firewalls that are on and are not Windows Firewall. An empty list means that there is none or that the program cannot tell.</summary>
    public static IReadOnlyList<string> ActiveNames(IReadOnlyList<FirewallProduct>? products) =>
        products is null
            ? []
            : [.. products.Where(p => p.IsOn && !p.IsWindowsFirewall).Select(p => p.DisplayName.Trim()).Where(n => n.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase)];
}

/// <summary>The filter of the list of drop events. The text can match the program, an IP address, or a port.</summary>
public static class DropFilter
{
    public static bool Matches(Wfp.FirewallDropEvent item, string? text)
    {
        ArgumentNullException.ThrowIfNull(item);
        var needle = text?.Trim();
        if (string.IsNullOrEmpty(needle))
        {
            return true;
        }

        return Contains(item.ApplicationPath, needle)
            || Contains(item.LocalAddress?.ToString(), needle)
            || Contains(item.RemoteAddress?.ToString(), needle)
            || item.LocalPort.ToString(CultureInfo.InvariantCulture) == needle
            || item.RemotePort.ToString(CultureInfo.InvariantCulture) == needle;
    }

    private static bool Contains(string? value, string needle) =>
        value is not null && value.Contains(needle, StringComparison.CurrentCultureIgnoreCase);
}
