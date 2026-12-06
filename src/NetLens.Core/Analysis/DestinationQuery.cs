using System.Globalization;
using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>The kind of text in the omnibox "Where does the packet go?".</summary>
public enum DestinationKind
{
    Invalid,
    Address,
    Name,
}

/// <summary>
/// The text of the omnibox, parsed (UI-04): an IP address, an address with a port, or a DNS name.
/// <see cref="Error"/> tells the user what is wrong. The parse sends no network traffic.
/// </summary>
public sealed record DestinationQuery(DestinationKind Kind, IPAddress? Address, int? Port, string? Name, Msg? Error)
{
    private const int MaxNameLength = 253;
    private const int MaxLabelLength = 63;

    /// <summary>
    /// Accepted forms: <c>10.0.0.5</c>, <c>10.0.0.5:443</c>, <c>2001:db8::1</c>, <c>[2001:db8::1]:443</c>,
    /// <c>example.com</c>, and <c>example.com:443</c>.
    /// </summary>
    public static DestinationQuery Parse(string? text)
    {
        var s = text?.Trim() ?? string.Empty;
        if (s.Length == 0)
        {
            return Invalid("O.Empty");
        }

        string host;
        string? portText = null;
        if (s.StartsWith('['))
        {
            // [IPv6] or [IPv6]:port
            var end = s.IndexOf(']', StringComparison.Ordinal);
            if (end < 0)
            {
                return Invalid("O.Bad");
            }

            host = s[1..end];
            var rest = s[(end + 1)..];
            if (rest.Length > 0)
            {
                if (!rest.StartsWith(':'))
                {
                    return Invalid("O.Bad");
                }

                portText = rest[1..];
            }

            if (!host.Contains(':', StringComparison.Ordinal))
            {
                return Invalid("O.Bad");
            }
        }
        else if (s.Count(c => c == ':') == 1)
        {
            // IPv4:port or name:port. More than one colon is a bare IPv6 address.
            var colon = s.IndexOf(':', StringComparison.Ordinal);
            host = s[..colon];
            portText = s[(colon + 1)..];
        }
        else
        {
            host = s;
        }

        int? port = null;
        if (portText is not null)
        {
            if (!int.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var p) || p < 1 || p > 65535)
            {
                return Invalid("O.Port");
            }

            port = p;
        }

        if (AddressInput.TryParse(host, out var address, out _))
        {
            return new DestinationQuery(DestinationKind.Address, address, port, null, null);
        }

        var name = host.EndsWith('.') ? host[..^1] : host;
        return IsHostName(name)
            ? new DestinationQuery(DestinationKind.Name, null, port, name, null)
            : Invalid("O.Bad");
    }

    // A DNS name: labels of letters, digits, and hyphens, with at least one letter, so that "1.2.3" is not a name.
    private static bool IsHostName(string name)
    {
        if (name.Length == 0 || name.Length > MaxNameLength || !name.Any(char.IsAsciiLetter))
        {
            return false;
        }

        return name.Split('.').All(label =>
            label.Length is > 0 and <= MaxLabelLength
            && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')
            && label[0] != '-'
            && label[^1] != '-');
    }

    private static DestinationQuery Invalid(string code) => new(DestinationKind.Invalid, null, null, null, Msg.Of(code));
}
