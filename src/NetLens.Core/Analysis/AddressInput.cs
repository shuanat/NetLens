using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>A soft parse of an address that the user typed. It gives a hint, not an exception.</summary>
public static class AddressInput
{
    public static bool TryParse(string? text, out IPAddress? address, out Msg? hint)
    {
        address = null;
        var s = text?.Trim();
        if (string.IsNullOrEmpty(s))
        {
            hint = Msg.Of("A.AddrEmpty");
            return false;
        }

        // IPAddress.TryParse accepts "1" as 0.0.0.1. Use only the full form of an address.
        var explicitForm = s.Contains(':', StringComparison.Ordinal) || s.Count(c => c == '.') == 3;
        if (!explicitForm || !IPAddress.TryParse(s, out var parsed))
        {
            hint = Msg.Of("A.AddrBad");
            return false;
        }

        address = parsed;
        hint = null;
        return true;
    }
}
