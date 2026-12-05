using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>Мягкий разбор адреса, введённого пользователем: вместо исключений — подсказка.</summary>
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

        // IPAddress.TryParse принимает "1" как 0.0.0.1: требуем явную форму адреса.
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
