using System.Net;

namespace NetLens.Core.Analysis;

/// <summary>Мягкий разбор адреса, введённого пользователем: вместо исключений — подсказка.</summary>
public static class AddressInput
{
    public static bool TryParse(string? text, out IPAddress? address, out string? hint)
    {
        address = null;
        var s = text?.Trim();
        if (string.IsNullOrEmpty(s))
        {
            hint = "Введите IPv4 или IPv6 адрес, например 8.8.8.8 или 2001:4860:4860::8888.";
            return false;
        }

        // IPAddress.TryParse принимает "1" как 0.0.0.1: требуем явную форму адреса.
        var explicitForm = s.Contains(':', StringComparison.Ordinal) || s.Count(c => c == '.') == 3;
        if (!explicitForm || !IPAddress.TryParse(s, out var parsed))
        {
            hint = "Это не похоже на IP-адрес. Формат IPv4: 192.168.1.10, IPv6: fe80::1.";
            return false;
        }

        address = parsed;
        hint = null;
        return true;
    }
}
