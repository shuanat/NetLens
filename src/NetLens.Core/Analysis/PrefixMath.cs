using System.Net;

namespace NetLens.Core.Analysis;

public static class PrefixMath
{
    /// <summary>Покрывает ли префикс network/length адрес address (семейства должны совпадать).</summary>
    public static bool Covers(IPAddress network, int length, IPAddress address)
    {
        if (network.AddressFamily != address.AddressFamily)
        {
            return false;
        }

        Span<byte> a = stackalloc byte[16];
        Span<byte> b = stackalloc byte[16];
        network.TryWriteBytes(a, out var n);
        address.TryWriteBytes(b, out _);
        if (length < 0 || length > n * 8)
        {
            return false;
        }

        var full = length / 8;
        if (!a[..full].SequenceEqual(b[..full]))
        {
            return false;
        }

        var rest = length % 8;
        if (rest == 0)
        {
            return true;
        }

        var mask = (byte)(0xFF << (8 - rest));
        return (a[full] & mask) == (b[full] & mask);
    }

    /// <summary>Пересекаются ли две подсети одного семейства.</summary>
    public static bool Overlaps(IPAddress netA, int lenA, IPAddress netB, int lenB) =>
        netA.AddressFamily == netB.AddressFamily
        && Covers(netA, Math.Min(lenA, lenB), netB)
        && Covers(netB, Math.Min(lenA, lenB), netA);

    /// <summary>Сетевой адрес: address, обнулённый после length бит.</summary>
    public static IPAddress Network(IPAddress address, int length)
    {
        var bytes = address.GetAddressBytes();
        for (var i = 0; i < bytes.Length; i++)
        {
            var bits = Math.Clamp(length - (i * 8), 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - bits));
        }

        return new IPAddress(bytes);
    }

    /// <summary>Служебные адреса: loopback, link-local, multicast, широковещательный. Исключаются из проверок конфликтов.</summary>
    public static bool IsSpecial(IPAddress address)
    {
        if (IPAddress.IsLoopback(address) || address.IsIPv6LinkLocal || address.IsIPv6Multicast)
        {
            return true;
        }

        if (address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            return false;
        }

        var b = address.GetAddressBytes();
        return (b[0] == 169 && b[1] == 254) || b[0] >= 224;
    }
}
