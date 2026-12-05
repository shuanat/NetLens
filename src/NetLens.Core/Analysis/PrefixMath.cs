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
}
