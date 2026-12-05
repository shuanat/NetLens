using System.Globalization;

namespace NetLens.App;

/// <summary>Text of a speed in bytes for each second. The unit symbols are the same in all languages.</summary>
public static class SpeedFormat
{
    private static readonly string[] Units = ["B/s", "KB/s", "MB/s", "GB/s"];

    public static string Format(double bytesPerSecond)
    {
        var value = bytesPerSecond;
        var unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024;
            unit++;
        }

        return string.Create(CultureInfo.CurrentCulture, $"{value:0.#} {Units[unit]}");
    }
}
