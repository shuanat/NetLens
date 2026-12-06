using System.Globalization;

namespace NetLens.Core.Firewall.Service;

/// <summary>
/// Writes the cause of a failure to a file in the data folder. A client gets only a short code, so this file is the only place for the cause.
/// The file is small: when it is too big, the old content moves to a second file and the first file starts again.
/// </summary>
public static class ServiceLog
{
    public const long MaxBytes = 256 * 1024;

    /// <summary>Appends one entry. This call never throws: a failure to write the log must not stop the service.</summary>
    public static void Write(string path, string source, Exception exception, TimeProvider? time = null)
    {
        ArgumentNullException.ThrowIfNull(exception);
        try
        {
            var info = new FileInfo(path);
            if (info.Exists && info.Length > MaxBytes)
            {
                File.Move(path, path + ".old", overwrite: true);
            }

            var stamp = (time ?? TimeProvider.System).GetUtcNow().ToString("u", CultureInfo.InvariantCulture);
            File.AppendAllText(path, $"{stamp} {source}{Environment.NewLine}{exception}{Environment.NewLine}{Environment.NewLine}");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Nothing else can report this.
        }
    }
}
