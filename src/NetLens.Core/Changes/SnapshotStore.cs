using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using NetLens.Core.Export;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>Data about a saved snapshot. The data comes from the file name, not from the JSON content.</summary>
public sealed record SnapshotInfo(string Id, DateTimeOffset CreatedAtUtc, long SizeBytes);

/// <summary>
/// Store for network snapshots. Each snapshot is one JSON file.
/// A save is atomic: the code writes a temporary file and then moves it to the final name.
/// The store checks each ID with a strict pattern, so an ID cannot point outside the folder.
/// A broken file does not stop the other files from loading.
/// </summary>
public sealed partial class SnapshotStore
{
    private const string IdFormat = "yyyyMMdd'T'HHmmssfff'Z'";
    private const int IdTimeLength = 19;
    private const long MaxFileBytes = 64L * 1024 * 1024;

    /// <summary>
    /// The smallest allowed limit. A change needs its "before" snapshot for a rollback.
    /// A small limit can delete that snapshot when the code saves the next one.
    /// </summary>
    public const int MinSnapshots = 10;

    private readonly string directory;
    private readonly int maxSnapshots;
    private readonly TimeProvider clock;
    private readonly Lock gate = new();

    /// <param name="directory">The folder for the snapshot files.</param>
    /// <param name="maxSnapshots">The number of newest snapshots to keep. The minimum is <see cref="MinSnapshots"/>.</param>
    public SnapshotStore(string directory, int maxSnapshots = 100, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxSnapshots, MinSnapshots);
        this.directory = directory;
        this.maxSnapshots = maxSnapshots;
        clock = time ?? TimeProvider.System;
    }

    public static string DefaultDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLens", "snapshots");

    [GeneratedRegex(@"^\d{8}T\d{9}Z(-\d{1,4})?$", RegexOptions.CultureInvariant)]
    private static partial Regex IdPattern();

    /// <summary>Checks an ID. A valid ID has the snapshot format and has no path or file extension.</summary>
    public static bool IsValidId(string? id) => id is not null && IdPattern().IsMatch(id);

    /// <summary>Saves a snapshot and returns its ID. The store deletes the oldest snapshots above the limit.</summary>
    public string Save(NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var json = SnapshotJson.Serialize(snapshot);

        lock (gate)
        {
            Directory.CreateDirectory(directory);
            var temp = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(temp, json);
                var id = MoveToFinalName(temp);
                Prune(keep: id);
                return id;
            }
            finally
            {
                File.Delete(temp);
            }
        }
    }

    /// <summary>Reads a snapshot. If there is a problem (format, file, or schema version), it returns false and the reason.</summary>
    public bool TryLoad(string id, out NetworkSnapshot? snapshot, out string? error)
    {
        snapshot = null;
        if (!IsValidId(id))
        {
            error = "Invalid snapshot ID.";
            return false;
        }

        var path = PathFor(id);
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
            {
                error = "Snapshot not found.";
                return false;
            }

            if (info.Length > MaxFileBytes)
            {
                error = "The snapshot file is too large.";
                return false;
            }

            snapshot = SnapshotJson.Deserialize(File.ReadAllText(path));
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            error = $"Cannot read snapshot {id}: {ex.Message}";
            return false;
        }
    }

    /// <summary>Lists the snapshots, newest first. The method ignores temporary files and files from other sources.</summary>
    public IReadOnlyList<SnapshotInfo> List()
    {
        if (!Directory.Exists(directory))
        {
            return [];
        }

        var result = new List<SnapshotInfo>();
        foreach (var file in new DirectoryInfo(directory).EnumerateFiles("*.json"))
        {
            var id = Path.GetFileNameWithoutExtension(file.Name);
            if (IsValidId(id) && TryParseTime(id, out var created))
            {
                result.Add(new SnapshotInfo(id, created, file.Length));
            }
        }

        return [.. result.OrderByDescending(s => s.CreatedAtUtc).ThenByDescending(s => s.Id, StringComparer.Ordinal)];
    }

    private string PathFor(string id) => Path.Combine(directory, id + ".json");

    private string MoveToFinalName(string temp)
    {
        var baseId = clock.GetUtcNow().UtcDateTime.ToString(IdFormat, CultureInfo.InvariantCulture);
        for (var suffix = 0; suffix <= 9999; suffix++)
        {
            var id = suffix == 0 ? baseId : string.Create(CultureInfo.InvariantCulture, $"{baseId}-{suffix}");
            try
            {
                File.Move(temp, PathFor(id), overwrite: false);
                return id;
            }
            catch (IOException) when (File.Exists(PathFor(id)))
            {
                // The name is in use (maybe by another process). Try the next suffix.
            }
        }

        throw new IOException("Cannot find a free snapshot ID.");
    }

    private void Prune(string keep)
    {
        foreach (var old in List().Skip(maxSnapshots).Where(s => s.Id != keep))
        {
            try
            {
                File.Delete(PathFor(old.Id));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // A failed clean-up must not fail the save. The next save deletes the file.
            }
        }
    }

    private static bool TryParseTime(string id, out DateTimeOffset time) =>
        DateTimeOffset.TryParseExact(id.AsSpan(0, IdTimeLength), IdFormat, CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out time);
}
