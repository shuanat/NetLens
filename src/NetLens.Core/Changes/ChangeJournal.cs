using System.Security.AccessControl;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetLens.Core.Changes;

public enum ChangeStatus
{
    Applied,
    Confirmed,
    RolledBack,
    AutoRolledBack,
    Failed,
}

/// <summary>One journal event. A status change is a new line with the same <paramref name="ChangeId"/>.</summary>
/// <param name="Operation">A short description of the operation for a person.</param>
/// <param name="SnapshotBeforeId">The ID of the snapshot from before the change. It is null if there is no snapshot.</param>
public sealed record JournalEntry(
    Guid ChangeId,
    DateTimeOffset TimestampUtc,
    string Operation,
    string? SnapshotBeforeId,
    ChangeStatus Status,
    string? Error);

/// <summary>The journal entries and the number of lines that the journal could not read.</summary>
public sealed record JournalReadResult(IReadOnlyList<JournalEntry> Entries, int SkippedLines);

/// <summary>
/// The change journal. The format is JSON Lines and the journal is append-only. The code never edits old entries.
/// The journal skips a line that it cannot read (for example, an interrupted write or a manual edit) and counts it.
/// The journal reads all other lines.
/// If a crash leaves a partial last line, the next append starts a new line. The partial line does not damage the new entry.
/// </summary>
public sealed class ChangeJournal
{
    private const int MaxOperationLength = 2000;
    private const int MaxErrorLength = 4000;

    private static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = false,
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly string path;
    private readonly TimeProvider clock;
    private readonly Lock gate = new();

    public ChangeJournal(string path, TimeProvider? time = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        this.path = path;
        clock = time ?? TimeProvider.System;
    }

    public static string DefaultPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLens", "journal.jsonl");

    /// <summary>Adds an entry and returns it. The time comes from the <see cref="TimeProvider"/>.</summary>
    public JournalEntry Append(Guid changeId, string operation, string? snapshotBeforeId, ChangeStatus status, string? error = null)
    {
        if (changeId == Guid.Empty)
        {
            throw new ArgumentException("A non-empty change ID is required.", nameof(changeId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(operation);

        var entry = new JournalEntry(changeId, clock.GetUtcNow(), Truncate(operation, MaxOperationLength),
            snapshotBeforeId, status, error is null ? null : Truncate(error, MaxErrorLength));
        // One line is one Write call, so the entry is added in full. JSON escapes line breaks inside values.
        var line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry, Options) + "\n");

        lock (gate)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            // A crash can leave a last line without a line break. Start a new line, so the new entry stays readable.
            // Another process can write between this check and the write. The worst result is an empty line, and the reader skips it.
            var data = EndsWithPartialLine(path) ? [(byte)'\n', .. line] : line;
            // Open with the AppendData right only. Then Windows adds each write at the end of the file in one atomic step.
            // FileMode.Append is not enough: .NET remembers the end of the file at open time, so two writers can overwrite each other.
            using var stream = new FileInfo(path).Create(FileMode.OpenOrCreate, FileSystemRights.AppendData, FileShare.ReadWrite, 1, FileOptions.WriteThrough, fileSecurity: null);
            stream.Write(data);
            stream.Flush(flushToDisk: true);
        }

        return entry;
    }

    /// <summary>Reads all entries in the order that they were added. It skips unreadable lines and counts them.</summary>
    public JournalReadResult ReadAll()
    {
        if (!File.Exists(path))
        {
            return new JournalReadResult([], 0);
        }

        var entries = new List<JournalEntry>();
        var skipped = 0;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        while (reader.ReadLine() is { } line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            if (TryParse(line) is { } entry)
            {
                entries.Add(entry);
            }
            else
            {
                skipped++;
            }
        }

        return new JournalReadResult(entries, skipped);
    }

    /// <summary>Returns the latest event of each change, newest first.</summary>
    public IReadOnlyList<JournalEntry> LatestPerChange() =>
        [.. ReadAll().Entries
            .GroupBy(e => e.ChangeId)
            .Select(g => g.Last())
            .OrderByDescending(e => e.TimestampUtc)];

    private static bool EndsWithPartialLine(string path)
    {
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (stream.Length == 0)
            {
                return false;
            }

            stream.Seek(-1, SeekOrigin.End);
            return stream.ReadByte() != '\n';
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    private static JournalEntry? TryParse(string line)
    {
        try
        {
            var entry = JsonSerializer.Deserialize<JournalEntry>(line, Options);
            return entry is null || entry.ChangeId == Guid.Empty || string.IsNullOrWhiteSpace(entry.Operation) ? null : entry;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static string Truncate(string value, int max) =>
        value.Length <= max ? value : string.Concat(value.AsSpan(0, max), "…");
}
