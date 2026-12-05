using System.Text.Json;
using System.Text.RegularExpressions;
using NetLens.Core.Export;

namespace NetLens.Core.Changes;

/// <summary>Data about a saved profile.</summary>
public sealed record ProfileInfo(string Name, DateTimeOffset ModifiedAtUtc, long SizeBytes);

/// <summary>
/// Store for network profiles (F-16). Each profile is one JSON file with the name of the profile.
/// The store checks each name with a strict pattern, so a name cannot point outside the folder.
/// A save is atomic. A broken file does not stop the other files from loading.
/// </summary>
public sealed partial class ProfileStore
{
    public const int MaxNameLength = 64;
    public const int MaxProfiles = 100;
    private const long MaxFileBytes = 4L * 1024 * 1024;

    private static readonly HashSet<string> ReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private readonly string directory;
    private readonly Lock gate = new();

    public ProfileStore(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        this.directory = directory;
    }

    public static string DefaultDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLens", "profiles");

    // Letters and digits (all languages) first, then letters, digits, space, dot, underscore, and hyphen. No separator, no colon.
    [GeneratedRegex(@"^[\p{L}\p{N}][\p{L}\p{N} _.\-]{0,63}$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();

    /// <summary>Checks a name. A valid name is not empty, has at most 64 characters, has no path, does not end with a dot or a space, and is not a reserved device name of Windows.</summary>
    public static bool IsValidName(string? name) =>
        name is not null && NamePattern().IsMatch(name) && !name.EndsWith('.') && !name.EndsWith(' ')
        && !ReservedNames.Contains(name.Split('.')[0].TrimEnd());

    /// <summary>Saves a profile. A profile with the same name (any letter case) is replaced.</summary>
    /// <exception cref="ArgumentException">The name is not valid.</exception>
    /// <exception cref="InvalidOperationException">The store has the maximum number of profiles and the name is new.</exception>
    public void Save(NetworkProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        if (!IsValidName(profile.Name))
        {
            throw new ArgumentException("The profile name is not valid.", nameof(profile));
        }

        var json = JsonSerializer.Serialize(profile, SnapshotJson.SharedOptions);
        lock (gate)
        {
            Directory.CreateDirectory(directory);
            var path = PathFor(profile.Name);
            if (!File.Exists(path) && List().Count >= MaxProfiles)
            {
                throw new InvalidOperationException($"The store has {MaxProfiles} profiles. Delete one first.");
            }

            var temp = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllText(temp, json);
                File.Move(temp, path, overwrite: true);
            }
            finally
            {
                File.Delete(temp);
            }
        }
    }

    /// <summary>Reads a profile. If there is a problem (name, file, format, or schema version), it returns false and the reason.</summary>
    public bool TryLoad(string name, out NetworkProfile? profile, out string? error)
    {
        profile = null;
        if (!IsValidName(name))
        {
            error = "Invalid profile name.";
            return false;
        }

        try
        {
            var info = new FileInfo(PathFor(name));
            if (!info.Exists)
            {
                error = "Profile not found.";
                return false;
            }

            if (info.Length > MaxFileBytes)
            {
                error = "The profile file is too large.";
                return false;
            }

            var loaded = JsonSerializer.Deserialize<NetworkProfile>(File.ReadAllText(info.FullName), SnapshotJson.SharedOptions)
                ?? throw new JsonException("The profile is empty.");
            if (loaded.Adapters is null || loaded.Routes is null)
            {
                throw new JsonException("The profile has no adapters or no routes.");
            }

            if (loaded.SchemaVersion > NetworkProfile.CurrentSchemaVersion)
            {
                throw new JsonException($"Schema version {loaded.SchemaVersion} is newer than the supported version ({NetworkProfile.CurrentSchemaVersion}).");
            }

            if (!string.Equals(loaded.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                throw new JsonException("The name in the file does not match the file name.");
            }

            profile = loaded;
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            error = $"Cannot read profile {name}: {ex.Message}";
            return false;
        }
    }

    /// <summary>Lists the profiles by name. The method ignores temporary files and files with a name that is not valid.</summary>
    public IReadOnlyList<ProfileInfo> List()
    {
        if (!Directory.Exists(directory))
        {
            return [];
        }

        return [.. new DirectoryInfo(directory).EnumerateFiles("*.json")
            .Where(f => IsValidName(Path.GetFileNameWithoutExtension(f.Name)))
            .Select(f => new ProfileInfo(Path.GetFileNameWithoutExtension(f.Name), f.LastWriteTimeUtc, f.Length))
            .OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <summary>Deletes a profile. Returns false when the name is not valid or the profile does not exist.</summary>
    public bool Delete(string name)
    {
        if (!IsValidName(name))
        {
            return false;
        }

        lock (gate)
        {
            var path = PathFor(name);
            if (!File.Exists(path))
            {
                return false;
            }

            File.Delete(path);
            return true;
        }
    }

    private string PathFor(string name) => Path.Combine(directory, name + ".json");
}
