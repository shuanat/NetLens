using System.Text.Json;
using System.Text.Json.Serialization;
using NetLens.Core.Models;

namespace NetLens.Core.Export;

public static class SnapshotJson
{
    private static readonly JsonSerializerOptions Options = Create();

    /// <summary>The same options for other files of the program (for example the profiles).</summary>
    internal static JsonSerializerOptions SharedOptions => Options;

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions { WriteIndented = true };
        options.Converters.Add(new IpAddressJsonConverter());
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    public static string Serialize(NetworkSnapshot snapshot) => JsonSerializer.Serialize(snapshot, Options);

    /// <exception cref="JsonException">The JSON is not valid, or the schema version is newer than the supported version.</exception>
    public static NetworkSnapshot Deserialize(string json)
    {
        var snapshot = JsonSerializer.Deserialize<NetworkSnapshot>(json, Options)
            ?? throw new JsonException("The snapshot is empty.");
        return snapshot.SchemaVersion > NetworkSnapshot.CurrentSchemaVersion
            ? throw new JsonException($"Schema version {snapshot.SchemaVersion} is newer than the supported version ({NetworkSnapshot.CurrentSchemaVersion}).")
            : snapshot;
    }
}
