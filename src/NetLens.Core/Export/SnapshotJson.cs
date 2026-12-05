using System.Text.Json;
using System.Text.Json.Serialization;
using NetLens.Core.Models;

namespace NetLens.Core.Export;

public static class SnapshotJson
{
    private static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions { WriteIndented = true };
        options.Converters.Add(new IpAddressJsonConverter());
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    public static string Serialize(NetworkSnapshot snapshot) => JsonSerializer.Serialize(snapshot, Options);

    /// <exception cref="JsonException">Некорректный JSON или версия схемы новее поддерживаемой.</exception>
    public static NetworkSnapshot Deserialize(string json)
    {
        var snapshot = JsonSerializer.Deserialize<NetworkSnapshot>(json, Options)
            ?? throw new JsonException("Пустой снимок.");
        return snapshot.SchemaVersion > NetworkSnapshot.CurrentSchemaVersion
            ? throw new JsonException($"Версия схемы {snapshot.SchemaVersion} новее поддерживаемой ({NetworkSnapshot.CurrentSchemaVersion}).")
            : snapshot;
    }
}
