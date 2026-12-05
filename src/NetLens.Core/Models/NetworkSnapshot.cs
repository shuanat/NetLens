namespace NetLens.Core.Models;

/// <summary>Версионируемый снимок состояния сети (F-09; основа Snapshot этапа 2).</summary>
public sealed record NetworkSnapshot(
    int SchemaVersion,
    DateTimeOffset CapturedAtUtc,
    string MachineName,
    IReadOnlyList<AdapterInfo> Adapters,
    IReadOnlyList<RouteEntry> Routes,
    IReadOnlyList<Finding> Findings)
{
    public const int CurrentSchemaVersion = 1;
}
