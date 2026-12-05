namespace NetLens.Core.Models;

/// <summary>A snapshot of the network state with a schema version (F-09; the base of the stage 2 snapshot).</summary>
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
