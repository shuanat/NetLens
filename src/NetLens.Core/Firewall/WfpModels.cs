using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetLens.Core.Export;

namespace NetLens.Core.Firewall;

public enum WfpProtocol
{
    Any,
    Tcp,
    Udp,
    IcmpV4,
    IcmpV6,
}

/// <summary>An IP address with a prefix length. A single host has the prefix length 32 (IPv4) or 128 (IPv6).</summary>
public sealed record WfpAddress(IPAddress Address, int PrefixLength);

/// <summary>A range of ports. One port has <see cref="Low"/> equal to <see cref="High"/>.</summary>
public sealed record WfpPortRange(int Low, int High);

/// <summary>
/// A rule that NetLens writes to its own sublayer of the Windows Filtering Platform. Each condition is optional.
/// A rule needs at least one condition. Program and interface conditions limit the rule more.
/// </summary>
/// <param name="Id">The identifier of the rule. A rule that the program makes for the critical allow group has a reserved marker.</param>
/// <param name="Action">Allow or Block. NotConfigured is not valid.</param>
/// <param name="ProgramPath">The full path of an .exe file, or null for any program.</param>
/// <param name="InterfaceLuid">The adapter, or null for any adapter.</param>
public sealed record WfpRule(
    Guid Id,
    string Name,
    FirewallDirection Direction,
    FirewallAction Action,
    WfpProtocol Protocol,
    WfpAddress? LocalAddress,
    WfpAddress? RemoteAddress,
    WfpPortRange? LocalPort,
    WfpPortRange? RemotePort,
    string? ProgramPath,
    ulong? InterfaceLuid,
    bool Enabled = true);

/// <summary>The state of the audit policy "Filtering Platform Packet Drop".</summary>
[Flags]
public enum AuditSetting
{
    None = 0,
    Success = 1,
    Failure = 2,
}

/// <summary>The rules of NetLens and the audit policy as the program found them. The rules do not include the critical allow group, which the program builds.</summary>
/// <param name="PacketDropAudit">The audit policy before NetLens changed it, or null when it is not known.</param>
public sealed record WfpSnapshot(int SchemaVersion, DateTimeOffset CapturedAtUtc, IReadOnlyList<WfpRule> Rules, AuditSetting? PacketDropAudit)
{
    public const int CurrentSchemaVersion = 1;

    public static WfpSnapshot Empty(DateTimeOffset at) => new(CurrentSchemaVersion, at, [], null);
}

/// <summary>JSON for the WFP types. The files use the same options as the snapshots of the network.</summary>
public static class WfpJson
{
    public static string Serialize(WfpSnapshot snapshot) => JsonSerializer.Serialize(snapshot, SnapshotJson.SharedOptions);

    /// <exception cref="JsonException">The JSON is not valid, has no rules, or its schema version is newer than the supported version.</exception>
    public static WfpSnapshot Deserialize(string json)
    {
        var snapshot = JsonSerializer.Deserialize<WfpSnapshot>(json, SnapshotJson.SharedOptions)
            ?? throw new JsonException("The snapshot is empty.");
        if (snapshot.Rules is null)
        {
            throw new JsonException("The snapshot has no list of rules.");
        }

        return snapshot.SchemaVersion > WfpSnapshot.CurrentSchemaVersion
            ? throw new JsonException($"Schema version {snapshot.SchemaVersion} is newer than the supported version ({WfpSnapshot.CurrentSchemaVersion}).")
            : snapshot;
    }

    private static readonly JsonSerializerOptions CompactOptions = new(SnapshotJson.SharedOptions) { WriteIndented = false };

    /// <summary>Writes one rule as short JSON. The program stores it in the provider data of each filter.</summary>
    public static string SerializeRule(WfpRule rule) => JsonSerializer.Serialize(rule, CompactOptions);

    /// <exception cref="JsonException">The JSON is not valid or is empty.</exception>
    public static WfpRule DeserializeRule(string json) =>
        JsonSerializer.Deserialize<WfpRule>(json, CompactOptions) ?? throw new JsonException("The rule is empty.");

    public static string Serialize(WfpOperation operation) => JsonSerializer.Serialize(operation, SnapshotJson.SharedOptions);

    public static WfpOperation DeserializeOperation(string json) =>
        JsonSerializer.Deserialize<WfpOperation>(json, SnapshotJson.SharedOptions) ?? throw new JsonException("The operation is empty.");
}

/// <summary>
/// One change to the rules of NetLens. The planner and the service treat an operation as data only.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "op", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(AddWfpRule), "addWfpRule")]
[JsonDerivedType(typeof(RemoveWfpRule), "removeWfpRule")]
[JsonDerivedType(typeof(ToggleWfpRule), "toggleWfpRule")]
[JsonDerivedType(typeof(ClearAllNetLensWfp), "clearAllNetLensWfp")]
public abstract record WfpOperation;

public sealed record AddWfpRule(WfpRule Rule) : WfpOperation;

public sealed record RemoveWfpRule(Guid RuleId) : WfpOperation;

public sealed record ToggleWfpRule(Guid RuleId, bool Enabled) : WfpOperation;

/// <summary>Remove all rules and all objects of NetLens (the filters, the sublayer, and the provider).</summary>
public sealed record ClearAllNetLensWfp : WfpOperation;
