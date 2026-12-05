using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetLens.Core.Changes;
using NetLens.Core.Export;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Core.Firewall.Service;

/// <summary>A message between a client and NetLens.Service. The list of types is closed. Any other type is a protocol error.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(ApplyWfpPlanRequest), "applyWfpPlan")]
[JsonDerivedType(typeof(RemoveAllNetLensObjectsRequest), "removeAll")]
[JsonDerivedType(typeof(SetDropMonitoringRequest), "setDropMonitoring")]
[JsonDerivedType(typeof(GetStatusRequest), "getStatus")]
[JsonDerivedType(typeof(GetRulesRequest), "getRules")]
[JsonDerivedType(typeof(SubscribeDropsRequest), "subscribeDrops")]
[JsonDerivedType(typeof(KeepRequest), "keep")]
[JsonDerivedType(typeof(RollbackWfpRequest), "rollback")]
[JsonDerivedType(typeof(ApplyOutcome), "applyOutcome")]
[JsonDerivedType(typeof(StatusResponse), "status")]
[JsonDerivedType(typeof(RulesResponse), "rules")]
[JsonDerivedType(typeof(DropEventMessage), "drop")]
[JsonDerivedType(typeof(OkResponse), "ok")]
[JsonDerivedType(typeof(ErrorResponse), "error")]
public abstract record ServiceMessage;

/// <summary>Administrator pipe. The service builds the plan itself from the operations. A client sends no path and no filter.</summary>
public sealed record ApplyWfpPlanRequest(IReadOnlyList<WfpOperation> Operations, int AutoRollbackSeconds) : ServiceMessage;

/// <summary>Administrator pipe. Deletes all objects of NetLens from the Windows Filtering Platform (T-22).</summary>
public sealed record RemoveAllNetLensObjectsRequest : ServiceMessage;

public sealed record SetDropMonitoringRequest(bool Enabled) : ServiceMessage;

public sealed record GetStatusRequest : ServiceMessage;

public sealed record GetRulesRequest : ServiceMessage;

/// <summary>User pipe. The service answers with <see cref="DropEventMessage"/> items until the client disconnects.</summary>
public sealed record SubscribeDropsRequest : ServiceMessage;

/// <summary>User pipe. The token is the one-time token from <see cref="ApplyOutcome"/>.</summary>
public sealed record KeepRequest(string ConfirmToken) : ServiceMessage;

public sealed record RollbackWfpRequest(string ConfirmToken) : ServiceMessage;

/// <summary>The answer to a plan. When the plan has errors, nothing changed and <see cref="ConfirmToken"/> is null.</summary>
public sealed record ApplyOutcome(
    IReadOnlyList<ValidationIssue> Issues,
    IReadOnlyList<string> PreviewLines,
    string? ConfirmToken,
    int SecondsLeft) : ServiceMessage;

public sealed record StatusResponse(bool TransactionActive, int SecondsLeft, bool DropMonitoringOn, int RuleCount) : ServiceMessage;

public sealed record RulesResponse(IReadOnlyList<WfpRule> Rules) : ServiceMessage;

public sealed record DropEventMessage(FirewallDropEvent Event) : ServiceMessage;

public sealed record OkResponse : ServiceMessage;

/// <summary>A refusal. The code is one of the constants of <see cref="ServiceErrors"/>.</summary>
public sealed record ErrorResponse(string Code) : ServiceMessage;

public static class ServiceErrors
{
    public const string Busy = "busy";
    public const string NoTransaction = "no-transaction";
    public const string BadToken = "bad-token";
    public const string Forbidden = "forbidden";
    public const string BadSeconds = "bad-seconds";
    public const string Failed = "failed";

    /// <summary>The service is not installed or does not run.</summary>
    public const string Unavailable = "unavailable";
}

/// <summary>Messages are a 4-byte length (little endian) followed by UTF-8 JSON. The limit protects the service from a large message.</summary>
public static class ServiceProtocol
{
    public const int MaxMessageBytes = 1024 * 1024;
    public const int MinAutoRollbackSeconds = 5;
    public const int MaxAutoRollbackSeconds = 600;

    private static readonly JsonSerializerOptions Options = Create();

    private static JsonSerializerOptions Create()
    {
        var options = new JsonSerializerOptions
        {
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
            PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        };
        options.Converters.Add(new IpAddressJsonConverter());
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        return options;
    }

    public static async Task WriteAsync(Stream stream, ServiceMessage message, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var payload = JsonSerializer.SerializeToUtf8Bytes(message, Options);
        if (payload.Length > MaxMessageBytes)
        {
            throw new InvalidOperationException("The message is too large.");
        }

        var buffer = new byte[4 + payload.Length];
        BinaryPrimitives.WriteInt32LittleEndian(buffer, payload.Length);
        payload.CopyTo(buffer, 4);
        await stream.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads one message. Returns null if the other side closed the stream before a new message. Throws <see cref="InvalidDataException"/> for bad data.</summary>
    public static async Task<ServiceMessage?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        if (!await ReadExactAsync(stream, header, allowEofAtStart: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is <= 0 or > MaxMessageBytes)
        {
            throw new InvalidDataException($"The message length {length} is not valid.");
        }

        var payload = new byte[length];
        await ReadExactAsync(stream, payload, allowEofAtStart: false, cancellationToken).ConfigureAwait(false);
        try
        {
            return JsonSerializer.Deserialize<ServiceMessage>(payload, Options)
                ?? throw new InvalidDataException("The message is empty.");
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException("The message is not valid: " + ex.Message, ex);
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, byte[] buffer, bool allowEofAtStart, CancellationToken cancellationToken)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                if (read == 0 && allowEofAtStart)
                {
                    return false;
                }

                throw new EndOfStreamException("The stream closed in the middle of a message.");
            }

            read += n;
        }

        return true;
    }
}
