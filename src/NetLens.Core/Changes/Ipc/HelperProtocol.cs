using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetLens.Core.Export;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;

namespace NetLens.Core.Changes.Ipc;

/// <summary>A message between the UI and the helper. The list of types is closed. Any other type is a protocol error.</summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "type", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(ApplyRequest), "apply")]
[JsonDerivedType(typeof(ConfirmRequest), "confirm")]
[JsonDerivedType(typeof(RollbackRequest), "rollback")]
[JsonDerivedType(typeof(PlanRejected), "rejected")]
[JsonDerivedType(typeof(Applied), "applied")]
[JsonDerivedType(typeof(FinalResult), "result")]
[JsonDerivedType(typeof(WfpApplyRequest), "wfpApply")]
[JsonDerivedType(typeof(WfpRemoveAllRequest), "wfpRemoveAll")]
[JsonDerivedType(typeof(WfpSetMonitoringRequest), "wfpMonitoring")]
[JsonDerivedType(typeof(WfpServiceAnswer), "wfpAnswer")]
public abstract record HelperMessage;

/// <summary>UI to helper. Only the operations and the timer cross the pipe. The helper builds the plan and the rollback itself.</summary>
/// <param name="AutoRollbackSeconds">Seconds until the automatic rollback. Null confirms the change at once.</param>
public sealed record ApplyRequest(IReadOnlyList<NetworkOperation> Operations, int? AutoRollbackSeconds) : HelperMessage;

public sealed record ConfirmRequest : HelperMessage;

public sealed record RollbackRequest : HelperMessage;

/// <summary>Helper to UI. The helper did not write anything, because the plan is not valid.</summary>
public sealed record PlanRejected(IReadOnlyList<ValidationIssue> Issues) : HelperMessage;

/// <summary>Helper to UI. The apply phase ended. State is AwaitingConfirmation, or a final state.</summary>
public sealed record Applied(ExecutionState State, IReadOnlyList<string> PreviewCommands) : HelperMessage;

public sealed record FinalResult(ExecutionResult Result) : HelperMessage;

/// <summary>UI to helper. The helper sends the operations to the control pipe of NetLens.Service. It sends no path and no filter.</summary>
public sealed record WfpApplyRequest(IReadOnlyList<WfpOperation> Operations, int AutoRollbackSeconds) : HelperMessage;

/// <summary>UI to helper. Delete all objects of NetLens from the Windows Filtering Platform (T-22).</summary>
public sealed record WfpRemoveAllRequest : HelperMessage;

/// <summary>UI to helper. Turn the packet drop monitoring of the service on or off.</summary>
public sealed record WfpSetMonitoringRequest(bool Enabled) : HelperMessage;

/// <summary>Helper to UI. The answer of the service: <see cref="ApplyOutcome"/>, <see cref="OkResponse"/>, or <see cref="ErrorResponse"/>.</summary>
public sealed record WfpServiceAnswer(ServiceMessage Message) : HelperMessage;

/// <summary>Messages are a 4-byte length (little endian) followed by UTF-8 JSON. The limit protects the helper from a large message.</summary>
public static class HelperProtocol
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

    public static async Task WriteAsync(Stream stream, HelperMessage message, CancellationToken cancellationToken)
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

    /// <summary>Read one message. Returns null if the other side closed the stream before a new message. Throws <see cref="InvalidDataException"/> for bad data.</summary>
    public static async Task<HelperMessage?> ReadAsync(Stream stream, CancellationToken cancellationToken)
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
            return JsonSerializer.Deserialize<HelperMessage>(payload, Options)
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
