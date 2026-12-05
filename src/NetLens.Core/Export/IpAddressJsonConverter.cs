using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetLens.Core.Export;

/// <summary>Writes an IPAddress as text. An IPv6 address keeps its scope ID (for example, fe80::1%12).</summary>
public sealed class IpAddressJsonConverter : JsonConverter<IPAddress>
{
    public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.GetString();
        return text is not null && IPAddress.TryParse(text, out var address)
            ? address
            : throw new JsonException($"Invalid IP address: '{text}'.");
    }

    public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);
        writer.WriteStringValue(value.ToString());
    }
}
