using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetLens.Core.Export;

/// <summary>IPAddress как строка; IPv6 сохраняет scope id (fe80::1%12).</summary>
public sealed class IpAddressJsonConverter : JsonConverter<IPAddress>
{
    public override IPAddress Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        var text = reader.GetString();
        return text is not null && IPAddress.TryParse(text, out var address)
            ? address
            : throw new JsonException($"Некорректный IP-адрес: '{text}'.");
    }

    public override void Write(Utf8JsonWriter writer, IPAddress value, JsonSerializerOptions options)
    {
        ArgumentNullException.ThrowIfNull(writer);
        ArgumentNullException.ThrowIfNull(value);
        writer.WriteStringValue(value.ToString());
    }
}
