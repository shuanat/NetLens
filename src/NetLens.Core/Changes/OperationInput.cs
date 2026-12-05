using System.Globalization;
using System.Net;
using NetLens.Core.Analysis;

namespace NetLens.Core.Changes;

public enum InputError
{
    None,
    BadAddress,
    BadPrefix,
    BadNumber,
}

/// <summary>The result of parsing text that a user typed. The UI turns <see cref="Error"/> into text in the language of the user.</summary>
public sealed record InputResult<T>(T? Value, InputError Error, string? Argument)
{
    public bool IsOk => Error == InputError.None;
}

/// <summary>Parses the text that the user types in the change dialogs. It does not throw for bad input.</summary>
public static class OperationInput
{
    public static InputResult<IPAddress> Address(string? text)
    {
        var trimmed = text?.Trim() ?? string.Empty;
        return AddressInput.TryParse(trimmed, out var address, out _)
            ? Ok<IPAddress>(address!)
            : Fail<IPAddress>(InputError.BadAddress, trimmed);
    }

    /// <summary>Parses "10.1.0.0/16". A missing prefix is an error.</summary>
    public static InputResult<AddressAndPrefix> AddressWithPrefix(string? text)
    {
        var trimmed = text?.Trim() ?? string.Empty;
        var slash = trimmed.LastIndexOf('/');
        if (slash <= 0 || !int.TryParse(trimmed[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix))
        {
            return Fail<AddressAndPrefix>(InputError.BadPrefix, trimmed);
        }

        var address = Address(trimmed[..slash]);
        return address.IsOk
            ? Ok<AddressAndPrefix>(new AddressAndPrefix(address.Value!, prefix))
            : Fail<AddressAndPrefix>(InputError.BadAddress, address.Argument ?? trimmed);
    }

    public static InputResult<uint> Number(string? text)
    {
        var trimmed = text?.Trim() ?? string.Empty;
        return uint.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out var value)
            ? Ok<uint>(value)
            : Fail<uint>(InputError.BadNumber, trimmed);
    }

    /// <summary>An empty text gives no value. Use it for "automatic" and "optional" fields.</summary>
    public static InputResult<uint?> OptionalNumber(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Ok<uint?>(null);
        }

        var number = Number(text);
        return number.IsOk ? Ok<uint?>(number.Value) : Fail<uint?>(number.Error, number.Argument!);
    }

    public static InputResult<IPAddress?> OptionalAddress(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return Ok<IPAddress?>(null);
        }

        var address = Address(text);
        return address.IsOk ? Ok<IPAddress?>(address.Value) : Fail<IPAddress?>(address.Error, address.Argument!);
    }

    public static InputResult<IReadOnlyList<IPAddress>> AddressList(string? text)
    {
        var result = new List<IPAddress>();
        foreach (var part in Split(text))
        {
            var address = Address(part);
            if (!address.IsOk)
            {
                return Fail<IReadOnlyList<IPAddress>>(address.Error, address.Argument!);
            }

            result.Add(address.Value!);
        }

        return Ok<IReadOnlyList<IPAddress>>(result);
    }

    public static InputResult<IReadOnlyList<AddressAndPrefix>> AddressPrefixList(string? text)
    {
        var result = new List<AddressAndPrefix>();
        foreach (var part in Split(text))
        {
            var item = AddressWithPrefix(part);
            if (!item.IsOk)
            {
                return Fail<IReadOnlyList<AddressAndPrefix>>(item.Error, item.Argument!);
            }

            result.Add(item.Value!);
        }

        return Ok<IReadOnlyList<AddressAndPrefix>>(result);
    }

    private static InputResult<T> Ok<T>(T value) => new(value, InputError.None, null);

    private static InputResult<T> Fail<T>(InputError error, string argument) => new(default, error, argument);

    private static string[] Split(string? text) =>
        (text ?? string.Empty).Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
