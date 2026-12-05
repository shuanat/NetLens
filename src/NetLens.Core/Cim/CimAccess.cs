using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace NetLens.Core.Cim;

/// <summary>Opens a local CIM session. It uses local DCOM, not WinRM. Every operation has a time limit.</summary>
internal static class CimAccess
{
    public const string Namespace = @"ROOT\StandardCimv2";
    public const string DnsNamespace = @"root\Microsoft\Windows\DNS";
    public const string SecurityCenterNamespace = @"root\SecurityCenter2";
    public static readonly TimeSpan OperationTimeout = TimeSpan.FromSeconds(15);

    public static CimSession OpenSession() => CimSession.Create(null);

    public static CimOperationOptions Options() => new() { Timeout = OperationTimeout };

    /// <summary>
    /// Run a WQL query. WQL cannot filter on PolicyStore. The store is a query option (see the CDXML of the PowerShell modules).
    /// A null option name means ActiveStore.
    /// </summary>
    public static IReadOnlyList<CimInstance> Query(CimSession session, string wql, string? optionName = null, string? optionValue = null, string? cimNamespace = null)
    {
        var options = Options();
        if (optionName is not null)
        {
            options.SetCustomOption(optionName, optionValue, mustComply: false);
        }

        return [.. session.QueryInstances(cimNamespace ?? Namespace, "WQL", wql, options)];
    }

    /// <summary>
    /// Read all instances of a class. Some classes (the address and port filters of the firewall) refuse a WQL query
    /// from a normal user with "Access is denied" but allow this call.
    /// </summary>
    public static IReadOnlyList<CimInstance> Enumerate(CimSession session, string className, string? cimNamespace = null) =>
        [.. session.EnumerateInstances(cimNamespace ?? Namespace, className, Options())];

    /// <summary>Escape text for a WQL string literal. Only validated addresses and numbers should reach a query.</summary>
    public static string Quote(string value) => "'" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\'", StringComparison.Ordinal) + "'";

    /// <summary>A string property, or null when the value is missing.</summary>
    public static string? Text(CimInstance instance, string name) => instance.CimInstanceProperties[name]?.Value as string;

    /// <summary>A string array property. A single string gives one item. A null value gives an empty list.</summary>
    public static IReadOnlyList<string> Texts(CimInstance instance, string name) =>
        instance.CimInstanceProperties[name]?.Value switch
        {
            string[] many => [.. many.Where(s => !string.IsNullOrWhiteSpace(s))],
            string one when !string.IsNullOrWhiteSpace(one) => [one],
            _ => [],
        };

    /// <summary>A number property (UInt8, UInt16, UInt32), or 0 when the value is missing.</summary>
    public static uint Number(CimInstance instance, string name) =>
        instance.CimInstanceProperties[name]?.Value is { } v ? Convert.ToUInt32(v, System.Globalization.CultureInfo.InvariantCulture) : 0;

    public static bool Flag(CimInstance instance, string name) => instance.CimInstanceProperties[name]?.Value is true;
}
