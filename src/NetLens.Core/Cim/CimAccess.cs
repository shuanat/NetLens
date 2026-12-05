using Microsoft.Management.Infrastructure;
using Microsoft.Management.Infrastructure.Options;

namespace NetLens.Core.Cim;

/// <summary>Opens a local CIM session. It uses local DCOM, not WinRM. Every operation has a time limit.</summary>
internal static class CimAccess
{
    public const string Namespace = @"ROOT\StandardCimv2";
    public const string DnsNamespace = @"root\Microsoft\Windows\DNS";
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

    /// <summary>Escape text for a WQL string literal. Only validated addresses and numbers should reach a query.</summary>
    public static string Quote(string value) => "'" + value.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("'", "\'", StringComparison.Ordinal) + "'";
}
