using Microsoft.Management.Infrastructure;
using NetLens.Core.Cim;
using NetLens.Core.Models;

namespace NetLens.Core.Reading;

public interface INrptReader
{
    /// <summary>Reads the rules of the Name Resolution Policy Table. No rules gives an empty list.</summary>
    IReadOnlyList<NrptRule> ReadRules();
}

/// <summary>Reads the NRPT through CIM (class DnsClientNrptRule in root\Microsoft\Windows\DNS). It only reads.</summary>
public sealed class CimNrptReader : INrptReader
{
    public IReadOnlyList<NrptRule> ReadRules()
    {
        using var session = CimAccess.OpenSession();
        var rules = new List<NrptRule>();
        foreach (var instance in CimAccess.Query(session, "SELECT * FROM DnsClientNrptRule", cimNamespace: CimAccess.DnsNamespace))
        {
            rules.Add(new NrptRule(
                Text(instance, "Name"),
                Text(instance, "DisplayName"),
                Texts(instance, "Namespace"),
                Texts(instance, "NameServers"),
                instance.CimInstanceProperties["DirectAccessEnabled"]?.Value is true,
                Texts(instance, "DirectAccessDnsServers")));
        }

        return rules;
    }

    private static string Text(CimInstance instance, string name) => instance.CimInstanceProperties[name]?.Value as string ?? string.Empty;

    // A CIM string array can come as string[] or as a single string. A null value is an empty list.
    private static IReadOnlyList<string> Texts(CimInstance instance, string name) =>
        instance.CimInstanceProperties[name]?.Value switch
        {
            string[] many => [.. many.Where(s => !string.IsNullOrWhiteSpace(s))],
            string one when !string.IsNullOrWhiteSpace(one) => [one],
            _ => [],
        };
}
