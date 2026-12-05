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
                CimAccess.Text(instance, "Name") ?? string.Empty,
                CimAccess.Text(instance, "DisplayName") ?? string.Empty,
                CimAccess.Texts(instance, "Namespace"),
                CimAccess.Texts(instance, "NameServers"),
                CimAccess.Flag(instance, "DirectAccessEnabled"),
                CimAccess.Texts(instance, "DirectAccessDnsServers")));
        }

        return rules;
    }
}
