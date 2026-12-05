using Microsoft.Management.Infrastructure;
using NetLens.Core.Cim;

namespace NetLens.Core.Firewall;

/// <summary>A firewall product that the Windows Security Center knows.</summary>
public sealed record FirewallProduct(string DisplayName, bool IsOn, bool IsWindowsFirewall);

public interface ISecurityCenterReader
{
    /// <summary>
    /// Reads the firewall products from the Security Center without administrator rights.
    /// Returns null when the program cannot read them (no class, no access). This is not an error of the program (N-06).
    /// </summary>
    IReadOnlyList<FirewallProduct>? ReadFirewallProducts();
}

public sealed class CimSecurityCenterReader : ISecurityCenterReader
{
    // The identifier of Windows Firewall in the Security Center.
    private const string WindowsFirewallGuid = "{D68DDC3A-831F-4fae-9E44-DA132C1ACF46}";

    public IReadOnlyList<FirewallProduct>? ReadFirewallProducts()
    {
        try
        {
            using var session = CimAccess.OpenSession();
            return [.. CimAccess.Enumerate(session, "FirewallProduct", CimAccess.SecurityCenterNamespace).Select(i => new FirewallProduct(
                CimAccess.Text(i, "displayName") ?? string.Empty,
                IsOn(CimAccess.Number(i, "productState")),
                string.Equals(CimAccess.Text(i, "instanceGuid"), WindowsFirewallGuid, StringComparison.OrdinalIgnoreCase)))];
        }
        catch (CimException)
        {
            return null;
        }
    }

    /// <summary>
    /// The product state has three parts. The bits 12 to 15 give the state of the product: 0 off, 1 on, 2 snoozed, 3 expired.
    /// </summary>
    internal static bool IsOn(uint productState) => (productState & 0xF000) == 0x1000;
}
