using Windows.Win32;
using Windows.Win32.Foundation;

namespace NetLens.Core.Firewall;

/// <summary>Resolves text like "@FirewallAPI.dll,-32765" to the text of the system resource, in the language of the system.</summary>
internal static unsafe class ResourceString
{
    public static string Resolve(string text)
    {
        if (!text.StartsWith('@'))
        {
            return text;
        }

        var buffer = new char[512];
        fixed (char* source = text)
        fixed (char* output = buffer)
        {
            var result = PInvoke.SHLoadIndirectString(source, output, (uint)buffer.Length, null);
            return result.Succeeded ? new string(output) : Fallback(text);
        }
    }

    // A rule of a Store app has a name like "@{Publisher.App_1.2.3.4_x64__id?ms-resource://...}". When Windows cannot resolve it
    // (the app is not installed for this user), the package name is more readable than the raw text.
    internal static string Fallback(string text)
    {
        if (!text.StartsWith("@{", StringComparison.Ordinal))
        {
            return text;
        }

        var end = text.IndexOfAny(['?', '}'], 2);
        var package = end > 2 ? text[2..end] : string.Empty;
        var version = package.IndexOf('_', StringComparison.Ordinal);
        return version > 0 ? package[..version] : package.Length > 0 ? package : text;
    }
}
