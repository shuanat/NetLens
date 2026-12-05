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
            return result.Succeeded ? new string(output) : text;
        }
    }
}
