using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace NetLens.Core.Changes.Ipc;

/// <summary>Creates the server end of the pipe with an explicit ACL. <c>CurrentUserOnly</c> does not work when the elevated account is not the UI account.</summary>
public static partial class HelperPipe
{
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);

    /// <summary>A pipe name is 64 hexadecimal characters (256 random bits).</summary>
    public static bool IsValidName(string? name) => name is not null && NamePattern().IsMatch(name);

    public static string NewName() => System.Security.Cryptography.RandomNumberGenerator.GetHexString(64);

    /// <summary>Only the client account, Administrators, and SYSTEM can open the pipe. Only one instance can exist.</summary>
    public static PipeSecurity CreateSecurity(SecurityIdentifier client)
    {
        ArgumentNullException.ThrowIfNull(client);
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(client, PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    public static NamedPipeServerStream CreateServer(string name, SecurityIdentifier client)
    {
        if (!IsValidName(name))
        {
            throw new ArgumentException("The pipe name is not valid.", nameof(name));
        }

        return NamedPipeServerStreamAcl.Create(
            name, PipeDirection.InOut, maxNumberOfServerInstances: 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous,
            inBufferSize: 0, outBufferSize: 0, CreateSecurity(client));
    }

    [GeneratedRegex("^[0-9A-F]{64}$")]
    private static partial Regex NamePattern();
}
