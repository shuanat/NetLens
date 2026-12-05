using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.RegularExpressions;
using Windows.Win32;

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

    /// <summary>The process ID of the client of a connected pipe. Returns 0 if Windows cannot say.</summary>
    public static unsafe uint ClientProcessId(NamedPipeServerStream pipe)
    {
        ArgumentNullException.ThrowIfNull(pipe);
        uint id = 0;
        var handle = pipe.SafePipeHandle;
        return PInvoke.GetNamedPipeClientProcessId(new Windows.Win32.Foundation.HANDLE(handle.DangerousGetHandle()), &id) ? id : 0;
    }

    /// <summary>
    /// Wait for the one client that the UI started. The pipe name can be listed by any process of the same user,
    /// so another process can connect first. The helper disconnects such a process and waits again.
    /// Throws <see cref="OperationCanceledException"/> when the time ends.
    /// </summary>
    public static async Task AcceptClientAsync(NamedPipeServerStream server, uint expectedClientProcessId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(server);
        while (true)
        {
            await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
            if (ClientProcessId(server) == expectedClientProcessId)
            {
                return;
            }

            server.Disconnect();
        }
    }

    [GeneratedRegex("^[0-9A-F]{64}$")]
    private static partial Regex NamePattern();
}
