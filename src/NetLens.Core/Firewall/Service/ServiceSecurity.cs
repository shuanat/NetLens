using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace NetLens.Core.Firewall.Service;

/// <summary>The names and the access rules of the pipes and of the data folder of NetLens.Service.</summary>
public static class ServiceSecurity
{
    public const string ServiceName = "NetLensService";
    public const string AdminPipeName = "NetLensServiceAdmin";
    public const string UserPipeName = "NetLensServiceUser";

    private static SecurityIdentifier Sid(WellKnownSidType type) => new(type, null);

    /// <summary>
    /// The control pipe. Only Administrators and SYSTEM can open it. Remote clients get an explicit deny.
    /// A normal user must start <c>NetLens.Helper</c> with UAC to reach this pipe.
    /// </summary>
    public static PipeSecurity CreateAdminPipeSecurity() => CreatePipeSecurity(includeInteractive: false);

    /// <summary>The user pipe. Administrators, SYSTEM, and the interactive local user can open it. Remote clients get an explicit deny.</summary>
    public static PipeSecurity CreateUserPipeSecurity() => CreatePipeSecurity(includeInteractive: true);

    private static PipeSecurity CreatePipeSecurity(bool includeInteractive)
    {
        var security = new PipeSecurity();
        const PipeAccessRights Client = PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize;
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.NetworkSid), PipeAccessRights.FullControl, AccessControlType.Deny));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.LocalSystemSid), PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.BuiltinAdministratorsSid), Client, AccessControlType.Allow));
        if (includeInteractive)
        {
            security.AddAccessRule(new PipeAccessRule(Sid(WellKnownSidType.InteractiveSid), Client, AccessControlType.Allow));
        }

        return security;
    }

    /// <summary>
    /// The data folder. SYSTEM and Administrators have full control. Users can only read.
    /// The folder does not inherit rules, so a rule of the parent cannot give write access to a normal user.
    /// </summary>
    public static DirectorySecurity CreateDataDirectorySecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags Inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.LocalSystemSid), FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.BuiltinAdministratorsSid), FileSystemRights.FullControl, Inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(Sid(WellKnownSidType.BuiltinUsersSid), FileSystemRights.ReadAndExecute, Inherit, PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    /// <summary>The folder is <c>%ProgramData%\NetLens</c>. The service takes no path from a client (R-05).</summary>
    public static string DataDirectory => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetLens");

    public static string StatePath => Path.Combine(DataDirectory, "wfp-state.json");

    /// <summary>Makes the folder with the access rules. The call changes the rules of an existing folder too.</summary>
    public static void EnsureDataDirectory(string path)
    {
        var info = Directory.CreateDirectory(path);
        info.SetAccessControl(CreateDataDirectorySecurity());
    }
}
