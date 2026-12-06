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

    /// <summary>The earlier audit setting. It exists only while the audit of dropped packets is on.</summary>
    public static string AuditRecoveryPath => Path.Combine(DataDirectory, "audit-restore.txt");

    /// <summary>The causes of failures. The service gives a client only a short code.</summary>
    public static string LogPath => Path.Combine(DataDirectory, "service.log");

    /// <summary>The owner of the data folder must be SYSTEM or Administrators. The owner of a folder can always change its access rules.</summary>
    public static bool IsTrustedOwner(SecurityIdentifier? owner) =>
        owner is not null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));

    /// <summary>
    /// True when an identity other than SYSTEM, Administrators, TrustedInstaller, or CREATOR OWNER can change the folder.
    /// This includes a single user, for example the folder of a user profile, and the groups Users and Everyone.
    /// A service that runs as SYSTEM must not load files from such a folder.
    /// </summary>
    /// <param name="isParent">
    /// True for a folder above the program folder. The right to make a new file there is not a risk.
    /// The right to delete or rename the program folder, or to change the rules, is a risk.
    /// </param>
    public static bool IsWritableByUsers(DirectorySecurity security, bool isParent = false)
    {
        ArgumentNullException.ThrowIfNull(security);
        var write = FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.Delete | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;
        if (!isParent)
        {
            write |= FileSystemRights.WriteData | FileSystemRights.AppendData;
        }

        return security.GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().Any(rule =>
            rule.AccessControlType == AccessControlType.Allow
            && (rule.PropagationFlags & PropagationFlags.InheritOnly) == 0 // Such a rule is only for the children, not for this folder.
            && ((rule.FileSystemRights & write) != 0 || ((int)rule.FileSystemRights & GenericWriteOrAll) != 0)
            && !IsTrustedWriter((SecurityIdentifier)rule.IdentityReference));
    }

    /// <summary>The generic bits GENERIC_WRITE and GENERIC_ALL. Some rules keep these bits when they are not mapped.</summary>
    private const int GenericWriteOrAll = 0x50000000;

    private static readonly SecurityIdentifier TrustedInstaller = new("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");

    private static bool IsTrustedWriter(SecurityIdentifier id) =>
        id.IsWellKnown(WellKnownSidType.LocalSystemSid) || id.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)
        || id.IsWellKnown(WellKnownSidType.CreatorOwnerSid) || id == TrustedInstaller;

    /// <summary>True when the folder, or a folder above it, can be changed by an identity that is not trusted.</summary>
    public static bool IsFolderChainWritableByUsers(string folder)
    {
        for (DirectoryInfo? d = new DirectoryInfo(folder); d is not null; d = d.Parent)
        {
            if (IsWritableByUsers(d.GetAccessControl(AccessControlSections.Access), isParent: d.FullName != new DirectoryInfo(folder).FullName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Makes the folder with the access rules. The call changes the rules of an existing folder too.</summary>
    public static void EnsureDataDirectory(string path)
    {
        // A normal user can make this folder before the install. Such a folder, or a link, stays under the control of that user.
        // The service then makes a new folder.
        if (Directory.Exists(path))
        {
            var existing = new DirectoryInfo(path);
            var owner = existing.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (existing.Attributes.HasFlag(FileAttributes.ReparsePoint) || !IsTrustedOwner(owner))
            {
                Directory.Delete(path, recursive: true);
            }
        }

        var info = Directory.CreateDirectory(path);
        var security = CreateDataDirectorySecurity();
        security.SetOwner(Sid(WellKnownSidType.BuiltinAdministratorsSid));
        info.SetAccessControl(security);
    }
}
