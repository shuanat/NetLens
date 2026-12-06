using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Security.Authentication.Identity;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>The audit policy "Filtering Platform Packet Drop" through the Windows audit functions. It needs administrator rights.</summary>
public sealed unsafe class NativeAuditPolicy : IAuditPolicy
{
    private static readonly Guid SubCategory = new("0CCE9225-69AE-11D9-BED3-505054503030");
    private static readonly Guid Category = new("6997984A-797A-11D9-BED3-505054503030");

    private const uint EventSuccess = 1;
    private const uint EventFailure = 2;
    private const uint EventNone = 4;

    public AuditSetting? Query()
    {
        EnableSecurityPrivilege();
        var guid = SubCategory;
        AUDIT_POLICY_INFORMATION* info = null;
        if (!PInvoke.AuditQuerySystemPolicy(&guid, 1, &info))
        {
            return null;
        }

        try
        {
            var flags = info->AuditingInformation;
            return (flags & EventSuccess) != 0 ? AuditSetting.Success | ((flags & EventFailure) != 0 ? AuditSetting.Failure : 0)
                : (flags & EventFailure) != 0 ? AuditSetting.Failure
                : AuditSetting.None;
        }
        finally
        {
            PInvoke.AuditFree(info);
        }
    }

    public void Apply(AuditSetting setting)
    {
        EnableSecurityPrivilege();
        var flags = setting == AuditSetting.None ? EventNone : 0u;
        if ((setting & AuditSetting.Success) != 0)
        {
            flags |= EventSuccess;
        }

        if ((setting & AuditSetting.Failure) != 0)
        {
            flags |= EventFailure;
        }

        var info = new AUDIT_POLICY_INFORMATION { AuditSubCategoryGuid = SubCategory, AuditingInformation = flags, AuditCategoryGuid = Category };
        if (!PInvoke.AuditSetSystemPolicy(&info, 1))
        {
            throw new WfpException("AuditSetSystemPolicy", (uint)System.Runtime.InteropServices.Marshal.GetLastWin32Error(), "The audit policy could not change.");
        }
    }

    /// <summary>
    /// The audit functions need SeSecurityPrivilege. An administrator token and the SYSTEM token have it, but it is off until the process turns it on.
    /// The function does nothing for a token that does not have the privilege. The audit call then fails and reports the error.
    /// </summary>
    private static void EnableSecurityPrivilege()
    {
        using var process = System.Diagnostics.Process.GetCurrentProcess();
        if (!PInvoke.OpenProcessToken(process.SafeHandle, TOKEN_ACCESS_MASK.TOKEN_ADJUST_PRIVILEGES | TOKEN_ACCESS_MASK.TOKEN_QUERY, out var token))
        {
            return;
        }

        using (token)
        {
            if (!PInvoke.LookupPrivilegeValue(null, "SeSecurityPrivilege", out var luid))
            {
                return;
            }

            var privileges = new TOKEN_PRIVILEGES { PrivilegeCount = 1 };
            privileges.Privileges[0] = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = TOKEN_PRIVILEGES_ATTRIBUTES.SE_PRIVILEGE_ENABLED };
            _ = PInvoke.AdjustTokenPrivileges(new HANDLE(token.DangerousGetHandle()), false, &privileges, 0, null, null);
        }
    }
}
