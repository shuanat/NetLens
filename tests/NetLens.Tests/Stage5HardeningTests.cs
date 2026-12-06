using System.Security.AccessControl;
using System.Security.Principal;
using NetLens.Core.Firewall;
using NetLens.Core.Firewall.Service;
using NetLens.Core.Firewall.Wfp;

namespace NetLens.Tests;

public sealed class Stage5HardeningTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "netlens-test-" + Guid.NewGuid().ToString("N"));

    public Stage5HardeningTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private sealed class FakeAudit(AuditSetting? initial) : IAuditPolicy
    {
        public AuditSetting? Current { get; private set; } = initial;

        public bool FailApply { get; set; }

        public AuditSetting? Query() => Current;

        public void Apply(AuditSetting setting)
        {
            if (FailApply)
            {
                throw new InvalidOperationException("Apply failed.");
            }

            Current = setting;
        }
    }

    // ---------- Audit recovery after a crash ----------

    [Fact]
    public void AuditScope_WritesTheRecoveryFile_AndDeletesItOnDispose()
    {
        var file = Path.Combine(_dir, "audit.txt");
        var policy = new FakeAudit(AuditSetting.None);
        var scope = new PacketDropAuditScope(policy, file);

        Assert.Equal(AuditSetting.Success, policy.Current);
        Assert.True(File.Exists(file));
        scope.Dispose();
        Assert.Equal(AuditSetting.None, policy.Current);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void AuditScope_ThatEndsWithoutDispose_IsRecoveredAtTheNextStart()
    {
        var file = Path.Combine(_dir, "audit.txt");
        var policy = new FakeAudit(AuditSetting.Failure);
        _ = new PacketDropAuditScope(policy, file); // The process ends here. Dispose does not run.
        Assert.Equal(AuditSetting.Success | AuditSetting.Failure, policy.Current);

        Assert.True(PacketDropAuditScope.RecoverAfterCrash(policy, file));

        Assert.Equal(AuditSetting.Failure, policy.Current);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void AuditScope_WhenSuccessIsOnAlready_WritesNoFile()
    {
        var file = Path.Combine(_dir, "audit.txt");

        _ = new PacketDropAuditScope(new FakeAudit(AuditSetting.Success), file);

        Assert.False(File.Exists(file));
    }

    [Theory]
    [InlineData("garbage")]
    [InlineData("-1")]
    [InlineData("99")]
    public void Recover_IgnoresAndDeletesABadFile(string content)
    {
        var file = Path.Combine(_dir, "audit.txt");
        File.WriteAllText(file, content);
        var policy = new FakeAudit(AuditSetting.None);

        Assert.False(PacketDropAuditScope.RecoverAfterCrash(policy, file));

        Assert.Equal(AuditSetting.None, policy.Current);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void Recover_WithoutAFile_DoesNothing() =>
        Assert.False(PacketDropAuditScope.RecoverAfterCrash(new FakeAudit(AuditSetting.None), Path.Combine(_dir, "none.txt")));

    // ---------- The log of the service ----------

    [Fact]
    public void Log_WritesTheCause_AndStartsAgainWhenTheFileIsTooBig()
    {
        var file = Path.Combine(_dir, "service.log");
        ServiceLog.Write(file, "first", new InvalidOperationException("cause one"));
        Assert.Contains("cause one", File.ReadAllText(file), StringComparison.Ordinal);

        File.WriteAllText(file, new string('x', (int)ServiceLog.MaxBytes + 1));
        ServiceLog.Write(file, "second", new InvalidOperationException("cause two"));

        Assert.Contains("cause two", File.ReadAllText(file), StringComparison.Ordinal);
        Assert.DoesNotContain("xxxx", File.ReadAllText(file), StringComparison.Ordinal);
        Assert.True(File.Exists(file + ".old"));
    }

    [Fact]
    public void Log_NeverThrows_WhenTheFileCannotBeWritten() =>
        ServiceLog.Write(Path.Combine(_dir, "no-such-folder", "x", "service.log"), "x", new InvalidOperationException("x"));

    // ---------- Access rules ----------

    [Fact]
    public void Owner_OnlySystemAndAdministratorsAreTrusted()
    {
        Assert.True(ServiceSecurity.IsTrustedOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.True(ServiceSecurity.IsTrustedOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));
        Assert.False(ServiceSecurity.IsTrustedOwner(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null)));
        Assert.False(ServiceSecurity.IsTrustedOwner(WindowsIdentity.GetCurrent().User));
        Assert.False(ServiceSecurity.IsTrustedOwner(null));
    }

    [Fact]
    public void DataDirectoryRules_AreNotWritableByUsers() =>
        Assert.False(ServiceSecurity.IsWritableByUsers(ServiceSecurity.CreateDataDirectorySecurity()));

    [Theory]
    [InlineData(WellKnownSidType.BuiltinUsersSid)]
    [InlineData(WellKnownSidType.AuthenticatedUserSid)]
    [InlineData(WellKnownSidType.WorldSid)]
    public void AFolderThatUsersCanChange_IsWritable(WellKnownSidType who)
    {
        var security = new DirectorySecurity();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(who, null), FileSystemRights.Modify, AccessControlType.Allow));

        Assert.True(ServiceSecurity.IsWritableByUsers(security));
    }

    [Fact]
    public void AFolderThatUsersCanOnlyRead_IsNotWritable()
    {
        var security = new DirectorySecurity();
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));

        Assert.False(ServiceSecurity.IsWritableByUsers(security));
    }

    [Fact]
    public void Recover_WhenApplyFails_KeepsTheFileForTheNextStart()
    {
        var file = Path.Combine(_dir, "audit.txt");
        File.WriteAllText(file, "0");
        var policy = new FakeAudit(AuditSetting.Success) { FailApply = true };

        Assert.Throws<InvalidOperationException>(() => PacketDropAuditScope.RecoverAfterCrash(policy, file));

        Assert.True(File.Exists(file));
    }

    [Fact]
    public void AFolderThatOnlyOneUserCanChange_IsWritable()
    {
        // The folder of a user profile gives the right to the single user, not to the group Users.
        var security = new DirectorySecurity();
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));

        Assert.True(ServiceSecurity.IsWritableByUsers(security));
    }

    [Fact]
    public void AFolderThatOnlyTrustedAccountsCanChange_IsNotWritable()
    {
        var security = new DirectorySecurity();
        foreach (var kind in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.CreatorOwnerSid })
        {
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(kind, null), FileSystemRights.FullControl, AccessControlType.Allow));
        }

        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), FileSystemRights.ReadAndExecute, AccessControlType.Allow));

        Assert.False(ServiceSecurity.IsWritableByUsers(security));
    }

    [Fact]
    public void ForAParentFolder_MakingAFileIsNotARisk_ButDeletingAChildIs()
    {
        var users = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var create = new DirectorySecurity();
        create.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.CreateFiles | FileSystemRights.AppendData, AccessControlType.Allow));
        var delete = new DirectorySecurity();
        delete.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.DeleteSubdirectoriesAndFiles, AccessControlType.Allow));

        Assert.False(ServiceSecurity.IsWritableByUsers(create, isParent: true));
        Assert.True(ServiceSecurity.IsWritableByUsers(create, isParent: false));
        Assert.True(ServiceSecurity.IsWritableByUsers(delete, isParent: true));
    }

    [Fact]
    public void AFolderInTheProfileOfTheUser_IsInAChainThatTheUserCanChange() =>
        Assert.True(ServiceSecurity.IsFolderChainWritableByUsers(_dir));

    [Fact]
    [Trait("Category", "Integration")]
    public void RealFolders_ProgramFilesIsSafe_AndTheProfileIsNot()
    {
        Assert.False(ServiceSecurity.IsFolderChainWritableByUsers(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)));
        Assert.True(ServiceSecurity.IsFolderChainWritableByUsers(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)));
    }
}
