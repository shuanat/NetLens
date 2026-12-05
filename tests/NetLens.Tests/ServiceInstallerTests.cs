using NetLens.Core.Firewall.Service;

namespace NetLens.Tests;

public class ServiceInstallerTests
{
    [Theory]
    [InlineData("--install", true)]
    [InlineData("--uninstall", true)]
    [InlineData("--console", false)]
    [InlineData("--install --x", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void OnlyTheTwoKnownArgumentsAreAllowed(string? argument, bool expected) =>
        Assert.Equal(expected, ElevatedServiceInstaller.IsAllowedArgument(argument));

    [Fact]
    public void ServicePath_IsInTheApplicationFolder() =>
        Assert.Equal(AppContext.BaseDirectory, Path.GetDirectoryName(ElevatedServiceInstaller.ServicePath) + Path.DirectorySeparatorChar);
}
