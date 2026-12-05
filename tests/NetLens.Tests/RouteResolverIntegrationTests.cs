using System.Diagnostics;
using System.Net;
using System.Text.Json;
using NetLens.Core.Analysis;
using NetLens.Core.Reading;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class RouteResolverIntegrationTests
{
    // The interface and the source IP are the same as Find-NetRoute.
    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("127.0.0.1")]
    [InlineData("1.1.1.1")]
    public void Resolve_MatchesFindNetRoute(string address)
    {
        var d = new RouteResolver(new IpHelperRouteReader(), new IpHelperOsRouteLookup()).Resolve(IPAddress.Parse(address));
        var (ifIndex, source) = FindNetRoute(address);

        Assert.True(d.Found);
        Assert.Equal(ifIndex, d.InterfaceIndex);
        Assert.Equal(source, d.SourceAddress!.ToString());
        Assert.NotEmpty(d.Candidates);
    }

    [Fact]
    public void Resolve_Unreachable_DoesNotThrow()
    {
        // An interface-local broadcast IPv6 address with no interface that fits can give an OS error. There must be no exception.
        var resolver = new RouteResolver(new IpHelperRouteReader(), new IpHelperOsRouteLookup());
        var d = resolver.Resolve(IPAddress.Parse("::1"));
        Assert.NotNull(d.Reason);
    }

    private static (uint IfIndex, string Source) FindNetRoute(string address)
    {
        var cmd = $"$r = Find-NetRoute -RemoteIPAddress {address}; [pscustomobject]@{{ If = ($r | Where-Object {{ $_.DestinationPrefix }} | Select-Object -First 1).InterfaceIndex; Source = ($r | Where-Object {{ $_.IPAddress }} | Select-Object -First 1).IPAddress }} | ConvertTo-Json -Compress";
        var psi = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -Command \"{cmd}\"")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        using var p = Process.Start(psi)!;
        var json = p.StandardOutput.ReadToEnd();
        p.WaitForExit();
        using var doc = JsonDocument.Parse(json);
        return (doc.RootElement.GetProperty("If").GetUInt32(), doc.RootElement.GetProperty("Source").GetString()!);
    }
}
