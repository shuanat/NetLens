using System.Net;
using NetLens.Core.Analysis;
using NetLens.Core.Export;
using NetLens.Core.Reading;
using Xunit.Abstractions;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class Stage1SmokeTests(ITestOutputHelper output)
{
    // The manual run of stage 1 (the part that a program can do): different addresses, also IPv6 and addresses that cannot be reached.
    [Theory]
    [InlineData("8.8.8.8")]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("2001:4860:4860::8888")]
    [InlineData("203.0.113.5")]
    public void Resolve_RealMachine_ProducesDecision(string address)
    {
        var d = new RouteResolver(new IpHelperRouteReader(), new IpHelperOsRouteLookup()).Resolve(IPAddress.Parse(address));

        output.WriteLine($"{address}: found={d.Found} route={d.Selected?.DestinationPrefix} if={d.InterfaceIndex} src={d.SourceAddress} match={d.MatchesOsDecision} candidates={d.Candidates.Count}");
        output.WriteLine($"  {d.Reason}");
        Assert.NotNull(d.Reason);
        Assert.Equal(d.Found, d.InterfaceIndex is not null);
    }

    [Fact]
    public void Export_WritesReadableFiles()
    {
        var dir = Directory.CreateTempSubdirectory("netlens-");
        try
        {
            var snap = new NetworkSnapshotBuilder(new IpHelperAdapterReader(), new IpHelperRouteReader()).Capture();
            var json = Path.Combine(dir.FullName, "snap.json");
            var txt = Path.Combine(dir.FullName, "snap.txt");
            File.WriteAllText(json, SnapshotJson.Serialize(snap));
            File.WriteAllText(txt, TextSnapshotFormatter.Format(snap));

            var back = SnapshotJson.Deserialize(File.ReadAllText(json));
            Assert.Equal(snap.Routes.Count, back.Routes.Count);
            Assert.Contains("== Routes", File.ReadAllText(txt), StringComparison.Ordinal);
            output.WriteLine($"json={new FileInfo(json).Length} B, txt={new FileInfo(txt).Length} B");
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }
}
