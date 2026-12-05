using NetLens.Core.Analysis;
using NetLens.Core.Reading;
using Xunit.Abstractions;

namespace NetLens.Tests;

[Trait("Category", "Integration")]
public class ConflictDetectorIntegrationTests(ITestOutputHelper output)
{
    // Смоук на реальной машине: не падает, выводит находки для визуальной оценки шума.
    [Fact]
    public void Analyze_RealMachine_DoesNotThrow()
    {
        var adapters = new IpHelperAdapterReader().ReadAdapters();
        var routes = new IpHelperRouteReader().ReadRoutes();

        foreach (var a in adapters)
        {
            output.WriteLine($"{a.Name} [{AdapterClassifier.Classify(a)}] {a.Status}");
        }

        foreach (var f in ConflictDetector.Analyze(adapters, routes))
        {
            output.WriteLine($"{f.Severity} {f.Code}: {f.Title} — {f.Details}");
        }

        Assert.NotNull(adapters);
    }
}
