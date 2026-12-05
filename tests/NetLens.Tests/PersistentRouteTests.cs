using System.Net;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Tests;

public class PersistentRouteTests
{
    private sealed class FixedReader(params RouteEntry[] routes) : IRouteReader
    {
        public IReadOnlyList<RouteEntry> ReadRoutes() => routes;
    }

    private sealed class FixedSource(params PersistentRouteKey[] keys) : IPersistentRouteSource
    {
        public IReadOnlyCollection<PersistentRouteKey> ReadPersistentRoutes() => keys;
    }

    private sealed class FailingSource : IPersistentRouteSource
    {
        public IReadOnlyCollection<PersistentRouteKey> ReadPersistentRoutes() => throw new InvalidOperationException("no access");
    }

    [Fact]
    public void MarksRoutesThatPersistentStoreHas()
    {
        var a = Make.Route("10.1.0.0", 16, "192.168.1.1");
        var b = Make.Route("10.2.0.0", 16, "192.168.1.1");
        var key = new PersistentRouteKey(a.InterfaceIndex, a.Destination, a.PrefixLength, a.NextHop);

        var result = new PersistentAwareRouteReader(new FixedReader(a, b), new FixedSource(key)).ReadRoutes();

        Assert.True(result[0].IsPersistent);
        Assert.False(result[1].IsPersistent);
    }

    [Fact]
    public void SourceFailure_LeavesUnknown_AndDoesNotThrow()
    {
        var a = Make.Route("10.1.0.0", 16, "192.168.1.1");
        var result = new PersistentAwareRouteReader(new FixedReader(a), new FailingSource()).ReadRoutes();
        Assert.Null(Assert.Single(result).IsPersistent);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void RealPersistentStore_CanBeRead()
    {
        var keys = new CimPersistentRouteSource().ReadPersistentRoutes();
        Assert.All(keys, k => Assert.InRange(k.PrefixLength, 0, 128));
    }
}
