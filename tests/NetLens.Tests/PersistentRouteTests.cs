using System.Net;
using NetLens.Core.Changes;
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

public class RouteExeFallbackTests
{
    [Fact]
    public void AddArguments_AreSeparateItems_WithTheMaskOfThePrefix()
    {
        var op = new AddRouteOperation(1, IPAddress.Parse("203.0.113.0"), 24, IPAddress.Parse("198.51.100.1"), 50, true);
        Assert.Equal(["-p", "add", "203.0.113.0", "mask", "255.255.255.0", "198.51.100.1", "metric", "50", "if", "3"], RouteExeFallback.AddArguments(op, 3));
    }

    [Theory]
    [InlineData(0, "0.0.0.0")]
    [InlineData(1, "128.0.0.0")]
    [InlineData(20, "255.255.240.0")]
    [InlineData(32, "255.255.255.255")]
    public void DeleteArguments_UseTheRightMask(int prefix, string mask)
    {
        var op = new DeleteRouteOperation(1, IPAddress.Parse("10.0.0.0"), prefix, IPAddress.Parse("192.168.1.1"), true);
        var args = RouteExeFallback.DeleteArguments(op, 7);
        Assert.Equal(mask, args[4]);
        Assert.Equal(["-p", "delete", "10.0.0.0", "mask", mask, "192.168.1.1", "if", "7"], args);
    }

    [Fact]
    public void Ipv6_IsRefused()
    {
        var op = new AddRouteOperation(1, IPAddress.Parse("2001:db8::"), 32, IPAddress.Parse("fe80::1"), 5, true);
        Assert.Throws<InvalidOperationException>(() => RouteExeFallback.AddArguments(op, 3));
    }

    [Fact]
    public void ExePath_IsInTheSystemFolder() =>
        Assert.Equal(Path.Combine(Environment.SystemDirectory, "route.exe"), RouteExeFallback.ExePath);
}
