using System.Net;
using NetLens.Core.Analysis;
using NetLens.Core.Export;
using NetLens.Core.Models;
using NetLens.Core.Reading;

namespace NetLens.Tests;

public class RouteFilterTests
{
    private static readonly RouteEntry V4 = new(IPAddress.Parse("10.0.0.0"), 8, IPAddress.Parse("192.168.1.1"), 4, 10, 0, 25, 3, null, 0);
    private static readonly RouteEntry V6 = new(IPAddress.Parse("2001:db8::"), 32, IPAddress.Parse("fe80::1"), 5, 11, 0, 25, 3, null, 0);

    [Theory]
    [InlineData(null, FamilyFilter.All, null, true)]
    [InlineData("10.0", FamilyFilter.All, null, true)]
    [InlineData("192.168.1.1", FamilyFilter.All, null, true)]
    [InlineData("eth", FamilyFilter.All, null, true)]
    [InlineData("nothing", FamilyFilter.All, null, false)]
    [InlineData(null, FamilyFilter.IPv6, null, false)]
    [InlineData(null, FamilyFilter.IPv4, null, true)]
    [InlineData(null, FamilyFilter.All, 10UL, true)]
    [InlineData(null, FamilyFilter.All, 11UL, false)]
    public void Matches_V4(string? text, FamilyFilter family, ulong? luid, bool expected) =>
        Assert.Equal(expected, RouteFilter.Matches(V4, text, family, luid, "Ethernet"));

    [Fact]
    public void Matches_V6_FamilyFilter()
    {
        Assert.True(RouteFilter.Matches(V6, null, FamilyFilter.IPv6, null, null));
        Assert.False(RouteFilter.Matches(V6, null, FamilyFilter.IPv4, null, null));
    }

    private sealed class ThrowingAdapters : IAdapterReader
    {
        public IReadOnlyList<AdapterInfo> ReadAdapters() => throw new InvalidOperationException("boom");
    }

    private sealed class OkRoutes : IRouteReader
    {
        public IReadOnlyList<RouteEntry> ReadRoutes() => [V4];
    }

    // N-06: сбой чтения адаптеров не отменяет чтение маршрутов.
    [Fact]
    public void CaptureTolerant_OneReaderFails_OtherStillRead()
    {
        var (snap, errors) = new NetworkSnapshotBuilder(new ThrowingAdapters(), new OkRoutes()).CaptureTolerant();

        Assert.Single(errors);
        Assert.Contains("Адаптеры", errors[0], StringComparison.Ordinal);
        Assert.Empty(snap.Adapters);
        Assert.Single(snap.Routes);
    }
}
