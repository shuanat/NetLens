using System.Net;
using NetLens.Core.Models;

namespace NetLens.Tests;

public class RouteEntryTests
{
    [Fact]
    public void TotalMetric_IsRouteMetricPlusInterfaceMetric()
    {
        var r = new RouteEntry(IPAddress.Parse("10.0.0.0"), 8, IPAddress.Any, 1, 1, 10, 25, 3, null, 0);
        Assert.Equal(35u, r.TotalMetric);
        Assert.Equal("10.0.0.0/8", r.DestinationPrefix);
    }

    [Fact]
    public void TotalMetric_IsNull_WhenInterfaceMetricUnknown()
    {
        var r = new RouteEntry(IPAddress.Any, 0, IPAddress.Any, 1, 1, 10, null, 3, null, 0);
        Assert.Null(r.TotalMetric);
    }
}
