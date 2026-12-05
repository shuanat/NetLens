using System.Net;
using NetLens.Core.Models;

namespace NetLens.Tests;

/// <summary>A temporary folder. The test deletes it when it ends.</summary>
internal sealed class TempDir : IDisposable
{
    private readonly DirectoryInfo dir = Directory.CreateTempSubdirectory("netlens-test-");

    public string Path => dir.FullName;

    public string File(string name) => System.IO.Path.Combine(Path, name);

    public void Dispose() => dir.Delete(recursive: true);
}

/// <summary>A clock that a test can set to any time, also to an earlier time. FakeTimeProvider cannot go back.</summary>
internal sealed class SettableTimeProvider(DateTimeOffset now) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = now;

    public override DateTimeOffset GetUtcNow() => Now;
}

internal static class Make
{
    public static AdapterInfo Adapter(ulong luid, string name = "Ethernet", string status = "Up", uint metric = 25, uint mtu = 1500,
        string[]? addresses = null, string[]? gateways = null, string[]? dns = null) =>
        new(luid, (uint)luid, name, "desc", 6, status, "AA-BB-CC-DD-EE-FF", 1_000_000_000,
            new IpStackInfo(metric, mtu, false), null,
            [.. (addresses ?? ["192.168.1.10/24"]).Select(a => new IpAddressInfo(IPAddress.Parse(a.Split('/')[0]), int.Parse(a.Split('/')[1], System.Globalization.CultureInfo.InvariantCulture), "Manual", false))],
            [.. (gateways ?? ["192.168.1.1"]).Select(IPAddress.Parse)],
            [.. (dns ?? ["8.8.8.8"]).Select(IPAddress.Parse)]);

    public static RouteEntry Route(string net, int len, string hop, ulong luid = 1, uint routeMetric = 0, bool? persistent = null, int protocol = 3) =>
        new(IPAddress.Parse(net), len, IPAddress.Parse(hop), (uint)luid, luid, routeMetric, 25, protocol, persistent, 0);

    public static NetworkSnapshot Snapshot(IEnumerable<AdapterInfo>? adapters = null, IEnumerable<RouteEntry>? routes = null, DateTimeOffset? at = null) =>
        new(NetworkSnapshot.CurrentSchemaVersion, at ?? new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), "TESTPC",
            [.. adapters ?? [Adapter(1)]], [.. routes ?? [Route("0.0.0.0", 0, "192.168.1.1")]], []);
}
