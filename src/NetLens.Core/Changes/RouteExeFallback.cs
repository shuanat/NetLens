using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace NetLens.Core.Changes;

/// <summary>
/// A fallback for persistent IPv4 routes. On Windows build 26300 the CIM method MSFT_NetRoute.Create
/// gives "Invalid parameter PolicyStore PersistentStore" for PersistentStore, but <c>route.exe -p</c> works.
/// The cause is not confirmed. This class runs <c>route.exe</c> from the system folder. It uses no shell.
/// The arguments are only numbers and IPv4 addresses that <see cref="ChangeValidator"/> checked.
/// </summary>
internal static class RouteExeFallback
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    public static string ExePath => Path.Combine(Environment.SystemDirectory, "route.exe");

    /// <summary>The arguments of <c>route -p add</c>. Only IPv4 is possible.</summary>
    public static IReadOnlyList<string> AddArguments(AddRouteOperation op, uint interfaceIndex) =>
    [
        "-p", "add", Text(op.Destination), "mask", Mask(op.PrefixLength), Text(op.NextHop),
        "metric", op.RouteMetric.ToString(CultureInfo.InvariantCulture), "if", interfaceIndex.ToString(CultureInfo.InvariantCulture),
    ];

    /// <summary>The arguments of <c>route -p delete</c>. Only IPv4 is possible.</summary>
    public static IReadOnlyList<string> DeleteArguments(DeleteRouteOperation op, uint interfaceIndex) =>
    [
        "-p", "delete", Text(op.Destination), "mask", Mask(op.PrefixLength), Text(op.NextHop),
        "if", interfaceIndex.ToString(CultureInfo.InvariantCulture),
    ];

    /// <summary>
    /// Change the metric of a persistent route: delete it and add it with the new metric.
    /// <c>route.exe</c> changes ActiveStore and PersistentStore together.
    /// </summary>
    public static void Update(UpdateRouteOperation op, uint interfaceIndex)
    {
        Run(DeleteArguments(new DeleteRouteOperation(op.InterfaceLuid, op.Destination, op.PrefixLength, op.NextHop, true), interfaceIndex));
        Run(AddArguments(new AddRouteOperation(op.InterfaceLuid, op.Destination, op.PrefixLength, op.NextHop, op.NewRouteMetric, true), interfaceIndex));
    }

    public static void Run(IReadOnlyList<string> arguments)
    {
        var info = new ProcessStartInfo(ExePath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            info.ArgumentList.Add(argument);
        }

        using var process = Process.Start(info) ?? throw new InvalidOperationException("Windows did not start route.exe.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(Timeout))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("route.exe did not end in 15 seconds.");
        }

        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException($"route.exe returned {process.ExitCode}: {(output.Result + error.Result).Trim()}");
        }
    }

    private static string Text(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork
            ? address.ToString()
            : throw new InvalidOperationException("The fallback supports IPv4 only.");

    private static string Mask(int prefixLength)
    {
        if (prefixLength is < 0 or > 32)
        {
            throw new ArgumentOutOfRangeException(nameof(prefixLength));
        }

        var mask = prefixLength == 0 ? 0u : uint.MaxValue << (32 - prefixLength);
        return new IPAddress([(byte)(mask >> 24), (byte)(mask >> 16), (byte)(mask >> 8), (byte)mask]).ToString();
    }
}
