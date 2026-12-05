// This program changes the network. Run it only on a test virtual machine, never on a work machine.
// It uses the same classes as the window (ChangePlanner, ChangeSession, HelperClient). Read README.md first.
// Set the machine variable NETLENS_STAND=1 in the virtual machine. Without it, the program stops.
using System.Net;
using System.Net.Sockets;
using NetLens.Core;
using NetLens.Core.Changes;
using NetLens.Core.Changes.Ipc;
using NetLens.Core.Export;
using NetLens.Core.Models;
using NetLens.Core.Reading;

if (Environment.GetEnvironmentVariable("NETLENS_STAND") != "1")
{
    Console.Error.WriteLine("Refused: NETLENS_STAND is not 1. This program changes the network. Run it only on the test virtual machine.");
    return 2;
}

var builder = new NetworkSnapshotBuilder(new IpHelperAdapterReader(), new PersistentAwareRouteReader(new IpHelperRouteReader(), new CimPersistentRouteSource()));
var snapshots = new SnapshotStore(SnapshotStore.DefaultDirectory);
var journal = new ChangeJournal(ChangeJournal.DefaultPath);
NetworkSnapshot Read() => builder.CaptureTolerant().Snapshot;
void P(string s) => Console.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {s}");

var mode = args.Length > 0 ? args[0] : "";
var snap0 = Read();
var test = snap0.Adapters.First(a => a.Name == "Ethernet 2");
var luid = test.InterfaceLuid;
P($"mode={mode} adapter={test.Name} luid={luid} idx={test.InterfaceIndex} admin={System.Security.Principal.WindowsIdentity.GetCurrent().Name}");
var dest = IPAddress.Parse("203.0.113.0");
var hop = IPAddress.Parse("198.51.100.1");

async Task<ExecutionResult?> Run(string label, IReadOnlyList<NetworkOperation> ops, int autoSec, string action)
{
    P($"--- {label}");
    var before = Read();
    var plan = ChangePlanner.Plan(before, ops);
    foreach (var c in plan.PreviewCommands) P($"  cmd: {c}");
    foreach (var i in plan.Issues) P($"  issue: {i.Severity} {i.Message.English}");
    var session = new ChangeSession(snapshots, journal, HelperClient.LaunchAsync);
    session.StateChanged += s => P($"  state -> {s}");
    var start = await session.StartAsync(before, plan, TimeSpan.FromSeconds(autoSec), CancellationToken.None);
    P($"  start: {start.Outcome} {start.Message?.English}");
    if (start.Outcome != SessionStartOutcome.Started) return null;
    P("APPLIED");
    if (session.State is ExecutionState.Failed or ExecutionState.RolledBack or ExecutionState.AutoRolledBack or ExecutionState.Confirmed) action = "wait";
    switch (action)
    {
        case "confirm": await session.ConfirmAsync(); break;
        case "rollback": await session.RollbackAsync(); break;
        case "hold": await Task.Delay(TimeSpan.FromMinutes(5)); break;
        case "wait": break;
    }
    var r = await session.Completion;
    P($"  result: {r.State} applied={r.AppliedCount} err={r.ApplyError?.English} rollbackIncomplete={r.RollbackIncomplete} rbErrors={string.Join("|", r.RollbackErrors.Select(e => e.English))} journalError={session.JournalError}");
    return r;
}

void Routes(string tag) => P($"  [{tag}] routes 203.0.113.0/24: " + string.Join(" ; ", Read().Routes.Where(r => r.DestinationPrefix == "203.0.113.0/24").Select(r => $"{r.DestinationPrefix} via {r.NextHop} metric {r.RouteMetric} persistent={r.IsPersistent}")));

AddRouteOperation Add(bool persistent) => new(luid, dest, 24, hop, 50, persistent);

switch (mode)
{
    case "s1":
        Routes("before");
        await Run("S1 active route + keep", [Add(false)], 600, "confirm");
        Routes("after confirm");
        break;
    case "s2":
        Routes("before");
        await Run("S2/T-06 persistent route + manual rollback", [Add(true)], 600, "rollback");
        Routes("after rollback");
        break;
    case "s2a":
        Routes("before");
        await Run("S2a/T-06 active route + manual rollback", [Add(false)], 600, "rollback");
        Routes("after rollback");
        break;
    case "s2p":
        await Run("S2p persistent route + keep", [Add(true)], 600, "confirm");
        break;
    case "s2d":
        await Run("S2d delete persistent route", [new DeleteRouteOperation(luid, dest, 24, hop, true)], 600, "confirm");
        break;
    case "upd":
        await Run("U1 add persistent", [Add(true)], 600, "confirm");
        Routes("after add");
        await Run("U2 update metric of the persistent route to 70", [new UpdateRouteOperation(luid, dest, 24, hop, 70, true)], 600, "confirm");
        Routes("after update");
        await Run("U3 delete persistent", [new DeleteRouteOperation(luid, dest, 24, hop, true)], 600, "confirm");
        Routes("after delete");
        break;
    case "hold":
        Routes("before");
        await Run("S3/T-07 active route, 15 s timer, UI killed", [Add(false)], 15, "hold");
        break;
    case "cleanup":
        await Run("cleanup delete", [new DeleteRouteOperation(luid, dest, 24, hop, false)], 600, "confirm");
        Routes("after");
        break;
    case "s4":
        var start0 = Read();
        P($"  start state: v4metric={test.Ipv4?.Metric} mtu={test.Ipv4?.Mtu}");
        await Run("S4a metric 55", [new SetInterfaceMetricOperation(luid, AddressFamily.InterNetwork, 55)], 600, "confirm");
        await Run("S4b mtu 1400", [new SetInterfaceMtuOperation(luid, AddressFamily.InterNetwork, 1400)], 600, "confirm");
        await Run("S4c dns", [new SetDnsServersOperation(luid, [IPAddress.Parse("198.51.100.53")])], 600, "confirm");
        await Run("S4d static ip", [new SetStaticIpOperation(luid, [new AddressAndPrefix(IPAddress.Parse("198.51.100.20"), 24)], hop)], 600, "confirm");
        await Run("S4e dhcp", [new EnableDhcpOperation(luid)], 600, "confirm");
        var cur = Read();
        var ops = SnapshotRestorePlanner.Build(cur, start0);
        P($"  restore ops: {ops.Count}");
        if (ops.Count > 0) await Run("S4f restore to start snapshot", ops, 600, "confirm");
        var end = Read().Adapters.First(a => a.InterfaceLuid == luid);
        P($"  end state: v4metric={end.Ipv4?.Metric} mtu={end.Ipv4?.Mtu} addrs={string.Join(",", end.Addresses.Select(a => a.Address + "/" + a.PrefixLength))} dns={string.Join(",", end.DnsServers)}");
        break;
}
P("EXIT");
return 0;
