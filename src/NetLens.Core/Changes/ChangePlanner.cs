using System.Globalization;
using System.Net;
using System.Net.Sockets;
using NetLens.Core.Models;

namespace NetLens.Core.Changes;

/// <summary>The result of planning: what will change, how to undo it, and what the result will look like.</summary>
/// <param name="Operations">The operations to run, in order.</param>
/// <param name="RollbackOperations">The operations that restore the old state, in the order to run them.</param>
/// <param name="PreviewCommands">Text for the user (F-12). The program does not run this text.</param>
/// <param name="ExpectedDiff">The difference between the snapshot and the expected state after the operations.</param>
/// <param name="Issues">Errors and warnings from the validator and the planner.</param>
/// <param name="StepRollbacks">The inverse of each operation. Item i undoes operation i. An item is null if the old state is not known.</param>
public sealed record ChangePlan(
    IReadOnlyList<NetworkOperation> Operations,
    IReadOnlyList<NetworkOperation> RollbackOperations,
    IReadOnlyList<string> PreviewCommands,
    SnapshotDiffResult ExpectedDiff,
    IReadOnlyList<ValidationIssue> Issues,
    IReadOnlyList<NetworkOperation?> StepRollbacks)
{
    public bool HasErrors => Issues.Any(i => i.Severity == Severity.Error);
}

/// <summary>
/// Builds a <see cref="ChangePlan"/> from a snapshot and a list of operations. It does not write to the network.
/// Each operation is checked against the state that the earlier operations leave.
/// </summary>
public static class ChangePlanner
{
    public static ChangePlan Plan(NetworkSnapshot before, IReadOnlyList<NetworkOperation> operations)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(operations);

        var issues = new List<ValidationIssue>();
        if (operations.Count == 0)
        {
            issues.Add(new ValidationIssue(-1, Severity.Error, "The plan has no operations."));
        }
        else if (operations.Count > ChangeValidator.MaxOperations)
        {
            issues.Add(new ValidationIssue(-1, Severity.Error, $"The plan can have {ChangeValidator.MaxOperations} operations at most."));
        }

        var rollback = new List<NetworkOperation>();
        var steps = new List<NetworkOperation?>();
        var preview = new List<string>();
        var state = before;

        if (!issues.Any(i => i.Severity == Severity.Error))
        {
            for (var i = 0; i < operations.Count; i++)
            {
                var found = ChangeValidator.Validate(operations[i], state, i);
                issues.AddRange(found);
                if (found.Any(x => x.Severity == Severity.Error))
                {
                    break;
                }

                preview.Add(Describe(operations[i], state));
                var inverse = Inverse(operations[i], state);
                steps.Add(inverse);
                if (inverse is null)
                {
                    issues.Add(new ValidationIssue(i, Severity.Warning, "The program cannot restore the old state of this change. Roll back by hand."));
                }
                else
                {
                    rollback.Insert(0, inverse);
                }

                state = SnapshotSimulator.Apply(state, operations[i]);
            }
        }

        var hasErrors = issues.Any(i => i.Severity == Severity.Error);
        return new ChangePlan(
            [.. operations],
            hasErrors ? [] : rollback,
            hasErrors ? [] : preview,
            hasErrors ? SnapshotDiff.Compare(before, before) : SnapshotDiff.Compare(before, state),
            issues,
            hasErrors ? [] : steps);
    }

    /// <summary>The operation that undoes <paramref name="operation"/>. Null if the old state is not known.</summary>
    internal static NetworkOperation? Inverse(NetworkOperation operation, NetworkSnapshot before)
    {
        var adapter = before.Adapters.First(a => a.InterfaceLuid == operation.InterfaceLuid);
        switch (operation)
        {
            case AddRouteOperation add:
                return new DeleteRouteOperation(add.InterfaceLuid, add.Destination, add.PrefixLength, add.NextHop, add.IsPersistent);

            case UpdateRouteOperation update:
            {
                var old = ChangeValidator.FindRoute(before, update.InterfaceLuid, update.Destination, update.PrefixLength, update.NextHop)!;
                return update with { NewRouteMetric = old.RouteMetric };
            }

            case DeleteRouteOperation delete:
            {
                var old = ChangeValidator.FindRoute(before, delete.InterfaceLuid, delete.Destination, delete.PrefixLength, delete.NextHop)!;
                return new AddRouteOperation(delete.InterfaceLuid, delete.Destination, delete.PrefixLength, delete.NextHop, old.RouteMetric, delete.IsPersistent);
            }

            case SetInterfaceMetricOperation metric:
            {
                var stack = metric.Family == AddressFamily.InterNetwork ? adapter.Ipv4! : adapter.Ipv6!;
                return metric with { Metric = stack.UseAutomaticMetric ? null : stack.Metric };
            }

            case SetInterfaceMtuOperation mtu:
                return mtu with { Mtu = (mtu.Family == AddressFamily.InterNetwork ? adapter.Ipv4! : adapter.Ipv6!).Mtu };

            case SetDnsServersOperation dns:
                // shortcut: the model does not say if the DNS servers came from DHCP. The rollback sets them as a static list.
                // Remove this limit when the reader reports the DNS origin.
                return dns with { Servers = [.. adapter.DnsServers] };

            case SetStaticIpOperation or EnableDhcpOperation:
                return RestoreIpv4(adapter);

            default:
                return null;
        }
    }

    /// <summary>The operation that restores the whole IPv4 mode of an adapter: DHCP, or the static addresses and the gateway.</summary>
    private static NetworkOperation? RestoreIpv4(AdapterInfo adapter)
    {
        var v4 = adapter.Addresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork).ToList();
        if (v4.Any(a => a.IsDhcp))
        {
            return new EnableDhcpOperation(adapter.InterfaceLuid);
        }

        if (v4.Count == 0)
        {
            return null;
        }

        return new SetStaticIpOperation(
            adapter.InterfaceLuid,
            [.. v4.Select(a => new AddressAndPrefix(a.Address, a.PrefixLength))],
            adapter.Gateways.FirstOrDefault(g => g.AddressFamily == AddressFamily.InterNetwork));
    }

    /// <summary>One line of text for the preview (F-12). It looks like a PowerShell command, but the program never runs it.</summary>
    internal static string Describe(NetworkOperation operation, NetworkSnapshot state)
    {
        var name = state.Adapters.First(a => a.InterfaceLuid == operation.InterfaceLuid).Name;
        string Store(bool persistent) => persistent ? "PersistentStore (also ActiveStore)" : "ActiveStore";
        string Num(uint n) => n.ToString(CultureInfo.InvariantCulture);
        string Family(AddressFamily f) => f == AddressFamily.InterNetwork ? "IPv4" : "IPv6";

        return operation switch
        {
            AddRouteOperation o => $"New-NetRoute -DestinationPrefix {o.Destination}/{o.PrefixLength} -NextHop {o.NextHop} -InterfaceAlias '{name}' -RouteMetric {Num(o.RouteMetric)} -PolicyStore {Store(o.IsPersistent)}",
            UpdateRouteOperation o => $"Set-NetRoute -DestinationPrefix {o.Destination}/{o.PrefixLength} -NextHop {o.NextHop} -InterfaceAlias '{name}' -RouteMetric {Num(o.NewRouteMetric)} -PolicyStore {Store(o.IsPersistent)}",
            DeleteRouteOperation o => $"Remove-NetRoute -DestinationPrefix {o.Destination}/{o.PrefixLength} -NextHop {o.NextHop} -InterfaceAlias '{name}' -PolicyStore {Store(o.IsPersistent)}",
            SetInterfaceMetricOperation o => o.Metric is null
                ? $"Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily {Family(o.Family)} -AutomaticMetric Enabled"
                : $"Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily {Family(o.Family)} -AutomaticMetric Disabled -InterfaceMetric {Num(o.Metric.Value)}",
            SetInterfaceMtuOperation o => $"Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily {Family(o.Family)} -NlMtuBytes {Num(o.Mtu)}",
            SetDnsServersOperation o => o.Servers.Count == 0
                ? $"Set-DnsClientServerAddress -InterfaceAlias '{name}' -ResetServerAddresses"
                : $"Set-DnsClientServerAddress -InterfaceAlias '{name}' -ServerAddresses {string.Join(',', o.Servers)}",
            SetStaticIpOperation o => $"Set static IPv4 on '{name}': {string.Join(", ", o.Addresses.Select(a => $"{a.Address}/{a.PrefixLength}"))}; gateway {(o.Gateway is null ? "none" : o.Gateway.ToString())}",
            EnableDhcpOperation => $"Set-NetIPInterface -InterfaceAlias '{name}' -AddressFamily IPv4 -Dhcp Enabled",
            _ => operation.GetType().Name,
        };
    }
}
