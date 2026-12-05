using System.Globalization;
using NetLens.Core.Changes;
using NetLens.Core.Models;

namespace NetLens.Core.Firewall;

/// <summary>A rule that two states hold with different values.</summary>
public sealed record WfpRuleChange(WfpRule Before, WfpRule After);

public sealed record WfpDiff(IReadOnlyList<WfpRule> Added, IReadOnlyList<WfpRule> Removed, IReadOnlyList<WfpRuleChange> Changed)
{
    public bool IsEmpty => Added.Count == 0 && Removed.Count == 0 && Changed.Count == 0;
}

/// <summary>The result of planning a firewall change: what will change, how to undo it, and the text for the preview.</summary>
/// <param name="RollbackOperations">The operations that restore the old rules, in the order to run them.</param>
/// <param name="PreviewLines">Text for the user. The program does not run this text.</param>
/// <param name="ExpectedRules">The rules after the operations.</param>
public sealed record WfpChangePlan(
    IReadOnlyList<WfpOperation> Operations,
    IReadOnlyList<WfpOperation> RollbackOperations,
    IReadOnlyList<string> PreviewLines,
    WfpDiff Diff,
    IReadOnlyList<WfpRule> ExpectedRules,
    IReadOnlyList<ValidationIssue> Issues)
{
    public bool HasErrors => Issues.Any(i => i.Severity == Severity.Error);
}

/// <summary>Builds a <see cref="WfpChangePlan"/> from the rules and a list of operations. It does not write to the system.</summary>
public static class FirewallChangePlanner
{
    public const int MaxOperations = 50;

    public static WfpChangePlan Plan(WfpSnapshot before, IReadOnlyList<WfpOperation> operations, IReadOnlySet<ulong>? knownInterfaces = null)
    {
        ArgumentNullException.ThrowIfNull(before);
        ArgumentNullException.ThrowIfNull(operations);

        var issues = new List<ValidationIssue>();
        if (operations.Count == 0)
        {
            issues.Add(new ValidationIssue(-1, Severity.Error, Msg.Of("P.NoOps")));
        }
        else if (operations.Count > MaxOperations)
        {
            issues.Add(new ValidationIssue(-1, Severity.Error, Msg.Of("P.TooMany", MaxOperations)));
        }

        var state = before.Rules.ToList();
        var steps = new List<List<WfpOperation>>();
        var preview = new List<string>();
        var delayed = false;

        if (!issues.Any(i => i.Severity == Severity.Error))
        {
            for (var i = 0; i < operations.Count; i++)
            {
                var found = WfpValidator.Validate(operations[i], state, i, knownInterfaces);
                issues.AddRange(found);
                if (found.Any(x => x.Severity == Severity.Error))
                {
                    break;
                }

                var (undo, line, takesEffectAtKeep) = Apply(operations[i], state);
                steps.Add(undo);
                preview.Add(line);
                delayed |= takesEffectAtKeep;
            }
        }

        if (delayed && !issues.Any(i => i.Severity == Severity.Error))
        {
            issues.Add(new ValidationIssue(-1, Severity.Info, Msg.Of("F.TrialNote")));
        }

        // The undo of the last step runs first.
        var rollback = new List<WfpOperation>();
        for (var i = steps.Count - 1; i >= 0; i--)
        {
            rollback.AddRange(steps[i]);
        }

        return new WfpChangePlan(operations, rollback, preview, Diff(before.Rules, state), state, issues);
    }

    // Changes the list and returns the undo operations, the preview line, and if the effect starts at "Keep".
    private static (List<WfpOperation> Undo, string Line, bool AtKeep) Apply(WfpOperation operation, List<WfpRule> state)
    {
        switch (operation)
        {
            case AddWfpRule add:
                state.Add(add.Rule);
                return ([new RemoveWfpRule(add.Rule.Id)], "Add the rule " + Describe(add.Rule), false);
            case RemoveWfpRule remove:
            {
                var index = state.FindIndex(r => r.Id == remove.RuleId);
                var old = state[index];
                state.RemoveAt(index);
                return ([new AddWfpRule(old)], "Remove the rule " + Describe(old), true);
            }

            case ToggleWfpRule toggle:
            {
                var index = state.FindIndex(r => r.Id == toggle.RuleId);
                var old = state[index];
                state[index] = old with { Enabled = toggle.Enabled };
                return ([new ToggleWfpRule(old.Id, old.Enabled)],
                    (toggle.Enabled ? "Turn on the rule " : "Turn off the rule ") + $"\"{old.Name}\"", !toggle.Enabled);
            }

            default:
            {
                var old = state.ToList();
                state.Clear();
                return ([.. old.Select(r => new AddWfpRule(r))],
                    $"Remove all rules of NetLens ({old.Count}) and the WFP objects of NetLens (the filters, the sublayer, and the provider)", true);
            }
        }
    }

    private static WfpDiff Diff(IReadOnlyList<WfpRule> before, IReadOnlyList<WfpRule> after)
    {
        var old = before.ToDictionary(r => r.Id);
        var now = after.ToDictionary(r => r.Id);
        return new WfpDiff(
            [.. after.Where(r => !old.ContainsKey(r.Id))],
            [.. before.Where(r => !now.ContainsKey(r.Id))],
            [.. after.Where(r => old.TryGetValue(r.Id, out var b) && b != r).Select(r => new WfpRuleChange(old[r.Id], r))]);
    }

    /// <summary>One line of English text for a rule.</summary>
    public static string Describe(WfpRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var parts = new List<string>
        {
            $"{rule.Action.ToString().ToLowerInvariant()} {rule.Direction.ToString().ToLowerInvariant()} {(rule.Protocol == WfpProtocol.Any ? "traffic" : rule.Protocol.ToString().ToUpperInvariant())}",
        };
        if (rule.LocalAddress is { } la)
        {
            parts.Add($"from local address {Text(la)}");
        }

        if (rule.LocalPort is { } lp)
        {
            parts.Add($"from local port {Text(lp)}");
        }

        if (rule.RemoteAddress is { } ra)
        {
            parts.Add($"to remote address {Text(ra)}");
        }

        if (rule.RemotePort is { } rp)
        {
            parts.Add($"to remote port {Text(rp)}");
        }

        if (rule.ProgramPath is { } path)
        {
            parts.Add($"for the program {path}");
        }

        if (rule.InterfaceLuid is { } luid)
        {
            parts.Add($"on the adapter with LUID {luid.ToString(CultureInfo.InvariantCulture)}");
        }

        if (!rule.Enabled)
        {
            parts.Add("(turned off)");
        }

        return $"\"{rule.Name}\": " + string.Join(' ', parts);
    }

    private static string Text(WfpAddress a)
    {
        var hostLength = a.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? 128 : 32;
        return a.PrefixLength == hostLength ? a.Address.ToString() : $"{a.Address}/{a.PrefixLength.ToString(CultureInfo.InvariantCulture)}";
    }

    private static string Text(WfpPortRange p) =>
        p.Low == p.High ? p.Low.ToString(CultureInfo.InvariantCulture) : $"{p.Low.ToString(CultureInfo.InvariantCulture)}-{p.High.ToString(CultureInfo.InvariantCulture)}";
}
