using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

public enum MapNodeKind
{
    Host,
    Adapter,
    Subnet,
    Gateway,
}

/// <summary>A box on the network map. <paramref name="Category"/> is set for adapters only.</summary>
public sealed record MapNode(string Id, MapNodeKind Kind, string Label, AdapterCategory? Category, bool HasWarning);

public sealed record MapEdge(string FromId, string ToId);

/// <summary>The map: the host, its active adapters, their subnets, and their gateways.</summary>
public sealed record NetworkMap(IReadOnlyList<MapNode> Nodes, IReadOnlyList<MapEdge> Edges);

/// <summary>Builds the data of the network map (F-08) from a snapshot. The drawing is in the UI.</summary>
public static class NetworkMapBuilder
{
    public const string HostId = "host";

    public static NetworkMap Build(NetworkSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var nodes = new List<MapNode> { new(HostId, MapNodeKind.Host, snapshot.MachineName, null, false) };
        var edges = new List<MapEdge>();
        var seen = new HashSet<string>();
        var warned = snapshot.Findings.SelectMany(f => f.RelatedInterfaceLuids).ToHashSet();

        foreach (var adapter in snapshot.Adapters.OrderBy(a => a.InterfaceIndex))
        {
            var category = AdapterClassifier.Classify(adapter);
            var addresses = adapter.Addresses.Where(a => !PrefixMath.IsSpecial(a.Address)).ToList();
            if (category == AdapterCategory.Loopback || adapter.Status != "Up" || (addresses.Count == 0 && adapter.Gateways.Count == 0))
            {
                continue;
            }

            var adapterId = $"a:{adapter.InterfaceLuid}";
            nodes.Add(new MapNode(adapterId, MapNodeKind.Adapter, adapter.Name, category, warned.Contains(adapter.InterfaceLuid)));
            edges.Add(new MapEdge(HostId, adapterId));

            foreach (var address in addresses)
            {
                var label = $"{PrefixMath.Network(address.Address, address.PrefixLength)}/{address.PrefixLength}";
                var id = "s:" + label;
                if (seen.Add(id))
                {
                    nodes.Add(new MapNode(id, MapNodeKind.Subnet, label, null, false));
                }

                edges.Add(new MapEdge(adapterId, id));
            }

            foreach (var gateway in adapter.Gateways)
            {
                var id = "g:" + gateway;
                if (seen.Add(id))
                {
                    nodes.Add(new MapNode(id, MapNodeKind.Gateway, gateway.ToString(), null, false));
                }

                edges.Add(new MapEdge(adapterId, id));
            }
        }

        return new NetworkMap(nodes, [.. edges.Distinct()]);
    }
}
