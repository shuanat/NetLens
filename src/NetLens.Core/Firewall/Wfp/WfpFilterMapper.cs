using System.Net;
using System.Net.Sockets;

namespace NetLens.Core.Firewall.Wfp;

/// <summary>The layers of the Windows Filtering Platform that NetLens uses.</summary>
public enum WfpLayer : byte
{
    ConnectV4 = 0,
    ConnectV6 = 1,
    RecvAcceptV4 = 2,
    RecvAcceptV6 = 3,
}

public enum WfpField : byte
{
    Protocol,
    LocalAddress,
    RemoteAddress,
    LocalPort,
    RemotePort,
    AppPath,
    Interface,
}

/// <summary>One condition of a filter. The program sets only the values that the field needs.</summary>
public sealed record WfpCondition(
    WfpField Field,
    byte Protocol = 0,
    IPAddress? Address = null,
    int PrefixLength = 0,
    ushort PortLow = 0,
    ushort PortHigh = 0,
    string? Path = null,
    ulong Luid = 0);

/// <summary>A filter as the engine writes it. It has no native types.</summary>
/// <param name="Weight">The weight inside the sublayer, from 0 to 15.</param>
/// <param name="ProviderData">The JSON of the rule. The service reads it back to know the rules.</param>
public sealed record WfpFilterSpec(
    Guid Key,
    string Name,
    WfpLayer Layer,
    bool Permit,
    byte Weight,
    IReadOnlyList<WfpCondition> Conditions,
    string ProviderData,
    Guid RuleId);

/// <summary>Changes the rules of NetLens to the filters of the Windows Filtering Platform. This class has no native calls.</summary>
public static class WfpFilterMapper
{
    public const byte CriticalWeight = 15;
    public const byte BlockWeight = 8;
    public const byte AllowWeight = 7;

    private const byte IcmpV4Number = 1;
    private const byte TcpNumber = 6;
    private const byte UdpNumber = 17;
    private const byte IcmpV6Number = 58;

    /// <summary>Makes the filters for one rule. A disabled rule gives no filter. A rule with no address gives one filter for each IP family.</summary>
    public static IReadOnlyList<WfpFilterSpec> Map(WfpRule rule, bool persistent)
    {
        if (!rule.Enabled)
        {
            return [];
        }

        var critical = CriticalWhitelistBuilder.IsCriticalId(rule.Id);
        var weight = critical ? CriticalWeight : rule.Action == FirewallAction.Block ? BlockWeight : AllowWeight;
        var permit = rule.Action == FirewallAction.Allow;
        var data = WfpJson.SerializeRule(rule);
        var result = new List<WfpFilterSpec>(2);
        foreach (var family in Families(rule))
        {
            var layer = (rule.Direction, family) switch
            {
                (FirewallDirection.Outbound, AddressFamily.InterNetwork) => WfpLayer.ConnectV4,
                (FirewallDirection.Outbound, _) => WfpLayer.ConnectV6,
                (_, AddressFamily.InterNetwork) => WfpLayer.RecvAcceptV4,
                _ => WfpLayer.RecvAcceptV6,
            };
            result.Add(new WfpFilterSpec(
                WfpIdentity.FilterKey(rule.Id, layer, persistent),
                rule.Name,
                layer,
                permit,
                weight,
                Conditions(rule),
                data,
                rule.Id));
        }

        return result;
    }

    private static IEnumerable<AddressFamily> Families(WfpRule rule)
    {
        var family = rule.RemoteAddress?.Address.AddressFamily ?? rule.LocalAddress?.Address.AddressFamily;
        if (family is null)
        {
            family = rule.Protocol switch
            {
                WfpProtocol.IcmpV4 => AddressFamily.InterNetwork,
                WfpProtocol.IcmpV6 => AddressFamily.InterNetworkV6,
                _ => null,
            };
        }

        if (family is { } single)
        {
            return [single];
        }

        return [AddressFamily.InterNetwork, AddressFamily.InterNetworkV6];
    }

    private static List<WfpCondition> Conditions(WfpRule rule)
    {
        var list = new List<WfpCondition>();
        var number = rule.Protocol switch
        {
            WfpProtocol.Tcp => TcpNumber,
            WfpProtocol.Udp => UdpNumber,
            WfpProtocol.IcmpV4 => IcmpV4Number,
            WfpProtocol.IcmpV6 => IcmpV6Number,
            _ => (byte)0,
        };
        if (number != 0)
        {
            list.Add(new WfpCondition(WfpField.Protocol, Protocol: number));
        }

        if (rule.LocalAddress is { } local)
        {
            list.Add(new WfpCondition(WfpField.LocalAddress, Address: local.Address, PrefixLength: local.PrefixLength));
        }

        if (rule.RemoteAddress is { } remote)
        {
            list.Add(new WfpCondition(WfpField.RemoteAddress, Address: remote.Address, PrefixLength: remote.PrefixLength));
        }

        if (rule.LocalPort is { } lp)
        {
            list.Add(new WfpCondition(WfpField.LocalPort, PortLow: (ushort)lp.Low, PortHigh: (ushort)lp.High));
        }

        if (rule.RemotePort is { } rp)
        {
            list.Add(new WfpCondition(WfpField.RemotePort, PortLow: (ushort)rp.Low, PortHigh: (ushort)rp.High));
        }

        if (rule.ProgramPath is { } path)
        {
            list.Add(new WfpCondition(WfpField.AppPath, Path: path));
        }

        if (rule.InterfaceLuid is { } luid)
        {
            list.Add(new WfpCondition(WfpField.Interface, Luid: luid));
        }

        return list;
    }
}
