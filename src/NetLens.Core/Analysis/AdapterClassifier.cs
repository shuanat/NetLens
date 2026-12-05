using NetLens.Core.Models;

namespace NetLens.Core.Analysis;

public enum AdapterCategory
{
    Physical,
    Wsl,
    Docker,
    HyperV,
    Vpn,
    VirtualOther,
    Loopback,
}

/// <summary>Чистая эвристика определения категории адаптера по имени, описанию и типу. Список ключевых слов пополняется.</summary>
public static class AdapterClassifier
{
    private const uint IfTypeLoopback = 24;
    private const uint IfTypeTunnel = 131;

    private static readonly string[] VpnKeywords =
    [
        "vpn", "tap-windows", "wintun", "wireguard", "openvpn", "tailscale", "zerotier",
        "anyconnect", "globalprotect", "pangp", "fortinet", "surfshark", "nordlynx", "proton",
    ];

    private static readonly string[] VirtualKeywords = ["vmware", "virtualbox", "host-only", "vmnet", "virtual"];

    public static AdapterCategory Classify(AdapterInfo adapter)
    {
        ArgumentNullException.ThrowIfNull(adapter);
        return Classify(adapter.Name, adapter.Description, adapter.InterfaceType);
    }

    public static AdapterCategory Classify(string name, string description, uint interfaceType)
    {
        var text = $"{name} {description}".ToLowerInvariant();
        if (interfaceType == IfTypeLoopback || text.Contains("loopback", StringComparison.Ordinal))
        {
            return AdapterCategory.Loopback;
        }

        if (text.Contains("wsl", StringComparison.Ordinal))
        {
            return AdapterCategory.Wsl;
        }

        if (text.Contains("docker", StringComparison.Ordinal))
        {
            return AdapterCategory.Docker;
        }

        if (VpnKeywords.Any(k => text.Contains(k, StringComparison.Ordinal)))
        {
            return AdapterCategory.Vpn;
        }

        if (text.Contains("hyper-v", StringComparison.Ordinal) || text.Contains("vethernet", StringComparison.Ordinal))
        {
            return AdapterCategory.HyperV;
        }

        if (VirtualKeywords.Any(k => text.Contains(k, StringComparison.Ordinal)) || interfaceType == IfTypeTunnel)
        {
            return AdapterCategory.VirtualOther;
        }

        return AdapterCategory.Physical;
    }

    /// <summary>Категории, которые чаще всего создают конфликт подсетей (WSL, Docker, Hyper-V, VPN).</summary>
    public static bool IsConflictProne(AdapterCategory category) =>
        category is AdapterCategory.Wsl or AdapterCategory.Docker or AdapterCategory.HyperV or AdapterCategory.Vpn;
}
