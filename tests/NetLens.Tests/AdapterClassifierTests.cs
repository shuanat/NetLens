using System.Net;
using NetLens.Core.Analysis;

namespace NetLens.Tests;

public class AdapterClassifierTests
{
    [Theory]
    [InlineData("vEthernet (WSL (Hyper-V firewall))", "Hyper-V Virtual Ethernet Adapter", 6u, AdapterCategory.Wsl)]
    [InlineData("vEthernet (docker-nat)", "Hyper-V Virtual Ethernet Adapter", 6u, AdapterCategory.Docker)]
    [InlineData("vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter", 6u, AdapterCategory.HyperV)]
    [InlineData("OpenVPN Data Channel Offload for Surfshark", "OpenVPN Data Channel Offload", 6u, AdapterCategory.Vpn)]
    [InlineData("Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", 6u, AdapterCategory.VirtualOther)]
    [InlineData("VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", 6u, AdapterCategory.VirtualOther)]
    [InlineData("Ethernet", "Realtek Gaming 2.5GbE Family Controller", 6u, AdapterCategory.Physical)]
    [InlineData("Wi-Fi", "Intel(R) Wi-Fi 6 AX201", 71u, AdapterCategory.Physical)]
    [InlineData("Loopback Pseudo-Interface 1", "Software Loopback Interface 1", 24u, AdapterCategory.Loopback)]
    public void Classify(string name, string description, uint type, AdapterCategory expected) =>
        Assert.Equal(expected, AdapterClassifier.Classify(name, description, type));

    [Theory]
    [InlineData("10.0.0.0", 8, "10.1.0.0", 16, true)]
    [InlineData("10.0.0.0", 24, "10.0.1.0", 24, false)]
    [InlineData("2001:db8::", 32, "2001:db8:1::", 48, true)]
    [InlineData("10.0.0.0", 8, "2001:db8::", 32, false)]
    public void PrefixMath_Overlaps(string a, int la, string b, int lb, bool expected) =>
        Assert.Equal(expected, PrefixMath.Overlaps(IPAddress.Parse(a), la, IPAddress.Parse(b), lb));

    [Fact]
    public void PrefixMath_Network_MasksHostBits() =>
        Assert.Equal(IPAddress.Parse("192.168.1.128"), PrefixMath.Network(IPAddress.Parse("192.168.1.200"), 25));
}
