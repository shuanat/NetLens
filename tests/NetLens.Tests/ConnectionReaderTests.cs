using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using NetLens.Core.Monitoring;

namespace NetLens.Tests;

public class ConnectionReaderTests
{
    private static readonly Dictionary<uint, string> Names = new() { [4242] = "app.exe" };

    private static byte[] Table(uint count, params byte[][] rows)
    {
        var buffer = new byte[4 + rows.Sum(r => r.Length)];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, count);
        var at = 4;
        foreach (var r in rows)
        {
            r.CopyTo(buffer, at);
            at += r.Length;
        }

        return buffer;
    }

    private static byte[] Tcp4Row(uint state, string local, ushort localPort, string remote, ushort remotePort, uint pid)
    {
        var row = new byte[ConnectionTables.Tcp4Row];
        BinaryPrimitives.WriteUInt32LittleEndian(row, state);
        IPAddress.Parse(local).TryWriteBytes(row.AsSpan(4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(8), localPort);
        IPAddress.Parse(remote).TryWriteBytes(row.AsSpan(12), out _);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(16), remotePort);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(20), pid);
        return row;
    }

    [Fact]
    public void ParseTcp4_ReadsAddressesPortsStateAndProcessName()
    {
        var table = Table(1, Tcp4Row(5, "192.0.2.10", 51000, "198.51.100.7", 443, 4242));

        var c = Assert.Single(ConnectionTables.ParseTcp4(table, Names));

        Assert.Equal("TCP", c.Protocol);
        Assert.Equal(IPAddress.Parse("192.0.2.10"), c.LocalAddress);
        Assert.Equal(51000, c.LocalPort);
        Assert.Equal(IPAddress.Parse("198.51.100.7"), c.RemoteAddress);
        Assert.Equal(443, c.RemotePort);
        Assert.Equal(TcpState.Established, c.State);
        Assert.Equal(4242u, c.ProcessId);
        Assert.Equal("app.exe", c.ProcessName);
    }

    [Fact]
    public void ParseTcp6_ReadsScopeAndPorts()
    {
        var row = new byte[ConnectionTables.Tcp6Row];
        IPAddress.Parse("fe80::1").TryWriteBytes(row.AsSpan(0), out _);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(16), 7);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(20), 8080);
        IPAddress.Parse("2001:db8::2").TryWriteBytes(row.AsSpan(24), out _);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(44), 443);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(48), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(52), 4242);

        var c = Assert.Single(ConnectionTables.ParseTcp6(Table(1, row), Names));

        Assert.True(c.IsIPv6);
        Assert.Equal(7, c.LocalAddress.ScopeId);
        Assert.Equal(8080, c.LocalPort);
        Assert.Equal(443, c.RemotePort);
        Assert.Equal(TcpState.Listen, c.State);
        Assert.Equal("app.exe", c.ProcessName);
    }

    [Fact]
    public void ParseUdp4_HasNoRemoteAddress()
    {
        var row = new byte[ConnectionTables.Udp4Row];
        IPAddress.Parse("0.0.0.0").TryWriteBytes(row.AsSpan(0), out _);
        BinaryPrimitives.WriteUInt16BigEndian(row.AsSpan(4), 5353);
        BinaryPrimitives.WriteUInt32LittleEndian(row.AsSpan(8), 99);

        var c = Assert.Single(ConnectionTables.ParseUdp4(Table(1, row), Names));

        Assert.Equal("UDP", c.Protocol);
        Assert.Null(c.RemoteAddress);
        Assert.Equal(5353, c.LocalPort);
        Assert.Equal(string.Empty, c.ProcessName);
    }

    [Fact]
    public void Parse_CountLargerThanTheBuffer_ReadsOnlyWhatFits()
    {
        var table = Table(1000, Tcp4Row(2, "192.0.2.1", 1, "0.0.0.0", 0, 1));

        Assert.Single(ConnectionTables.ParseTcp4(table, Names));
        Assert.Empty(ConnectionTables.ParseTcp4(new byte[2], Names));
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Live_OwnListenerAndClient_AreFoundWithTheOwnProcess()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;
        using var client = new TcpClient();
        client.Connect(IPAddress.Loopback, port);
        using var accepted = listener.AcceptTcpClient();
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var udpPort = (ushort)((IPEndPoint)udp.Client.LocalEndPoint!).Port;

        var all = new ConnectionReader().Read();

        var me = (uint)Environment.ProcessId;
        var expectedName = Path.GetFileName(Environment.ProcessPath)!;
        var listen = Assert.Single(all, c => c.Protocol == "TCP" && c.LocalPort == port && c.State == TcpState.Listen);
        Assert.Equal(me, listen.ProcessId);
        Assert.Equal(expectedName, listen.ProcessName, ignoreCase: true);
        Assert.Contains(all, c => c.Protocol == "TCP" && c.RemotePort == port && c.State == TcpState.Established && c.ProcessId == me);
        Assert.Contains(all, c => c.Protocol == "UDP" && c.LocalPort == udpPort && c.ProcessId == me);
    }

    [Fact]
    [Trait("Category", "Integration")]
    public void Live_ReadDoesNotLeakHandles()
    {
        var reader = new ConnectionReader();
        reader.Read();
        using var process = Process.GetCurrentProcess();

        // Other tests run in the same process at the same time and open handles too. This noise comes and goes.
        // A real leak (one handle for each read) gives 200 or more in every attempt.
        var growth = new List<int>();
        for (var attempt = 0; attempt < 3; attempt++)
        {
            process.Refresh();
            var before = process.HandleCount;
            for (var i = 0; i < 200; i++)
            {
                reader.Read();
            }

            process.Refresh();
            growth.Add(process.HandleCount - before);
            if (growth[^1] < 100)
            {
                return;
            }
        }

        Assert.Fail("Handles grew by " + string.Join(", ", growth) + " in 3 attempts.");
    }
}
