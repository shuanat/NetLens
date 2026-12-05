using System.Net;
using System.Net.Sockets;
using System.Text.Json.Serialization;

namespace NetLens.Core.Changes;

/// <summary>An IPv4 address with its prefix length.</summary>
public sealed record AddressAndPrefix(IPAddress Address, int PrefixLength);

/// <summary>
/// One change to the network. The operation names its target by InterfaceLuid.
/// The planner and the helper treat an operation as data only. They never run text from it.
/// </summary>
[JsonPolymorphic(TypeDiscriminatorPropertyName = "op", UnknownDerivedTypeHandling = JsonUnknownDerivedTypeHandling.FailSerialization)]
[JsonDerivedType(typeof(AddRouteOperation), "addRoute")]
[JsonDerivedType(typeof(UpdateRouteOperation), "updateRoute")]
[JsonDerivedType(typeof(DeleteRouteOperation), "deleteRoute")]
[JsonDerivedType(typeof(SetInterfaceMetricOperation), "setMetric")]
[JsonDerivedType(typeof(SetInterfaceMtuOperation), "setMtu")]
[JsonDerivedType(typeof(SetDnsServersOperation), "setDns")]
[JsonDerivedType(typeof(SetStaticIpOperation), "setStaticIp")]
[JsonDerivedType(typeof(EnableDhcpOperation), "enableDhcp")]
public abstract record NetworkOperation(ulong InterfaceLuid);

/// <summary>Add a route. <paramref name="IsPersistent"/> selects PersistentStore (true) or ActiveStore (false).</summary>
public sealed record AddRouteOperation(
    ulong InterfaceLuid, IPAddress Destination, int PrefixLength, IPAddress NextHop, uint RouteMetric, bool IsPersistent)
    : NetworkOperation(InterfaceLuid);

/// <summary>Change the metric of a route that exists. The key is destination, prefix, next hop, and interface.</summary>
public sealed record UpdateRouteOperation(
    ulong InterfaceLuid, IPAddress Destination, int PrefixLength, IPAddress NextHop, uint NewRouteMetric, bool IsPersistent)
    : NetworkOperation(InterfaceLuid);

/// <summary>Delete a route that exists.</summary>
public sealed record DeleteRouteOperation(
    ulong InterfaceLuid, IPAddress Destination, int PrefixLength, IPAddress NextHop, bool IsPersistent)
    : NetworkOperation(InterfaceLuid);

/// <summary>Set the interface metric. A null metric turns on the automatic metric.</summary>
public sealed record SetInterfaceMetricOperation(ulong InterfaceLuid, AddressFamily Family, uint? Metric)
    : NetworkOperation(InterfaceLuid);

/// <summary>Set the MTU of an interface.</summary>
public sealed record SetInterfaceMtuOperation(ulong InterfaceLuid, AddressFamily Family, uint Mtu)
    : NetworkOperation(InterfaceLuid);

/// <summary>Replace the DNS server list. An empty list resets the DNS servers.</summary>
public sealed record SetDnsServersOperation(ulong InterfaceLuid, IReadOnlyList<IPAddress> Servers)
    : NetworkOperation(InterfaceLuid);

/// <summary>Replace the IPv4 addresses and the IPv4 gateway of an interface with a static configuration.</summary>
public sealed record SetStaticIpOperation(ulong InterfaceLuid, IReadOnlyList<AddressAndPrefix> Addresses, IPAddress? Gateway)
    : NetworkOperation(InterfaceLuid);

/// <summary>Switch the IPv4 configuration of an interface to DHCP.</summary>
public sealed record EnableDhcpOperation(ulong InterfaceLuid) : NetworkOperation(InterfaceLuid);
