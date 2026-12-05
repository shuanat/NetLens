# NetLens

NetLens is a Windows application. It shows and analyzes the local network: adapters, route tables, and the path of a packet.

## What NetLens does (version 0.1, read only)
- It shows a list of network adapters: state, MAC address, metrics, MTU, addresses, gateways, and DNS servers.
- It shows the IPv4 and IPv6 route tables. You can sort and filter the tables.
- It answers the question "Where does the packet go?". It shows the route that Windows selects, the adapter, the source IP address, the reason, and the other candidate routes.
- It shows warnings: more than one default route, routes on an inactive interface, and subnets that overlap. The warnings also cover WSL, Docker, Hyper-V, and VPN adapters.
- It exports the state to JSON and to text.

NetLens runs without administrator rights. It does not change the network settings. It does not send data to the network.

## Project structure
- `src/NetLens.Core` reads the network state (IP Helper API), analyzes it, and exports it. It has no user interface.
- `src/NetLens.App` is the WPF user interface.
- `tests/NetLens.Tests` has the unit tests and the integration tests. The integration tests read the real system.

## Build
You need Windows 10 or Windows 11 (x64) and the .NET 10 SDK.

```
dotnet build NetLens.slnx
dotnet test NetLens.slnx
```

## License and use
- Personal, non-commercial use is free. This includes home use, hobby projects, study, and research.
- Business use is not free. This includes use on work computers. Read [COMMERCIAL.md](COMMERCIAL.md).
- The license is [PolyForm Noncommercial 1.0.0](LICENSE). The source code is available, but NetLens is not open source software.

## Contributions
Only the owner develops the code. Open an issue to report an error or to suggest an idea. Read [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, follow [SECURITY.md](SECURITY.md).
