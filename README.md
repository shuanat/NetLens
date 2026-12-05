# NetLens

NetLens is a Windows application. It shows and analyzes the local network: adapters, route tables, and the path of a packet.

## What NetLens does
- It shows a list of network adapters: state, MAC address, metrics, MTU, addresses, gateways, and DNS servers.
- It shows the IPv4 and IPv6 route tables. You can sort and filter the tables.
- It answers the question "Where does the packet go?". It shows the route that Windows selects, the adapter, the source IP address, the reason, and the other candidate routes.
- It shows warnings: more than one default route, routes on an inactive interface, and subnets that overlap. The warnings also cover WSL, Docker, Hyper-V, and VPN adapters.
- It exports the state to JSON and to text.
- It changes network settings: routes (active and persistent), interface metric, MTU, DNS servers, static IPv4 address, and DHCP.
- It watches the network on the tab "Monitoring". It shows a chart of traffic for each adapter and ping probes to the gateway, the DNS servers, or any host. It also shows the TCP and UDP connections with the process of each, and a list of system events.
- The tables of adapters and routes refresh when Windows reports a change.
- The user interface is in English, Ukrainian, Russian, French, German, and Spanish.

## How a change works
1. You choose a change. NetLens shows a preview of the commands and the expected difference.
2. NetLens saves a snapshot of the old state. You can restore the network from a snapshot later.
3. Windows shows the UAC prompt. NetLens starts a small helper program (`NetLens.Helper.exe`) with administrator rights. The helper makes the change.
4. NetLens starts an automatic rollback timer. Click "Keep the change" to stop the timer. If you do not click, or if the window closes, the helper rolls the change back.
5. NetLens writes every change to a journal.

The window runs without administrator rights. NetLens does not send data to the network.

## What the program sends to the network
NetLens does not send data to the network by itself. It sends ping packets only after you add a target and click "Start" on the tab "Monitoring". The program does not start any probe at launch. All functions of this tab work without administrator rights.

## Security note
- Keep NetLens in a folder that a normal user cannot change, for example `C:\Program Files\NetLens`. If another program can replace `NetLens.Helper.exe`, that program gets administrator rights after you accept the UAC prompt.
- NetLens does not sign its files yet. The owner plans to sign them before the first stable release.
- On Windows 11 build 26300, Windows refuses persistent routes in its CIM interface. NetLens then uses `route.exe` for IPv4 routes. Persistent IPv6 routes do not work on this build.

## Project structure
- `src/NetLens.Core` reads the network state (IP Helper API), analyzes it, and exports it. It has no user interface.
- `src/NetLens.Helper` is the helper program that runs with administrator rights and makes the changes.
- `src/NetLens.App` is the WPF user interface.
- `tests/NetLens.Tests` has the unit tests and the integration tests. The integration tests read the real system.
- `tests/Stand` is a program for the change scenarios on a test virtual machine. Do not run it on a work machine.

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
