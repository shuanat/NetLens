# Stand program

This program runs the change scenarios of NetLens on a test virtual machine (T-06 and T-07 of the test plan).
It is not part of `NetLens.slnx` and it does not run in `dotnet test` or in CI.

## Warning
The program changes the network. Run it only on a virtual machine that you can restore from a checkpoint.
It stops if the machine variable `NETLENS_STAND` is not `1`.

## Stand
- A Windows virtual machine with a checkpoint.
- A second adapter named `Ethernet 2` on a private switch, with the static address `198.51.100.10/24`.
- Use only the TEST-NET ranges `198.51.100.0/24` and `203.0.113.0/24`.

## Run
1. Publish `NetLens.Helper` and this program (self-contained, win-x64) into one folder on the virtual machine.
2. Set `NETLENS_STAND=1` as a machine variable in the virtual machine.
3. Start the program in the session of a normal user: `Stand.exe <mode>`.

| Mode | What it does |
|------|--------------|
| `s1` | Add an active route and keep it. |
| `cleanup` | Delete the active route. |
| `s2` | Add a persistent route and roll it back. |
| `s2a` | Add an active route and roll it back. |
| `s2p`, `s2d` | Add a persistent route and keep it. Delete it. |
| `upd` | Add, change the metric of, and delete a persistent route. |
| `hold` | Add an active route with a 15 s timer. Then end the program to test the automatic rollback. |
| `s4` | Change the metric, MTU, DNS, and static IP. Enable DHCP. Restore from the snapshot. |

After each mode, compare `Get-NetRoute -PolicyStore ActiveStore` and `-PolicyStore PersistentStore` with the output.
