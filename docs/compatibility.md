[qBitKeep](../README.md) / Compatibility

# Choosing a VPN and backup destination

**You can use backups without a VPN.** For port sync, first confirm that your provider offers incoming forwarding on your plan and the server you use. An adapter icon alone cannot establish that.

## Find your setup

| What you have | What to choose | What you supply |
| --- | --- | --- |
| A reserved port, such as an AirVPN reservation | [Fixed port](guide.md#fixed-port) | The active Windows tunnel name and the assigned external port. Change the saved value if the reservation changes. |
| A changing assignment, such as a PIA setup with a separate writer | [Port file](guide.md#port-file) | A trusted helper or client that continually refreshes a local file with the assigned number. qBitKeep does not install or run that helper. |
| Private Internet Access installed in its standard location | [PIA client](guide.md#pia-client) | Connected tunnel and a region with an assigned port reported by `piactl`. |
| A virtual VPN with a private NAT-PMP gateway | [NAT-PMP](guide.md#nat-pmp) | The gateway must grant matching TCP and UDP mappings for the same port on both sides. Request a fixed number or let the gateway suggest one. |
| Proton VPN for Windows with port forwarding enabled | Built-in log reader | A fresh lease in the Windows client log, an active tunnel and a compatible log format. |
| A client that only displays a changing port on screen | No automatic source until a writer is available | Avoid treating a changing assignment as a permanent reservation. |
| No incoming forwarding, or no VPN | [Backups only](../README.md#install-for-backups-only) | A private destination folder. This mode needs no Web UI credentials. |

Only NAT-PMP requests leases. All modes leave VPN sign-in to your client. The Health page guides an independent reachability check. A green check confirms a recent local match. Bind qBittorrent to the VPN interface and enable your VPN’s kill switch.

## Platform and storage

- Use a 64-bit Windows 10 or 11 desktop with Windows PowerShell 5.1 or PowerShell 7. `Setup.cmd` uses Windows PowerShell 5.1 with .NET Framework 4.8. FullLanguage mode is required. The script is unsigned and must be permitted by your Windows policy.
- Port sync expects one qBittorrent on the same PC, either under `Program Files` or [pinned by path and hash](guide.md#custom-installations). The Web UI uses HTTP. Prefer `127.0.0.1` and keep authentication enabled. Read the [VM guidance](guide.md#allow-a-vm) before sharing it.
- Pick a private folder on a supported fixed local drive. Keep complete file paths, including nested paths and staging names, within 248 characters. A cloud client can sync that folder. Network shares, links and some placeholder files are refused. Check uploads in the sync client. The [backup guide](backups.md) explains file groups, verification and recovery.
- Keep downloaded content separately. Preserving seeding progress also depends on having the original data and compatible paths.

## What has been tested

| Environment | Coverage |
| --- | --- |
| Windows Server 2022 hosted runner | Windows PowerShell 5.1 and PowerShell 7, tray and Settings, DPAPI, temporary startup shortcut, desktop host build and elevated refusal, sample backup and recovery, encrypted snapshot UI and live SQLite with a synthetic write-ahead log. |
| Linux with PowerShell 7 | Automated tests with disposable data, including a local HTTP server, interruptions and recovery. |
| qBittorrent-nox 5.1.0 and 5.3.0 on Linux | Empty test profiles, local login, port updates and readback, same-interface address repair and controlled shutdown. Windows identity and VPN state were simulated. |

A local child process exercises PIA pipe handling. A loopback UDP server tests NAT-PMP dynamic grants, delayed or missing release acknowledgements, packet loss and partial refusal. Provider responses, outage timing and interface repair use fixtures. The AirVPN and PIA screenshots use sample settings. No live VPN account or cloud upload was used in these tests. A standard-user desktop host preflight, real Windows sign-in, sleep and resume, VPN reconnection and cloud delivery depend on the PC and clients involved. See the [test details](../AUDIT.md#reproduce-the-tests) and [Windows checklist](../AUDIT.md#windows-acceptance-checklist).
