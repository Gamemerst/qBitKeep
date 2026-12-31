[qBitKeep](../README.md) / User guide

# Settings and troubleshooting

[Verify the download](#verify-the-download) · [Other VPNs](#use-another-vpn) · [Web UI](#change-the-web-ui-address-or-port) · [Appearance](#appearance) · [Security](#security-checks) · [Health](#connection-health) · [Commands](#manual-commands) · [Troubleshooting](#troubleshooting) · [Uninstall](#uninstall)

## Verify the download

Before extracting, open PowerShell in the download folder. Get the hash of the Windows ZIP and display the release checksums.

```powershell
Get-FileHash -LiteralPath .\qBitKeep-1.4.3.zip -Algorithm SHA256 | Select-Object -ExpandProperty Hash
Get-Content -LiteralPath .\SHA256SUMS.txt
```

**Verify the outer ZIP before running anything inside.** Check a trusted copy of the build details separately from the archive. A checksum supplied only by the same download can detect corruption but cannot prove who supplied it. An attacker who changes the ZIP can also replace the launcher's embedded script hash.

Match all 64 characters against the line for `qBitKeep-1.4.3.zip` and the value on the [1.4.3 release page](https://github.com/Gamemerst/qBitKeep/releases/tag/v1.4.3). Ignore letter case. Stop if the values differ. A checksum detects a changed download. It cannot authenticate a publisher if someone replaces both the files and the hashes.

Extract the entire ZIP into a new folder. Open PowerShell in the folder that contains `qBitKeep.ps1`. You can also type `powershell` in File Explorer’s address bar and press Enter.

```powershell
Get-FileHash .\qBitKeep.ps1, .\Setup.cmd -Algorithm SHA256 | Format-List Path, Hash
```

**Expected SHA-256 for qBitKeep.ps1 in the version 1.4.3 ZIP**

```text
DC2EDC3FDC55A2A8C46FF01AB54D487854614F2AE55B8C0199F5F257F0879F3D
```

**Expected SHA-256 for Setup.cmd**

```text
F5F34F63D345964DE83E71338244FDFCBFD234D5319B11A2CE8D47DFF509D066
```

Compare both values against the [tagged 1.4.3 guide](https://github.com/Gamemerst/qBitKeep/blob/v1.4.3/docs/guide.md#verify-the-download). If either differs, stop and check the version and download source. A matching hash confirms the bytes match this copy. The source ZIP has a separate hash in `SHA256SUMS.txt`. The script is unsigned. Review the [source](../qBitKeep.ps1) and [security notes](../AUDIT.md) before running it.

### PowerShell blocks the script

A `PSSecurityException` saying the file is unsigned means PowerShell stopped before the install or upgrade started. Check the policy in the same PowerShell window.

```powershell
Get-ExecutionPolicy
Get-ExecutionPolicy -List
```

| Effective policy | What to do |
| --- | --- |
| `RemoteSigned` | Windows may have marked this copy as downloaded. After you verify the hash and review the script, right-click the extracted `qBitKeep.ps1` in Explorer and choose **Properties → Unblock → Apply** if available. Then run your chosen setup command. For an upgrade, the [version 1.4.3 block](../README.md#upgrade) performs the file check and unblock step for you. |
| `AllSigned` | This build is unsigned. Unblocking cannot supply a trusted signature. You need an approved, signed build. |
| `Restricted` | This policy prevents PowerShell scripts from running. Unblocking a file cannot change that. |

Keep managed policies in place. Do not bypass execution policy, unblock an entire folder or run as administrator to get around a block. On a managed PC, contact the administrator. If the hash differs, stop. Use the hash published for the specific version you downloaded.

### What you need

- Windows desktop with 64-bit Windows PowerShell 5.1 or PowerShell 7, WPF and permission to compile the included display helper with `Add-Type`.
- For port sync, a current qBittorrent with the v5.1-style Web API running from `%ProgramFiles%\qBittorrent\qbittorrent.exe` in your Windows session. Run one instance. See [custom installations](#custom-installations) for exceptions.
- A VPN with incoming port forwarding for port sync. [Backups only](../README.md#install-for-backups-only) can run without a VPN or Web UI.

If you used a third-party VBS launcher, stop it and check `shell:startup` for its script. Remove the launcher only after confirming it belongs to the old tool. Review the old `%TEMP%\vpn_qbittorrent_log.txt` and `%APPDATA%\qBittorrent\qBittorrent.ini.bak` for sensitive data. Change the Web UI password if the old setup enabled it. For an existing installation of qBitKeep, follow [Upgrade](../README.md#upgrade).

## Setup menu

After [checking the ZIP](#verify-the-download), double-click `Setup.cmd`. This local text menu runs Windows PowerShell 5.1. It checks the script against an embedded SHA-256 before setup and again before running it. If a downloaded file carries a Windows mark under `RemoteSigned`, review the source before typing `UNBLOCK`. Press Enter to exit without removing the mark. Under `AllSigned` or `Restricted` the launcher stops.

Use **4** for a reserved port, **5** for a local port file, **6** for PIA, **7** for NAT-PMP through the VPN, **1** for the Proton VPN client log, **2** for backups only or **3** to upgrade in place. The install options use a loopback Web UI. Use the manual setup commands for VM access, a custom file expiry, PowerShell 7 or a change of host. The setup menu needs the extracted folder. A ZIP preview cannot install the app.

## Use another VPN

First confirm that the provider forwards incoming connections. Connect the VPN, enable its kill switch and follow the [qBittorrent settings checklist](../README.md#set-up-port-sync) with your own VPN adapter. Keep qBittorrent open. The adapter must be active with one usable IPv4 address. Choose the VPN tunnel carefully. An adapter name alone cannot establish whether it carries VPN traffic.

<p align="center"><img src="screenshots/providers.png" width="540" alt="VPN source settings with icons beside AirVPN, PIA WireGuard and a custom adapter."></p>

**Already installed?** Right-click the tray icon and choose **Settings → VPN source**. Select **Fixed port**, **Port file**, **PIA client** or **NAT-PMP**, choose **List active** and click your VPN adapter to fill in its Windows name, fill in the matching fields and save. Select **Proton VPN** to return to automatic detection from the Windows client log.

**How the icons work.** qBitKeep matches familiar names such as AirVPN, PIA WireGuard and ProtonVPN on your PC. Other names get a consistent geometric symbol and color. The artwork ships with the app. Nothing is downloaded. An icon cannot confirm the provider, whether a tunnel is active or whether your plan includes port forwarding. Always check the adapter name against your VPN client.

Choosing an adapter only fills in the name. Review the source and port details before saving. **Hide ports** clears the adapter choices and hides the active adapter name and icon.

**First installation?** Use **4**, **5**, **6** or **7** in `Setup.cmd` or use one of the commands below. Run `Get-NetAdapter | Select-Object Name, Status` in PowerShell to see adapter names. Replace `My VPN` and the example values with your own. The Web UI port and forwarded port must be different numbers between 1024 and 65535.

### PIA client

In the Windows Private Internet Access app, enable **Request Port Forwarding** and connect to a region that supports it. Choose **6** and the same tunnel that qBittorrent uses. The watcher checks the local `piactl.exe` in `%ProgramFiles%\Private Internet Access` with `get connectionstate` and `get portforward`. It waits for a connected client and a valid assignment. A custom PIA installation can use [port file](#port-file) with a separate writer.

```powershell
.\qBitKeep.ps1 -Install -NativeSource PIA -VpnAdapter 'My VPN'
```

### NAT-PMP

Choose **7** only if the VPN provider expressly supports NAT-PMP on the virtual tunnel and gives you a private gateway address. **Never enter your home router.** Requests can expose an incoming port. Leave qBittorrent’s own automatic port mapping off.

Leave the port blank to request a dynamic assignment. qBitKeep starts with the current listening port and requests an external port from the gateway. If the gateway assigns a different number, qBitKeep waits for confirmation that the original TCP mapping was released, then requests the assigned number on both sides. If the gateway stays silent or changes the number again, the watcher leaves qBittorrent unchanged. Use a fixed port or a provider-maintained port file if the gateway cannot support this exchange. It only saves a listening port after TCP and UDP agree. Gateways that require permanently different internal and external ports are incompatible.

For a reserved port, choose an unused number from 1024 through 65535, separate from the Web UI. Replace the example values below. Omit `-ForwardedPort 45001` for dynamic assignment.

Requests use UDP 5351 on the tunnel. qBitKeep asks for 60 seconds, renews around halfway through the usable lease and retries dropped packets with increasing delays. A Web UI write can finish across the renewal midpoint only while the same lease has more than two seconds left on both clocks. Cleanup after partial grants is best effort. A gateway can keep a mapping until expiry even after an error or pause.

```powershell
.\qBitKeep.ps1 -Install -NativeSource PMP -VpnAdapter 'My VPN' -VpnGateway 10.2.0.1 -ForwardedPort 45001
```

### Custom installations

For a trusted nonstandard or portable Windows build, append `-ClientPath 'D:\Apps\qBittorrent\qbittorrent.exe'` to your chosen `-Install` command. Use a regular file on a fixed drive. Independently verify the source and SHA-256 before typing `TRUST`. This records the exact path and digest for the local Web UI owner. After an executable update verify and install again with the new digest. Automatic restart is unavailable for these clients. Select the actual configuration and data folders separately under Backups.

### Fixed port

Use this when your provider reserves a specific port for you, as in the [AirVPN example](screenshots/sync.png). Change the saved number if the reservation changes.

```powershell
.\qBitKeep.ps1 -Install -WebUiPort 8080 -VpnAdapter 'My VPN' -ForwardedPort 43333
```

### Port file

Use this when your VPN client or a trusted helper regularly writes the assigned number to a file. The [PIA WireGuard example](screenshots/port-file.png) assumes you have set up that writer separately. qBitKeep never runs it or contacts the provider.

```powershell
.\qBitKeep.ps1 -Install -WebUiPort 8080 -VpnAdapter 'My VPN' -PortFile 'C:\VPN\port.txt' -PortFileMaxAge 120
```

- Use a private, regular file on a fixed local drive, without links or cloud placeholders. It must contain just ASCII digits such as `43333`, optionally followed by a newline.
- The writer must update the file **after** the watcher sees the VPN connection with qBittorrent running. A file written only once before startup will leave the watcher waiting.
- **Publish the file atomically.** Write the new digits to a unique temporary file in the same folder, flush and close it, then replace the destination in one operation. For the first update, rename the temporary file into place. If the file is locked, retry the replacement. Truncating the live file can briefly expose an empty or partial port, even a different valid port.
- Refresh the file while the assignment remains valid. The default expiry is 120 seconds. Choose 15–3600 seconds, no longer than the provider’s lease. Stale or future-dated files are rejected.

**Ports match** confirms the local qBittorrent setting. Verify the forwarding assignment with the provider. Port-file mode cannot request a port or start a helper program.

## Change the Web UI address or port

Use **Settings → General**. Enter the port from **qBittorrent → Tools → Options → Web UI**, then select **Detect address** or enter the binding yourself. Detection reads local Windows information without sending credentials. **Save settings** checks that the new listener belongs to qBittorrent and checks the local login requirement.

| Who needs access? | qBittorrent binding and qBitKeep address |
| --- | --- |
| Only this PC | Keep `127.0.0.1`. This is the default. |
| A VM on a private host-only network | Use the Windows host’s private address on that adapter, such as `192.168.56.1`. |
| An existing all-interface listener | Enter `*`. The watcher still connects through `127.0.0.1`. |

The Web UI address and **Advanced → Optional IP address to bind to** serve different purposes. For the latter, **All IPv4 addresses** works on the explicitly selected VPN interface. Leaving the network interface unbound is unsafe and still fails the check.

For a first installation with a private VM adapter, use your own host address and port.

```powershell
.\qBitKeep.ps1 -Install -WebUiAddress 192.168.56.1 -WebUiPort 18181
```

Only local IPv4 HTTP endpoints are supported. Private addresses must belong to this PC and fall within `10.0.0.0/8`, `172.16.0.0/12` or `192.168.0.0/16`. For a remote or HTTPS-only Web UI, keep your existing protections and use `-PortOnly` to read the port without logging in.

> [!WARNING]
> A wildcard can expose the Web UI on every network interface. The watcher uses loopback for `*`. HTTP has no transport encryption. Anyone able to observe a guest’s HTTP session may read credentials or cookies. Use a trusted host-only network for a VM, restrict Windows Firewall to that guest and interface, and review IPv6 rules. Never forward the Web UI port through your router.

You can also update an existing installation from PowerShell. This example uses a local Web UI on port 18181 and checks every five seconds. Omitted options keep their saved values.

```powershell
.\qBitKeep.ps1 -Upgrade -WebUiAddress 127.0.0.1 -WebUiPort 18181 -PollSeconds 5
```

## Security checks

All nine requirements start enabled. In **Settings → Security**, clear just the checks you want to relax. **Save settings** shows the risk of each new exception. **Cancel** keeps the saved configuration. **Disable and save** accepts the changes. The app remembers your choices and asks again only for a newly relaxed check. **Require all** restores the checkboxes, then **Save settings** applies them.

These switches control the watcher. Change the actual Web UI settings in qBittorrent. By default qBitKeep writes only the torrent listening port. Optional address repair and restart are separate [connection recovery](#connection-recovery) controls. Removing an exception here cannot revoke access granted in qBittorrent.

| Default requirement | What a change allows | Setup option name |
| --- | --- | --- |
| Require a login from this PC | Local apps and other users could control qBittorrent without a password. | `LocalLogin` |
| Web UI IP whitelist disabled | An exempt IP can control the Web UI. A device that inherits that IP also inherits access. | `WebUIWhitelist` |
| Limit whitelist to one private IPv4 address | Larger lists and ranges can grant that access to many devices. Applies only when a whitelist is allowed. | `WhitelistScope` |
| CSRF protection enabled | Malicious sites may trigger actions through a signed-in browser. | `CSRF` |
| Host header validation enabled | DNS rebinding can expose the Web UI to malicious websites. | `HostHeader` |
| Clickjacking protection enabled | A hostile page could disguise Web UI actions. | `Clickjacking` |
| Web UI reverse proxy support disabled | A misconfigured proxy could expose access or trust forged headers. | `ReverseProxy` |
| Web UI UPnP / NAT-PMP off | The router could expose the Web UI to the internet. | `WebUPnP` |
| Torrent UPnP / NAT-PMP off | qBittorrent could open a router port outside the VPN. | `TorrentUPnP` |

[View the Windows security panel](screenshots/security.png)

For first setup, `-Install` accepts `-SkipCheck` with comma-separated names from the table. Read the risk summary and type `DISABLE` only if you accept it. `WhitelistScope` requires `WebUIWhitelist`. A new `-Install` starts with defaults unless you specify options. `-Upgrade` preserves existing choices. Standalone PowerShell sync commands use the defaults.

### Allow a VM

For ordinary access, your VM can sign in with a Web UI password. If you want the VM to skip login, keep the exception as small as possible.

1. Give the guest a reserved address on a trusted host-only network. Restrict inbound Web UI access in Windows Firewall. Keep the [watcher endpoint](#change-the-web-ui-address-or-port) on the Windows host.
2. In qBitKeep, choose **Settings → Security**. Clear **Web UI IP whitelist disabled**. Leave **Limit whitelist to one private IPv4 address** and **Require a login from this PC** checked. Select **Save settings** and review the warning.
3. In **qBittorrent → Tools → Options → Web UI**, enable the IP subnet authentication exception. Enter the guest IP alone or with `/32`. For example, `192.168.56.7/32` means just that device. Leave the localhost exception off.
4. Right-click the tray and select **Sync now**. Test the guest separately. Confirm other devices still need a password. HTTP traffic is unencrypted.

### When a range includes this PC

A `/24` covers 256 addresses. For example, `192.168.56.7/24` covers both a VM at `192.168.56.7` and its Windows host at `192.168.56.1`. Anyone who can reach the Web UI from a matching address may control qBittorrent without a password. An address shared through NAT or a proxy can represent several devices.

The watcher checks three things separately. Clearing both whitelist boxes permits a larger list. **Require a login from this PC** still stops sync if qBittorrent answers the watcher without requiring a password.

| Message | What to check |
| --- | --- |
| **Subnet includes this PC** or **This PC is whitelisted** | In qBittorrent, replace the range or host entry with the guest address and `/32` to exempt just the VM. |
| **Localhost bypass is on** | In qBittorrent’s Web UI settings, clear **Bypass authentication for clients on localhost**. For a wildcard listener (`*`) the watcher connects through `127.0.0.1`. A private LAN range alone does not cover that address. |
| **Two login exceptions** | Review both localhost bypass and the whitelist. Either can grant access on its own. |
| **Single IP limit** or **Whitelist is enabled** | Review which list restrictions you saved. If you need a subnet that excludes the watcher, clear both whitelist options and keep the local login check. |
| **Login was skipped** | The Web UI answered without a login and the watcher could not identify why. Check the address, proxy and qBittorrent settings before changing any protection. |

Select **Review security settings** on the warning to open **Settings → Security**. Opening it changes nothing. If you intend to allow passwordless access for the entire range including this PC, also clear **Require a login from this PC**, select **Save settings** and read the risk notice. Keep unrelated checks on. Use **Sync now** after saving.

<img src="screenshots/whitelist.png" width="430" alt="Port sync warning identifying a subnet that includes this PC and a button to review security settings">

### Local login exceptions

Only relax **Require a login from this PC** if you trust other users and apps on the PC. When qBittorrent grants the watcher a passwordless session, it sends no username or password. If login is still required, the watcher uses the normal authenticated flow. Existing encrypted credentials stay in place on upgrade. A first setup with passwordless access can save a profile without credentials.

To restore password protection, require login again in qBittorrent, remove any whitelist entry covering the PC and use **General → Update Web UI login** if needed. Then restore the local login requirement and save. The watcher always verifies local process ownership, the endpoint, VPN binding and the selected port source. Backup verification remains independent.

## Update the Web UI login

Open qBittorrent and connect your VPN. Choose **Settings → General → Update Web UI login**. Enter the qBittorrent Web UI username and password, then choose **Verify and update**. The app checks the saved endpoint, authentication, VPN binding and required security settings before replacing the encrypted login. It never shows the saved password. To change both the endpoint and the login together, use `-Install` with your full settings.

A temporary HTTP 403 or 429 during login starts a 15-minute cooldown. A rejected password or unusable cookie pauses automatic sign-in across restarts. Older installations that already show a rejected login can upgrade, then update it in Settings.

## Appearance

Right-click the tray icon and choose **Settings → Appearance**. Try Proton, Tuta, Mullvad, OneDrive, Dropbox, NordVPN, Surfshark, MEGA or Google Drive. The names describe color schemes only. Your VPN source and backup destination stay the same. A theme does not imply support for port forwarding by the named service.

<p align="center"><img src="screenshots/appearance.png" width="500" alt="Mullvad palette and custom color controls in the Appearance tab"></p>

1. Select a palette to preview it. To fine-tune one color, select its swatch. Move the red, green and blue sliders or enter a six-digit hex value such as `#268BFF`. Choose **Use color**.
2. Adjust the accent, dark background, app emblem and navigation icons, or the two status colors. The four tray swatches control the verified shield, warning triangle, pause symbol and standby clock separately. The window adapts some shades for readability. The optional desktop executable keeps its original file icon.
3. Choose **Save appearance** to update the tray and remember your choices. Leaving Appearance discards the preview. Save any connection changes separately before changing themes. **Reset** followed by **Save appearance** restores the Proton palette and Alpine header.

### Pick a background

Choose **Alpine** for the illustrated header, **Solid** for a flat background or **Choose folder** for a picture in both port views. Pick a small, trusted folder on a fixed local drive. The first usable picture appears in the preview. Use **Next** to cycle and **Save appearance** to keep that picture. Selecting a different folder replaces this choice. The watcher reads the chosen file again when it starts. It does not monitor the folder or automatically rotate photos.

- Use ordinary PNG or JPEG images up to 8 MiB, 20 million pixels and 8,192 pixels per side. Folders with links, hidden directories or online-only files are unsuitable. The selector checks up to 256 files in the selected folder and tries up to eight candidates at a time. It skips nested folders.
- Only use pictures you trust and are comfortable displaying on screen. **Hide ports** also hides your picture. A missing picture falls back to Alpine. Choose **Solid** or **Alpine** and save to clear the saved path.
- Windows High Contrast takes precedence at startup. To use the custom palette again, turn off the contrast theme and restart the watcher. On smaller displays, scroll within the window. The app adjusts to the available work area and display scale.

## Everyday use

- **Pause port sync** under **Settings → VPN source** keeps your saved login and backup schedule. To add port sync after a backup-only installation, run `-Install` with your Web UI and VPN options.
- **Health** shows the most recent sync and backup results, check duration, CPU use and memory. It keeps eight recent status changes in memory. **Settings → General** controls notifications, the check interval (2–10 seconds, default 5), animations and port visibility at startup.
- **Notify me about persistent problems** uses short, predefined messages. A Web UI access conflict can trigger an immediate alert. Windows may suppress notifications. Open **Health** for the current result.
- **Last check** records a poll. **Last match** records a successful qBittorrent readback. At the default interval, the watcher rechecks an unchanged port about every 15 seconds. It checks new assignments sooner. Ordinary retries wait 5, 10, 20, 40 and then 60 seconds.
- **Windows contrast themes** are read when the tray starts. Exit and restart the watcher after changing the system contrast theme. Reduced motion also follows Windows animation settings.
- **Exit watcher** stops both sync and backups until the next sign-in. To restart now, press Win+R, enter `shell:startup` and open the qBitKeep shortcut. Keep qBittorrent’s own startup option enabled if you want it to start with Windows.

| Shortcut in the details window | Action |
| --- | --- |
| Ctrl+1 / Ctrl+2 / Ctrl+3 / Ctrl+4 | Port sync / Backups / Settings / Health |
| Ctrl+H | Hide or show port numbers, the custom adapter name and your background picture. General preferences and a counts-only recovery preview remain available while hidden. Select Show ports to review file names, edit connections or restore files. |
| Ctrl+C in Port sync | Copy the visible, verified listening port. Other apps can read the clipboard. Hiding ports leaves earlier copies intact. |
| Escape | Cancel a confirmation, leave an editor or dismiss the window. |

### Connection health

Right-click the tray icon and choose **Sync now**, or open **Health** and select the same button. This runs the usual sync immediately and can update qBittorrent’s listening port. The action respects pauses, failed-login limits and retry delays. It uses your saved security choices.

After a match the watcher asks the local Web UI for its connection status. The timestamp shows when the client answered. The result disappears after a minute or sooner if the match is lost. Open [the example Health panel](screenshots/health.png).

| Result | How to read it |
| --- | --- |
| Connected | qBittorrent reports a connection. No external port test was performed. |
| Firewalled | qBittorrent has not seen an incoming connection. Retry with an active torrent before changing firewall rules. |
| Disconnected | Check that transfers are active, the VPN is up and qBittorrent is bound to the correct adapter. |
| Unavailable | The optional status request failed or returned an unknown value. The port match is checked separately. |

**Sync now** also looks for an established TCP connection owned by this qBittorrent process on the tunnel address and listening port. An empty sample can be normal. An established connection alone cannot prove inbound reachability.

For an independent TCP check, select **Check from another network** with a current port match and ports visible. Use a second device on a different internet connection. Only test your own current assignment while qBittorrent is listening. Confirm the exit IP with your provider and use the forwarded torrent port. Keep Web UI access private. For example, in Windows PowerShell on the second device, run

```powershell
$exitIP = Read-Host 'Current VPN exit IPv4 for your assignment'
$assignedPort = [int](Read-Host 'Your current forwarded torrent port')
Test-NetConnection -ComputerName $exitIP -Port $assignedPort
```

A successful TCP handshake shows a reachable listener at that instant. It does not identify the service or test UDP. The watcher sends no IP or port to an external checking site.

**Copy summary** puts the version, source type and short status labels on your clipboard. It omits IPs, ports, credentials, file paths, adapter names and raw messages. Other apps can read the clipboard. Nothing is uploaded.

The watcher groups Windows address changes for about 1.5 seconds and checks again. Regular polling continues if events are unavailable. During the first minute at startup, waiting for the VPN or port stays neutral until the first match. Login and configuration errors still appear immediately.

### What setup saves

Upgrades preserve your local verification records, settings and existing Startup shortcut. Run `Setup.cmd` and choose **3** without uninstalling.

For a fresh installation, setup creates a Startup shortcut for the current Windows account. It stores the script, `login.dpapi`, the latest status in `state.txt` and any backup settings and verification data in `backup.dpapi` under `%LOCALAPPDATA%\qBitKeep`. Saving a theme adds `appearance.dpapi` with nine color values and the selected picture path or background mode. Windows protects the saved profiles for your account. Software running as you may still decrypt them. A backups-only installation saves no Web UI credentials.

### Optional desktop host

By default Task Manager shows PowerShell. To get a dedicated `qBitKeep.exe` process and icon, extract the complete ZIP and run this in 64-bit Windows PowerShell 5.1.

```powershell
.\qBitKeep.ps1 -Upgrade -WatcherHost Desktop
```

Setup checks the bundled C# source and icon hashes, then builds the unsigned host in a temporary subfolder of the local installation directory using .NET Framework 4.8. It requires the paired script. For a new installation, add `-WatcherHost Desktop` to your install command. Use `-Upgrade -WatcherHost PowerShell` to switch back.

### Connection recovery

Both options under **Settings → VPN source** start off. **Repair a stale VPN address on the same adapter** can update a stale IPv4 restriction only after verifying that qBittorrent has the selected interface. The app reads it back and never chooses a new interface.

**Restart a disconnected standard client once** requests a clean shutdown after repeated Disconnected reports for three minutes. It can interrupt transfers. It supports a standard installation launched directly or through qBittorrent’s **Start with Windows** option. The watcher preserves the paired `--profile` and `--configuration` switches, including empty values, in the quoted format used by qBittorrent 5.3.2. Use an empty or absolute drive path and a simple configuration name. It skips other launch arguments, network paths and ambiguous quoting before requesting shutdown. It waits up to 60 seconds for exit and rechecks the tunnel before launch. Stopping the watcher during that wait cancels the relaunch. If the client exits after the timeout, start it manually. It does not force quit. Firewalled alone never triggers it. A healthy connection must rearm it and a 30-minute cooldown applies. If the tunnel changes during shutdown, check the VPN and open the client manually.

## Manual commands

Stop the automatic watcher before using these modes. They use fresh credentials when needed, enforce the default checks and leave the saved installation alone.

| PowerShell command | Action |
| --- | --- |
| `.\qBitKeep.ps1 -PortOnly` | Read the current forwarded port without qBittorrent or its Web UI. |
| `.\qBitKeep.ps1 -DryRun` | Sign in, check the binding and preview the change. |
| `.\qBitKeep.ps1` | Apply one update and verify the result. |
| `.\qBitKeep.ps1 -Watch` | Follow new assignments in the terminal until Ctrl+C. Add `-DryRun` to preview. |

Use `-WebUiPort` and `-WebUiAddress` (alias `-WebUiIP`) for a custom local Web UI. One-shot and terminal watch commands support the log, fixed and port-file sources. PIA, NAT-PMP and custom executable pinning require the installed watcher. `-TimeoutSeconds` changes the 120-second wait for a mapping. Automatic startup has no such deadline.

## Troubleshooting

**Startup and permissions.** Setup uses 64-bit Windows PowerShell 5.1 and requires .NET Framework 4.8. The watcher needs FullLanguage mode. On a managed PC, check application control policy with your administrator. Run the client and watcher as the same regular Windows user. A protected process can prevent Windows from reporting who owns the Web UI port.

**Health → Recent events** shows up to eight changes and 32 in-memory diagnostic entries. Each diagnostic uses UTC time, a stage, a fixed error category and a hexadecimal Windows or .NET code. The list clears on exit or when you clear events. It stays out of the clipboard summary. The clipboard requests exclusion from Windows history and cloud sync. Other applications may still read clipboard content.

The optional desktop host uses the Windows PowerShell 5.1 system module directory, including when installed from PowerShell 7. It emits these exit codes to the Windows debug stream. During automatic startup it also records a short `Host exit` message for `-Status` when the existing state file and installation path are safe. An elevated launch, untrusted directory or missing or locked status file can prevent that update. Unexpected errors include a numeric HRESULT. Setup reports a failed preflight before it changes the installed watcher.

| Code | Meaning |
| --- | --- |
| 0 | Completed successfully |
| 1 | Unexpected host error |
| 2 | Invalid launch arguments |
| 3 | Script differs from the copy paired with the host |
| 4 | Elevated startup or preflight refused. Use a standard Windows session. |
| 5 | Unexpected startup directory |
| 6 | PowerShell reported an error during startup or monitoring |
| 7 | Host self-test failed |
| 8 | Unsafe script path, link or path length |
| 9 | PowerShell language policy prevents startup |
| 10 | The paired qBitKeep.ps1 script is missing |

For codes 3, 5, 8 or 10, verify and extract a complete download to a short local path and run setup again. Keep the protected state and backup folders intact.

Check the tray message and **Health** first. You can also run this from the extracted folder while the watcher is running.

```powershell
.\qBitKeep.ps1 -Status
```

| Symptom | What to check |
| --- | --- |
| PowerShell blocks the script | [Check the execution policy and the download mark](#powershell-blocks-the-script). |
| No tray icon | Expand the hidden icons by the clock. Check Windows Startup Apps and the shortcut in `shell:startup`. |
| Waiting for Proton VPN | Check port forwarding, the P2P server and the system clock. Look for one active `ProtonVPN`, `ProtonVPN TUN` or `ProTUN` adapter with one `10.x.x.x` address. |
| Waiting for a fresh port | Proton mode needs a new `SleepingUntilRefresh` entry in `%LOCALAPPDATA%\Proton\Proton VPN\Logs\client-logs.txt`. For another VPN, check its adapter, assignment and file timestamp. |
| Web UI unavailable | Test the local address in a browser. If Windows blocks 8080, choose an available Web UI port such as 18181 in qBittorrent and use it for setup. |
| Login rejected | Check cookies, then [verify the updated login](#update-the-web-ui-login). Automatic sign-in stays paused until you correct it. |
| Waiting for login limit | Wait for the next attempt shown in the tray. Check qBittorrent’s ban settings if the limit persists. |
| Port change unconfirmed | Pause transfers and compare qBittorrent with your VPN. A change can succeed even if its reply was lost. |
| Upgrade restored the old files | Open the old shortcut from `shell:startup` and check the PowerShell version and policy before retrying. |
| Backup or recovery failed | [Check the backup and recovery guide](backups.md#fix-a-failed-check). |

For a [security concern](../SECURITY.md), use a private report. If you report an ordinary problem, include Windows, PowerShell and qBittorrent versions and the relevant error text. Remove usernames, addresses, ports, paths and torrent names. Keep credentials, cookies, logs and profile files private.

## Uninstall

If you might need guided recovery, [restore your files](backups.md#restore-on-this-pc) before uninstalling. Removing the app deletes the local verification record and saved snapshot key. Confirm a separate recovery passphrase works before removal.

```powershell
.\qBitKeep.ps1 -Remove
```

If you no longer have the extracted folder, use the installed copy. The example assumes a fresh installation. If your installation path differs, check the shortcut properties in `shell:startup`.

```powershell
& "$env:LOCALAPPDATA\qBitKeep\qBitKeep.ps1" -Remove
```

This stops the watcher in your session and removes the shortcut, installed app, saved login and local settings. Existing backups, recovery safety copies and qBittorrent settings remain. Disable the Web UI in qBittorrent if you no longer need it.

[Back to qBitKeep](../README.md) · [Backups and recovery](backups.md) · [Technical review](../AUDIT.md)
