<p align="center">
  <img src="docs/qbitkeep.svg" width="72" height="72" alt="">
</p>

<h1 align="center">qBitKeep</h1>

<p align="center">
  Keep qBittorrent’s port in sync with your VPN and back up your profile from the Windows tray.
</p>

<p align="center">
  <a href="https://github.com/Gamemerst/qBitKeep/releases/download/v1.4.3/qBitKeep-1.4.3.zip"><strong>Download 1.4.3 for Windows</strong></a> ·
  <a href="https://github.com/Gamemerst/qBitKeep/releases/download/v1.4.3/SHA256SUMS.txt">SHA-256 checksums</a> ·
  <a href="https://github.com/Gamemerst/qBitKeep/releases/tag/v1.4.3">Release notes and source</a>
</p>

<p align="center">
  <a href="#download-and-install">Install</a> ·
  <a href="#upgrade">Upgrade</a> ·
  <a href="docs/compatibility.md">Compatibility</a> ·
  <a href="docs/guide.md#connection-health">Health</a> ·
  <a href="docs/guide.md#security-checks">Security</a> ·
  <a href="docs/backups.md">Backups and recovery</a> ·
  <a href="docs/guide.md#troubleshooting">Troubleshooting</a>
</p>

**Use either feature on its own or run both together.** qBitKeep reads forwarded ports from Private Internet Access and Proton VPN, supports compatible NAT-PMP gateways and works with a reserved port or a local port file. Back up qBittorrent’s settings and seeding progress to a local folder or a folder synced by your cloud client.

**[New since 1.3.4](CHANGELOG.md)** · Keep up to 30 encrypted backups, restore on another PC with a passphrase, or schedule a backup when qBittorrent closes. You can also enable live SQLite snapshots, address repair and a guarded restart after a sustained disconnect. These options start off.

<p align="center">
  <a href="docs/screenshots/sync.png"><img src="docs/screenshots/sync.png" width="47%" alt="AirVPN adapter with a fixed port matching qBittorrent"></a>
  <a href="docs/screenshots/port-file.png"><img src="docs/screenshots/port-file.png" width="47%" alt="PIA WireGuard adapter with a port from a local file matching qBittorrent"></a>
</p>

<p align="center"><em>Windows screenshots with sample settings. AirVPN uses a reserved port on the left. The PIA example on the right uses a port file. You can also read the PIA client directly.</em></p>

## Will my VPN work?

Your provider must support incoming port forwarding on the server you use. Choose the setup option that matches how you get the port.

| What your VPN provides | Choose in `Setup.cmd` | How qBitKeep gets the port |
| --- | --- | --- |
| A reserved port that stays the same | **4 · Fixed port** | Enter your VPN adapter and [reserved number](docs/guide.md#fixed-port). Update it when the reservation changes. |
| A changing port written by a client or trusted helper | **5 · Port file** | Select the adapter and give the [local file path](docs/guide.md#port-file). Your helper must refresh the file. |
| Private Internet Access for Windows | **6 · PIA client** | Read the port through the [installed client](docs/guide.md#pia-client). |
| A VPN gateway supporting matching TCP and UDP leases | **7 · NAT-PMP** | Supply the virtual adapter, [private VPN gateway and optional port](docs/guide.md#nat-pmp). |
| Proton VPN’s Windows client with forwarding enabled | **1 · Proton VPN** | Reads fresh port assignments from the local client log. |
| No forwarding or no VPN | **2 · Backups only** | Back up and restore your profile without a Web UI login. |

See [provider requirements and test coverage](docs/compatibility.md) for examples and limits. The two general modes work by adapter name. [Choose an active adapter](docs/guide.md#use-another-vpn) and preview its icon in Settings. Only NAT-PMP requests leases. PIA uses the installed control tool. Neither needs your VPN password. The screenshots use sample data. Live VPN accounts were not tested.

## What it does

- **Port sync.** Starts at sign-in, waits for qBittorrent and the tunnel, and checks again after a reconnect. It reads back the listening port after a change.
- **Connection health.** Choose **Sync now** for a fresh [local check](docs/guide.md#connection-health). The tray shows whether the ports match.
- **Backups and recovery.** Choose a one-way copy or [encrypted history](docs/backups.md#encrypted-history). Preview an older snapshot on this PC or recover it on a new Windows account with the passphrase.
- **Personal settings.** Choose [colors and backgrounds](docs/guide.md#appearance) and [Web UI requirements](docs/guide.md#security-checks), including an [exception for a VM](docs/guide.md#allow-a-vm).

[Backup screen](docs/screenshots/backups.png) · [Connection health](docs/screenshots/health.png) · [Security options](docs/screenshots/security.png) · [Appearance](docs/screenshots/appearance.png)

> **Vibe coded.** I built this personal project with AI assistance for my own Windows setup. Review the script and try a backup and restore with disposable files before relying on it.

## Download and install

**Version 1.4.3** · Windows 10 or 11 · 64-bit Windows PowerShell 5.1 with .NET Framework 4.8 or PowerShell 7

Use the Windows ZIP for installation. The [developer source ZIP](https://github.com/Gamemerst/qBitKeep/releases/download/v1.4.3/qBitKeep-1.4.3-Source.zip) includes the [build tools](AUDIT.md#rebuild-the-release). GitHub’s automatic source archives have different checksums.

1. Download [qBitKeep-1.4.3.zip](https://github.com/Gamemerst/qBitKeep/releases/download/v1.4.3/qBitKeep-1.4.3.zip) and [SHA256SUMS.txt](https://github.com/Gamemerst/qBitKeep/releases/download/v1.4.3/SHA256SUMS.txt) from the [same release](https://github.com/Gamemerst/qBitKeep/releases/tag/v1.4.3).
2. **Verify the ZIP before opening `Setup.cmd`.** [Compare its SHA-256](docs/guide.md#verify-the-download) with a trusted value outside the ZIP. The launcher and script are unsigned. An altered archive could change both the script and the launcher's built-in check. Extract the whole ZIP to a new folder and keep `desktop` beside the script.
3. Double-click **Setup.cmd** as your regular Windows user. If prompted, review the script and type `UNBLOCK` in uppercase to continue. Press Enter without typing to cancel.
4. For port sync, complete the [qBittorrent checklist](#set-up-port-sync) and choose the [source that fits your VPN](#will-my-vpn-work). Choose **2** for backups only or **3** to [upgrade](#upgrade). Press **Q** to quit.

**If Windows blocks the download**, check the ZIP first. Under `RemoteSigned`, the menu can remove the download mark from the verified script with your permission. It leaves Windows policy unchanged. See [PowerShell troubleshooting](docs/guide.md#powershell-blocks-the-script) for other policies.

For a [VM](docs/guide.md#change-the-web-ui-address-or-port) or [command-line setup](docs/guide.md#use-another-vpn), type `powershell` in the extracted folder’s address bar. Use one installation method.

## Set up port sync

Connect your VPN on the same Windows PC as qBittorrent. Enable forwarding with your provider and use the standard 64-bit qBittorrent installation under `Program Files`. For a trusted custom installation on a fixed drive, [pin the executable](docs/guide.md#custom-installations).

**Before starting transfers**, enable the VPN kill switch. In qBittorrent, open **Tools → Options** and check these settings.

| Section | What to do |
| --- | --- |
| Advanced | Set **Network interface** to your VPN adapter. |
| Connection | Turn off **UPnP / NAT-PMP** for incoming connections. |
| Web UI | Enable the Web UI, set the IP address to `127.0.0.1` and choose a port such as `8080`. Set a unique username and password. |
| Web UI security | By default, disable both authentication bypasses, UPnP and reverse proxy support. Keep CSRF, clickjacking and Host header protections enabled. |

The **Web UI port** lets qBitKeep talk to qBittorrent. It stays the same when the **torrent listening port** changes. Use two different numbers. In the setup menu, choose **1**, **4**, **5**, **6** or **7** and follow the prompts.

<details>
<summary>Equivalent PowerShell commands</summary>

Run just the command for your source. Replace the adapter name, assigned port, file path and Web UI port with your own.

```powershell
# Fixed port
.\qBitKeep.ps1 -Install -WebUiPort 8080 -VpnAdapter 'My VPN' -ForwardedPort 52104

# Port file
.\qBitKeep.ps1 -Install -WebUiPort 8080 -VpnAdapter 'My VPN' -PortFile 'C:\VPN\port.txt'

# Built-in Proton VPN reader
.\qBitKeep.ps1 -Install -WebUiPort 8080
```

</details>

Enter your **qBittorrent Web UI** login when prompted. After setup succeeds, close PowerShell. Click the tray icon near the clock to check the result. The first match can take about a minute. Keep qBittorrent’s own startup option enabled if you want it to launch at sign-in.

> [!IMPORTANT]
> A green check means qBittorrent reports the expected port. It cannot prove internet reachability or prevent traffic leaks. If your VPN disconnects, qBitKeep stops updating the port and leaves qBittorrent running.

## Install for backups only

Choose **2** in `Setup.cmd` to run backups without a VPN or a Web UI login. If you already use port sync, open **Backups** from the existing tray icon.

Right-click the tray icon and choose **Backups → Set up backups**. Select a private destination and a schedule. Keep **Settings and categories** and **Torrents and progress** selected to preserve your configuration and seeding state.

Back up downloaded content separately. For cloud storage, confirm the upload in your sync client.

[Choose files and a schedule](docs/backups.md#set-up-a-backup) · [Restore on this PC](docs/backups.md#restore-on-this-pc) · [Recover on a new PC](docs/backups.md#recover-a-snapshot-on-another-pc)

## Upgrade

> [!IMPORTANT]
> If an older backup already reports **Damaged** or **Conflict**, pause backups and preserve both folders first. The new version cannot reconstruct missing records from an older interrupted run. [Read the recovery steps](docs/backups.md#after-a-stopped-backup).

1. Make an independent copy of your profile and save any recovery passphrase separately. Leave the existing watcher installed to keep your login and preferences.
2. [Download and verify the Windows ZIP](#download-and-install), then extract the entire archive to a fresh folder.
3. Open **Setup.cmd** and choose **3 · Upgrade**. Wait for the tray watcher to start, then check the port and backup schedule.

If you used a 1.4.0 or 1.4.1 development build, opening an encrypted plan upgrades it automatically. Those versions cannot read the upgraded plan or new snapshots. Avoid downgrading in place.

<details>
<summary>Upgrade from PowerShell instead</summary>

Review the script, then open PowerShell in the folder containing `qBitKeep.ps1`.

**For version 1.4.3 only**, paste the entire block and press Enter. It checks the downloaded script against the 1.4.3 SHA-256, removes the download mark from that file under `RemoteSigned` and starts the upgrade. It leaves your execution policy unchanged.

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $file = '.\qBitKeep.ps1'
    $expected = 'DC2EDC3FDC55A2A8C46FF01AB54D487854614F2AE55B8C0199F5F257F0879F3D'
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    if ($actual -ne $expected) { throw 'Hash mismatch. Stop and check the 1.4.3 download.' }
    $policy = Get-ExecutionPolicy
    if ($policy -in 'AllSigned', 'Restricted') { throw "Policy $policy blocks this unsigned script." }
    if ($policy -eq 'RemoteSigned') { Unblock-File -LiteralPath $file }
    & $file -Upgrade
}
```

Wait for **qBitKeep is running in the notification area**. If PowerShell reports a signature or policy error, [check your execution policy](docs/guide.md#powershell-blocks-the-script). Each new download can carry its own Windows download mark.

</details>

## Using the tray

Open **Settings → Appearance** to [preview nine palettes](docs/guide.md#appearance), pick your own colors or choose a local picture. The default is Proton. You can change the app and tray icons independently. Your choice of colors has no effect on port forwarding or storage.

| Tray icon with default colors | Meaning |
| --- | --- |
| Green check | The most recent check found matching ports. |
| Blue clock | Waiting for qBittorrent or giving the VPN up to a minute to connect at startup. |
| Red triangle | The VPN, login or port match needs attention. Click for details. |
| Violet shield | Port sync is paused. Scheduled backups can still run. |

Double-click for connection details. Right-click for **Sync now**, **Settings**, **Backups** or **Exit watcher**. Closing the window leaves the watcher running. Change a saved Web UI password in **Settings → General → Update Web UI login**.

**Subnet includes this PC** means qBittorrent skipped login for the watcher. If only your VM needs the exception, [use the guest address with `/32`](docs/guide.md#allow-a-vm). A `/24` can cover the Windows host too. The local login check is independent of the two whitelist settings.

[Settings and commands](docs/guide.md) · [Troubleshooting](docs/guide.md#troubleshooting) · [Uninstall](docs/guide.md#uninstall)

## Feedback and support

This is a personal project. Bug reports and suggestions are welcome in **Issues**. Use example values and leave out real logs, profile files, tracker URLs and screenshots containing personal information. Read [how to contribute](CONTRIBUTING.md) or [report a security concern privately](SECURITY.md).

## Privacy and license

qBitKeep talks to qBittorrent on your PC. If selected, NAT-PMP sends port mapping requests to your VPN gateway. It has no telemetry and never asks for your VPN or cloud password. Windows protects your saved Web UI login for your account. Backup files can contain private tracker keys and credentials, so keep the destination private.

[C# migration plan](docs/rewrite.md) · [Security self-review and tests](AUDIT.md) · [Report a security issue](SECURITY.md)

qBitKeep builds on [ProtonPortSync by omv421](https://github.com/omv421/ProtonPortSync/tree/7e28586eb627bc4d70276c9edd92da4794bd68de). It adds a Windows tray interface, automatic port checks, alternative VPN sources, and optional backup and recovery. The original [MIT license and copyright notice](LICENSE) are included.

[martsg666’s qbPortWeaver](https://github.com/martsg666/qbPortWeaver) inspired the network-change checks, quieter startup and on-demand diagnostics. The implementation here was written independently. qBitKeep is independent of qBittorrent, qbPortWeaver and the VPN and storage providers shown here. Product names and icons identify the services shown. Their respective owners retain their trademark rights. No endorsement is implied.
