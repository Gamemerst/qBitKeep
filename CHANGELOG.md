# qBitKeep changelog

## 1.4.3

This is the first public 1.4 release. It includes the changes from the 1.4.0–1.4.2 development builds below. [Upgrade with option 3](README.md#upgrade) to keep your sign-in settings.

### Highlights since 1.3.4

- Use the PIA client or a compatible VPN’s NAT-PMP gateway alongside the existing fixed, file and Proton VPN options.
- Choose up to 30 encrypted backup versions and restore on another Windows account using a passphrase. A plain copy is still the default.
- Schedule checks after qBittorrent closes or at regular intervals. Optional SQLite snapshots can capture committed changes while the client is running.
- Pin a custom qBittorrent executable and optionally repair a stale address on the selected VPN interface. A guarded restart is available for a standard installation.

### Fixes in 1.4.3

- Open saved settings across Windows PowerShell 5.1 and PowerShell 7 even when the paths or adapter names contain apostrophes or ampersands. The optional desktop host now checks for elevation first, isolates system modules and reports startup failures in the local status file when safe.
- Wait for the gateway to confirm release before requesting a different NAT-PMP port. Keep an active lease through a renewal boundary during Web UI updates. Handle closely timed Proton log entries and PIA timeout races.
- Give a disconnected client up to 60 seconds to exit cleanly during an optional restart. Stopping the watcher cancels the relaunch.
- Separate online-only cleanup from backup health. Retry up to 128 unique retirements, or choose **Keep online copies** to leave deferred snapshots alone. Close the prior settings file before atomic replacement.
- Support 16-bit PNG backgrounds within the image limits. Exercise interrupted encrypted backups, daylight saving transitions, both Web UI recovery actions and cross-version profile upgrades.
- Move profile decoding, log parsing, scheduling, restart policy and snapshot retention into the shared C# core. Run the [standalone .NET checks](docs/rewrite.md) without starting PowerShell.

## 1.4.2 development preview

- Retry missed backups, keep a record of pending cleanup and skip online-only files during rotation. Fixed intervals follow elapsed time across clock changes.
- Derive separate encryption and authentication keys for each new snapshot. Rewrap existing saved keys on load and retain support for opening earlier archives. Keep your recovery passphrase before upgrading.
- Handle large PIA output, dropped NAT-PMP packets, dynamic assignments and small timing differences in the Proton VPN log. Clear unverified ports after failures.
- Queue tray commands, guard script and status file access, and show redacted local errors under Health. The optional SQLite capture refuses an incomplete write-ahead log.
- Compile the C# helpers together, add an independent .NET build, and run the portable suites on both Windows PowerShell 5.1 and PowerShell 7.

## 1.4.1 development preview

- Keep the profile and configuration when restarting a standard qBittorrent client launched by its own Windows startup option. Reject extra arguments before requesting shutdown. Automatic restart stays off by default and requires a sustained disconnect.

## 1.4.0 development preview

- Keep up to 30 encrypted backup versions with a storage limit. Recover one on another Windows account using its passphrase. Ordinary one-way backups remain the default.
- Schedule checks at intervals or on client exit. An optional Windows SQLite snapshot includes committed database changes while the client runs.
- Read PIA through the installed Windows client or request matching TCP and UDP leases on a supported virtual VPN using NAT-PMP. Pin a trusted custom qBittorrent installation by path and SHA-256.
- Choose same-adapter IPv4 repair or a guarded clean restart after a sustained disconnect. Both start off. Health adds local TCP evidence and instructions for a separate reachability test.
- Maintain the PowerShell source in smaller files. The setup experience still uses one assembled script. See the [developer self-review](AUDIT.md) for limits and tests.

## 1.3.4

- Added vector icons for 16 VPN providers, WireGuard and OpenVPN. Custom adapter names get a consistent geometric icon. All artwork is local.
- Choose an adapter in **Settings → VPN source → List active** to fill in the name and preview its icon. Changes take effect when you save.
- Matched ports now line up with the qBittorrent side of the card. **Hide ports** masks the active adapter icon and name, and clears the list.

## 1.3.3

- Choose a reserved port or a local port file directly in `Setup.cmd`. The tray shows the VPN adapter when its port matches. Hide ports also hides that name.
- Check the opened file’s path, link count and attributes before reading or writing backup, recovery, port-file and picture data on Windows. Hold destination folders open during publication.
- Use clearable buffers for Web UI login forms. Shared Web UI warnings now explain the limits of HTTP.
- Build the optional desktop host inside the local installation folder. Check the ZIP independently before running the unsigned installer.
- Keep C# and XAML in separate files in `src/` in the source archive and [verify the bundled script](AUDIT.md#rebuild-the-release). High Contrast uses XML properties and handles reordered attributes.

## 1.3.2

- Windows tray app with fixed-port, port-file and Proton VPN sources, per-user startup and optional encrypted login storage.
- Scheduled local profile backups, file verification and guided recovery.
- Custom themes, connection health, Web UI access controls and an optional desktop host.

See [credits and licensing](README.md#privacy-and-license) for the original project and acknowledgments.
