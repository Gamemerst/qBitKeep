# qBitKeep changelog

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
