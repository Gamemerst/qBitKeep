# Reporting a security issue

Please report suspected vulnerabilities privately. This includes unexpected network access, exposed credentials, changes to the wrong port or files, and ways to bypass a safety check.

## How to report

1. On **this repository’s** GitHub page, open **Security → Advisories → Report a vulnerability** if available.
2. Give the version, Windows and PowerShell versions, a short description of what happened and the possible impact. Include steps using an empty test profile and invented values when possible.
3. If that button is missing, use an ordinary issue only to request a private contact method. A title such as “Please enable private security reporting” is enough. If issues are disabled, wait for a private channel. Never post a proof of concept or personal data in public to request help. Keep technical details out of public issues, discussions and pull requests.

Remove usernames, full paths, IP addresses, ports, torrent names and tracker URLs. Never attach real settings, backups, logs, cookies, passwords, recovery passphrases, `.qbk` files, `.dpapi` files, `.torrent` files or resume data. A screenshot can reveal these details too.

## Versions and updates

Version 1.4.3 is the current public release. Older builds have no scheduled backports. Check **Releases** manually and [verify the download](docs/guide.md#verify-the-download) before upgrading. qBitKeep has no automatic update service.

## If you suspect exposure

- Pause transfers in qBittorrent. Exiting the watcher leaves qBittorrent running. Disable scheduled backups if a copy might go to the wrong folder.
- Restrict access to the Web UI and affected folders. Review cloud sharing, file history and connected devices. Change exposed Web UI passwords and replace affected tracker passkeys with their issuers.
- Keep a private copy of anything you need for recovery. Uninstalling can remove the verification record needed for [guided recovery](docs/backups.md#restore-on-this-pc).

## Security boundaries

Windows protects saved credentials for the current account. Software running as that user can still access them. Backed-up files and local recovery copies can contain secrets and need a private destination.

All [Web UI checks](docs/guide.md#security-checks) are enabled by default. Changing watcher requirements cannot secure a permissive qBittorrent configuration. Remove access in qBittorrent itself. A whitelisted IP or local exception can grant full control without a password.

A green check confirms a local port match. Use qBittorrent’s VPN interface binding and your VPN kill switch to protect transfers. A verified backup confirms the local files only. Check cloud uploads separately.

Read the [security review and test coverage](AUDIT.md) for assumptions and known limits.
