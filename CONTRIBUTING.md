# Contributing to qBitKeep

Small fixes, reproducible bug reports and documentation improvements are welcome. This is a personal project maintained in my spare time. For a large change, open a feature request first so we can agree on scope.

## Protect your privacy

For suspected vulnerabilities, follow [SECURITY.md](SECURITY.md). Use test data in public reports and pull requests. Never upload real profiles, logs, torrent files, backups, Web UI credentials, cookies or tracker URLs. Review screenshots for usernames, folder paths, addresses and port numbers. Check your Git author email before publishing a commit.

## Report a problem

Include the qBitKeep, qBittorrent, Windows and PowerShell versions, the selected source mode and the smallest set of steps needed to reproduce the behavior. Explain the expected result and the actual result. If a backup is at risk, pause automatic backups and preserve both copies before troubleshooting. Do not reproduce a destructive problem on your real profile.

## Make a change

1. Start a branch from `main` and keep unrelated work separate. Use a disposable Windows profile for installation and recovery experiments.
2. Edit PowerShell in `src/powershell/` and the bundled C# and XAML in `src/`. The root script is generated. Run `python tools/package.py --sync`. Review the resulting script.
3. If the script or desktop host changed, follow the [checksum instructions](AUDIT.md#rebuild-the-release). Keep the launcher, documentation and script in agreement. Git checks out PowerShell and batch files with Windows line endings.
4. Run `python tools/package.py --check` and the [relevant tests](AUDIT.md#reproduce-the-tests). Include a regression test for a behavior change. The [Windows checklist](AUDIT.md#windows-acceptance-checklist) covers the tray and live interactions.
5. Review `git diff --check`, the staged file list and the changes themselves. In the pull request, note what you tested, any limits, and any changes to network access, credentials or file writes.

The checks use disposable data. Never give a workflow access to a real VPN account, profile or cloud drive. Changes to setup, verification or recovery should fail safely and explain how to recover.
