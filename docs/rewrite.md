# Moving qBitKeep to C#

The 1.4.3 Windows release uses the PowerShell watcher. This document describes the 1.4 code and the migration plan. The 2.0 rewrite is in development separately. The source archive includes a separate, buildable C# class library so the next maintainer can move one feature at a time without shipping two implementations.

## Build the existing core

From the extracted developer source folder, use the .NET 8 SDK or a newer SDK with the .NET 8 targeting pack.

```powershell
dotnet build src/QBitKeep.Core.csproj -c Release
dotnet run --project tests/core/QBitKeep.Core.Tests.csproj -c Release
```

Both commands work in a normal terminal without PowerShell or Python. The executable checks production code directly with synthetic inputs and no network requests. It returns a nonzero exit code on a failed assertion. The project compiles the same eight C# sources embedded in the 1.4.3 script. It requires no VPN account or third-party packages. The shipping script compiles the helpers together once in its process. Keep those files compatible with the Windows PowerShell 5.1 compiler while both builds share them. The optional desktop host still embeds PowerShell and serves a different purpose.

| Area | Available now | Next boundary |
| --- | --- | --- |
| Runtime | `Runtime.cs` decodes v6 headers, reads Proton leases, computes calendar slots, validates launch arguments and tracks restart eligibility | Move option validation, login protection and polling behind a typed service. Feed elapsed time and cancellation in directly. |
| Transport | `Transport.cs` drains child output, handles NAT-PMP exchanges and defines Web UI exception flags | Move adapter validation, leases and the watcher state machine behind typed interfaces. Inject a monotonic clock and a fake transport for tests. |
| Files | `Storage.cs` verifies Windows handles, builds manifests, publishes copies and rolls back restores | Replace the shared hashtable with a cancellation token, immutable progress values and typed results. Keep the existing handle tests. |
| History | `Versions.cs` and `OnlineDatabase.cs` write encrypted archives and capture SQLite pages. `Retention.cs` computes the keep count, rejects active IDs and bounds cleanup retries | Separate the archive reader from restore authorization. Maintain compatibility with [both snapshot formats](snapshots.md). |
| Desktop | `Tray.cs` and `NetworkPulse.cs` provide icons, layout, palette and network wakeups | Move the existing XAML into a Windows WPF project on a supported .NET LTS. Use typed view models and the dispatcher. Keep the worker independent of WPF. |

## Migration order

1. **Freeze the contracts.** Preserve the current startup identity, one-watcher signal, command options, names of local files, ownership checks, privacy defaults and documented failure codes. Use the portable tests as behavioral specifications. Add direct .NET tests before removing each PowerShell equivalent.
2. **Read existing data first.** Import a copy of the current user's DPAPI data. Read the old port-only and v2 through v5 headers. Current `login.dpapi` plaintext starts with `v6|`, standard Base64 of ordered UTF-8 JSON settings, line feed and the existing URL-encoded form bytes if present. Check required keys, ranges, types and the allowed combinations in `Profiles.ps1`. `Gateway` and `PortFile` are distinct. Preserve unknown future formats without writing to them.
3. **Migrate backup state separately.** Read version 1 plain plans, version 2 encrypted plans and version 3 wrapped keys. Retain pending changes, prior hashes for deselected groups, scheduled slots, the recovery ID and pending retirements. Require explicit review before any overwrite. Keep the backup-only path independent of the Web UI and VPN.
4. **Run a read-only comparison.** Replay the same synthetic inputs through both implementations. Compare intended actions, redacted status, copied bytes and preview results. Only the installed watcher may modify settings, acquire leases or write backups. Keep the second implementation offline.
5. **Switch one account at a time.** Shut down the old watcher, protect an independent rollback copy of all original state and replace the startup shortcut only after preflight. Verify the new tray is ready. On failure, restore both the old program and its compatible state together. Never start two writers or downgrade a plan in place.

## Removing PowerShell

The current library is a starting point, not a replacement installer. Keep the existing host until the replacement can run unattended. Start the next branch with a Windows executable and a command-line test mode referencing the shared library. Keep profile and backup migration read-only until comparison tests pass.

1. Replace the Web UI client, adapter checks, process identity checks and worker loop with .NET services. Preserve loopback defaults, endpoint ownership checks, explicit exceptions, timeouts, session invalidation and redacted errors. Keep redirects and proxy discovery disabled. Maintain the distinction between a local port match and external reachability.
2. Replace the setup menu and shortcut management, then the tray and Settings handlers. Use native Windows interfaces for sign-in, network change, sleep and resume. Do not invoke PowerShell from a hidden child process. Keep the user account, installation path and recovery data intact.
3. Replace the PowerShell test doubles with native fixtures for DPAPI, the Web UI, UDP, local storage and failure injection. Keep both old and new readers in compatibility testing until the transition ends. Run `python tools/package.py --check` while the legacy package is still maintained.
4. Test a packaged application on a clean standard account without a script host. Check the dependency list and child processes for `System.Management.Automation`, `powershell.exe` and `pwsh.exe`. Remove the script, `Setup.cmd`, `Add-Type` compilation and embedded runspace from the replacement distribution only after upgrade and rollback pass. PowerShell 7 and a .NET SDK must never be end-user prerequisites for that release.

## Release gates

- Run Windows tests with both PowerShell hosts while the current watcher ships. Run native C# tests on a clean Windows desktop for the replacement. Include a standard account, an elevated qBittorrent refusal, a locked file, a cloud placeholder, paths near the limit and a crash between each publish and state update.
- Prove both directions of compatibility with synthetic archives, including non-ASCII passphrases and a deliberately damaged tag. Restore to an empty folder, verify every file and test a rollback after a partial restore.
- Exercise real sign-in, sleep, reconnect, gateway reassignment, provider errors and cloud delivery with disposable data. Record operating system, app versions, actions, expected and observed outcomes. Omit account details, addresses, real ports, private paths and torrent names.
- Test keyboard navigation, High Contrast, reduced motion and multiple monitors at different scaling factors. Verify clipboard flags in the running desktop.
- Review dependency provenance, sign and timestamp final binaries, confirm reproducible packages and review the public source scan. Keep the developer preview separate until these checks are complete.
