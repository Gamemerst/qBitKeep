[qBitKeep](../README.md) / Backups and recovery

# Back up qBittorrent

To keep your settings and resume seeding after a reinstall, select **Settings and categories** and **Torrents and progress**. Keep a separate copy of the downloaded files. qBittorrent needs those files to resume transfers.

[Set up a backup](#set-up-a-backup) · [Restore on this PC](#restore-on-this-pc) · [Manual recovery](#manual-recovery) · [Fix a failed check](#fix-a-failed-check)

> [!WARNING]
> If you’re recovering from a damaged profile, turn off backups before making changes. Keep qBitKeep installed. Uninstalling removes the local record and saved key. Keep your recovery passphrase separately.

## Set up a backup

Backups start off. You can enable them alongside port sync or [install for backups only](../README.md#install-for-backups-only).

1. Right-click the tray icon and choose **Backups → Set up backups**. If the controls are hidden, click **Show ports** first.
2. Check the two source folders below. Use **Auto-detect** for a standard profile or **Browse** for a custom location.
3. Choose a **private parent folder** on a fixed local drive. qBitKeep creates a `qBittorrent` folder inside it. The Proton Drive, OneDrive and Dropbox buttons suggest locations. Use **Browse** for any other synced or local folder.
4. Choose the file groups and schedule, then save and confirm the destination. The first check runs immediately. Look for **Local copy verified** and review the file count.
5. If you use cloud storage, open the sync client and confirm the upload finished in the right account. Make the folder available offline if possible.

| Source | Usual Windows location | Look for |
| --- | --- | --- |
| Settings | `%APPDATA%\qBittorrent` | `qBittorrent.ini` |
| Data | `%LOCALAPPDATA%\qBittorrent` | `BT_backup` or `torrents.db` |

**Keep the folder private.** Profile files may contain tracker passkeys, cookies, paths and passwords. The default backup contains ordinary files that other people with access to the folder could read. Network shares, removable drives, links and folders that overlap the source are unsupported.

### Which files should I keep?

| File group | What it saves | When to include it |
| --- | --- | --- |
| Settings and categories | Preferences, categories, tags and watched folders | On by default. Keeps your setup. |
| Torrents and progress | `.torrent` and `.fastresume` files in `BT_backup`, plus `torrents.db` if present | On by default. Keeps the torrent list and saved progress. |
| RSS feeds and rules | JSON, INI and XML files in the RSS folders | If you use feeds or automatic download rules. |
| Search plugins | Python, JSON and INI files under `nova3` | If you use search plugins. Review the code before restoring. |
| GeoIP databases | Country databases under `GeoDB` | If you want to keep the local databases. |

The default copy preserves qBittorrent’s profile structure. Windows Explorer may also show the installed qBittorrent icon on the top folder.

```text
qBittorrent/
└── AppData/
    ├── Roaming/qBittorrent/
    └── Local/qBittorrent/
        └── BT_backup/
```

On a new profile, an empty torrent list does not prevent a settings backup. A large drop from a previously populated list still requires review.

## Encrypted history

In **Backup settings → Encrypted history**, set **Versions to keep** before you start a backup.

| Value | What you get |
| --- | --- |
| 0 (default) | A one-way folder copy. Files are readable without qBitKeep. Use your storage provider’s history for older versions. |
| 1 | One encrypted recovery point for changed content. Keep a separate safety copy. |
| 2–30 | Full encrypted snapshots in `qBittorrent\Versions`. Try 7 for a small profile. Each distinct snapshot uses space for the entire selection. |

Enter and confirm a strong, unique passphrase of at least 12 Unicode characters, up to 256 UTF-16 units. Repeating the same character is rejected. Save it separately from the PC. Leave both fields empty to retain the current key when adjusting settings. **Losing both your saved key and passphrase means losing access.** Test the disk import with your passphrase before relying on it. The [snapshot format](snapshots.md) is experimental and has had a developer self-review only. Starting in 1.4.2, opening an older encrypted plan upgrades it automatically. Keep an independent copy before upgrading. Existing archives stay readable in this version.

With encryption enabled, new checks write `.qbk` files instead of updating the plain folder. Switching modes does not encrypt or delete previous plain files. Changing the key, source or destination starts a new record. Previous snapshots stay on disk outside the new retention policy and need their original passphrase. Review old copies and cloud history privately.

**Limit (MiB)** sets an additional cap on the tracked snapshots. Zero allows unlimited space. A check verifies the latest tracked file and compares source hashes. Unchanged data normally creates no new file. Keep enough free space for a full new snapshot before cleanup. If one snapshot cannot fit, the check fails and preserves earlier versions. After saving the verified record, the app retires older tracked snapshots beyond either limit. A locked or changed file still needs attention. Unrelated files remain untouched.

**Snapshot cleanup** shows a separate count for older online-only files. The backup can be healthy while cleanup waits. Choose one of these options.

- Make those copies available locally. A later successful check verifies each file against its recorded hash before removing it.
- Choose **Keep online copies** and confirm. The watcher forgets the pending cleanup for those files without downloading or deleting them. This does not add them back to the restore list. Keep the original passphrase for manual import.

The retry list holds up to 128 distinct files. If it fills, the oldest online-only entry leaves automatic cleanup first, otherwise the oldest pending entry does. The app reports how many it stopped tracking. Review the Versions folder and your cloud account separately. Actual space used can exceed the limit. A power loss after writing a snapshot but before saving its record can leave an extra file outside the list. Preserve both copies until you verify the recovery point you need.

## Schedule and verification

Choose **Start at** (local 24-hour time) and a repeat interval of 1–720 hours. Use 1 for hourly, 24 for daily or 168 for Mondays. Daily and Monday runs keep local wall time. Other intervals count elapsed hours in UTC from your chosen local time on January 3, 2000. The displayed local hour can shift with daylight saving time. You can add **At sign-in**, **On wake** and **On client exit** independently. Clear all triggers for manual use with **Back up now**. The watcher must be running. Sign-in checks wait about a minute, and wake checks wait about 45 seconds after a detected resume. Only successful checks complete a schedule slot. Temporary storage failures retry after 15 minutes when automatic checks are enabled. Cancellation and conflicts pause that slot in memory. A restart can check it again. Conflicts still require approval to overwrite.

In ordinary folder mode each check compares SHA-256 hashes and copies changed files in one direction. Removing a torrent or unchecking a group leaves existing copies in place. A synced folder can contain old entries. Choose encrypted history if you need a complete earlier selection.

**Local copy verified** means the selected files matched on this PC. Your sync client handles network transfers independently of the VPN and may download online-only files during verification.

To pause backups, open **Backup settings**, clear **Enable backups** and save. The copies stay in place. Re-enabling backups or changing folders or file groups starts a new check. Changing the folders resets the verification record.

### SQLite profiles

By default a running client or outstanding database journal postpones a `torrents.db` copy. The watcher checks again after it observes the client close. Use **On client exit** for a routine final copy.

**Allow online SQLite snapshots** lets the Windows SQLite backup API read committed database pages, including committed changes in a write-ahead log. The watcher checks the result with SQLite before packaging it. An unavailable engine, busy or inconsistent database can still require a clean exit. Other profile files may change independently. For a final migration, close qBittorrent and run a full check. Keep extra local disk space for an unencrypted temporary database even in encrypted mode.

## After a stopped backup

In encrypted mode the prior snapshot remains intact during a new write. After a sudden shutdown an untracked snapshot or `.part` file may remain. Preserve the last verified copy before inspecting the folder. The following guidance applies to ordinary folder copies.

Starting with 1.1.1, the app saves the expected hashes before the first replacement. After **Stop check**, a shutdown or a changing source file, the next check or recovery preview compares the destination with that record. A completed copy can be recognized even if the source changed again. The previous full check time stays unchanged until a complete pass succeeds.

A partial update can contain files from different times. Recovery checks the files from the last complete selection. Newly added files become eligible for guided restore after a full check. If the source is healthy, close qBittorrent and run **Back up now** to finish. If it may be damaged, pause backups and inspect the recovery preview first.

**Already seeing Damaged or Conflict after a stop in 1.1 or earlier?** Preserve separate copies of the current profile and the backup. An upgrade cannot identify the bytes written by an older interrupted run. Do not accept a repair just to clear the alert. Check your sync provider’s version history and recover a known-good copy. If needed, follow [manual recovery](#manual-recovery). Keep the original folders untouched until you have confirmed the recovered data.

## Restore on this PC

Use this process when you still have the original Windows account, installation and backup record. For another account use [snapshot import](#recover-a-snapshot-on-another-pc) or [manual recovery](#manual-recovery).

1. Disable backups. Choose **File → Exit** in qBittorrent and keep it closed in every Windows session.
2. Open **Backups → Recover files**. Choose a restore point. Check the backup date and both profile paths. Select the groups to restore. Only restore settings and plugins from a trusted copy because they can run programs.
3. Choose **Preview changes** to see the counts. The preview leaves the live profile untouched and expires after five minutes. Encrypted previews temporarily unpack plaintext under the per-user installation folder.
4. Choose **Review restore**, check the relative file names and confirm **Restore files**. Wait for **Restore verified**. Backups stay off after recovery.
5. With network traffic blocked, verify your VPN binding, Web UI security and download locations. Recheck any uncertain torrents in qBittorrent before resuming transfers. Turn backups back on when satisfied.

### If a restore is interrupted

Keep qBittorrent closed and backups off. qBitKeep attempts to undo completed changes after an error, but a power loss or file lock can leave a partial restore. Preserve the current profile and check the original files saved in the installation’s `Recovery` folder (normally `%LOCALAPPDATA%\qBitKeep\Recovery`) before changing anything else.

These safety copies are sensitive and survive uninstall. Files created during a restore have no earlier copy.

## Recover a snapshot on another PC

1. Keep a second copy of the trusted `.qbk` file. Make it available offline on a fixed local drive. Close qBittorrent in every session and save any existing profile elsewhere.
2. In a new Windows account install this version with **Setup.cmd → 2** for backups only. Leave scheduled backups off. Open **Backups → Recover files** with ports visible.
3. Choose **Open an encrypted snapshot from disk**, browse to the file and enter its original passphrase. Check the destination before continuing. A new installation uses the standard Windows folders. An existing plan uses its configured profile paths.
4. Select only groups included in the snapshot. Use **Preview changes**, review the relative filenames and confirm the restore only if you trust the contents. Restore adds or replaces selected files and leaves unrelated entries in place.
5. Verify bindings and paths offline before resuming. Downloaded data, VPN settings outside the qBittorrent profile and the watcher’s saved login are separate. A cloud copy still needs the sync client to finish uploading.

**Privacy.** Local rollback files are readable by your Windows account. A crash may leave plaintext in `Preview-*` or `sqlite-*.tmp` under the installation folder. Protect this folder and inspect any leftovers with the watcher stopped. Keep safety copies until you have verified recovery.

## Manual recovery

For a plain folder backup, use the following steps.

After a Windows reinstall or loss of the local verification record, recover from a trusted copy. Disable backups, exit qBittorrent and save the current profile separately. Open the backed-up `qBittorrent\AppData` folder and copy the files you need.

| From the backup | To the standard Windows profile |
| --- | --- |
| `Roaming\qBittorrent` | `%APPDATA%\qBittorrent` |
| `Local\qBittorrent` | `%LOCALAPPDATA%\qBittorrent` |

For custom profiles use their corresponding paths. Check for old torrents retained by the one-way copy. Keep torrent and progress files from the same point in time where possible. Verify the restored settings offline and point qBittorrent to the original downloads before resuming.

## Fix a failed check

- **Missing or locked files** — Verify both source folders, free disk space and offline availability. Exit qBittorrent and retry. If you use SQLite storage, wait for a clean shutdown. Never delete a database journal to force a backup.
- **Review changes** — A torrent or resume count dropped by more than 25%, or the destination changed unexpectedly. Review the relative paths and inspect both copies before approving. The app checks the reviewed files again and refuses a changed selection. Approval accepts the new counts and permits replacement of conflicting files for that pass.
- **Hash mismatch or missing backup** — Pause backups and review your sync client’s version history. Recover the expected files before retrying the preview.
- **Moving to a new PC** — Close qBittorrent and run a final manual backup first. A running client may change several files during a check. Wait for any cloud upload to finish before moving the files.

[Return to setup](../README.md) · [Settings and troubleshooting](guide.md) · [Technical review](../AUDIT.md)
