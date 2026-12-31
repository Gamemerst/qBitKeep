        function Get-BackupMessage([string]$code) {
            switch ($code) {
                'Roaming' { return 'The Roaming profile is missing. Choose the folder containing qBittorrent.ini.' }
                'Local' { return 'The Local profile is missing. Choose the folder that contains BT_backup or torrents.db.' }
                'Drive' { return 'The selected backup folder is missing. Start your sync app and check the parent folder in Backup settings.' }
                'Access' { return 'Windows denied file access. Check folder permissions and Controlled Folder Access for this account.' }
                'LongPath' { return 'A full path exceeds the 248-character safety limit. Choose a shorter parent path.' }
                'Full' { return 'The drive is out of space. Make room for both the new files and safety copies.' }
                'Offline' { return 'The cloud file provider is offline. Start your sync app and make the backup available offline.' }
                'Locked' { return 'Another program has locked a file. Exit qBittorrent and wait for Drive to finish syncing.' }
                'Missing' { return 'A file from the last verification is missing. Check Drive sync and version history before backing up again.' }
                'ClientOpen' { return 'qBittorrent is running. Choose File > Exit and wait for it to close in every Windows session.' }
                'Storage' { return 'The live profile uses a torrent database absent from this backup. Check the qBittorrent storage mode.' }
                'Budget' { return 'One full snapshot exceeds your storage limit. Increase it or select fewer groups.' }
                'Unlock' { return 'Passphrase or authentication failed. Check the file and passphrase before trying again.' }
                'Password' { return 'Enter matching passphrases of 12 to 256 characters. Avoid repeating a single character. Keep a copy outside this PC.' }
                'Prune' { return 'Snapshot saved. An older version is locked or changed. Cleanup will retry after the next backup. Check the Versions folder.' }
                'NoRecord' { return 'No verified file list is available for this profile. Use the manual recovery guide in README.md.' }
                'NoFiles' { return 'At least one selected group had no verified files. Uncheck empty groups and preview again.' }
                'Review' { return 'The selection, backup or local files changed, or the preview expired. Review the files and try again.' }
                'Damaged' { return 'A backup file no longer matches its saved SHA-256. Restore the correct version in Drive, then preview again.' }
                'Reverted' { return 'Restore failed. The watcher reversed the completed changes. Check file locks and space. Backups are off.' }
                'Partial' { return "Rollback was incomplete. Keep qBittorrent closed. Check the Recovery folder in the installation directory before resuming." }
                'Interrupted' { return 'Restore ended without a final check. Keep qBittorrent closed and review the local Recovery folder. Backups are off.' }
                'Paused' { return 'Restore stopped before publishing files. Backups are paused. Review the selection before retrying.' }
                'Restored' { return 'Restored files passed SHA-256 verification. Check the VPN binding and data paths before resuming. Backups are off.' }
                'Paths' { return 'Check for qBittorrent.ini in the Roaming folder and verify local access to the selected folders.' }
                'Parent' { return 'Select the parent folder one level above qBittorrent. The app creates or reuses the qBittorrent folder inside it.' }
                'Incomplete' { return 'A previous copy was interrupted. Preview recovery or run another check to reconcile verified files.' }
                'Unsafe' { return 'Choose separate, local folders. Network paths, links and overlapping folders are blocked.' }
                'Empty' { return 'Selected data is missing or empty. Check your folders and file groups.' }
                'Changing' { return 'Files changed during the check. Try again when qBittorrent is idle.' }
                'Database' { return 'SQLite is in use or has a journal. Exit qBittorrent cleanly. The watcher will retry automatically.' }
                'Limit' { return 'The selection exceeds a safety limit. Check the selected folders and file sizes.' }
                'Conflict' { return 'A destination file differs from the previous backup. Check both locations before replacing it.' }
                'Drop' { return 'Selected files, torrents or resume counts fell by more than 25%. Review the source before continuing.' }
                'Verify' { return 'A SHA-256 check failed. Check the disk and the local Drive folder before retrying.' }
                'Profile' { return 'Cannot access encrypted backup settings. Check your Windows account and available space.' }
                'Cancelled' { return 'Stopped safely. Completed files stay in place. Preview recovery or check again to verify the full selection.' }
                'New' { return 'Run a check to verify the current selection.' }
                'Off' { return 'Choose the files to copy and when to check for changes. Your current files stay in place.' }
                'Time' { return 'Enter a 24-hour time such as 03:00.' }
                'Selection' { return 'Choose at least one group present in this backup. For an imported snapshot, uncheck any groups it did not contain.' }
                default { return 'Check folder access, free space and sync app availability. Close any locked files.' }
            }
        }
        function Refresh-Backup {
            $bus=$Shared.Backup
            $reply=$null
            if ($bus.Responses.TryDequeue([ref]$reply)) {
                if ($view.Pending -eq 'KeepOffline') {
                    $view.CleanupError=if ($reply.Code -ne 'Kept') { Get-BackupMessage $reply.Code } else { '' }
                }
                $view.Pending=''
                $view.BackupKey=''
                $details.Plan.IsEnabled=$details.SavePlan.IsEnabled=$true
                if ($reply.Recovery -and $view.Page -eq 'Recovery') {
                    $view.RecoveryResult=$reply
                    $view.Review=$reply.Info
                }
                if ($view.Page -eq 'Plan') {
                    $details.PlanNote.Foreground=Get-Brush '#C9BCFF'
                    if ($reply.Code -eq 'Saved') { Set-Page 'Vault'; return }
                    if ($reply.Code -eq 'Located') {
                        if ($reply.Folder) {
                            $details.Folder.Text=$reply.Folder
                            $details.PlanNote.Text='Review the suggested destination and confirm it is private before saving.'
                        } else { $details.PlanNote.Text='No local folder found. Use Browse to choose a private synced folder.' }
                    } elseif ($reply.Code -eq 'Found') {
                        # Detect the qBittorrent profile without silently changing a custom destination.
                        if ($details.Folder.Text.Trim()) { $reply.Plan.Folder=$details.Folder.Text }
                        Fill-BackupPaths $reply.Plan
                        $details.PlanNote.Text=if ($reply.Plan.Folder) { 'Review the suggested folders before saving. Time uses the 24-hour clock.' }
                            else { 'Choose your backup destination manually. Check both qBittorrent paths.' }
                    } else {
                        $details.PlanNote.Foreground=Get-Brush '#FF9CB5'
                        $details.PlanNote.Text=Get-BackupMessage $reply.Code
                    }
                }
            }
            $s=$bus.Snapshot
            if ($bus.Failed -and $view.Pending) {
                $view.Pending=''
                $details.Plan.IsEnabled=$true
                $details.PlanNote.Text=Get-BackupMessage 'Profile'
            }
            if (!$s -and !$bus.Failed) {
                $details.Recover.IsEnabled=$false
                $details.RunCopy.IsEnabled=$details.Manage.IsEnabled=$false
                $details.BackupDetail.Text='Reading backup preferences...'
                return
            }
            $code=if ($bus.Failed) { 'Profile' } else { $s.Code }
            if ($code -eq 'Healthy' -and $s.Plan.Daily -and
                ([datetime]::UtcNow.Ticks-$s.Summary.Verified) -gt [timespan]::FromHours($(if ($s.Plan.Hours) { $s.Plan.Hours+2 } else { 26 })).Ticks) { $code='Overdue' }
            $key="$code/$($view.Page)/$($view.Pending)/$($view.Masked)/$([object]::ReferenceEquals($bus.Cancel,$s))"
            if ($code -eq 'Running') { $key+=$bus.Progress }
            if ($view.Page -eq 'Recovery' -and $view.Review) {
                $key+=[string]($view.Review.Until -gt [datetimeoffset]::UtcNow -and [object]::ReferenceEquals($view.RecoveryResult,$bus.Recovery))
            }
            if ($key -eq $view.BackupKey -and [object]::ReferenceEquals($s,$view.LastBackup)) { return }
            $view.LastBackup=$s
            $view.BackupKey=$key
            $running=$code -eq 'Running'
            $view.BackupCode=$code
            $view.HealthDirty=$true
            Refresh-Recovery $bus $s $running
            $details.Recover.IsEnabled=[bool]($s -and (!$view.Masked -or $s.Summary.Verified) -and !$bus.Failed -and !$view.Pending -and !$running)
            $details.Recover.ToolTip=if ($view.Masked) { 'Preview file counts with private paths hidden.' } elseif (!$s -or !$s.Summary.Verified) { 'Open an encrypted snapshot from another PC.' } else { 'Preview and restore files from the last verified backup.' }
            $failed=$code -notin @('Off','New','Healthy','Running','Restored','Paused')
            $details.BackupFlag.Text=if ($failed) { '!' } else { '' }
            if ($menu.Window.IsVisible) { Refresh-TrayMenu }
            $popup.CompactBackupAlert.Visibility = if ($failed) { 'Visible' } else { 'Collapsed' }
            if ($failed) {
                $popup.CompactBackupText.Text = switch ($code) {
                    'Overdue' { 'Backup overdue - check needed' }
                    'Conflict' { 'Backup conflict - review changes' }
                    'Drop' { 'Backup file count dropped' }
                    'Database' { 'Backup waiting for database' }
                    default { 'Backup needs attention' }
                }
            }
            $details.BackupTitle.Foreground=Get-Brush $(if ($failed) { '#FF9CB5' } elseif ($code -eq 'Healthy') { '#62F1C0' } else { '#FAF9FF' })
            $details.BackupTitle.Text=switch ($code) {
                'Partial' { 'Review recovery files' }
                'Restored' { 'Restore verified' }
                'Reverted' { 'Restore reversed' }
                'Interrupted' { 'Restore interrupted' }
                'Paused' { 'Backups paused' }
                'Off' { 'Backups are off' }
                'Running' { if ([object]::ReferenceEquals($bus.Cancel,$s)) { 'Stopping safely' } else { 'Checking files' } }
                'Healthy' { 'Local copy verified' }
                'Overdue' { 'Scheduled check overdue' }
                'New' { 'Ready to back up' }
                'Cancelled' { 'Check stopped' }
                'Prune' { 'Cleanup needs attention' }
                'Drop' { 'Review file count' }
                'Conflict' { 'Review changes' }
                'Database' { 'Waiting for database' }
                'Profile' { 'Backups unavailable' }
                default { 'Check incomplete' }
            }
            $details.BackupDetail.Text=switch ($code) {
                'Running' { $bus.Progress }
                'Healthy' { if ($s.Summary.Changed) { 'Updated files passed SHA-256 verification. The original files are untouched.' } else { 'No changes found. All selected files matched their local copies.' } }
                'Overdue' { 'A scheduled verification is overdue. Run a check now.' }
                default { Get-BackupMessage $code }
            }
            $deferred=if ($s) { [int]$s.Summary.Deferred } else { 0 }
            $released=if ($s) { [int]$s.Summary.Released } else { 0 }
            $details.CleanupPanel.Visibility=if ($deferred -or $released) { 'Visible' } else { 'Collapsed' }
            $details.CleanupNote.Text=@(
                if ($deferred) { "Online-only snapshots awaiting cleanup ($deferred). Make them available locally to verify and remove them on the next check." }
                if ($released) { "Older copies outside automatic cleanup ($released). Review the Versions folder manually." }
                if ($view.CleanupError) { $view.CleanupError }
            ) -join "`n"
            $details.KeepOffline.Visibility=if ($deferred) { 'Visible' } else { 'Collapsed' }
            $details.KeepOffline.IsEnabled=!($bus.Failed -or $view.Pending -or $running -or $view.Masked)
            $details.Manage.IsEnabled=!($bus.Failed -or $view.Pending -or $running -or $view.Masked)
            $details.RunCopy.IsEnabled=!($bus.Failed -or $view.Pending -or [object]::ReferenceEquals($bus.Cancel,$s) -or ($view.Masked -and $code -in @('Drop','Conflict','Off')))
            if ($s -and !$s.Plan.Enabled -and !$running -and $view.Masked) { $details.RunCopy.IsEnabled=$false }
            $details.RunCopy.Content=if ($running) { 'Stop check' } elseif ($s -and !$s.Plan.Enabled -and $s.Plan.Folder) { 'Enable backups' }
                elseif ($s -and !$s.Plan.Enabled) { 'Set up backups' }
                elseif ($code -in @('Drop','Conflict')) { if ($s.Differences) { 'Review changes' } else { 'Check again' } } else { 'Back up now' }
            $details.Manage.Content=if ($view.Masked) { 'Show ports to edit' } else { 'Backup settings' }
            $details.Manage.ToolTip=if ($view.Masked) { 'Select Show ports to reveal folder paths.' } else { 'Folders, schedule and file groups' }
            if (!$s) { return }
            $h=$s.Summary
            $p=$s.Plan
            $details.BackupChecked.Text=if ($h.Checked) { $h.Reason+'  /  '+(Get-BackupTime $h.Checked) } else { 'Not yet' }
            $details.BackupVerified.Text=Get-BackupTime $h.Verified
            $details.TotalFiles.Text=if ($h.Verified) { '{0:N0}' -f $h.Count } else { '--' }
            $details.TotalChanges.Text=if ($h.Verified) { '{0:N0}' -f $h.Changed } else { '--' }
            $details.TotalSize.Text=if (!$h.Verified) { '--' } elseif ($h.Bytes -ge 1GB) { '{0:N1} GB' -f ($h.Bytes/1GB) }
                elseif ($h.Bytes -ge 1MB) { '{0:N1} MB' -f ($h.Bytes/1MB) } else { '{0:N1} KB' -f ($h.Bytes/1KB) }
            $details.BackupDaily.Text=if ($p.Enabled -and $p.Daily) { if ($p.Hours) { 'Every '+$p.Hours+' h' } else { $p.At+' daily' } } else { 'Off' }
            $details.FolderHint.Text=if ($p.Keep) { 'Encrypted  /  '+@($h.Versions).Count+' saved' } elseif ($h.Verified -and !$h.Icon) { 'qBittorrent  (default icon)' } else { 'qBittorrent' }
            $details.BackupEvents.Text=if (!$p.Enabled) { 'Off' } elseif ($p.Login -and $p.Resume) { 'Sign-in and wake' }
                elseif ($p.Login) { 'Sign-in' } elseif ($p.Resume) { 'Wake' } else { 'Off' }
            if ($p.Enabled -and $p.OnExit) { $details.BackupEvents.Text=if ($p.Login -or $p.Resume) { 'Exit + startup events' } else { 'On client exit' } }
        }
        function Run-BackupAction {
            $s=$Shared.Backup.Snapshot
            if (!$s -or $view.Pending) { return }

            if ($s.Code -eq 'Running') {
                # Scope cancellation to this job even if a new one begins during the click.
                $Shared.Backup.Cancel=$s
                return
            }
            if (!$s.Plan.Enabled) {
                Edit-Backup
                if ($view.Page -eq 'Plan') { $details.EnableCopy.IsChecked=$true }
                return
            }
            if ($s.Code -in @('Conflict','Drop')) {
                if ($view.Masked) { return }
                $changes=$s.Differences
                if (!$changes) { Request-Backup 'Run'; return }
                $note=Get-BackupMessage $s.Code
                $msg="$note`nUse current files to replace backup copies? Cancel if your profile may be damaged. Files missing from the source stay in the backup."
                Show-Confirm 'Overwrite conflicting backup?' $msg 'Accept & repair' $true ({
                    if (!$view.Masked -and [object]::ReferenceEquals($s,$Shared.Backup.Snapshot) -and
                        [object]::ReferenceEquals($changes,$s.Differences)) {
                        Request-Backup 'Repair' $s
                    }
                }.GetNewClosure())
                $details.ChangeFiles.ItemsSource=$changes.Files
                $details.ChangeFiles.Visibility='Visible'
            } else { Request-Backup 'Run' }
        }
