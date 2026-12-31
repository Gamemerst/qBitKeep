        function Fill-BackupPaths($p) {
            foreach ($key in @('Roaming','Local','Folder')) { $details[$key].Text=$p[$key] }
        }
        function Edit-Backup {
            $snapshot=$Shared.Backup.Snapshot
            if (!$snapshot -or $view.Pending -or $Shared.Backup.Failed -or $snapshot.Code -eq 'Running') { return }
            if ($view.Masked) { return }
            $p=$snapshot.Plan
            Set-Page 'Plan'
            Fill-BackupPaths $p
            $details.EnableCopy.IsChecked=$p.Enabled -or !$p.Folder
            $details.Keep.Text=[string]$p.Keep
            $details.Cap.Text=[string]$p.Cap
            $details.Hours.Text=if ($p.Hours) { [string]$p.Hours } else { '24' }
            $details.Online.IsChecked=$p.Online
            $details.OnExit.IsChecked=$p.OnExit
            $details.At.Text=$p.At
            foreach ($key in @('Daily','Login','Resume')) { $details[$key].IsChecked=$p[$key] }
            $bit=1
            foreach ($key in $fileGroups) {
                $details[$key].IsChecked=[bool]($p.Mask -band $bit)
                $bit*=2
            }
            $details.PlanNote.Foreground=Get-Brush '#C9BCFF'
            $details.PlanNote.Text='Use local time (HH:mm). Turning backups off leaves existing copies intact.'
            if (!$p.Folder) { Request-Backup 'Detect' }
        }
        function Browse-BackupFolder([string]$key) {
            $title = if ($key -eq 'Folder') { 'Choose a private local or synced folder' }
                else { 'Select the qBittorrent folder for ' + $key }
            $current = [PortSyncBackup.CopyJob]::PickerStart($details[$key].Text.Trim(),($key -eq 'Folder'))
            if ('Microsoft.Win32.OpenFolderDialog' -as [type]) {
                try {
                    $dialog = [Microsoft.Win32.OpenFolderDialog]::new()
                    $dialog.Title = $title
                    if ($current) { $dialog.InitialDirectory = $current }
                    if ($dialog.ShowDialog($details.Window)) { $details[$key].Text = $dialog.FolderName }
                    return
                } catch {}
            }
            $dialog=[Windows.Forms.FolderBrowserDialog]::new()
            try {
                $dialog.Description = $title
                $dialog.ShowNewFolderButton=$false
                if ($current) { $dialog.SelectedPath = $current }
                if ($dialog.ShowDialog() -eq 'OK') { $details[$key].Text=$dialog.SelectedPath }
            } catch { $details.PlanNote.Text='Type the full local path into the field.' }
            finally { $dialog.Dispose() }
        }
        function Save-Backup {
            if ($view.Page -ne 'Plan' -or $view.Pending -or $view.Masked) { return }
            $p=@{Enabled=[bool]$details.EnableCopy.IsChecked;At=$details.At.Text.Trim();Mask=0}
            foreach ($key in @('Roaming','Local','Folder')) { $p[$key]=$details[$key].Text.Trim() }
            foreach ($key in @('Daily','Login','Resume')) { $p[$key]=[bool]$details[$key].IsChecked }
            if ($p.Enabled) {
                if ($details.Hours.Text -notmatch '\A[1-9]\d{0,2}\z' -or [int]$details.Hours.Text -gt 720 -or
                    $details.Keep.Text -notmatch '\A[0-9]{1,2}\z' -or [int]$details.Keep.Text -gt 30 -or
                    $details.Cap.Text -notmatch '\A[0-9]{1,6}\z') {
                    $details.PlanNote.Text='Choose 1 to 720 hours, 0 to 30 versions and 0 to 999999 MiB.'
                    return
                }
                $p.Hours=if ([int]$details.Hours.Text -eq 24) { 0 } else { [int]$details.Hours.Text }
                $p.Online=[bool]$details.Online.IsChecked
                $p.OnExit=[bool]$details.OnExit.IsChecked
                $p.Keep=[int]$details.Keep.Text
                $p.Cap=[int]$details.Cap.Text
                if (!$p.Keep -and ($details.CreateKey.SecurePassword.Length -or $details.RepeatKey.SecurePassword.Length)) {
                    $details.PlanNote.Text='Set versions to at least 1 to enable encryption.'
                    return
                }
            }
            $bit=1
            foreach ($key in $fileGroups) {
                if ($details[$key].IsChecked) { $p.Mask+=$bit }
                $bit*=2
            }
            if ($p.Enabled) {
                $details.PlanNote.Foreground=Get-Brush '#FF9CB5'
                if (!$p.Mask) { $details.PlanNote.Text='Select at least one file group.'; return }
                if (!$p.Roaming -or !$p.Local -or !$p.Folder) { $details.PlanNote.Text='Choose all three folders before enabling backups.'; return }
                if ($p.At -cnotmatch '\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z') { $details.PlanNote.Text='Enter a 24-hour time such as 03:00.'; return }
                $destination=$p.Folder.TrimEnd('\')+'\qBittorrent'
                $question="Save this backup destination?`n$destination`n`nOnly choose a private, trusted folder. Torrent and settings files can contain credentials. Enabling backups or changing the selection starts a check now."
                if ($p.Keep) {
                    $question="Save encrypted snapshots to $destination\Versions? Keep the passphrase safe. Older tracked versions beyond the count or storage limit will be removed after a verified backup. Existing plain files are not encrypted."
                } elseif ($Shared.Backup.Snapshot.Plan.Keep) {
                    $question="Stop encryption and copy files in plaintext to $destination? Anyone with folder access may read private tracker keys and profile settings. Existing snapshots remain."
                }
                if ($p.Online -and !$Shared.Backup.Snapshot.Plan.Online) {
                    $question+=' Online SQLite captures committed changes only and temporarily stores an unencrypted local database.'
                }
                $pendingPlan = $p
                Show-Confirm 'Confirm backup destination' $question 'Save settings' $true ({
                    if ($pendingPlan.Keep -and ($details.CreateKey.SecurePassword.Length -or $details.RepeatKey.SecurePassword.Length)) {
                        $pendingPlan.Secret=$details.CreateKey.SecurePassword
                        $pendingPlan.Confirm=$details.RepeatKey.SecurePassword
                        $details.CreateKey.Clear(); $details.RepeatKey.Clear()
                    }
                    Request-Backup 'Save' $pendingPlan
                }.GetNewClosure())
                return
            }
            Request-Backup 'Save' $p
        }
        function Get-BackupTime([long]$ticks) {
            if (!$ticks) { return 'Not yet' }
            return [datetime]::new($ticks,[DateTimeKind]::Utc).ToLocalTime().ToString('MMM d, HH:mm')
        }
        function Update-VersionChoice {
            if ($view.Page -ne 'Recovery' -or $details.Snapshots.SelectedIndex -lt 0) { return }
            $view.Review=$view.RecoveryResult=$null
            $view.BackupKey=''
            $index=$details.Snapshots.SelectedIndex
            $import=$index -eq $view.ImportIndex
            $details.ExternalPanel.Visibility=if ($import) { 'Visible' } else { 'Collapsed' }
            $s=$Shared.Backup.Snapshot
            $available=if ($import) { 31 } elseif ($s.Plan.Keep) { $view.Points[$index].Mask }
                elseif ($s.Summary.Groups) { $s.Summary.Groups } else { $s.Plan.Mask }
            $details.HistoryHint.Text=if ($import) { 'Only select groups present in the snapshot. Executable plugins require extra care.' }
                else { 'Preview compares this point with your current profile.' }
            for ($i=0;$i -lt 5;$i++) {
                $control=$details[$restoreGroups[$i]]
                $control.IsEnabled=[bool]($available -band (1 -shl $i))
                $control.IsChecked=$control.IsEnabled -and $i -lt 2
            }
        }
        function Open-Recovery {
            $s=$Shared.Backup.Snapshot
            if (!$s -or $s.Code -eq 'Running' -or $view.Pending) { return }
            $details.RestoreDate.Text=if ($s.Summary.Mixed) { 'Partial update   /   Files may be from different checks' } elseif (!$s.Summary.Verified) { 'Recovery from another installation' } else { 'Last verified   /   '+(Get-BackupTime $s.Summary.Verified) }
            $details.RestorePaths.Text=if ($view.Masked) { 'Folders hidden. Preview shows counts only.' }
                elseif (!$s.Plan.Roaming) { 'To   Default qBittorrent folders in this Windows account' }
                else { "To   $($s.Plan.Roaming)`n       $($s.Plan.Local)" }
            $view.Review=$view.RecoveryResult=$null
            $view.Points=@($s.Summary.Versions)
            $details.Snapshots.Items.Clear()
            if ($s.Plan.Keep) {
                foreach ($item in $view.Points) {
                    $label=(Get-BackupTime $item.At)+'    /    '+$item.Count+' files    /    '+('{0:N1} MiB' -f ($item.Size/1MB))
                    $null=$details.Snapshots.Items.Add($label)
                }
            } elseif ($s.Summary.Verified) { $null=$details.Snapshots.Items.Add('Latest verified files') }
            $view.ImportIndex=$details.Snapshots.Items.Count
            if (!$view.Masked) { $null=$details.Snapshots.Items.Add('Open an encrypted snapshot from disk') }
            $details.HistoryPanel.Visibility=if ($view.Masked) { 'Collapsed' } else { 'Visible' }
            Set-Page 'Recovery'
            $details.Snapshots.SelectedIndex=0
            Update-VersionChoice
            Refresh-Backup
        }
        function Get-RecoveryMask {
            $value=0
            for ($i=0;$i -lt 5;$i++) {
                if ($details[$restoreGroups[$i]].IsChecked) { $value=$value -bor (1 -shl $i) }
            }
            return $value
        }
        function Review-Recovery {
            if ($view.Pending -or $view.Page -ne 'Recovery' -or $Shared.Backup.Failed) { return }
            $mask=Get-RecoveryMask
            $review=$view.Review
            if (!$review -or ![object]::ReferenceEquals($view.RecoveryResult,$Shared.Backup.Recovery) -or $review.Mask -ne $mask -or $review.Until -le [datetimeoffset]::UtcNow) {
                $view.Review=$null
                $index=$details.Snapshots.SelectedIndex
                if ($index -lt 0) { return }
                if ($index -eq $view.ImportIndex) {
                    if ($view.Masked -or !$details.ImportFile.Text.Trim()) { $details.RecoveryNote.Text='Enter the full path to a .qbk file.'; return }
                    $choice=@{Mask=$mask;File=$details.ImportFile.Text.Trim();Secret=$details.ImportKey.SecurePassword}
                    $details.ImportKey.Clear()
                    Request-Backup 'Preview' $choice
                } elseif ($Shared.Backup.Snapshot.Plan.Keep) {
                    Request-Backup 'Preview' @{Mask=$mask;Index=$index;Id=$view.Points[$index].Id}
                } else { Request-Backup 'Preview' $mask }
                return
            }
            if ($view.Masked -or (!$review.Replace -and !$review.Create)) { return }
            $question="Add $($review.Create) and replace $($review.Replace) files? Keep qBittorrent closed. The watcher will pause backups and save replaced files locally."
            if ($Shared.Backup.Snapshot.Summary.Mixed) { $question+=' This selection may contain files from different backup runs.' }
            if ($mask -band 8) { $question+=" Search plugins contain executable code." }
            Show-Confirm 'Restore selected files?' $question 'Restore files' $true ({
                if (!$view.Masked -and $view.Page -eq 'Recovery' -and [object]::ReferenceEquals($view.Review,$review)) {
                    Request-Backup 'Restore' $review
                    $view.Review=$null
                }
            }.GetNewClosure())
            if ($view.RecoveryResult.Files) {
                $details.ChangeFiles.ItemsSource=$view.RecoveryResult.Files
                $details.ChangeFiles.Visibility='Visible'
            }
        }
        function Refresh-Recovery($bus,$s,$running) {
            if ($view.Page -ne 'Recovery') { return }
            $review=$view.Review
            $mask=Get-RecoveryMask
            $result=$view.RecoveryResult
            $busy=[bool]($running -or $view.Pending)
            $details.HistoryPanel.IsEnabled=!$busy
            $details.RestoreGroups.IsEnabled=!$busy
            $details.ApplyRestore.IsEnabled=!$busy -and !$bus.Failed -and $mask -gt 0
            $details.ApplyRestore.Content='Preview changes'
            $details.RestoreTotal.Text=$details.RestoreNew.Text=$details.RestoreReplace.Text='--'
            $details.RecoveryNote.Foreground=Get-Brush '#D5C9FF'
            if ($bus.Failed) { $details.RecoveryNote.Text=Get-BackupMessage 'Profile'; return }
            if ($busy) {
                $details.RecoveryNote.Text=if ($running) { $bus.Progress } else { 'Waiting for the backup worker...' }
            } elseif ($review -and $mask -eq $review.Mask -and $review.Until -gt [datetimeoffset]::UtcNow -and
                [object]::ReferenceEquals($result,$bus.Recovery)) {
                $details.RestoreTotal.Text=[string]$review.Count
                $details.RestoreNew.Text=[string]$review.Create
                $details.RestoreReplace.Text=[string]$review.Replace
                $details.RecoveryNote.Foreground=Get-Brush '#74EBD1'
                if ($review.Create -or $review.Replace) {
                    if ($view.Masked) {
                        $details.ApplyRestore.Content='Review restore'
                        $details.ApplyRestore.IsEnabled=$false
                        $details.RecoveryNote.Text='Verified. Use Show ports and reopen recovery to review private file names before restoring.'
                        return
                    }
                    $details.ApplyRestore.Content='Review restore'
                    $details.RecoveryNote.Text='SHA-256 checks passed. Review by '+$review.Until.ToLocalTime().ToString('HH:mm:ss')+'.'
                } else {
                    $details.ApplyRestore.IsEnabled=$false
                    $details.RecoveryNote.Text='All selected files match. No restore needed.'
                }
            } elseif ($result -and $result.Code -eq 'Restored') {
                $details.RecoveryNote.Foreground=Get-Brush '#74EBD1'
                $details.RecoveryNote.Text="Restored and verified $($result.Count) files. Check the VPN binding and data paths before resuming transfers. Backups are off."
                if ($s.Summary.RecoveryId -and $result.Replace) {
                    $details.RecoveryNote.Text+="`nOriginals in the installation folder under Recovery\$($s.Summary.RecoveryId)"
                }
            } elseif ($result -and $result.Code -ne 'Preview') {
                $details.RecoveryNote.Foreground=Get-Brush '#FF9CB5'
                $details.RecoveryNote.Text=Get-BackupMessage $result.Code
                if (!$s.Plan.Enabled) { $details.RecoveryNote.Text+=' Backups are off.' }
            } elseif (!$mask) { $details.RecoveryNote.Text='Choose at least one group from your last verified backup.' }
            else { $details.RecoveryNote.Text='Preview to check the selected files against the protected SHA-256 record. This step makes no changes.' }
        }
