        function Register-HealthEvent($entry,[string]$label,[bool]$fault,[bool]$urgent,[datetimeoffset]$now) {
            if ($entry.Label -cne $label) {
                $entry.Label=$label
                if ($view.Events.Count -ge 8) { $view.Events.RemoveAt(7) }
                $view.Events.Insert(0,($now.ToLocalTime().ToString('HH:mm:ss')+'     '+$label))
            }
            if (!$fault) { $entry.Since=$null; $entry.Sent=$false; return $false }
            if (!$entry.Since -or $now -lt $entry.Since) { $entry.Since=$now }
            if ($entry.Sent -or (!$urgent -and ($now-$entry.Since).TotalSeconds -lt 120)) { return $false }
            if ($entry.Last -and $now -ge $entry.Last -and ($now-$entry.Last).TotalMinutes -lt 30) { return $false }
            return $true
        }
        function Request-QuickSync {
            if ($Shared.Checking -or !$Shared.Snapshot.CanSync -or $view.Busy -or $view.ConfirmAction) { return }
            $Shared.Checking=$true
            $null=$Shared.Wake.Set()
            $view.HealthDirty=$true
            Update-Health
        }
        function Get-ConnectionLabel($data,[datetimeoffset]$now) {
            if ($Shared.Checking) { return 'Checking' }
            if (!$view.Good -or !$data.Peer -or $now -lt $data.Checked -or $now -ge $data.Expires -or
                $now -lt $data.Peer.At -or ($now-$data.Peer.At).TotalSeconds -ge 60) { return 'No sample' }
            foreach ($label in 'Connected','Firewalled','Disconnected','Unavailable') {
                if ($data.Peer.Label -ceq $label) { return $label }
            }
            return 'Unavailable'
        }
        function Get-SupportSummary {
            # Construct from fixed terms. Never format a status message, option
            # value, raw API result, timestamp, address or path into the clipboard.
            $now=[datetimeoffset]::UtcNow
            $data=$view.Previous
            $sync=if ($Shared.Options.Paused) { 'Paused' } elseif ($Shared.Blocked) { 'Login needed' }
                elseif ($now -lt $data.Checked -or ($now-$data.Checked).TotalSeconds -gt 100) { 'Delayed' }
                elseif ($view.Good -and $now -lt $data.Expires) { 'Ports match' }
                elseif ($data.Idle) { 'Standby' } else { 'Unconfirmed' }
            $backup=switch ($view.BackupCode) {
                'Healthy' { 'Verified locally' }
                'Running' { 'Running' }
                'Off' { 'Off' }
                'New' { 'Not set up' }
                'Paused' { 'Paused' }
                'Restored' { 'Restored' }
                default { 'Check backup status' }
            }
            $source=switch ($Shared.Options.Source) {
                'PIA' { 'PIA client' }
                'PMP' { 'NAT-PMP' }
                'Proton' { 'VPN log' }
                'Fixed' { 'Fixed port' }
                'File' { 'Port file' }
                default { 'Off' }
            }
            $peer=Get-ConnectionLabel $data $now
            return "qBitKeep 1.4.3  /  Local checks`r`nSource: $source`r`nSync: $sync`r`nqBittorrent: $peer`r`nBackups: $backup"
        }
        function Update-ConnectionCard($data,$now) {
            $details.SyncNow.IsEnabled=$data.CanSync -and !$Shared.Checking -and !$view.Busy
            $details.SyncNow.Content=if ($Shared.Checking) { 'Syncing...' } else { 'Sync now' }
            if (!$view.SummaryUntil -or $now -ge $view.SummaryUntil) { $details.CopySummary.Content='Copy summary' }
            $label=Get-ConnectionLabel $data $now
            $details.PeerTime.Text=''
            $color='#E3DEF8'
            $hint=switch ($label) {
                'Connected' {
                    $color='#74EBD1'
                    'qBittorrent reports a connection. Incoming reachability from the internet is untested.'
                }
                'Firewalled' {
                    $color='#FF9CB5'
                    'No incoming connection seen. Check the VPN forwarding setting and firewall, then try again with an active torrent.'
                }
                'Disconnected' {
                    $color='#FF9CB5'
                    'Check for active torrents and confirm the VPN adapter is online and selected in qBittorrent.'
                }
                'Unavailable' { 'qBittorrent did not return a recognized status. Port sync is checked separately.' }
                'Checking' { 'Rechecking the port and requesting status from the local Web UI.' }
                default {
                    $label='No recent check'
                    if ($Shared.Options.Paused) { 'Port sync is paused. Backups run independently.' }
                    elseif (!$data.CanSync) { 'Connection checks wait for the login or automatic retry above.' }
                    elseif (!$view.Good) { 'A matching VPN port and an active qBittorrent session are required.' }
                    else { 'Select Sync now to check qBittorrent locally. Results stay here for one minute.' }
                }
            }
            if ($label -in @('Connected','Firewalled','Disconnected','Unavailable')) {
                $details.PeerTime.Text=$data.Peer.At.ToLocalTime().ToString('HH:mm:ss')
            }
            $details.PeerLabel.Text=$label
            $details.PeerLabel.Foreground=Get-Brush $color
            if ($label -in 'Connected','Firewalled','Disconnected','Unavailable' -and $data.Peer -is [hashtable] -and $data.Peer['Inbound']) {
                $hint+=' '+$data.Peer.Inbound
            }
            $details.PeerHint.Text=$hint
        }
        function Get-WarningText([bool]$backup,[string]$code,[string]$sync,$data) {
            # Notifications can be visible on a lock screen. Use only app-defined
            # reasons. Never echo Web UI replies, file names, paths or endpoints.
            if ($backup) {
                switch ($code) {
                    'Partial' { return 'Backup recovery could not undo every change. Keep qBittorrent closed and open Health.' }
                    'Interrupted' { return 'Restore was interrupted. Keep qBittorrent closed and review Recovery.' }
                    'Profile' { return 'Backup settings could not be opened. Check the Windows account and available space.' }
                    'Overdue' { return 'A scheduled backup is overdue. Open Backups and run a check.' }
                    'Conflict' { return 'A backup file changed outside the watcher. Review changes before replacing it.' }
                    'Drop' { return 'Torrent or resume file counts dropped by over 25%. Review your backup sources.' }
                    'Verify' { return 'A backup failed SHA-256 verification. Check the drive and the local copy.' }
                    'Full' { return 'Backup stopped because the drive is full. Free space and retry.' }
                    'Offline' { return 'The backup destination is offline. Start the sync app and check availability.' }
                    'Locked' { return 'A file is locked. Close qBittorrent and wait for cloud sync before retrying the backup.' }
                    'Database' { return 'The backup is waiting for the database. Close qBittorrent cleanly and retry.' }
                    'Drive' { return 'The backup destination is missing. Check your drive in Backup settings.' }
                    'Access' { return 'Windows denied backup access. Check folder permissions and Controlled Folder Access.' }
                    default { return 'Backup verification did not finish. Open Health for the file check results.' }
                }
            }
            switch ($sync) {
                'Watcher delayed' { return 'The watcher stopped reporting. Check the system clock or restart the watcher.' }
                'Verification expired' { return 'The last port confirmation expired. Check the VPN connection and Web UI.' }
                'Login required' { return 'qBittorrent rejected the saved login. Update it in Settings > General.' }
                'Waiting for login limit' { return 'qBittorrent limited login attempts. Open Health for the next retry time.' }
                'Waiting for Proton VPN' { return 'Waiting for Proton VPN. Connect to a P2P server with forwarding enabled.' }
                'Waiting for VPN adapter' { return 'The selected VPN adapter is unavailable. Check the connection and VPN source.' }
                'Waiting for a port' { return 'Proton VPN has not refreshed the forwarded port. Check forwarding on the P2P server.' }
                'Waiting for a current port' { return 'The provider port is missing or stale. Check the port file and provider helper.' }
            }
            if ($data.AccessIssue) { return $data.AccessIssue.Alert }
            switch -Wildcard ($data.Status) {
                '*authentication bypass for localhost*' { return 'Localhost bypass is on. Turn it off in qBittorrent or review "Require a login from this PC" in Settings > Security.' }
                '*CSRF protection*' { return 'Web UI CSRF protection is required. Check qBittorrent Web UI and Settings > Security.' }
                '*Host header validation*' { return 'Host header validation is required. Check qBittorrent Web UI and Settings > Security.' }
                '*clickjacking protection*' { return 'Clickjacking protection is required. Check qBittorrent Web UI and Settings > Security.' }
                '*UPnP*' { return 'Router port mapping conflicts with the saved protections. Open Health for the affected setting.' }
                '*reverse proxy support*' { return 'Reverse proxy support conflicts with the saved protections. Review Settings > Security.' }
                '*bind qBittorrent*' { return 'VPN binding failed. Check the network interface under qBittorrent > Advanced.' }
                '*bind IP is stale*' { return 'The qBittorrent bind IP is stale. Review the optional IP in Advanced.' }
                '*No Web UI listener*' { return 'No Web UI listener was found. Check the Web UI port and whether it is enabled.' }
                '*Web UI*' { return 'The local qBittorrent Web UI check failed. Open Health for the exact error.' }
                '*VPN*' { return 'VPN verification failed. Check the adapter and port source in Health.' }
                default { return 'Port sync failed. Open Health for the failed check and next step.' }
            }
        }
        function Update-Health {
            $now=[datetimeoffset]::UtcNow
            $visible=$details.Window.IsVisible -and $view.Page -eq 'Health'
            $data=$view.Previous
            if (!$data) { return }
            if ($view.HealthAt -and $now -ge $view.HealthAt -and ($now-$view.HealthAt).TotalSeconds -lt 1 -and !$view.HealthDirty) { return }
            $view.HealthAt=$now
            $view.HealthDirty=$false
            $lag=($now-$data.Checked).TotalSeconds
            $stalled=$lag -gt 100 -or $lag -lt -2
            $sync=if ($stalled) { 'Watcher delayed' } elseif ($view.Expired) { 'Verification expired' }
                elseif ($view.Good) { 'Ports match' } else { $data.Summary }
            $fault=!$Shared.Options.Paused -and ($stalled -or (!$view.Good -and !$data.Idle))
            $warn=Register-HealthEvent $view.SyncEvent $sync $fault ($Shared.Blocked -or [bool]$data.AccessIssue) $now
            $code=$view.BackupCode
            $backupIssue=$code -and $code -notin @('New','Off','Running','Healthy','Restored','Cancelled','Paused')
            $backupLabel=if ($code) { 'Backup   /   '+$details.BackupTitle.Text } else { 'Reading backup settings' }
            $backupWarn=Register-HealthEvent $view.BackupEvent $backupLabel $backupIssue ($code -in @('Partial','Interrupted','Conflict','Drop','Profile','Verify')) $now
            if ($Shared.Options.Alerts -and ($warn -or $backupWarn)) {
                $entry=if ($backupWarn) { $view.BackupEvent } else { $view.SyncEvent }
                $entry.Last=$now
                $entry.Sent=$true
                $text=Get-WarningText $backupWarn $code $sync $data
                try { $notify.ShowBalloonTip(7500,'qBitKeep',$text,[Windows.Forms.ToolTipIcon]::Warning) } catch {}
            }
            if (!$visible) { $view.Sample=$null; return }
            $details.ExternalGuide.IsEnabled=[bool]($view.Good -and !$view.Masked -and !$view.Expired)
            if (!$details.ExternalGuide.IsEnabled) { $details.ExternalSteps.Visibility='Collapsed'; $details.ExternalPort.Text='' }
            elseif ($details.ExternalSteps.Visibility -eq 'Visible') { $details.ExternalPort.Text='Current TCP port   /   '+$data.Listening }
            Update-ConnectionCard $data $now
            $details.HealthSync.Text=if ($stalled) { 'The watcher has stopped reporting. Check the system clock or restart the watcher.' }
                elseif ($view.Expired) { 'The last check expired. Waiting for a fresh VPN lease and Web UI readback.' }
                else { $data.Status }
            $details.HealthSync.Foreground=Get-Brush $(if ($view.Good) { '#74EBD1' } elseif ($fault) { '#FF9CB5' } else { '#E3DEF8' })
            $details.HealthBackup.Text=$details.BackupTitle.Text+'  /  '+$details.BackupDetail.Text
            if ($Shared.Backup.Snapshot -and $Shared.Backup.Snapshot.Summary.Verified) {
                $details.HealthBackup.Text+='  /  Restore preview available'
            }
            $details.HealthBackup.Foreground=Get-Brush $(if ($backupIssue) { '#FF9CB5' } else { '#E3DEF8' })
            $details.PollCost.Text=if ($null -ne $data.PollMs) { "$($data.PollMs) ms" } else { '--' }
            $details.RecentEvents.Text=if ($view.Events.Count) { $view.Events -join "`n" } else { 'No changes since clearing.' }
            if ('PortSyncLocal.Diagnostics' -as [type]) {
                $log=[PortSyncLocal.Diagnostics]::Snapshot()
                if ($log.Length) { $details.RecentEvents.Text+="`n`nLocal diagnostics (UTC)`n"+($log -join "`n") }
            }
            $details.AlertState.Text=$(if ($Shared.Options.Alerts) { 'Windows alerts on.' } else { 'Windows alerts off.' })+' Last 8 changes and 32 error codes stay in memory. CPU and memory cover the watcher process.'
            try {
                $proc=[Diagnostics.Process]::GetCurrentProcess()
                try {
                    $cpu=$proc.TotalProcessorTime.TotalMilliseconds
                    $details.WorkingSet.Text='{0:N1} MB' -f ($proc.WorkingSet64/1MB)
                } finally { $proc.Dispose() }
                $stamp=[Diagnostics.Stopwatch]::GetTimestamp()
                $sample=$view.Sample
                if (!$sample) { $details.CpuShare.Text='Sampling' }
                $ms=if ($sample) { ($stamp-$sample.Stamp)*1000.0/[Diagnostics.Stopwatch]::Frequency } else { 0 }
                if ($sample -and $ms -ge 3000) {
                    $pc=100.0*($cpu-$sample.Cpu)/($ms*[Environment]::ProcessorCount)
                    $details.CpuShare.Text='{0:N2}%' -f [math]::Min(100.0,[math]::Max(0.0,$pc))
                }
                if (!$sample -or $ms -ge 3000) { $view.Sample=@{Cpu=$cpu;Stamp=$stamp} }
            } catch { $details.CpuShare.Text=$details.WorkingSet.Text='--' }
        }
