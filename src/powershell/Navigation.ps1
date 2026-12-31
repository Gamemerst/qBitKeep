        function Show-Confirm([string]$title,[string]$message,[string]$acceptText,[bool]$danger,[scriptblock]$onAccept) {
            $view.ConfirmAction = $onAccept
            $details.ConfirmTitle.Text = $title
            $details.ConfirmMessage.Text = $message
            $details.ReviewScroll.ScrollToTop()
            $details.ConfirmAccept.Content = $acceptText
            $details.ConfirmAccept.Background = Get-Brush $(if ($danger) { '#D94366' } else { '#7654F7' })
            $details.Actions.Visibility = 'Collapsed'
            $details.BackupActions.Visibility = 'Collapsed'
            $details.PlanActions.Visibility = 'Collapsed'
            $details.SettingsActions.Visibility = 'Collapsed'
            $details.RecoveryActions.Visibility = 'Collapsed'
            $details.ConfirmBar.Visibility = 'Visible'
            $details.Tabs.IsEnabled = $details.Scroll.IsEnabled = $false
            $details.Tabs.Opacity = $details.Scroll.Opacity = 0.55
            $null = $details.ConfirmCancel.Focus()
        }
        function Close-Confirm {
            $view.ConfirmAction = $null
            $details.ConfirmMessage.Text = ''
            if ($details.ContainsKey('ChangeFiles')) {
                $details.ChangeFiles.ItemsSource=$null
                $details.ChangeFiles.Visibility='Collapsed'
            }
            $details.ConfirmBar.Visibility = 'Collapsed'
            $details.Tabs.IsEnabled = $details.Scroll.IsEnabled = $true
            $details.Tabs.Opacity = $details.Scroll.Opacity = 1.0
            if ($details.ContainsKey('RecoveryActions')) { $details.RecoveryActions.Visibility = if ($view.Page -eq 'Recovery') { 'Visible' } else { 'Collapsed' } }
            $details.Actions.Visibility = if ($view.Page -in @('Sync','Health')) { 'Visible' } else { 'Collapsed' }
            $details.BackupActions.Visibility = if ($view.Page -eq 'Vault') { 'Visible' } else { 'Collapsed' }
            $details.PlanActions.Visibility = if ($view.Page -eq 'Plan') { 'Visible' } else { 'Collapsed' }
            $details.SettingsActions.Visibility = if ($view.Page -eq 'Settings') { 'Visible' } else { 'Collapsed' }
        }
        function Update-AddressAdvice {
            $addr = $details.AddressInput.Text.Trim()
            if ($addr -ceq '127.0.0.1') {
                $details.AddressAdviceBorder.Background = Get-Brush '#1A2F32'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#2A6158'
                $details.AddressAdvice.Foreground = Get-Brush '#9CF5D8'
                $details.AddressAdvice.Text = 'Loopback only (127.0.0.1) - safest setting. Only applications on this PC can reach the Web UI.'
            } elseif ($addr -cin @('*','0.0.0.0','::')) {
                $details.AddressAdviceBorder.Background = Get-Brush '#332034'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#8F4E44'
                $details.AddressAdvice.Foreground = Get-Brush '#FFDCBA'
                $details.AddressAdvice.Text = 'The watcher uses loopback. The * listener also accepts unencrypted HTTP on every adapter. Restrict Windows Firewall to the trusted VM and never forward this port.'
            } elseif ($addr -cmatch '\A(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)[0-9.]+\z') {
                $details.AddressAdviceBorder.Background = Get-Brush '#221D3A'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#534582'
                $details.AddressAdvice.Foreground = Get-Brush '#DDD4FF'
                $details.AddressAdvice.Text = 'This adapter accepts unencrypted HTTP. A VM login and cookies can be read on the network. Use a private host-only adapter and allow only the VM in Windows Firewall.'
            } else {
                $details.AddressAdviceBorder.Background = Get-Brush '#221E36'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#443C63'
                $details.AddressAdvice.Foreground = Get-Brush '#C4BEDD'
                $details.AddressAdvice.Text = 'Use 127.0.0.1, a private IPv4 assigned to this PC, or * for all interfaces.'
            }
        }
        function Write-PortClipboard([string]$value) {
            # Request exclusion from Windows clipboard history and cloud sync.
            $data = [Windows.DataObject]::new()
            $data.SetText($value)
            $flag = [IO.MemoryStream]::new([byte[]](0,0,0,0))
            $history=[IO.MemoryStream]::new([byte[]](0,0,0,0))
            $cloud=[IO.MemoryStream]::new([byte[]](0,0,0,0))
            try {
                $data.SetData('CanIncludeInClipboardHistory',$history)
                $data.SetData('CanUploadToCloudClipboard',$cloud)
                $data.SetData('ExcludeClipboardContentFromMonitorProcessing',$flag)
                [Windows.Clipboard]::SetDataObject($data,$true)
            } finally { $flag.Dispose(); $history.Dispose(); $cloud.Dispose() }
        }
        function Copy-PortSlot([string]$slot) {
            if ($view.Masked -or $view.ConfirmAction -or $slot -notin @('Port','Listening','Forwarded')) { return }
            # A click can arrive after lease expiry but before the next UI tick.
            # Never silently substitute a newly assigned port for the one clicked.
            $value = if ($slot -eq 'Forwarded') { $view.ForwardedValue } else { $view.ListeningValue }
            if ($value -cnotmatch '\A[0-9]{1,5}\z' -or [int]$value -lt 1 -or [int]$value -gt 65535) { return }
            Refresh-Display
            $current = if ($slot -eq 'Forwarded') { $view.ForwardedValue } else { $view.ListeningValue }
            if ($value -cne $current) { return }
            try {
                Write-PortClipboard $value
                $view.CopiedSlot = $slot
                $view.CopiedValue = $value
                $view.CopiedUntil = [datetimeoffset]::UtcNow.AddMilliseconds(1800)
                Refresh-Display -Force
            } catch { return }
        }
        function Request-Backup([string]$action,$plan=$null) {
            $bus=$Shared.Backup
            if ($bus.Failed -or $view.Pending) { return }
            $view.Pending=$action
            $bus.Commands.Enqueue(@{Action=$action;Plan=$plan})
            $null=$bus.Wake.Set()
            $details.Plan.IsEnabled=$details.SavePlan.IsEnabled=$false
            $details.PlanNote.Text='Checking local folders...'
            $view.BackupKey=''
        }
        function Update-TabColors([string]$page) {
            $sync=$page -eq 'Sync'
            $vault=$page -eq 'Vault'
            $plan=$page -eq 'Plan'
            $settings=$page -eq 'Settings'
            $details.ExternalSteps.Visibility='Collapsed'
            $details.ExternalPort.Text=''
            $health=$page -eq 'Health'
            $recover=$page -eq 'Recovery'
            $activeBg = Get-Brush -Surface '#3B3061'
            $activeRim = Get-Brush '#57478B'
            $idleBg = Get-Brush -Surface '#001C1830'
            $idleRim = Get-Brush -Surface '#001C1830'
            $activeFg = Get-Brush '#FFFFFF'
            $idleFg = Get-Brush '#C4BDDD'
            $details.SyncTab.Background = if ($sync) { $activeBg } else { $idleBg }
            $details.SyncTab.BorderBrush = if ($sync) { $activeRim } else { $idleRim }
            $details.SyncTabText.Foreground = if ($sync) { $activeFg } else { $idleFg }
            $details.SyncTabText.FontWeight = if ($sync) { 'SemiBold' } else { 'Normal' }
            $details.HealthTab.Background=if ($health) { $activeBg } else { $idleBg }
            $details.HealthTab.BorderBrush=if ($health) { $activeRim } else { $idleRim }
            $details.HealthText.Foreground=if ($health) { $activeFg } else { $idleFg }
            $details.HealthText.FontWeight=if ($health) { 'SemiBold' } else { 'Normal' }
            $backupActive = $vault -or $plan -or $recover
            $details.BackupTab.Background = if ($backupActive) { $activeBg } else { $idleBg }
            $details.BackupTab.BorderBrush = if ($backupActive) { $activeRim } else { $idleRim }
            $details.BackupTabText.Foreground = if ($backupActive) { $activeFg } else { $idleFg }
            $details.BackupTabText.FontWeight = if ($backupActive) { 'SemiBold' } else { 'Normal' }
            $details.Settings.Background = if ($settings) { $activeBg } else { $idleBg }
            $details.Settings.BorderBrush = if ($settings) { $activeRim } else { $idleRim }
            $details.SettingsText.Foreground = if ($settings) { $activeFg } else { $idleFg }
            $details.SettingsText.FontWeight = if ($settings) { 'SemiBold' } else { 'Normal' }
        }
        function Set-Page([string]$page) {
            if ($page -eq 'Settings' -and $view.Page -eq 'Settings') { return }
            if ($page -eq 'Settings' -and ($view.Busy)) { return }
            if ($view.ConfirmAction) { Close-Confirm }
            End-Look
            $previous = $view.Page
            $view.Page = $page
            $sync = $page -eq 'Sync'
            $vault = $page -eq 'Vault'
            $plan = $page -eq 'Plan'
            $settings = $page -eq 'Settings'
            $health=$page -eq 'Health'
            $recover=$page -eq 'Recovery'
            if (!$plan) { $details.CreateKey.Clear(); $details.RepeatKey.Clear() }
            if (!$recover) {
                $details.ImportFile.Clear()
                $details.ImportKey.Clear()
                if ($previous -eq 'Recovery' -and !$view.Pending) {
                    $Shared.Backup.Commands.Enqueue(@{Action='Discard'})
                    $null=$Shared.Backup.Wake.Set()
                }
            }
            if (!$recover) {
                $details.RestorePaths.Text=''
                $view.Review=$view.RecoveryResult=$null
            }
            $details.Recovery.Visibility=$details.RecoveryActions.Visibility=if ($recover) { 'Visible' } else { 'Collapsed' }
            $details.Health.Visibility=if ($health) { 'Visible' } else { 'Collapsed' }
            $details.Actions.Visibility=if ($sync -or $health) { 'Visible' } else { 'Collapsed' }
            $details.ContentArea.Visibility = if ($sync) { 'Visible' } else { 'Collapsed' }
            $details.Vault.Visibility = $details.BackupActions.Visibility = if ($vault) { 'Visible' } else { 'Collapsed' }
            $details.Plan.Visibility = $details.PlanActions.Visibility = if ($plan) { 'Visible' } else { 'Collapsed' }
            $details.Preferences.Visibility = $details.SettingsActions.Visibility = if ($settings) { 'Visible' } else { 'Collapsed' }
            Update-TabColors $page
            if (!$plan) {
                foreach ($key in @('Roaming','Local','Folder')) { $details[$key].Clear() }
                $details.PlanNote.Text = ''
            }
            if ($settings) {
                $options = $Shared.Options
                Fill-Preferences $options
                $details.PortInput.Text = if ($view.Masked) { '' } else { [string]$options.Port }
                $details.AddressInput.Text = if ($view.Masked) { '' } else { $options.Address }
                $details.LoginEditor.IsExpanded=$Shared.Blocked -and !$view.Masked
                $details.IntervalInput.Text = [string]$options.Interval
                $details.StartPrivate.IsChecked = $options.Hide
                $details.Alerts.IsChecked = $options.Alerts
                $details.Motion.IsChecked = $options.Motion
                Update-AddressAdvice
                $details.Feedback.Foreground = Get-Brush '#C5B7FF'
                $details.Feedback.Text = if ($view.Masked) { 'Private connection fields are hidden. Use Show ports to edit them.' }
                    elseif ($Shared.Blocked) { 'Update the Web UI login to resume automatic checks.' }
                    else { 'Changes apply to this Windows account when you save.' }
            } elseif ($previous -eq 'Settings') {
                $details.LoginPassword.Clear()
                $details.LoginName.Clear()
                $details.LoginEditor.IsExpanded=$false
                $details.PortInput.Clear()
                $details.AddressInput.Clear()
                Clear-AdapterChoices
                foreach ($id in 'AdapterInput','FixedInput','FileInput','AgeInput','Gateway') { $details[$id].Text='' }
                $details.IntervalInput.Clear()
                $details.Feedback.Text = ''
            }
            $details.Scroll.ScrollToTop()
            $view.BackupKey = ''
            Refresh-Backup
            Refresh-Display -Force
            $view.HealthDirty=$true
            $view.Sample=$null
            Update-Health
            if ($details.Window.IsVisible) {
                if ($health) { Show-PanelMotion $details.Health }
                elseif ($recover) { Show-PanelMotion $details.Recovery }
                elseif ($sync) { Show-PanelMotion $details.ContentArea }
                elseif ($plan) { Show-PanelMotion $details.Plan }
                elseif ($settings) { Show-PanelMotion $details.Preferences }
                else { Show-PanelMotion $details.Vault }
            }
        }
