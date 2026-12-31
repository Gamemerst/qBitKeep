        function Switch-Options([string]$section) {
            if ($section -eq 'Look') {
                if ($view.Draft -or $view.Contrast) { return }
                $view.BeforeLook=$details.Feedback.Text
                $view.Draft=$view.SavedLook.Clone()
                $view.Draft.Colors=$view.SavedLook.Colors.Clone()
                $details.Apply.Content='Save appearance'
                $details.WatcherTitle.Visibility='Collapsed'
                Show-Look
            } else {
                End-Look
                Update-OptionTabs $section
            }
            $details.Scroll.ScrollToTop()
        }
        function Update-OptionTabs([string]$section) {
            foreach ($tab in 'General','Provider','Look','Safety') {
                $active=$tab -eq $section
                $details[$tab+'Page'].Visibility=if ($active) { 'Visible' } else { 'Collapsed' }
                if ($view.Contrast) { $details[$tab+'Tab'].BorderBrush=Get-Brush '#FFFFFF' -Surface:(!$active) }
                $details[$tab+'Tab'].Background=Get-Brush $(if ($active) { '#483778' } else { '#001D1932' })
            }
        }
        function Set-SourceChoice([string]$choice) {
            Clear-AdapterChoices
            $view.Choice=$choice
            foreach ($type in 'Proton','Fixed','File','PIA','PMP') {
                if ($view.Contrast) { $details['Use'+$type].BorderBrush=Get-Brush '#FFFFFF' -Surface:($choice -ne $type) }
                $details['Use'+$type].Background=Get-Brush $(if ($choice -eq $type) { '#6846C6' } else { '#312950' })
            }
            $details.CustomProvider.Visibility=if ($choice -in @('Fixed','File','PIA','PMP')) { 'Visible' } else { 'Collapsed' }
            $details.FixedPanel.Visibility=if ($choice -in 'Fixed','PMP') { 'Visible' } else { 'Collapsed' }
            $details.FilePanel.Visibility=if ($choice -eq 'File') { 'Visible' } else { 'Collapsed' }
            $details.GatewayPanel.Visibility=if ($choice -eq 'PMP') { 'Visible' } else { 'Collapsed' }
            $details.ProviderHelp.Text=switch ($choice) {
                'PIA' { 'Read the forwarded port from the installed PIA Windows client. Enable port forwarding in PIA and select its active adapter below.' }
                'PMP' { 'Use only a private VPN gateway on a virtual tunnel. Leave the port blank for dynamic assignment. Never use your home router.' }
                'Fixed' { 'For a static port reserved by your provider. Change this value whenever your assignment changes.' }
                'File' { 'Your client or helper must write just the port number after connection and refresh the file before expiry. No scripts are run.' }
                default { 'Read fresh forwarding leases from the Proton VPN Windows client. Connect to a P2P server with forwarding enabled.' }
            }
        }
        function Fill-Preferences($options) {
            $backups=$options.Source -eq 'Backups'
            $details.GeneralHelp.Text=if ($backups) { 'Backups only. Run -Install with Web UI credentials to enable port sync.' }
                else { 'Use the qBittorrent Web UI on this PC. Choose the port source separately under VPN source.' }
            $details.ConnectionCard.Visibility=if ($backups -or $view.Masked) { 'Collapsed' } else { 'Visible' }
            $details.IntervalInput.IsEnabled=!$backups
            $details.ProviderTab.IsEnabled=$details.SafetyTab.IsEnabled=!($backups -or $view.Masked)
            $details.PauseSync.IsChecked=$options.Paused
            $details.AdapterInput.Text=$options.Adapter
            $details.FixedInput.Text=if ($options.FixedPort) { [string]$options.FixedPort } else { '' }
            $details.FileInput.Text=if ($options.Source -eq 'File') { $options.PortFile } else { '' }
            $details.Gateway.Text=if ($options.Source -eq 'PMP') { $options.Gateway } else { '' }
            $details.Rebind.IsChecked=$options.Rebind
            $details.Restart.IsChecked=$options.Restart
            $details.Restart.IsEnabled=!$options.ClientPath
            $details.AgeInput.Text=[string]$options.MaxAge
            for ($i=0;$i -lt $guardNames.Count;$i++) { $details[$guardNames[$i]].IsChecked=!($options.Skip -band (1 -shl $i)) }
            $details.GuardScope.IsEnabled=!$details.GuardWhitelist.IsChecked
            if ($view.Masked) {
                Clear-AdapterChoices
                foreach ($id in 'AdapterInput','FixedInput','FileInput','AgeInput','Gateway') { $details[$id].Text='' }
            }
            Set-SourceChoice $options.Source
            Switch-Options 'General'
        }
        function Submit-Settings($request) {
            if ($view.Busy -or $view.Page -ne 'Settings') { return }
            $view.Busy=$true
            $details.Preferences.IsEnabled=$details.SettingsActions.IsEnabled=$details.Settings.IsEnabled=$false
            $details.Feedback.Foreground=Get-Brush '#C5B7FF'
            $details.Feedback.Text='Checking on this PC...'
            $Shared.Commands.Enqueue($request)
            $null=$Shared.Wake.Set()
        }
        function Request-Settings([string]$action) {
            if ($view.Busy -or $view.Page -ne 'Settings') { return }
            if ($view.Masked) {
                if ($action -eq 'Save') {
                    Submit-Settings @{Action='Save';Interval=$details.IntervalInput.Text.Trim()
                        Hide=[bool]$details.StartPrivate.IsChecked;Motion=[bool]$details.Motion.IsChecked;Alerts=[bool]$details.Alerts.IsChecked}
                }
                return
            }
            if ($action -eq 'Save' -and $details.LoginEditor.IsExpanded) {
                $details.Feedback.Text='Choose Verify and update for login changes, or collapse the login editor to save other settings.'
                return
            }
            $skip=0
            for ($i=0;$i -lt $guardNames.Count;$i++) { if (!$details[$guardNames[$i]].IsChecked) { $skip=$skip -bor (1 -shl $i) } }
            $request=@{
                Action=$action; Address=$details.AddressInput.Text.Trim(); Port=$details.PortInput.Text.Trim()
                Interval=$details.IntervalInput.Text.Trim(); Hide=[bool]$details.StartPrivate.IsChecked
                Motion=[bool]$details.Motion.IsChecked; Alerts=[bool]$details.Alerts.IsChecked
                Source=$view.Choice; Adapter=$details.AdapterInput.Text.Trim(); FixedPort=$details.FixedInput.Text.Trim()
                Restart=[bool]$details.Restart.IsChecked;Rebind=[bool]$details.Rebind.IsChecked
                Gateway=$details.Gateway.Text.Trim(); PortFile=$details.FileInput.Text.Trim(); MaxAge=$details.AgeInput.Text.Trim()
                Skip=$skip; Paused=[bool]$details.PauseSync.IsChecked
            }
            Submit-Settings $request
        }
        function Receive-Settings {
            $reply=$null
            if (!$Shared.Responses.TryDequeue([ref]$reply)) { return }
            $view.Busy=$false
            $details.Preferences.IsEnabled=$details.SettingsActions.IsEnabled=$details.Settings.IsEnabled=$true
            if ($reply.Kind -eq 'Confirm') {
                if ($view.Page -eq 'Settings' -and !$view.Masked) {
                    $details.Feedback.Text='Review the selected checks before saving.'
                    $approved=$reply.Request
                    $title=if ($reply.Recovery) { 'Enable these automatic actions?' } else { 'Stop requiring these protections?' }
                    $actionText=if ($reply.Recovery) { 'Enable and save' } else { 'Disable and save' }
                    Show-Confirm $title $reply.Note $actionText $true ({
                        Submit-Settings $approved
                    }.GetNewClosure())
                }
                return
            }
            if ($reply.Kind -eq 'Saved') {
                $view.SavedUntil=[datetimeoffset]::UtcNow.AddSeconds(2)
                $view.Motion=$Shared.Options.Motion
                if ($view.Page -eq 'Settings') { Set-Page 'Sync' }
                if ($Shared.Options.Hide -and !$view.Masked) { Switch-PortVisibility }
                Refresh-Display -Force
            } elseif ($view.Page -eq 'Settings') {
                if ($reply.Kind -eq 'Detected') {
                    $details.AddressInput.Text=$reply.Address
                    Update-AddressAdvice
                    $details.Feedback.Foreground=Get-Brush '#55F2BF'
                } else { $details.Feedback.Foreground=Get-Brush '#FF859F' }
                $details.Feedback.Text=$reply.Note
            }
        }
        function Switch-PortVisibility {
            if ($view.ConfirmAction) { Close-Confirm }
            if ($view.Page -eq 'Settings') { Set-Page 'Sync' }
            elseif ($view.Page -in @('Plan','Recovery')) { Set-Page 'Vault' }
            $view.Masked = !$view.Masked
            Update-Backdrop $view.SavedLook
            $view.CopiedUntil = [datetimeoffset]::MinValue
            $view.CopiedSlot = $view.CopiedValue = ''
            foreach ($item in @($popup,$details)) {
                $item.PrivacyText.Text = if ($view.Masked) { 'Show ports' } else { 'Hide ports' }
                $item.Slash.Visibility = if ($view.Masked) { 'Visible' } else { 'Collapsed' }
            }
            Refresh-Display -Force
        }
