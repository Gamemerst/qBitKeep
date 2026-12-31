        function Refresh-Display {
            param([switch]$Force,[switch]$Tick)
            $data = $Shared.Snapshot
            $now = [datetimeoffset]::UtcNow
            $same = [object]::ReferenceEquals($data,$view.Previous)
            $stalePort = ($same -and $view.StalePort) -or $now -ge $data.Expires -or $now -lt $data.Checked
            $expired = $data.Verified -and ($stalePort -or ($now - $data.Checked).TotalSeconds -gt 15 -or
                ($same -and $view.Expired))
            $good = $data.Verified -and !$expired
            $idleChanged=$view.Idle -ne [bool]$data.Idle
            $view.Idle=[bool]$data.Idle
            if ($popup.Window.IsVisible -or $popup.Playing) { Set-PanelPulse $popup $good }
            if ($details.Window.IsVisible -or $details.Playing) { Set-PanelPulse $details $good }
            $size = [PortSyncDesktop.Native]::IconSize()
            $changed = $idleChanged -or $null -eq $view.Good -or $good -ne $view.Good -or $view.Source -ne $Shared.Options.Source -or $view.Paused -ne $Shared.Options.Paused
            $view.Source=$Shared.Options.Source
            $view.Paused=$Shared.Options.Paused
            # One brightness ramp when a warning appears. Use the existing UI
            # ticks, never restart on another poll or private display change.
            $previousStep=$view.WarningStep
            if ($changed) {
                $view.WarningStep=if (!$good -and !$view.Idle -and !$view.Paused -and !$view.Contrast -and $view.Motion -and [Windows.SystemParameters]::ClientAreaAnimation) { 4 } else { 0 }
            } elseif ($Tick -and $view.WarningStep) {
                if ($view.Motion -and [Windows.SystemParameters]::ClientAreaAnimation) { $view.WarningStep-- }
                else { $view.WarningStep=0 }
            }
            $resize=$size -ne $view.Size
            if ($changed -or $resize -or $previousStep -ne $view.WarningStep) {
                $key=if ($view.Paused) { 'Paused' } elseif ($view.Idle) { 'Idle' } elseif ($good) { 'Green' } else { @('Red','Rise','Peak','Rise','Red')[$view.WarningStep] }
                if ($resize) {
                    $art=@{}
                    try {
                        $glow=@{Green=0; Red=0; Rise=1; Peak=2; Paused=3; Idle=4}
                        foreach ($name in $glow.Keys) {
                            $channel=@{Green=5;Red=6;Rise=6;Peak=6;Paused=7;Idle=8}[$name]
                            $rgb=-1
                            if (!$view.Contrast -and $view.SavedLook.Colors[$channel] -ne $view.Presets['Proton'].Split(' ')[$channel]) {
                                $rgb=[Convert]::ToInt32($view.SavedLook.Colors[$channel],16)
                            }
                            $bytes=[PortSyncDesktop.Native]::Artwork(($name -eq 'Green'),$size,$glow[$name],$rgb)
                            $stream=[IO.MemoryStream]::new($bytes)
                            $art[$name+'Source']=$stream
                            $art[$name]=[Drawing.Icon]::new($stream,$size,$size)
                        }
                        $notify.Icon=$art[$key]
                    } catch { Dispose-Art $art; throw }
                    Dispose-Art $view.Art
                    $view.Art=$art
                    $view.Size=$size
                } else { $notify.Icon=$view.Art[$key] }
            }
            if ($view.SavedUntil -ne [datetimeoffset]::MinValue -and $now -ge $view.SavedUntil) {
                $view.SavedUntil=[datetimeoffset]::MinValue
                $Force=$true
            }
            if ($view.CopiedUntil -ne [datetimeoffset]::MinValue -and $now -ge $view.CopiedUntil) {
                $view.CopiedUntil=[datetimeoffset]::MinValue
                $view.CopiedSlot=$view.CopiedValue=''
                $Force=$true
            }
            if (!$Force -and !$changed -and $same -and $expired -eq $view.Expired -and
                $view.StalePort -eq $stalePort) { return }
            $view.StalePort = $stalePort
            $view.Previous = $data
            $view.Expired = $expired
            if ($changed) {
                $view.Good = $good
                Set-Palette $popup $good
                Set-Palette $details $good
            }
            $details.Settings.IsEnabled=!($view.Busy)
            $details.SettingsText.Text=if ($now -lt $view.SavedUntil) { 'Saved' }
                else { 'Settings' }
            $details.Settings.ToolTip=if ($Shared.Blocked) { 'Open General to update your Web UI login.' }
                elseif ($view.Masked) { 'Private connection fields are hidden.' } else { 'Web UI, privacy and animations (Ctrl+3)' }
            # A provider symbol is decorative. Never infer connection status,
            # forwarding support or adapter ownership from the adapter name.
            $isProton=$view.Source -eq 'Proton'
            $knownTunnel=!$view.Masked -and $view.Source -in 'Fixed','File','PIA','PMP' -and $data.Adapter -and $data.Adapter -eq $Shared.Options.Adapter
            $showTunnel=$good -and $knownTunnel
            $adapterKey=if ($knownTunnel) { [PortSyncDesktop.VpnMark]::ForAdapter($data.Adapter) }
                elseif (!$view.Masked -and $isProton -and $good) { 'Proton' } else { 'Tunnel' }
            $sourceKey=if ($showTunnel) { $adapterKey }
                elseif ($view.Source -in 'Fixed','File','PIA','PMP') { $view.Source }
                elseif ($isProton -and !$view.Masked) { 'Proton' } else { 'Tunnel' }
            Set-VpnMark $details.SourceMark $sourceKey
            Set-VpnMark $details.AdapterMark $adapterKey
            $quick=$good -and !$view.Masked -and ($isProton -or $showTunnel)
            Set-VpnMark $popup.QuickMark $(if ($quick) { $sourceKey } else { 'Tunnel' })
            $popup.QuickMark.Visibility=if ($quick) { 'Visible' } else { 'Collapsed' }
            $details.SourceLabel.Text=if ($showTunnel) { $data.Adapter } else { switch ($sourceKey) { 'Fixed' { 'Fixed port' } 'File' { 'Port file' } 'PIA' { 'PIA' } 'PMP' { 'NAT-PMP' } 'Proton' { 'Proton VPN' } default { 'Port sync' } } }
            $summary=$data.Summary
            $reason=$data.Status
            $tip=$data.Tip
            if ($expired) {
                $tip='qBitKeep - Waiting for fresh verification'
                $summary='Verification expired'
                $reason='Waiting for a fresh check of the VPN and qBittorrent.'
            }
            if ($notify.Text -ne $tip) { $notify.Text=$tip }
            $mask = ([string][char]0x2022) * 5
            $forwarded = if ($expired -or $stalePort) { '--' } else { $data.Forwarded }
            $listening = if ($good) { $data.Listening } else { '--' }
            $view.ForwardedValue = if ($forwarded -cmatch '\A[0-9]{1,5}\z') { $forwarded } else { '' }
            $view.ListeningValue = if ($good -and $listening -cmatch '\A[0-9]{1,5}\z') { $listening } else { '' }
            if ($view.Masked) {
                if ($forwarded -ne '--') { $forwarded=$mask }
                if ($listening -ne '--') { $listening=$mask }
            }
            Set-PortNumber $details 'Forwarded' $forwarded
            Set-PortNumber $details 'Listening' $listening
            $details.Web.Text=if ($view.Masked) { 'Hidden' } else { $data.Web }
            $popup.QuickTime.Text=$data.LastCheck
            Set-PortNumber $popup 'Port' $listening
            $canCopyFwd = !$view.Masked -and $view.ForwardedValue -cmatch '\A[0-9]{1,5}\z'
            $canCopyLst = $good -and !$view.Masked -and $view.ListeningValue -cmatch '\A[0-9]{1,5}\z'
            $copiedNow = !$view.Masked -and $now -lt $view.CopiedUntil
            $metaBrush = Get-Brush '#ADA6C9'
            $mintBrush = Get-Brush '#55F2BF'
            $popup.PortCopy.IsEnabled = $canCopyLst
            $popup.PortCopy.ToolTip = if ($canCopyLst) { 'Click port to copy (Ctrl+C)' } else { $null }
            $portCopied = $copiedNow -and $canCopyLst -and $view.CopiedSlot -eq 'Port' -and $view.CopiedValue -ceq $view.ListeningValue
            $popup.Caption.Text = if ($view.Masked) { 'Port hidden' } elseif ($portCopied) { 'Copied!' } else { 'Matched port' }
            $popup.Caption.Foreground = if ($portCopied) { $mintBrush } else { $metaBrush }
            $details.ForwardedCopy.IsEnabled = $canCopyFwd
            $details.ForwardedCopy.ToolTip = if ($canCopyFwd) { 'Click port to copy' } else { $null }
            $fwdCopied = $copiedNow -and $canCopyFwd -and $view.CopiedSlot -eq 'Forwarded' -and $view.CopiedValue -ceq $view.ForwardedValue
            $details.ForwardedCaption.Text = if ($fwdCopied) { 'Copied!' } elseif ($showTunnel) { switch ($view.Source) { 'File' { 'Port file' } 'PMP' { 'NAT-PMP' } 'PIA' { 'PIA client' } default { 'Fixed port' } } } elseif ($view.Source -in @('Fixed','File','PIA','PMP')) { 'Target port' } else { 'Forwarded port' }
            $details.ForwardedCaption.Foreground = if ($fwdCopied) { $mintBrush } else { $metaBrush }
            $details.ListeningCopy.IsEnabled = $canCopyLst
            $details.ListeningCopy.ToolTip = if ($canCopyLst) { 'Click port to copy (Ctrl+C)' } else { $null }
            $lstCopied = $copiedNow -and $canCopyLst -and $view.CopiedSlot -eq 'Listening' -and $view.CopiedValue -ceq $view.ListeningValue
            $details.ListeningCaption.Text = if ($lstCopied) { 'Copied!' } else { 'Listening port' }
            $details.ListeningCaption.Foreground = if ($lstCopied) { $mintBrush } else { $metaBrush }
            foreach ($item in @($popup,$details)) {
                $item.Intro.Text=if (!$good) { $summary } elseif ($view.Source -ne 'Proton') { 'Target matches qBittorrent.' } elseif ($item.Compact -and !$view.Masked) {
                    'Proton VPN and qBittorrent'
                } else { 'Both apps use the same port.' }
                $item.Reason.Text=$reason
                $item.ReviewAccess.Visibility=if ($data.AccessIssue -and !$view.Masked) { 'Visible' } else { 'Collapsed' }
            }
            foreach ($key in @('Adapter','Client','LastCheck','LastVerified','Poll')) {
                $details[$key].Text=$data[$key]
            }
            if ($view.Masked) { $details.Adapter.Text='Hidden' }
            # Show the date for historical matches. While current, the clock
            # alone aligns with the last check and fits narrow displays.
            if ($good) { $details.LastVerified.Text=($data.LastVerified -split ', ')[-1] }
            if ($menu.Window.IsVisible) { Refresh-TrayMenu }
        }
        try {
            [AppContext]::SetSwitch('Switch.System.Windows.DoNotScaleForDpiChanges',$false)
            Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Windows.Forms,System.Drawing
            $view.Contrast=[Windows.SystemParameters]::HighContrast
            if ($view.Contrast) {
                $view.BoundLayout=ConvertTo-ContrastLayout $Layout
                $view.BoundMenu=ConvertTo-ContrastLayout $MenuLayout
            } else {
                $view.BoundLayout=[PortSyncDesktop.Palette]::Bind($Layout)
                $view.BoundMenu=[PortSyncDesktop.Palette]::Bind($MenuLayout)
            }
            $view.Presets=Get-Presets
            $view.SavedLook=Read-Appearance
            $notify = [Windows.Forms.NotifyIcon]::new()
            $timer = [Windows.Threading.DispatcherTimer]::new()
            $popup = New-Panel $true
            $details = New-Panel $false
            $menu = New-TrayMenu
            foreach ($source in 'Proton','Fixed','File','PIA','PMP') {
                Set-VpnMark $details[$source+'ChoiceMark'] $(if ($source -eq 'PIA') { 'Pia' } elseif ($source -eq 'PMP') { 'Tunnel' } else { $source })
            }
            Set-VpnMark $details.PreviewMark 'Tunnel'
            if ($view.Contrast) {
                $details.LookTab.IsEnabled=$false
                $details.LookTab.ToolTip='Windows High Contrast controls app colors. Restart after changing the Windows theme.'
                [Windows.Controls.ToolTipService]::SetShowOnDisabled($details.LookTab,$true)
            } else {
                $view.Masked=$Shared.Options.Hide
                Set-Appearance $view.SavedLook
                Initialize-Look
                $view.Masked=$false
            }
            if ($Shared.Options.Hide) { Switch-PortVisibility }
            $notify.add_MouseClick({
                param($sender,$mouseEvent)
                if ($mouseEvent.Button -eq 'Right') { Open-TrayMenu }
                elseif ($mouseEvent.Button -eq 'Left') { Open-Popup }
            })
            $notify.add_MouseDoubleClick({
                param($sender,$mouseEvent)
                if ($mouseEvent.Button -eq 'Left') { Open-Details 'Sync' }
            })
            if ($notify.PSObject.Methods['add_BalloonTipClicked']) {
                $notify.add_BalloonTipClicked({ Open-Details 'Health' })
            }
            $timer.Interval = [timespan]::FromMilliseconds(350)
            $timer.add_Tick({
                if ($Signal.WaitOne(0)) {
                    $view.Closing = $true
                    Set-PanelPulse $popup $false
                    Set-PanelPulse $details $false
                    [Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
                    return
                }
                if ($view.Busy) { Receive-Settings }
                foreach ($panel in $details,$popup,$menu) {
                    if ($panel.Window.IsVisible) { Check-Display $panel }
                }
                # The hidden idle state does not need to rebuild controls or
                # resample process counters. Revisit on new data or shutdown.
                if ($Shared.Ready -and !$view.Good -and !$view.WarningStep -and !$view.Pending -and
                    !$details.Window.IsVisible -and !$popup.Window.IsVisible -and !$menu.Window.IsVisible -and
                    !$Shared.Backup.Failed -and $Shared.Backup.Responses.IsEmpty -and
                    [object]::ReferenceEquals($Shared.Snapshot,$view.Previous) -and
                    [object]::ReferenceEquals($Shared.Backup.Snapshot,$view.LastBackup) -and
                    $view.BackupCode -in @('Off','New','Healthy') -and
                    $view.Previous.Summary -in @('Waiting for qBittorrent','Port sync paused')) { return }
                Refresh-Backup
                Refresh-Display -Tick
                Update-Health
                $idle=!($popup.Window.IsVisible -or $details.Window.IsVisible -or $menu.Window.IsVisible -or $view.WarningStep -or $view.Pending)
                $interval=if ($idle -and !$view.Good -and $view.Previous.Summary -in @('Waiting for qBittorrent','Port sync paused')) { 1500 }
                    elseif ($idle) { 1000 } else { 350 }
                if ($timer.Interval.TotalMilliseconds -ne $interval) { $timer.Interval=[timespan]::FromMilliseconds($interval) }
                $Shared.Ready = $true
            })
            Refresh-Display
            $notify.Visible = $true
            $timer.Start()
            [Windows.Threading.Dispatcher]::Run()
        } finally {
            $view.Closing = $true
            $null = $Signal.Set()
            if ($timer) { $timer.Stop() }
            if ($notify) { $notify.Visible=$false; $notify.Dispose() }
            Dispose-Art $view.Art
            foreach ($panel in @($menu,$popup,$details)) {
                if ($panel -and !$panel.Window.Dispatcher.HasShutdownStarted) { $panel.Window.Close() }
            }
            [PortSyncDesktop.Native]::RestoreDpi($oldDpi)
        }
    }
    Initialize-TrayGraphics
    $space = [RunspaceFactory]::CreateRunspace()
    $space.ApartmentState = 'STA'
    $space.ThreadOptions = 'ReuseThread'
    $shell = [PowerShell]::Create()
    try {
        $space.Open()
        $shell.Runspace = $space
        # Fixed local UI code only. Runtime values are separate typed arguments.
        $null = $shell.AddScript($loop.ToString()).AddArgument($ui).AddArgument($Stop).AddArgument((Get-TrayLayout)).AddArgument((Get-TrayMenuLayout))
        $task = $shell.BeginInvoke()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (!$ui.Ready) {
            if ($task.IsCompleted -or $timer.Elapsed.TotalSeconds -gt 12) {
                Stop-Sync 'The Windows notification icon could not start.'
            }
            Start-Sleep -Milliseconds 100
        }
        return @{ Shell=$shell; Space=$space; Task=$task; UI=$ui }
    } catch {
        $null = $Stop.Set()
        $shell.Dispose()
        $space.Dispose()
        throw
    }
}

function Close-Tray {
    param($Tray, $Stop)
    $null = $Stop.Set()
    if ($Tray) {
        try { $null = $Tray.Shell.EndInvoke($Tray.Task) }
        catch { Write-Warning 'Tray window closed unexpectedly.' }
        finally { $Tray.Shell.Dispose(); $Tray.Space.Dispose() }
    }
}

