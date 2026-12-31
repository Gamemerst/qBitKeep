#Requires -Version 5.1
# Windows only. Drive real WPF handlers in a private test runspace with temporary
# settings and DPAPI. No Startup shortcut, installed watcher or network access.
param([switch]$RenderExamples)
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Assert-Platform
if (@(Get-Process -Name qbittorrent -ErrorAction SilentlyContinue).Count) { throw 'Exit qBittorrent before this test.' }
$root=Join-Path ([IO.Path]::GetTempPath()) ('TrayWorkflow-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
$stop=[Threading.ManualResetEvent]::new($false)
$wake=[Threading.AutoResetEvent]::new($false)
$tray=$service=$bus=$null
try {
    Initialize-BackupEngine
    $profile=Join-Path $root 'state'
    foreach ($folder in 'state','cfg','data','data\BT_backup','drive') {
        $null=[IO.Directory]::CreateDirectory((Join-Path $root $folder))
    }
    foreach ($name in 'cfg\qBittorrent.ini','data\BT_backup\sample.fastresume','data\BT_backup\sample.torrent') {
        [IO.File]::WriteAllText((Join-Path $root $name),'original')
    }
    if ($RenderExamples) {
        # Give the example a visible total size. These are synthetic bytes.
        [IO.File]::WriteAllBytes((Join-Path $root 'data\BT_backup\sample.torrent'),[byte[]]::new(1376256))
    }
    & {
        param($where,$base)
        . Invoke-BackupLoop @{} $null $where -LibraryOnly
        $plan=New-Plan
        $plan.Enabled=$true
        $plan.Login=$plan.Daily=$plan.Resume=$false
        $plan.Roaming=Join-Path $base 'cfg'
        $plan.Local=Join-Path $base 'data'
        $plan.Folder=Join-Path $base 'drive'
        $h=New-History
        # No destination file. Exercise only the bookkeeping action.
        $h.Retire=@(@{Id='20260101-010000-00000000000000000000000000000001.qbk';Hash=('A'*64);Deferred=$true})
        Save-Plan $plan $h
    } $profile $root
    # Add a driver to the test copy of the UI loop. Control events execute on
    # the same STA as the application, without sending desktop mouse input.
    $driver={
        if ($Shared.TestRoot -and !$Shared.TestFailure -and $Shared.Backup.Snapshot) {
            try {
                function Press-Control($control) {
                    if (!$control.IsEnabled) { throw ('Disabled control '+$control.Name) }
                    $control.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Button]::ClickEvent))
                }
                # Export only the app's own WPF content, never the desktop.
                function Save-Example([string]$Name) {
                    if (!$Shared.Examples) { return }
                    $window=$details.Window
                    $window.MaxHeight=1500
                    $window.UpdateLayout()
                    $visual=$window.Content
                    $width=[int][math]::Ceiling($visual.ActualWidth * 2)
                    $height=[int][math]::Ceiling($visual.ActualHeight * 2)
                    if ($width -lt 800 -or $height -lt 600) { throw 'Invalid example size' }
                    $bitmap=[Windows.Media.Imaging.RenderTargetBitmap]::new($width,$height,192,192,[Windows.Media.PixelFormats]::Pbgra32)
                    $bitmap.Render($visual)
                    $encoder=[Windows.Media.Imaging.PngBitmapEncoder]::new()
                    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
                    $stream=[IO.File]::Create((Join-Path $Shared.Examples ($Name+'.png')))
                    try { $encoder.Save($stream) } finally { $stream.Dispose() }
                }
                $live=Join-Path $Shared.TestRoot 'cfg\qBittorrent.ini'
                switch ($Shared.Stage) {
                    0 {
                        $sample='<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"><Grid><Path Fill="#101112" Name="Frame"/><Viewbox Name="Landscape" IsHitTestVisible="False" Stretch="Fill"/></Grid></Window>'
                        $mapped=[xml](ConvertTo-ContrastLayout $sample)
                        if ($mapped.Window.Grid.Path.Fill -ne 'Transparent' -or $mapped.Window.Grid.Viewbox.Visibility -ne 'Collapsed') { throw 'Contrast depends on attribute order' }
                        foreach ($markup in $Layout,$MenuLayout) {
                            $hc=[Windows.Markup.XamlReader]::Parse((ConvertTo-ContrastLayout $markup))
                            if ($hc.Foreground.Color -ne [Windows.SystemColors]::WindowTextColor) { throw 'Wrong contrast text' }
                            if ($hc.Resources.Contains('VpnAir')) {
                                $layers=$hc.Resources['VpnAir'].Drawing.Children
                                if ($layers[0].Brush.Color -ne [Windows.SystemColors]::WindowTextColor -or
                                    $layers[1].Brush.Color -ne [Windows.SystemColors]::WindowColor) { throw 'Wrong contrast symbol' }
                            }
                            $hc.Close()
                        }
                        foreach ($key in $details.Window.Resources.Keys) {
                            if ($key -is [string] -and $key.StartsWith('Vpn')) {
                                $image=$details.Window.Resources[$key]
                                if ($image.Width -le 0 -or $image.Height -le 0 -or $image.Width -gt 26 -or $image.Height -gt 26) { throw "Invalid illustration $key" }
                            }
                        }
                        if ($Shared.FixedOptions) {
                            $originalOptions=$Shared.Options
                            $Shared.Options=$Shared.FixedOptions
                            $Shared.Snapshot=$Shared.ExampleFixed
                            Refresh-Display -Force
                            Open-Details 'Sync'
                            if ($details.SourceLabel.Text -ne 'AirVPN' -or $details.Adapter.Text -ne 'AirVPN') { throw 'Wrong fixed source' }
                            if ($details.SourceMark.Tag -ne 'Air' -or $details.AdapterMark.Tag -ne 'Air' -or $popup.QuickMark.Tag -ne 'Air') { throw 'Missing AirVPN icons' }
                            $details.Window.UpdateLayout()
                            if ($details.SourceMark.ActualWidth -ne 21 -or !$details.SourceMark.Source.IsFrozen) { throw 'Incorrect mark sizing or reuse' }
                            Save-Example 'sync'
                            Press-Control $details.Privacy
                            if ($details.SourceMark.Tag -ne 'Fixed' -or $details.AdapterMark.Tag -ne 'Tunnel' -or $popup.QuickMark.Tag -ne 'Tunnel') { throw 'Adapter illustration was not masked' }
                            if ($details.SourceLabel.Text -eq 'AirVPN' -or $details.Adapter.Text -eq 'AirVPN') { throw 'Adapter label was not masked' }
                            Press-Control $details.Privacy
                            $Shared.Options=$Shared.FileOptions
                            $Shared.Snapshot=$Shared.ExampleFile
                            Refresh-Display -Force
                            if ($details.SourceLabel.Text -ne 'PIA WireGuard') { throw 'Wrong file source' }
                            if ($details.SourceMark.Tag -ne 'Pia' -or $popup.QuickMark.Tag -ne 'Pia') { throw 'Stale illustration after source change' }
                            Save-Example 'port-file'
                            Press-Control $details.HealthTab
                            if ($details.PeerLabel.Text -ne 'Connected') { throw 'Missing connection result' }
                            Save-Example 'health'
                            $Shared.Options=$Shared.FixedOptions
                            $Shared.Snapshot=$Shared.ExampleConflict
                            Refresh-Display -Force
                            Set-Page 'Sync'
                            Save-Example 'whitelist'
                            Press-Control $details.ReviewAccess
                            if ($details.SafetyPage.Visibility -ne 'Visible' -or !$details.GuardLogin.IsChecked) { throw 'Security shortcut changed preferences or opened the wrong page' }
                            $Shared.Snapshot=$Shared.ExampleFixed
                            Refresh-Display -Force
                            Set-Page 'Sync'
                        }
                        Open-Details 'Settings'
                        Press-Control $details.LookTab
                        if ($details.Looks.Children.Count -ne 9 -or $details.Swatches.Children.Count -ne 9) { throw 'Missing swatches' }
                        $original=$details.Window.Background.Color.ToString()
                        $savedIcon=$view.Art
                        Press-Control $details.Looks.Children[2]
                        $details.Window.UpdateLayout()
                        if ($details.Window.Background.Color.ToString() -eq $original -or $details.LookName.Text -ne 'Mullvad') { throw 'No theme preview' }
                        if (![object]::ReferenceEquals($savedIcon,$view.Art)) { throw 'Preview changed tray' }
                        Save-Example 'appearance'
                        Press-Control $details.Swatches.Children[5]
                        $details.HexColor.Text='#DDF012'
                        if ($view.Sliders.G.Control.Value -ne 240 -or $details.Apply.IsEnabled) { throw 'Hex picker failed' }
                        $view.Sliders.R.Control.Value=120
                        if ($details.HexColor.Text -cne '#78F012') { throw 'RGB picker failed' }
                        $details.HexColor.Text='INVALID'
                        if ($details.SetColor.IsEnabled) { throw 'Accepted invalid color' }
                        $details.HexColor.Text='78F012'
                        Press-Control $details.SetColor
                        Press-Control $details.Apply
                        if ($view.Page -ne 'Sync' -or (Read-Appearance).Colors[5] -cne '78F012') { throw ('Color profile failed '+$details.Feedback.Text) }
                        if ([object]::ReferenceEquals($savedIcon,$view.Art) -or !$Shared.Commands.IsEmpty) { throw 'Wrong save scope' }
                        $view.SavedUntil=[datetimeoffset]::MinValue
                        Refresh-Display -Force
                        Save-Example 'mullvad'
                        if ($Shared.FixedOptions) {
                            $Shared.Options=$originalOptions
                            $Shared.Snapshot=$Shared.ExampleSync
                            Refresh-Display -Force
                        }
                        Open-Details 'Settings'
                        Press-Control $details.LookTab
                        Press-Control $details.Looks.Children[1]
                        Press-Control $details.CancelEdit
                        if ($details.Window.Background.Color.ToString() -eq $original -or $view.SavedLook.Colors[5] -cne '78F012') { throw 'Cancelled theme saved' }
                        Open-Details 'Settings'
                        Press-Control $details.LookTab
                        $folder=Join-Path $Shared.TestRoot 'photos'
                        $null=[IO.Directory]::CreateDirectory($folder)
                        [IO.File]::WriteAllText((Join-Path $folder '0.png'),'not a picture')
                        foreach ($n in '1.png','2.png') {
                            $mini=[Windows.Media.Imaging.BitmapSource]::Create(4,4,96,96,[Windows.Media.PixelFormats]::Bgra32,$null,[byte[]]::new(64),16)
                            $output=[Windows.Media.Imaging.PngBitmapEncoder]::new()
                            $output.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($mini))
                            $stream=[IO.File]::Create((Join-Path $folder $n))
                            try { $output.Save($stream) } finally { $stream.Dispose() }
                        }
                        Select-Backdrop $folder
                        if (!$view.Draft.Image -or $view.Draft.Photo -notlike '*1.png') { throw ('Local image not decoded '+$details.PhotoNote.Text) }
                        Press-Control $details.NextPhoto
                        if ($view.Draft.Photo -notlike '*2.png') { throw 'Next image failed' }
                        Press-Control $details.Apply
                        if (!(Read-Appearance).Photo.EndsWith('2.png') -or !$popup.Wallpaper.Source) { throw 'Wallpaper did not persist' }
                        Press-Control $details.Privacy
                        if ($details.PhotoSample.Source -or $popup.Wallpaper.Source -or $details.Wallpaper.Source) { throw 'Hidden picture leaked' }
                        Press-Control $details.Privacy
                        [IO.File]::Delete($view.SavedLook.Photo)
                        $missing=Read-Appearance
                        Update-Backdrop $missing
                        if (!$missing.Failed -or $details.Landscape.Visibility -ne 'Visible') { throw 'Missing photo fallback failed' }
                        Open-Details 'Settings'
                        Press-Control $details.LookTab
                        Press-Control $details.LookPlain
                        if ($details.Landscape.Visibility -ne 'Collapsed' -or $details.Wallpaper.Source) { throw 'Solid background failed' }
                        foreach ($button in $details.Looks.Children) {
                            Press-Control $button
                            if ($details.LookName.Text -ne $button.Tag) { throw 'Preset mismatch' }
                        }
                        Press-Control $details.LookReset
                        Press-Control $details.Apply
                        if ($details.Window.Background.Color.ToString() -ne $original) { throw 'Reset failed' }
                        $appearance=[IO.Path]::Combine($Shared.AppearanceRoot,'appearance.dpapi')
                        [IO.File]::WriteAllBytes($appearance,[byte[]](0,1,2))
                        if (((Read-Appearance).Colors -join ' ') -ne $view.Presets['Proton'] -or !$view.LookError) { throw 'Corrupt appearance did not fall back' }
                        $view.LookError=''
                        Write-Appearance $view.SavedLook
                        foreach ($desktop in @(@(1024,728,1),@(1280,672,1.25),@(1366,708,1.5),@(1920,1000,2),@(2160,3760,2.5),@(3840,2040,3),@(800,560,1.25))) {
                            $w,$h,$dpi=$desktop
                            foreach ($aux in $popup,$menu) {
                                Fit-Panel $aux $w $h $dpi
                                $aux.Window.Measure([Windows.Size]::new($w/$dpi,$h/$dpi))
                                if ($aux.Window.Width*$dpi -gt $w+1 -or $aux.Window.DesiredSize.Height*$dpi -gt $h+1) { throw "Tray sizing at $desktop" }
                            }
                            Fit-Panel $details $w $h $dpi
                            foreach ($where in 'Sync','Vault','Health','Settings') {
                                Set-Page $where
                                if ($where -eq 'Settings') { Press-Control $details.LookTab }
                                $details.Window.UpdateLayout()
                                $size=$details.Window
                                if ($size.ActualHeight*$dpi -gt $h+2 -or $size.ActualWidth*$dpi -gt $w+2 -or
                                    $details.Scroll.ViewportHeight -lt 40) { throw "Content clipped on $where at $desktop" }
                            }
                        }
                        Set-Page 'Sync'
                        $details.Display=''
                        Check-Display $details
                        Press-Control $details.HealthTab
                        if ($details.ReviewAccess.Visibility -ne 'Collapsed') { throw 'Access shortcut remained after recovery' }
                        if ($details.Health.Visibility -ne 'Visible') { throw 'Health page hidden' }
                        Press-Control $details.SyncNow
                        if ($details.SyncNow.IsEnabled -or $details.PeerLabel.Text -ne 'Checking') { throw 'Duplicate check possible' }
                        $Shared.Checking=$false
                        if ((Get-SupportSummary) -match '52104|8080|127\.0\.0\.1') { throw 'Private value in summary' }
                        Press-Control $details.BackupTab
                        Refresh-Backup
                        if ($details.CleanupPanel.Visibility -ne 'Visible') { throw 'Missing cleanup note' }
                        Press-Control $details.KeepOffline
                        Press-Control $details.ConfirmCancel
                        if ($view.Pending) { throw 'Cleanup cancel changed state' }
                        Press-Control $details.KeepOffline
                        Press-Control $details.ConfirmAccept
                        if ($view.Pending -ne 'KeepOffline') { throw 'No cleanup request' }
                        $Shared.Stage=21
                    }
                    21 {
                        if ($view.Pending) { break }
                        if ($details.CleanupPanel.Visibility -ne 'Collapsed' -or $Shared.Backup.Snapshot.Summary.Deferred) { throw 'Cleanup dismissal failed' }
                        Press-Control $details.Manage
                        Press-Control $details.DetectFolders
                        $Shared.Stage=10
                    }
                    10 {
                        if ($view.Pending) { break }
                        if ($details.Folder.Text -ne (Join-Path $Shared.TestRoot 'drive')) { throw 'Auto-detect replaced the selected drive' }
                        Press-Control $details.CancelPlan
                        Press-Control $details.RunCopy
                        $Shared.Stage=1
                    }
                    1 {
                        if ($view.Pending -or $Shared.Backup.Snapshot.Code -in @('New','Running')) { break }
                        if ($details.TotalFiles.Text -ne '3') { throw $details.BackupDetail.Text }
                        Save-Example 'backups'
                        [IO.File]::WriteAllText($live,'modified')
                        Press-Control $details.Recover
                        if (!$details.RestoreSettings.IsChecked -or $details.RestorePlugins.IsChecked) { throw 'Wrong defaults' }
                        Press-Control $details.ApplyRestore
                        $Shared.Stage=2
                    }
                    2 {
                        if ($view.Pending) { break }
                        if ($details.RestoreReplace.Text -ne '1') { throw $details.RecoveryNote.Text }
                        Press-Control $details.ApplyRestore
                        if (!$view.ConfirmAction) { throw 'No confirmation' }
                        if (!$details.ChangeFiles.Items.Count) { throw 'Missing relative file list' }
                        Press-Control $details.ConfirmCancel
                        if ($details.ChangeFiles.Items.Count) { throw 'Private names retained' }
                        if ([IO.File]::ReadAllText($live) -ne 'modified') { throw 'Cancel altered profile' }
                        Press-Control $details.ApplyRestore
                        Press-Control $details.ConfirmAccept
                        $Shared.Stage=3
                    }
                    3 {
                        if ($view.Pending) { break }
                        if ($Shared.Backup.Snapshot.Code -ne 'Restored' -or $Shared.Backup.Snapshot.Plan.Enabled) { throw $details.RecoveryNote.Text }
                        if ([IO.File]::ReadAllText($live) -ne 'original') { throw 'Wrong recovered file' }
                        Press-Control $details.Privacy
                        if ($details.RestorePaths.Text -or $details.Recovery.Visibility -eq 'Visible') { throw 'Masking failed' }
                        Press-Control $details.Privacy
                        Press-Control $details.Settings
                        Press-Control $details.ProviderTab
                        Press-Control $details.UsePIA
                        if ($details.CustomProvider.Visibility -ne 'Visible' -or $details.FixedPanel.Visibility -eq 'Visible') { throw 'PIA editor' }
                        Press-Control $details.UsePMP
                        if ($details.GatewayPanel.Visibility -ne 'Visible' -or $details.FixedPanel.Visibility -ne 'Visible') { throw 'PMP editor' }
                        Press-Control $details.UseFixed
                        Show-AdapterChoices @()
                        if ($details.AdapterList.Visibility -ne 'Visible') { throw 'Missing empty list feedback' }
                        Show-AdapterChoices @('AirVPN','PIA WireGuard','Home tunnel')
                        if ($details.AdapterChoices.Children.Count -ne 3) { throw 'Missing adapter choices' }
                        Press-Control $details.AdapterChoices.Children[0]
                        if ($details.AdapterInput.Text -cne 'AirVPN' -or $details.AdapterChoices.Children.Count -or !$Shared.Commands.IsEmpty) { throw 'Selection should only fill the draft' }
                        if ($details.PreviewMark.Tag -ne 'Air') { throw 'Preview did not follow adapter' }
                        if ($Shared.Examples) {
                            $details.FixedInput.Text='52104'
                            Show-AdapterChoices @('AirVPN','PIA WireGuard','Home tunnel')
                            Save-Example 'providers'
                            Clear-AdapterChoices
                        }
                        $details.AdapterInput.Text='Test VPN'
                        if ($details.PreviewMark.Tag -notlike 'Custom*' -or !$details.PreviewMark.Source.IsFrozen) { throw 'Custom adapter illustration missing' }
                        $details.FixedInput.Text='50123'
                        Press-Control $details.SafetyTab
                        if (!$details.GuardTorrent.IsChecked -or !$details.GuardWhitelist.IsChecked) { throw 'Protection off by default' }
                        Save-Example 'security'
                        if ($details.GuardScope.IsEnabled -or !$details.GuardScope.IsChecked) { throw 'Unexpected whitelist scope' }
                        foreach ($guard in $guardNames) {
                            if (!$details[$guard].IsChecked) { throw 'Missing default protection' }
                            $details[$guard].IsChecked=$false
                        }
                        if (!$details.GuardScope.IsEnabled) { throw 'Scope exception unavailable' }
                        Press-Control $details.Apply
                        $Shared.Stage=4
                    }
                    4 {
                        if ($view.Busy) { break }
                        if (!$view.ConfirmAction -or $details.ConfirmMessage.Text -notmatch 'Torrent' -or $details.ConfirmMessage.Text -notmatch 'without a password') { throw 'No protection review' }
                        if ($details.ConfirmMessage.Text -notmatch 'CSRF|local login' -or $details.ConfirmMessage.Text -notmatch 'Host header') { throw 'Missing browser or login review' }
                        Press-Control $details.ConfirmCancel
                        if ($Shared.Options.Skip) { throw 'Cancelled change applied' }
                        Press-Control $details.Apply
                        $Shared.Stage=5
                    }
                    5 {
                        if ($view.Busy) { break }
                        Press-Control $details.ConfirmAccept
                        $Shared.Stage=6
                    }
                    6 {
                        if ($view.Busy) { break }
                        if ($Shared.Options.Source -ne 'Fixed' -or $Shared.Options.Skip -ne 511) { throw 'Approved settings not saved' }
                        Press-Control $details.Settings
                        if ($details.AdapterInput.Text -ne 'Test VPN' -or $details.FixedInput.Text -ne '50123') { throw 'Settings not restored' }
                        Press-Control $details.Apply
                        $Shared.Stage=7
                    }
                    7 {
                        if ($view.Busy) { break }
                        if ($view.ConfirmAction -or $view.Page -ne 'Sync') { throw 'Unexpected repeat warning' }
                        Press-Control $details.Settings
                        Press-Control $details.SafetyTab
                        foreach ($guard in $guardNames) { if ($details[$guard].IsChecked) { throw 'Exception lost' } }
                        Press-Control $details.ResetChecks
                        foreach ($guard in $guardNames) { if (!$details[$guard].IsChecked) { throw 'Require all failed' } }
                        Press-Control $details.ProviderTab
                        Press-Control $details.UseFile
                        Show-AdapterChoices @('Test VPN')
                        $details.FileInput.Text='C:\Temp\sample.txt'
                        Press-Control $details.Privacy
                        if ($details.AdapterChoices.Children.Count -or $details.PreviewMark.Tag -ne 'Tunnel' -or $details.FileInput.Text -or $details.AdapterInput.Text) { throw 'Private inputs visible' }
                        Press-Control $details.Settings
                        if ($details.PortInput.Text -or $details.ConnectionCard.Visibility -eq 'Visible') { throw 'Masked settings exposed endpoint' }
                        Press-Control $details.BackupTab
                        Press-Control $details.Recover
                        if ($details.RestorePaths.Text.Contains($Shared.TestRoot)) { throw 'Masked recovery exposed path' }
                        Press-Control $details.Privacy
                        Press-Control $details.Settings
                        $details.LoginEditor.IsExpanded=$true
                        $details.LoginName.Text='example'
                        $details.LoginPassword.Password='sample'
                        Press-Control $details.CancelEdit
                        if ($details.LoginPassword.SecurePassword.Length -or $details.LoginName.Text) { throw 'Leaving settings retained login input' }
                        Open-Popup
                        Open-Popup
                        if ($popup.Window.IsVisible) { throw 'Popup did not toggle closed' }
                        Open-Details 'Vault'
                        Press-Control $details.Manage
                        $details.EnableCopy.IsChecked=$true
                        $details.Keep.Text='3'
                        $details.CreateKey.Password='example phrase in a test'
                        $details.RepeatKey.Password='example phrase in a test'
                        Press-Control $details.SavePlan
                        Press-Control $details.ConfirmAccept
                        $Shared.Stage=11
                    }
                    11 {
                        if ($view.Pending -or $Shared.Backup.Snapshot.Code -in @('New','Running')) { break }
                        if ($Shared.Backup.Snapshot.Code -ne 'Healthy') { throw ('History save failed '+$details.PlanNote.Text+' '+$details.BackupDetail.Text) }
                        if ($details.CreateKey.SecurePassword.Length -or $details.RepeatKey.SecurePassword.Length) { throw 'Passphrase retained' }
                        Press-Control $details.Recover
                        if ($details.Snapshots.Items.Count -ne 2) { throw 'Missing encrypted snapshot or import option' }
                        Press-Control $details.ApplyRestore
                        $Shared.Stage=12
                    }
                    12 {
                        if ($view.Pending) { break }
                        if ($details.RestoreTotal.Text -ne '3') { throw ('Snapshot preview '+$details.RecoveryNote.Text) }
                        $Shared.Stage=8
                    }
                }
            } catch { $Shared.TestFailure=$_.Exception.Message+" "+$_.ScriptStackTrace }
        }
    }
    $body=(Get-Command Start-Tray).ScriptBlock.ToString().Replace('$Shared.Ready = $true','$Shared.Ready = $true'+[Environment]::NewLine+$driver.ToString())
    $body=$body.Replace("Stop-Sync 'The Windows notification icon could not start.'",'if ($task.IsCompleted) { $shell.EndInvoke($task) }; throw "Tray startup timeout"')
    Set-Item Function:Start-Tray ([scriptblock]::Create($body))
    $tray=Start-Tray $stop (New-WatcherOptions 8080 '127.0.0.1' 5 $false $false $false) $wake $false $profile
    $bus=$tray.UI.Backup
    $tray.UI.Stage=0
    $tray.UI.TestFailure=''
    # Exercise synthetic provider transitions on every Windows run.
    & {
        $example=New-WatchState $tray.UI.Options
        $example.Owner=$example.Last=$true
        $example.Tunnel=@{Key='example';Name='ProtonVPN'}
        $example.Forwarded=$example.Listening=52104
        $example.VerifiedAt=[datetimeoffset]::UtcNow
        $example.Expires=$example.VerifiedAt.AddSeconds(30)
        $example.Peer=@{Label='Connected';Port=52104;At=$example.VerifiedAt}
        $tray.UI.ExampleSync=New-TraySnapshot $example 'Port verified.' 8080
        $tray.UI.FixedOptions=New-WatcherOptions 8080 -Source Fixed -Adapter 'AirVPN' -FixedPort 52104
        $tray.UI.FileOptions=New-WatcherOptions 8080 -Source File -Adapter 'PIA WireGuard' -PortFile 'C:\VPN\assigned.txt'
        $example.Options=$tray.UI.FileOptions
        $example.Tunnel.Name=$example.Options.Adapter
        $example.Forwarded=$example.Listening=$example.Peer.Port=43812
        $tray.UI.ExampleFile=New-TraySnapshot $example 'Port verified.' 8080
        $example.Options=$tray.UI.FixedOptions
        $example.Tunnel.Name=$example.Options.Adapter
        $example.Forwarded=$example.Listening=52104
        $example.Peer=@{Label='Connected';Port=52104;At=$example.VerifiedAt}
        $tray.UI.ExampleFixed=New-TraySnapshot $example 'Port verified.' 8080
        $example.AccessIssue=Get-AccessHelp 'Subnet'
        $example.Failures=1
        $tray.UI.ExampleConflict=New-TraySnapshot $example $example.AccessIssue.Text 8080
        if ($RenderExamples) {
            if (!$env:RUNNER_TEMP) { throw 'Set RUNNER_TEMP to a disposable output directory.' }
            $tray.UI.Examples=(New-Item -ItemType Directory -Path (Join-Path $env:RUNNER_TEMP 'examples') -ErrorAction Stop).FullName
        }
    }
    $tray.UI.TestRoot=$root
    $service=Start-BackupService $bus $stop $profile
    $worker=New-WatchState $tray.UI.Options
    $paths=@{Root=$profile;Profile=(Join-Path $profile 'login.dpapi');Shortcut=(Join-Path $profile 'dummy.lnk')
        Script=(Join-Path $profile 'dummy.ps1');State=(Join-Path $profile 'state.txt')}
    [IO.File]::WriteAllBytes($paths.Profile,(Protect-Login ([Text.Encoding]::ASCII.GetBytes('username=test&password=sample')) 8080 $worker.Options))
    $timer=[Diagnostics.Stopwatch]::StartNew()
    while ($tray.UI.Stage -ne 8 -and $timer.Elapsed.TotalSeconds -lt 90) {
        if ($tray.UI.TestFailure) { throw $tray.UI.TestFailure }
        if ($tray.Task.IsCompleted -or $bus.Failed) { throw 'Test worker stopped' }
        if ($wake.WaitOne(100)) {
            $req=$null
            if (!$tray.UI.Commands.TryDequeue([ref]$req)) {
                $tray.UI.CheckedOnce=$true
                continue
            }
            $reply=Invoke-SettingsRequest $paths $worker $req
            if ($reply.Kind -eq 'Error') { throw $reply.Note }
            if ($reply.Kind -eq 'Saved') { $tray.UI.Options=(Read-Login $paths -HeaderOnly).Options }
            $tray.UI.Responses.Enqueue($reply)
        }
    }
    if ($tray.UI.Stage -ne 8) { throw "Timed out in phase $($tray.UI.Stage)" }
    if (!$tray.UI.CheckedOnce) { throw 'No manual wake received' }
    Write-Host 'PASS: Connection check, Appearance, DPAPI, RGB, display sizing, native Health, manual backup, preview, cancel, confirm, pause, restore, masking, source selection and one-time protection consent.'
} finally {
    $null=$stop.Set()
    Close-Tray $tray $stop
    Close-BackupService $service $bus
    $wake.Dispose()
    $stop.Dispose()
    [IO.Directory]::Delete($root,$true)
}
