function Start-Tray {
    param($Stop,$Options,[Threading.AutoResetEvent]$Wake,[bool]$Blocked=$false,[string]$AppearanceRoot)
    if (!$Options) { $Options=New-WatcherOptions 8080 }
    # Saved credentials never enter the editor. New passwords travel once as SecureString.
    # Publish complete snapshots and replace options instead of mutating them.
    $ui = [hashtable]::Synchronized(@{
        AppearanceRoot=$AppearanceRoot
        Snapshot=(New-TraySnapshot (New-WatchState) 'Starting.' 0)
        Backup=[hashtable]::Synchronized(@{
            Wake=[Threading.AutoResetEvent]::new($false); Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new(); Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
            Snapshot=$null; Cancel=$false; Failed=$false; Progress=''
        })
        Ready=$false; Options=$Options.Clone(); Blocked=$Blocked; Checking=$false; Wake=$Wake; Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new(); Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
    })
    $loop = {
        param($Shared, $Signal, [string]$Layout, [string]$MenuLayout)
        $ErrorActionPreference = 'Stop'
        $oldDpi = [PortSyncDesktop.Native]::BeginDpi()
        $view = @{
            Previous=$null; Masked=$false; StalePort=$false; Expired=$false; Good=$null
            Closing=$false; Size=0; Art=$null; WarningStep=0; Busy=$false; Page='Sync'
            SavedUntil=[datetimeoffset]::MinValue; CopiedUntil=[datetimeoffset]::MinValue
            CopiedSlot=''; CopiedValue=''; Motion=$Shared.Options.Motion; Pending=''; CleanupError=''; BackupKey=''; LastBackup=$null
            SyncEvent=@{}; BackupEvent=@{}; Events=[Collections.Generic.List[string]]::new()
            ForwardedValue=''; ListeningValue=''; ConfirmAction=$null; Brushes=@{}
        }
        $restoreGroups=@('RestoreSettings','RestoreProgress','RestoreFeeds','RestorePlugins','RestoreGeo')
        $guardNames=@('GuardTorrent','GuardWeb','GuardProxy','GuardFrame','GuardWhitelist','GuardScope','GuardCSRF','GuardHost','GuardLogin')
        $fileGroups=@('ConfigFiles','TorrentFiles','FeedFiles','PluginFiles','GeoFiles')
        $popup = $details = $menu = $timer = $notify = $null
        # Appearance has its own optional user-protected profile. No settings
        # request, saved password or provider selection is involved.
        function Get-Presets {
            # Accent, base, emblem, two status glyphs, then four tray symbols.
            return [ordered]@{
                'Proton'    ='8362FF 141126 946AFF 55F2BF FF859F 41EAB8 FF566C AE98FF A1B8E8'
                'Tuta'      ='DC3451 201116 FF465E 76E7CD FF916E 60E6C2 FF635A F68EA7 BFC1D4'
                'Mullvad'   ='F4B543 10243A FFC95D 88E5CE FF967B 60E2B4 FF795E FEC356 92C8F8'
                'OneDrive'  ='258BEB 0E1928 39ABFF 50E4D8 FF8D99 48DDED FF637E 72A7FF B7D9F9'
                'Dropbox'   ='3269FF 0F1425 568DFF 7BF2C6 FF888A 73EDCA FF705A 728FFF B9C8EF'
                'NordVPN'   ='517DFF 0F1623 719BFF 89DEFF FF97B1 76CDFF FF6D8B 929EFF B2C4E2'
                'Surfshark' ='14C5BF 091E23 2CE0D2 62F3CE FF9A7D 3EE9DC FF896F 89BEED A5C8D6'
                'MEGA'      ='DD352C 1D1516 FE5349 92E7AD FF967A 7AEDA6 FF6655 E69C82 C9B9BE'
                'Google Drive'='28B77A 0E1D1A 53D493 90EDBA FFA585 53DF9F FF6656 FFCC56 85BBFF'
            }
        }
        function Read-Appearance {
            $state=@{Colors=$view.Presets['Proton'].Split(' '); Photo=''; Image=$null}
            try {
                if (!$Shared.AppearanceRoot) { return $state }
                $file=[IO.Path]::Combine($Shared.AppearanceRoot,'appearance.dpapi')
                if (![IO.File]::Exists($file)) { return $state }
                $info=[IO.FileInfo]::new($file)
                if ($info.Length -gt 4096 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Profile' }
                $raw=[Security.Cryptography.ProtectedData]::Unprotect([PortSyncBackup.CopyJob]::ReadPrivate($file,4096),$null,'CurrentUser')
                $text=[Text.Encoding]::UTF8.GetString($raw)
                if ($text -cnotmatch '\APPS1 ((?:[A-F0-9]{6} ){8}[A-F0-9]{6})\n([^\r\n\x00]{0,248})\z') { throw 'Profile' }
                $state.Colors=$Matches[1].Split(' ')
                $state.Photo=$Matches[2]
            } catch { $view.LookError='Saved appearance could not be read. Save a new theme to replace it.' }
            return $state
        }
        function Write-Appearance($state) {
            if (!$Shared.AppearanceRoot) { throw 'No local profile' }
            $file=[IO.Path]::Combine($Shared.AppearanceRoot,'appearance.dpapi')
            $text='PPS1 '+($state.Colors -join ' ')+"`n"+$state.Photo
            $bytes=[Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($text),$null,'CurrentUser')
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($file,$bytes)
        }
        function Read-Backdrop([string]$path) {
            $bytes=[PortSyncDesktop.Pictures]::Read($path)
            $bounds=[PortSyncDesktop.Pictures]::Bounds($bytes)
            $stream=[IO.MemoryStream]::new($bytes,$false)
            try {
                $bitmap=[Windows.Media.Imaging.BitmapImage]::new()
                $bitmap.BeginInit()
                $bitmap.CreateOptions='IgnoreColorProfile'
                $bitmap.CacheOption='OnLoad'
                $bitmap.StreamSource=$stream
                if ($bounds[0] -ge $bounds[1]) { $bitmap.DecodePixelWidth=[math]::Min(1600,$bounds[0]) }
                else { $bitmap.DecodePixelHeight=[math]::Min(1600,$bounds[1]) }
                $bitmap.EndInit()
                $bitmap.Freeze()
                return $bitmap
            } finally { $stream.Dispose() }
        }
        function Update-Backdrop($state) {
            $photo=$null
            $private=$view.Masked -or $view.Contrast
            if (!$private -and $state.Photo -and $state.Photo -ne '-') {
                if (!$state.Image -and !$state.Failed) {
                    try { $state.Image=Read-Backdrop $state.Photo }
                    catch { $state.Failed=$true }
                }
                $photo=$state.Image
            }
            foreach ($panel in $popup,$details) {
                $panel.Landscape.Visibility=if ($view.Contrast -or $photo -or $state.Photo -eq '-') { 'Collapsed' } else { 'Visible' }
                $panel.Wallpaper.Source=$photo
                $panel.PhotoLayer.Visibility=if ($photo) { 'Visible' } else { 'Collapsed' }
            }
            $details.LookPhoto.Source=$photo
            $details.PhotoSample.Source=$photo
            $details.SampleFrame.Visibility=if ($photo) { 'Visible' } else { 'Collapsed' }
            $details.LookAlpine.BorderThickness=[Windows.Thickness]::new($(if (!$photo -and $state.Photo -ne '-') { 2.0 } else { 1.0 }))
            $details.LookPlain.BorderThickness=[Windows.Thickness]::new($(if ($state.Photo -eq '-') { 2.0 } else { 1.0 }))
            $details.ChoosePhoto.IsEnabled=!$private
            $details.NextPhoto.IsEnabled=[bool]($photo -and !$private)
            $details.PhotoNote.Text=if ($private) { 'Private photos are hidden. Use Show ports to choose a folder.' }
                elseif ($state.Failed) { 'Photo unavailable. Using Alpine. Choose another local folder or reset.' }
                elseif ($photo) { 'Local photo selected. Next cycles through this folder. Solid or Alpine clears the choice.' }
                elseif ($state.Photo -eq '-') { 'Solid background. Choose a private folder to use a PNG or JPEG.' }
                else { 'Alpine illustration. For photos, use a trusted folder of local PNG or JPEG files.' }
        }
        function Select-Backdrop([string]$folder) {
            if ($view.Masked -or $view.Contrast -or !$view.Draft) { return }
            try {
                $files=[PortSyncDesktop.Pictures]::List($folder)
                if (!$files.Length) { throw 'Empty' }
                $start=[array]::IndexOf($files,$view.Draft.Photo)
                for ($j=1;$j -le [math]::Min(8,$files.Length);$j++) {
                    $path=$files[($start+$j)%$files.Length]
                    if ($path -eq $view.Draft.Photo) { continue }
                    try { $image=Read-Backdrop $path } catch { continue }
                    $view.Draft.Photo=$path
                    $view.Draft.Image=$image
                    $view.Draft.Failed=$false
                    Update-Backdrop $view.Draft
                    return
                }
                throw 'No usable image'
            } catch { $details.PhotoNote.Text='No other usable image. Try a small local folder with standard PNG or JPEG files up to 8 MiB and 20 MP. Links and online files are skipped.' }
        }
        function Get-Paint([string]$hex) {
            $brush=[Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($hex))
            $brush.Freeze()
            return $brush
        }
        function Set-VpnMark($image,[string]$key) {
            # Reuse the immutable drawing while the same symbol is shown.
            if ($image.Tag -ceq $key) { return }
            $pieces=$key.Split('#')
            $drawing=$details.Window.Resources['Vpn'+$pieces[0]]
            if (!$drawing) { $drawing=$details.Window.Resources['VpnTunnel'] }
            if (!$view.Contrast -and $pieces.Length -eq 2) {
                $drawing=$drawing.Clone()
                $drawing.Drawing.Children[0].Brush=Get-Paint ('#'+$pieces[1])
            }
            if (!$drawing.IsFrozen) { $drawing.Freeze() }
            $image.Source=$drawing
            $image.Tag=$key
        }
        function Clear-AdapterChoices {
            $details.AdapterChoices.Children.Clear()
            $details.AdapterList.Text=''
            $details.AdapterList.Visibility='Collapsed'
        }
        function Show-AdapterChoices([string[]]$names) {
            Clear-AdapterChoices
            if ($view.Masked) { return }
            foreach ($name in $names) {
                if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 128) { continue }
                $button=[Windows.Controls.Button]::new()
                $button.Style=$details.Window.Resources['Secondary']
                $button.Height=32
                $button.Margin=[Windows.Thickness]::new(0,6,6,0)
                $button.Padding=[Windows.Thickness]::new(10,0,10,0)
                [Windows.Automation.AutomationProperties]::SetName($button,'Use adapter '+$name)
                $line=[Windows.Controls.StackPanel]::new()
                $line.Orientation='Horizontal'
                $icon=[Windows.Controls.Image]::new()
                $icon.Width=$icon.Height=16
                $icon.Margin=[Windows.Thickness]::new(0,0,7,0)
                Set-VpnMark $icon ([PortSyncDesktop.VpnMark]::ForAdapter($name))
                $label=[Windows.Controls.TextBlock]::new()
                $label.Text=$name
                $label.VerticalAlignment='Center'
                $label.MaxWidth=345
                $label.TextTrimming='CharacterEllipsis'
                $null=$line.Children.Add($icon)
                $null=$line.Children.Add($label)
                $button.Content=$line
                $button.Tag=$name
                $button.add_Click({
                    param($sender,$eventArgs)
                    if ($view.Masked -or $view.Busy) { return }
                    $details.AdapterInput.Text=$sender.Tag
                    Clear-AdapterChoices
                    $null=$details.AdapterInput.Focus()
                })
                $null=$details.AdapterChoices.Children.Add($button)
            }
            if (!$details.AdapterChoices.Children.Count) {
                $details.AdapterList.Text='No active adapters found.'
                $details.AdapterList.Visibility='Visible'
            }
        }
        function Set-DrawingColor($drawing,$palette) {
            if ($drawing -is [Windows.Media.DrawingGroup]) {
                foreach ($part in $drawing.Children) { Set-DrawingColor $part $palette }
            } elseif ($drawing.Brush -is [Windows.Media.LinearGradientBrush]) {
                foreach ($stop in $drawing.Brush.GradientStops) {
                    $stop.Color=[Windows.Media.ColorConverter]::ConvertFromString($palette.Ink($stop.Color.ToString(),$true))
                }
            } else { $drawing.Brush=Get-Paint $palette.Ink($drawing.Brush.Color.ToString(),$true) }
        }
        function Set-WindowColors($panel,$palette) {
            $window=$panel.Window
            $res=$window.Resources
            foreach ($name in $palette.Paints.Keys) {
                $value=$palette.Paints[$name]
                if ($name.StartsWith('Tone')) { $res[$name]=[Windows.Media.ColorConverter]::ConvertFromString($value) }
                else { $res[$name]=Get-Paint $value }
            }
            if (!$panel.OriginalIcon) { return }
            foreach ($key in 'Primary','Rim','Surface') {
                $gradient=$res[$key].Clone()
                foreach ($stop in $gradient.GradientStops) {
                    $stop.Color=[Windows.Media.ColorConverter]::ConvertFromString($palette.Ink($stop.Color.ToString(),$false))
                }
                $gradient.Freeze()
                $res['Live'+$key]=$gradient
            }
            $res['LiveLilac']=Get-Paint $palette.Ink('#BAABFF',$false)
            $icon=$panel.OriginalIcon.Clone()
            Set-DrawingColor $icon.Drawing $palette
            $icon.Freeze()
            $window.Icon=$icon
        }
        function Set-Appearance($state) {
            if ($view.Contrast) { return }
            Update-Backdrop $state
            $signature=$state.Colors[0..4] -join ' '
            if ($view.Applied -eq $signature) { return }
            $palette=[PortSyncDesktop.Palette]::new([string[]]$state.Colors)
            $palette.Define($view.BoundLayout)
            $palette.Define($view.BoundMenu)
            $view.Palette=$palette
            $view.Brushes.Clear()
            foreach ($panel in $popup,$details,$menu) { Set-WindowColors $panel $palette }
            $details.LookLogo.Source=$details.Window.Icon
            $view.Applied=$signature
            if ($Shared.Ready -or $view.Art) {
                $view.BackupKey=''
                $view.HealthDirty=$true
                Update-TabColors $view.Page
                Set-Palette $popup $view.Good
                Set-Palette $details $view.Good
                Refresh-Display -Force
            }
        }

        function New-ColorButton($grid,[string]$label,[int]$index,[bool]$preset) {
            $button=[Windows.Controls.Button]::new()
            $button.Style=$details.Window.Resources['Secondary']
            $button.Tag=$index
            $button.Margin=[Windows.Thickness]::new(3)
            $button.Padding=[Windows.Thickness]::new(10,0,8,0)
            $button.Height=if ($preset) { 36 } else { 47 }
            $button.HorizontalContentAlignment='Stretch'
            [Windows.Automation.AutomationProperties]::SetName($button,$label)
            $row=[Windows.Controls.DockPanel]::new()
            $chip=[Windows.Controls.Border]::new()
            $chip.Height=$chip.Width=if ($preset) { 18 } else { 22 }
            $chip.CornerRadius=[Windows.CornerRadius]::new(5)
            $chip.Margin=[Windows.Thickness]::new(0,0,10,0)
            $chip.BorderBrush=Get-Paint '#60FFFFFF'
            $chip.BorderThickness=[Windows.Thickness]::new(1)
            $null=$row.Children.Add($chip)
            $lines=[Windows.Controls.StackPanel]::new()
            $lines.VerticalAlignment='Center'
            $title=[Windows.Controls.TextBlock]::new()
            $title.Text=$label
            $title.FontSize=13
            $null=$lines.Children.Add($title)
            if ($preset) {
                $colors=$view.Presets[$label].Split(' ')
                $chip.Background=Get-Paint ('#'+$colors[0])
                $chip.BorderBrush=Get-Paint ('#'+$colors[2])
                $chip.BorderThickness=[Windows.Thickness]::new(0,0,5,0)
                $button.Tag=$label
                $button.add_Click({
                    param($sender,$eventArgs)
                    $view.Draft.Colors=$view.Presets[$sender.Tag].Split(' ')
                    Show-Look
                })
            } else {
                $hex=[Windows.Controls.TextBlock]::new()
                $hex.FontFamily=[Windows.Media.FontFamily]::new('Consolas')
                $hex.FontSize=12
                $hex.FontWeight='Normal'
                $hex.Margin=[Windows.Thickness]::new(0,2,0,0)
                $null=$lines.Children.Add($hex)
                $view.Chips[$index]=@{Chip=$chip;Hex=$hex;Label=$label}
                $button.add_Click({ param($sender,$eventArgs) Edit-Swatch $sender.Tag })
            }
            $null=$row.Children.Add($lines)
            $button.Content=$row
            $null=$grid.Children.Add($button)
        }
        function Show-Look {
            $details.Mixer.Visibility='Collapsed'
            $details.Apply.IsEnabled=$true
            Set-Appearance $view.Draft
            $colors=$view.Draft.Colors
            $details.LookName.Text='Custom palette'
            foreach ($button in $details.Looks.Children) {
                $match=$view.Presets[$button.Tag] -ceq ($colors -join ' ')
                if ($match) { $details.LookName.Text=$button.Tag }
                $button.Background=Get-Brush $(if ($match) { '#483778' } else { '#1D1932' })
                $button.BorderBrush=Get-Brush $(if ($match) { '#C8B9FF' } else { '#302947' })
                $button.ToolTip=if ($match) { 'Selected' } else { 'Preview '+$button.Tag }
            }
            for ($i=0;$i -lt $colors.Length;$i++) {
                $part=$view.Chips[$i]
                $part.Chip.Background=Get-Paint ('#'+$colors[$i])
                $part.Hex.Text='#'+$colors[$i]
                $part.Hex.Foreground=Get-Brush '#C4BDDD'
            }
            $details.Feedback.Foreground=Get-Brush '#C5B7FF'
            $details.Feedback.Text=if ($view.LookError) { $view.LookError } else { 'Preview mode. Save to update the tray and keep this look.' }
            Update-OptionTabs 'Look'
        }
        function Edit-Swatch([int]$id) {
            $view.Channel=$id
            $details.ColorLabel.Text=$view.Chips[$id].Label
            $details.Mixer.Visibility='Visible'
            $details.Apply.IsEnabled=$false
            $details.HexColor.Text=''
            $details.HexColor.Text='#'+$view.Draft.Colors[$id]
            $details.Mixer.UpdateLayout()
            $details.Mixer.BringIntoView()
            $null=$details.HexColor.Focus()
            $details.HexColor.SelectAll()
        }
        function Initialize-Look {
            $view.Chips=@{}
            $view.Sliders=@{}
            foreach ($name in $view.Presets.Keys) { New-ColorButton $details.Looks $name 0 $true }
            $roles=@('Accent','Background','App icon','Verified','Warning','Tray verified','Tray warning','Tray paused','Tray standby')
            for ($i=0;$i -lt $roles.Length;$i++) { New-ColorButton $details.Swatches $roles[$i] $i $false }
            foreach ($channel in 'R','G','B') {
                $row=[Windows.Controls.DockPanel]::new()
                $row.Margin=[Windows.Thickness]::new(0,3,0,3)
                $letter=[Windows.Controls.TextBlock]::new()
                $letter.Width=22
                $letter.Text=$channel
                $letter.VerticalAlignment='Center'
                $value=[Windows.Controls.TextBlock]::new()
                $value.Width=40
                $value.TextAlignment='Right'
                $value.VerticalAlignment='Center'
                [Windows.Controls.DockPanel]::SetDock($value,'Right')
                $slider=[Windows.Controls.Slider]::new()
                $slider.Maximum=255
                $slider.TickFrequency=1
                $slider.IsSnapToTickEnabled=$slider.IsMoveToPointEnabled=$true
                [Windows.Automation.AutomationProperties]::SetName($slider,@{R='Red';G='Green';B='Blue'}[$channel])
                $view.Sliders[$channel]=@{Control=$slider;Text=$value}
                $slider.add_ValueChanged({
                    if (!$view.Mixing) {
                        $v=$view.Sliders
                        $details.HexColor.Text='#{0:X2}{1:X2}{2:X2}' -f [int]$v.R.Control.Value,[int]$v.G.Control.Value,[int]$v.B.Control.Value
                    }
                })
                foreach ($element in $letter,$value,$slider) { $null=$row.Children.Add($element) }
                $null=$details.RgbRows.Children.Add($row)
            }
            $details.HexColor.add_TextChanged({
                $valid=$details.HexColor.Text -cmatch '\A#?([A-Fa-f0-9]{6})\z'
                $details.SetColor.IsEnabled=$valid
                if (!$valid) { return }
                $hex=$Matches[1]
                $view.Mixing=$true
                try {
                    $details.ColorSample.Background=Get-Paint ('#'+$hex)
                    $n=0
                    foreach ($channel in 'R','G','B') {
                        $value=[Convert]::ToInt32($hex.Substring($n,2),16)
                        $view.Sliders[$channel].Control.Value=$value
                        $view.Sliders[$channel].Text.Text=[string]$value
                        $n+=2
                    }
                } finally { $view.Mixing=$false }
            })
            $details.DiscardColor.add_Click({ $details.Mixer.Visibility='Collapsed'; $details.Apply.IsEnabled=$true })
            $details.SetColor.add_Click({
                if ($details.HexColor.Text -cmatch '\A#?([A-Fa-f0-9]{6})\z') {
                    $view.Draft.Colors[$view.Channel]=$Matches[1].ToUpperInvariant()
                    Show-Look
                }
            })
            $details.LookReset.add_Click({
                $view.Draft=@{Colors=$view.Presets['Proton'].Split(' ');Photo='';Image=$null}
                Show-Look
            })
            $details.LookPlain.add_Click({
                $view.Draft.Photo='-'; $view.Draft.Image=$null; $view.Draft.Failed=$false
                Update-Backdrop $view.Draft
            })
            $details.LookAlpine.add_Click({
                $view.Draft.Photo=''; $view.Draft.Image=$null; $view.Draft.Failed=$false
                Update-Backdrop $view.Draft
            })
            $details.ChoosePhoto.add_Click({
                if ($view.Masked -or $view.Contrast) { return }
                $dialog=[Windows.Forms.FolderBrowserDialog]::new()
                try {
                    $dialog.Description='Choose a trusted local folder with PNG or JPEG backgrounds'
                    $dialog.ShowNewFolderButton=$false
                    $owner=[Windows.Forms.NativeWindow]::new()
                    $owner.AssignHandle([Windows.Interop.WindowInteropHelper]::new($details.Window).Handle)
                    try {
                        if ($dialog.ShowDialog($owner) -eq 'OK') { Select-Backdrop $dialog.SelectedPath }
                    } finally { $owner.ReleaseHandle() }
                } catch { $details.PhotoNote.Text='Could not open the folder chooser. Check access and try again.' }
                finally { $dialog.Dispose() }
            })
            $details.NextPhoto.add_Click({ Select-Backdrop ([IO.Path]::GetDirectoryName($view.Draft.Photo)) })
        }
        function End-Look {
            if (!$view.Draft) { return }
            $view.Draft=$null
            $details.Mixer.Visibility='Collapsed'
            $details.Apply.IsEnabled=$true
            $details.Apply.Content='Save settings'
            $details.WatcherTitle.Visibility='Visible'
            $details.Feedback.Text=$view.BeforeLook
            Set-Appearance $view.SavedLook
        }
        function Save-Look {
            if (!$view.Draft -or $view.Contrast -or $details.Mixer.Visibility -eq 'Visible') { return }
            try { Write-Appearance $view.Draft }
            catch {
                $details.Feedback.Text='Could not save appearance. Check free space and access to your local app folder.'
                return
            }
            $trayChanged=($view.SavedLook.Colors[5..8] -join ' ') -ne ($view.Draft.Colors[5..8] -join ' ')
            $view.SavedLook=$view.Draft
            $view.LookError=''
            if ($trayChanged) { $view.Size=0 }
            $view.SavedUntil=[datetimeoffset]::UtcNow.AddSeconds(3)
            Set-Page 'Sync'
        }

