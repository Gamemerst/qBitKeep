        function Fit-Panel($panel,[double]$width,[double]$height,[double]$zoom) {
            if ($zoom -le 0) { $zoom=1.0 }
            $window=$panel.Window
            $design=if (!$panel.Compact) { 572 } elseif ($panel.MenuBody) { 224 } else { 404 }
            $floor=if (!$panel.Compact) { 492 } elseif ($panel.MenuBody) { 408 } else { 302 }
            $factor=[PortSyncDesktop.Palette]::Fit($width/$zoom,$height/$zoom,$design,$floor)
            $window.MaxHeight=[math]::Max(1.0,$height/$zoom-32)
            $window.MaxWidth=[math]::Max(1.0,$width/$zoom-32)
            if ($panel.Fit -ne $factor) {
                $panel.Fit=$factor
                $window.Content.LayoutTransform=[Windows.Media.ScaleTransform]::new($factor,$factor)
                $window.Width=[math]::Min($window.MaxWidth,[math]::Ceiling($design*$factor))
            }
        }
        function Check-Display($panel) {
            if (!$panel.Window.IsVisible) { return }
            $handle=[Windows.Interop.WindowInteropHelper]::new($panel.Window).Handle
            $source=[Windows.Interop.HwndSource]::FromHwnd($handle)
            if (!$source -or !$source.CompositionTarget) { return }
            $zoom=$source.CompositionTarget.TransformToDevice.M11
            $area=[Windows.Forms.Screen]::FromHandle($handle).WorkingArea
            $id="$area/$zoom"
            if ($panel.Display -eq $id) { return }
            $panel.Display=$id
            Fit-Panel $panel $area.Width $area.Height $zoom
            $panel.Window.UpdateLayout()
            [PortSyncDesktop.Native]::KeepVisible($handle,$area.Left,$area.Top,$area.Right,$area.Bottom)
        }

        function ConvertTo-ContrastLayout([string]$markup) {
            # Parse only our bundled markup. Match WPF properties by name, independent
            # of whitespace, quote style, namespace prefixes or attribute order.
            $fg=[Windows.SystemColors]::WindowTextColor.ToString()
            $bg=[Windows.SystemColors]::WindowColor.ToString()
            $focus=[Windows.SystemColors]::HighlightColor.ToString()
            $xml=[System.Xml.XmlDocument]::new()
            $xml.XmlResolver=$null
            $xml.PreserveWhitespace=$true
            $xml.LoadXml($markup)
            foreach ($node in $xml.SelectNodes('//*')) {
                $name=$node.GetAttribute('Name')
                if ($name -eq 'Landscape') { $node.SetAttribute('Visibility','Collapsed') }
                if ($node.LocalName -eq 'GeometryDrawing' -and $node.HasAttribute('Brush') -and
                    $node.ParentNode.ParentNode.ParentNode.LocalName -eq 'DrawingImage' -and
                    $node.ParentNode.ParentNode.ParentNode.GetAttribute('x:Key').StartsWith('Vpn')) {
                    $ink=if ($node.GetAttribute('Brush') -in '#10233A','#FFFFFF') { $bg } else { $fg }
                    $node.SetAttribute('Brush',$ink)
                }
                if ($node.LocalName -eq 'GradientStop') { $node.SetAttribute('Color',$bg) }
                if ($node.LocalName -eq 'SolidColorBrush') { $node.SetAttribute('Color',$fg) }
                foreach ($attr in $node.Attributes) {
                    $key=$attr.LocalName
                    if ($key -eq 'Value' -and $node.LocalName -eq 'Setter') { $key=$node.GetAttribute('Property') }
                    if ($key -notin 'Background','Foreground','BorderBrush','Fill','Stroke','CaretBrush') { continue }
                    if (!$attr.Value.StartsWith('#') -and $attr.Value -notin 'White','{StaticResource Primary}','{StaticResource Rim}') { continue }
                    $trigger=$node.ParentNode
                    if ($key -eq 'Fill' -and $name -eq 'Frame') { $attr.Value='Transparent' }
                    elseif ($trigger.LocalName -eq 'Trigger' -and $trigger.GetAttribute('Property') -eq 'IsKeyboardFocused' -and $trigger.GetAttribute('Value') -eq 'True') {
                        $attr.Value=$focus
                    } elseif ($key -eq 'Background') { $attr.Value=$bg }
                    else { $attr.Value=$fg }
                }
            }
            return $xml.OuterXml
        }

        function Get-Brush([string]$hex,[switch]$Surface) {
            if ($view.Contrast) {
                if ($Surface) { return [Windows.SystemColors]::WindowBrush }
                return [Windows.SystemColors]::WindowTextBrush
            }
            if ($view.Palette) { $hex=$view.Palette.Ink($hex,$false) }
            if ($view.Brushes.ContainsKey($hex)) { return $view.Brushes[$hex] }
            $brush = [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($hex))
            $brush.Freeze()
            $view.Brushes[$hex] = $brush
            return $brush
        }
        function New-TrayMenu {
            $window = [Windows.Markup.XamlReader]::Parse($view.BoundMenu)
            $controls = @{ Window=$window; Compact=$true; Anchor=$null }
            foreach ($key in @('MenuBody','MenuDot','MenuStatus','MenuDetails','MenuSync','MenuCopy','MenuCopyText',
                               'MenuPrivacy','MenuPrivacyText','MenuBackups','MenuBackupFlag',
                               'MenuBackupNow','MenuSettings','MenuExit')) {
                $controls[$key] = $window.FindName($key)
                if (!$controls[$key]) { throw 'Missing tray menu field.' }
            }
            $window.add_Deactivated({ if (!$view.Closing -and $menu.Window.IsVisible) { $menu.Window.Hide() } })
            $window.add_PreviewKeyDown({
                param($sender,$keyEvent)
                if ($keyEvent.Key -eq 'Escape') { $keyEvent.Handled=$true; $sender.Hide() }
                elseif ($keyEvent.Key -eq 'H' -and [Windows.Input.Keyboard]::Modifiers -eq 'Control') {
                    $keyEvent.Handled=$true
                    if (!$keyEvent.IsRepeat) { Switch-PortVisibility }
                }
            })
            $window.add_Closing({
                param($sender,$closingEvent)
                if (!$view.Closing) { $closingEvent.Cancel=$true; $sender.Hide() }
            })
            $controls.MenuDetails.add_Click({ $menu.Window.Hide(); Open-Details 'Sync' })
            $controls.MenuSync.add_Click({ $menu.Window.Hide(); Open-Details 'Health'; Request-QuickSync })
            $controls.MenuCopy.add_Click({ $menu.Window.Hide(); Copy-PortSlot 'Listening' })
            $controls.MenuPrivacy.add_Click({ $menu.Window.Hide(); Switch-PortVisibility })
            $controls.MenuBackups.add_Click({ $menu.Window.Hide(); Open-Details 'Vault' })
            $controls.MenuBackupNow.add_Click({
                $menu.Window.Hide()
                $s = $Shared.Backup.Snapshot
                if ($s -and $s.Plan.Enabled -and !$Shared.Backup.Failed -and !$view.Pending -and $s.Code -notin @('Running','Conflict','Drop')) {
                    Request-Backup 'Run'
                }
                Open-Details 'Vault'
            })
            $controls.MenuSettings.add_Click({
                $menu.Window.Hide()
                if (!($view.Busy)) { Open-Details 'Settings' }
            })
            $controls.MenuExit.add_Click({
                $menu.Window.Hide()
                Open-Details 'Sync'
                Show-Confirm 'Exit qBitKeep?' 'Stop syncing until the next sign-in? qBittorrent will keep running.' 'Exit watcher' $true { $null = $Signal.Set() }
            })
            return $controls
        }
        function New-Panel([bool]$compact) {
            $window = [Windows.Markup.XamlReader]::Parse($view.BoundLayout)
            $controls = @{
                Window=$window; OriginalIcon=$window.Icon; Compact=$compact; Playing=$null; Anchor=$null
                CopyPulse=$window.Resources['CopyPulse']
                VerifiedPulse=$window.Resources['VerifiedPulse']; WarningPulse=$window.Resources['WarningPulse']
            }
            $window.add_IsVisibleChanged({
                if (!$view.Closing) { Refresh-Display }
            })
            foreach ($key in @('DragArea','Dismiss','Open','Actions','Quit','Back','Heading','Mark','Trace','Frame','LinkMark',
                               'Privacy','Slash','PrivacyText','Caption','Notice','Compare','Panorama','QuickTime','ContentArea',
                               'Matched','Intro','Port','Reason','ReviewAccess','More','Forwarded','Listening',
                               'PortInk','ForwardedInk','ListeningInk',
                               'PortCopy','ForwardedCopy','ListeningCopy','ForwardedCaption','ListeningCaption',
                               'CompactBackupAlert','CompactBackupText',
                               'ConfirmBar','ConfirmTitle','ReviewScroll','ConfirmMessage','ConfirmCancel','ConfirmAccept','ChangeFiles',
                               'LoginEditor','LoginName','LoginPassword','UpdateLogin',
                               'Scroll','Settings','SettingsText','SettingsActions','Preferences','Apply','CancelEdit','Detect',
                               'AddressInput','PortInput','IntervalInput','StartPrivate','Motion','Feedback',
                               'AddressAdviceBorder','AddressAdvice',
                               'Vault','UploadArrow','BackupTitle','BackupDetail','TotalFiles','TotalChanges','TotalSize',
                               'BackupChecked','BackupVerified','BackupDaily','BackupEvents','FolderHint','Plan','EnableCopy',
                               'DetectFolders','PickRoaming','Roaming','PickLocal','Local','PickFolder','Folder',
                               'Online','Hours','OnExit','Keep','Cap','CreateKey','RepeatKey','Snapshots','HistoryPanel','ExternalPanel','BrowseSnapshot','ImportFile','ImportKey','HistoryHint',
                               'Daily','At','Login','Resume','ConfigFiles','TorrentFiles','FeedFiles',
                               'PluginFiles','GeoFiles','Tabs','SyncTab','SyncTabText','BackupTab','BackupTabText','BackupFlag','BackupActions',
                               'Recovery','Recover','RecoveryActions','RecoveryBack','ApplyRestore','RestoreGroups',
                               'RestoreTotal','RestoreNew','RestoreReplace','RestoreDate','RestorePaths','RecoveryNote',
                               'RestoreSettings','RestoreProgress','RestoreFeeds','RestorePlugins','RestoreGeo',
                               'ExternalGuide','ExternalSteps','ExternalPort','SyncNow','CopySummary','PeerLabel','PeerHint','PeerTime',
                               'HealthTab','HealthText','Health','HealthSync','HealthBackup','AlertState','Alerts','PollCost',
                               'CpuShare','WorkingSet','ClearEvents','RecentEvents',
                               'Manage','RunCopy','CleanupPanel','CleanupNote','KeepOffline','PlanActions','PlanNote','CancelPlan','SavePlan',
                               'WatcherTitle','SampleFrame','PhotoSample','LookTab','LookPage','LookPhoto','LookLogo','LookReset','LookName','Looks','Swatches','Mixer','RgbRows',
                               'ColorSample','ColorLabel','HexColor','SetColor','DiscardColor','LookPlain','LookAlpine','ChoosePhoto',
                               'NextPhoto','PhotoNote','Landscape','PhotoLayer','Wallpaper',
                               'GeneralTab','ProviderTab','SafetyTab','GeneralPage','ProviderPage','SafetyPage',
                               'GeneralHelp','ProviderHelp','ConnectionCard','UsePIA','UsePMP','GatewayPanel','Gateway','PIAChoiceMark','PMPChoiceMark','Restart','Rebind','UseProton','UseFixed','UseFile','CustomProvider',
                               'AdapterInput','FixedInput','FileInput','AgeInput','FixedPanel','FilePanel','ListAdapters','AdapterList','AdapterChoices',
                               'PauseSync','ResetChecks','GuardTorrent','GuardWeb','GuardProxy','GuardFrame','GuardWhitelist','GuardScope','GuardCSRF','GuardHost','GuardLogin','SourceLabel','SourceMark',
                               'AdapterMark','QuickMark','PreviewMark','ProtonChoiceMark','FixedChoiceMark','FileChoiceMark',
                               'ChooseProtonDrive','ChooseOneDrive','ChooseDropbox',
                               'Adapter','Client','Web','LastCheck','LastVerified','Poll')) {
                $controls[$key] = $window.FindName($key)
                if (!$controls[$key]) { throw "Missing display field: $key" }
            }
            $controls.Privacy.add_Click({ Switch-PortVisibility })
            $controls.ReviewAccess.add_Click({
                if ($view.Masked -or $view.ConfirmAction -or $view.Busy -or !$Shared.Snapshot.AccessIssue) { return }
                Open-Details 'Settings'
                if ($details.SafetyTab.IsEnabled) { Switch-Options 'Safety' }
            })
            $controls.PortCopy.add_Click({ Copy-PortSlot 'Port' })
            $controls.ForwardedCopy.add_Click({ Copy-PortSlot 'Forwarded' })
            $controls.ListeningCopy.add_Click({ Copy-PortSlot 'Listening' })
            if ($compact) {
                $window.Topmost = $true
                $controls.Heading.FontSize = 22
                $controls.Intro.MaxWidth = 188
                $controls.Panorama.Height = 138
                $window.add_SizeChanged({
                    if ($popup -and $popup.Window.IsVisible -and $popup.Anchor) {
                        Move-Panel $popup $popup.Anchor
                    }
                })
                $controls.More.Visibility = 'Collapsed'
                $controls.Actions.Visibility = 'Collapsed'
                $controls.Open.add_Click({ Open-Details 'Sync' })
                $controls.CompactBackupAlert.add_Click({ Open-Details 'Vault' })
                $controls.Dismiss.add_Click({ $popup.Window.Hide() })
                $window.add_Deactivated({
                    if (!$view.Closing -and $popup.Window.IsVisible) {
                        # Windows may deactivate the popup on mouse-down and
                        # deliver the same tray click only on mouse-up.
                        $view.Dismissed=[Diagnostics.Stopwatch]::StartNew()
                        $view.DismissAt=[Windows.Forms.Cursor]::Position
                        $popup.Window.Hide()
                    }
                })
            } else {
                $window.Width = 572
                $window.Title = 'qBitKeep - Connection details'
                $controls.Open.Visibility = 'Collapsed'
                $controls.Dismiss.add_Click({ $details.Window.Hide() })
                $controls.Back.add_Click({ $details.Window.Hide() })
                $controls.Tabs.Visibility='Visible'
                $controls.SyncTab.add_Click({ Set-Page 'Sync' })
                $controls.BackupTab.add_Click({ Set-Page 'Vault' })
                $controls.Settings.add_Click({
                    if ($view.Busy) { return }
                    Set-Page 'Settings'
                })
                $controls.HealthTab.add_Click({ Set-Page 'Health' })
                $controls.SyncNow.add_Click({ Request-QuickSync })
                $controls.ExternalGuide.add_Click({
                    if ($view.Masked -or !$view.Good) { return }
                    $details.ExternalSteps.Visibility=if ($details.ExternalSteps.Visibility -eq 'Visible') { 'Collapsed' } else { 'Visible' }
                })
                $controls.CopySummary.add_Click({
                    Refresh-Display
                    try {
                        Write-PortClipboard (Get-SupportSummary)
                        $details.CopySummary.Content='Copied'
                    } catch { $details.CopySummary.Content='Clipboard busy' }
                    $view.SummaryUntil=[datetimeoffset]::UtcNow.AddSeconds(2)
                })
                $controls.ClearEvents.add_Click({ $view.Events.Clear(); [PortSyncLocal.Diagnostics]::Clear(); $view.HealthDirty=$true; Update-Health })
                $controls.Snapshots.add_SelectionChanged({ Update-VersionChoice })
                $controls.ImportFile.add_TextChanged({ $view.Review=$null; $view.BackupKey='' })
                $controls.BrowseSnapshot.add_Click({
                    if ($view.Masked -or $view.Pending -or $view.Page -ne 'Recovery') { return }
                    try {
                        $dialog=[Microsoft.Win32.OpenFileDialog]::new()
                        $dialog.Title='Open a trusted local qBitKeep snapshot'
                        $dialog.Filter='Encrypted qBitKeep snapshot (*.qbk)|*.qbk'
                        $dialog.DereferenceLinks=$false
                        $dialog.CheckFileExists=$true
                        $dialog.Multiselect=$false
                        if ($dialog.PSObject.Properties['AddToRecent']) { $dialog.AddToRecent=$false }
                        if ($dialog.ShowDialog($details.Window)) {
                            $details.ImportKey.Clear()
                            $details.ImportFile.Text=$dialog.FileName
                        }
                    } catch { $details.RecoveryNote.Text='Enter the full local path of a trusted .qbk file.' }
                })
                $controls.Recover.add_Click({ Open-Recovery })
                $controls.RecoveryBack.add_Click({ Set-Page 'Vault' })
                $controls.ApplyRestore.add_Click({ Review-Recovery })
                foreach ($field in $restoreGroups) {
                    $controls[$field].add_Click({ $view.BackupKey=''; Refresh-Backup })
                }
                $controls.GeneralTab.add_Click({ Switch-Options 'General' })
                $controls.ProviderTab.add_Click({ Switch-Options 'Provider' })
                $controls.LookTab.add_Click({ Switch-Options 'Look' })
                $controls.SafetyTab.add_Click({ Switch-Options 'Safety' })
                $controls.AdapterInput.add_TextChanged({
                    $hint=if ($view.Masked) { 'Tunnel' } else { [PortSyncDesktop.VpnMark]::ForAdapter($details.AdapterInput.Text) }
                    Set-VpnMark $details.PreviewMark $hint
                })
                $controls.UsePIA.add_Click({ Set-SourceChoice 'PIA' })
                $controls.UsePMP.add_Click({ Set-SourceChoice 'PMP' })
                $controls.UseProton.add_Click({ Set-SourceChoice 'Proton' })
                $controls.UseFixed.add_Click({ Set-SourceChoice 'Fixed' })
                $controls.UseFile.add_Click({ Set-SourceChoice 'File' })
                $controls.GuardWhitelist.add_Checked({ $details.GuardScope.IsChecked=$true; $details.GuardScope.IsEnabled=$false })
                $controls.GuardWhitelist.add_Unchecked({ $details.GuardScope.IsEnabled=$true })
                $controls.ResetChecks.add_Click({ foreach ($id in $guardNames) { $details[$id].IsChecked=$true } })
                $controls.ListAdapters.add_Click({
                    if ($view.Masked) { return }
                    if ($details.AdapterChoices.Children.Count) { Clear-AdapterChoices; return }
                    try {
                        $names=foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                            if ($nic.OperationalStatus -eq 'Up' -and $nic.NetworkInterfaceType -ne 'Loopback') { $nic.Name }
                        }
                        Show-AdapterChoices $names
                    } catch {
                        Clear-AdapterChoices
                        $details.AdapterList.Text='Open Windows Network Connections to check the adapter name.'
                        $details.AdapterList.Visibility='Visible'
                    }
                })
                $controls.ChooseProtonDrive.add_Click({ Request-Backup 'Locate' 'Proton' })
                $controls.ChooseOneDrive.add_Click({ Request-Backup 'Locate' 'OneDrive' })
                $controls.ChooseDropbox.add_Click({ Request-Backup 'Locate' 'Dropbox' })
                $controls.Manage.add_Click({ Edit-Backup })
                $controls.KeepOffline.add_Click({
                    $snapshot=$Shared.Backup.Snapshot
                    if (!$snapshot -or !$snapshot.Summary.Deferred -or $view.Masked -or $view.Pending) { return }
                    $note="Keep $($snapshot.Summary.Deferred) older online-only copies outside automatic cleanup? They will still use cloud storage. No files will be deleted or downloaded."
                    Show-Confirm 'Keep online copies?' $note 'Keep copies' $false ({
                        if (!$view.Masked -and [object]::ReferenceEquals($snapshot,$Shared.Backup.Snapshot)) {
                            Request-Backup 'KeepOffline' $snapshot
                        }
                    }.GetNewClosure())
                })
                $controls.RunCopy.add_Click({ Run-BackupAction })
                $controls.PickRoaming.add_Click({ Browse-BackupFolder 'Roaming' })
                $controls.PickLocal.add_Click({ Browse-BackupFolder 'Local' })
                $controls.PickFolder.add_Click({ Browse-BackupFolder 'Folder' })
                $controls.DetectFolders.add_Click({ Request-Backup 'Detect' })
                $controls.CancelPlan.add_Click({ Set-Page 'Vault' })
                $controls.SavePlan.add_Click({ Save-Backup })
                $controls.CancelEdit.add_Click({ Set-Page 'Sync' })
                $controls.Detect.add_Click({ Request-Settings 'Detect' })
                $controls.Apply.add_Click({
                    if ($view.Draft) { Save-Look } else { Request-Settings 'Save' }
                })
                $controls.UpdateLogin.add_Click({
                    if ($view.Masked -or $view.Busy -or $view.Page -ne 'Settings') { return }
                    $secret=$details.LoginPassword.SecurePassword
                    $details.LoginPassword.Clear()
                    if (!$secret.Length -or [string]::IsNullOrWhiteSpace($details.LoginName.Text)) {
                        $secret.Dispose()
                        $details.Feedback.Text='Enter your qBittorrent Web UI username and password.'
                        return
                    }
                    $request=@{Action='Login';User=$details.LoginName.Text;Secret=$secret
                        Port=$details.PortInput.Text.Trim();Address=$details.AddressInput.Text.Trim()}
                    $details.LoginName.Clear()
                    Submit-Settings $request
                })
                $controls.LoginEditor.add_Collapsed({
                    $details.LoginPassword.Clear()
                    $details.LoginName.Clear()
                })
                $controls.AddressInput.add_TextChanged({ Update-AddressAdvice })
                $controls.ConfirmCancel.add_Click({ Close-Confirm })
                $controls.ConfirmAccept.add_Click({
                    $action = $view.ConfirmAction
                    Close-Confirm
                    if ($action) { & $action }
                })
                $window.add_IsVisibleChanged({
                    if (!$view.Closing -and !$details.Window.IsVisible) {
                        if ($view.ConfirmAction) { Close-Confirm }
                        if ($view.Page -ne 'Sync') { Set-Page 'Sync' }
                    }
                })
                $window.add_SizeChanged({ if ($details) { $details.Display='' } })
                $controls.DragArea.add_MouseLeftButtonDown({
                    param($sender,$mouse)
                    if ($mouse.LeftButton -eq 'Pressed') { $details.Window.DragMove() }
                })
                $controls.Quit.add_Click({
                    Show-Confirm 'Exit qBitKeep?' 'Stop syncing until the next sign-in? qBittorrent will keep running.' 'Exit watcher' $true { $null = $Signal.Set() }
                })
            }
            $window.add_PreviewKeyDown({
                param($sender,$keyEvent)
                $mods = [Windows.Input.Keyboard]::Modifiers
                if ($keyEvent.Key -eq 'Escape') {
                    $keyEvent.Handled=$true
                    if ($sender -eq $details.Window -and $view.ConfirmAction) { Close-Confirm }
                    elseif ($sender -eq $details.Window -and $view.Page -eq 'Settings') { Set-Page 'Sync' }
                    elseif ($sender -eq $details.Window -and $view.Page -in @('Plan','Recovery')) { Set-Page 'Vault' }
                    else { $sender.Hide() }
                }
                elseif ($keyEvent.Key -eq 'H' -and $mods -eq 'Control') {
                    $keyEvent.Handled=$true
                    if (!$keyEvent.IsRepeat) { Switch-PortVisibility }
                }
                elseif ($keyEvent.Key -eq 'C' -and $mods -eq 'Control' -and !$keyEvent.IsRepeat) {
                    $focused = [Windows.Input.Keyboard]::FocusedElement
                    if ($focused -isnot [Windows.Controls.Primitives.TextBoxBase] -and
                        ($sender -eq $popup.Window -or ($sender -eq $details.Window -and $view.Page -eq 'Sync'))) {
                        if (!$view.Masked -and $view.Good) {
                            $keyEvent.Handled=$true
                            Copy-PortSlot $(if ($sender -eq $popup.Window) { 'Port' } else { 'Listening' })
                        }
                    }
                }
                elseif ($sender -eq $details.Window -and $mods -eq 'Control' -and !$keyEvent.IsRepeat -and !$view.ConfirmAction) {
                    if ($keyEvent.Key -eq 'D1') { $keyEvent.Handled=$true; Set-Page 'Sync' }
                    elseif ($keyEvent.Key -eq 'D2') { $keyEvent.Handled=$true; Set-Page 'Vault' }
                    elseif ($keyEvent.Key -eq 'D4') { Set-Page 'Health' }
                    elseif ($keyEvent.Key -eq 'D3' -and !($view.Busy)) {
                        $keyEvent.Handled=$true; Set-Page 'Settings'
                    }
                }
            })
            $window.add_Closing({
                param($sender,$closingEvent)
                if (!$view.Closing) { $closingEvent.Cancel=$true; $sender.Hide() }
            })
            return $controls
        }
