        function Show-PanelMotion($element) {
            # A short entrance, no layout changes and no extra polling loop.
            try {
                if (!$element -or $view.Contrast -or !$view.Motion -or ![Windows.SystemParameters]::ClientAreaAnimation) { return }
                $duration=[Windows.Duration]::new([timespan]::FromMilliseconds(190))
                $lift=[Windows.Media.Animation.DoubleAnimation]::new(6.0,0.0,$duration)
                $lift.DecelerationRatio=0.95
                $lift.FillBehavior='Stop'
                $fade=[Windows.Media.Animation.DoubleAnimation]::new(0.55,1.0,$duration)
                $fade.FillBehavior='Stop'
                $element.RenderTransform.BeginAnimation([Windows.Media.TranslateTransform]::YProperty,$lift)
                $element.BeginAnimation([Windows.UIElement]::OpacityProperty,$fade)
            } catch { return }
        }
        function Move-Panel($panel,$mouse) {
            $handle = [Windows.Interop.WindowInteropHelper]::new($panel.Window).Handle
            if ($handle -eq [IntPtr]::Zero) { return }
            $source = [Windows.Interop.HwndSource]::FromHwnd($handle)
            if (!$source -or !$source.CompositionTarget) { return }
            $gap=[int](12*$source.CompositionTarget.TransformToDevice.M11)
            $area=[Windows.Forms.Screen]::FromPoint($mouse).WorkingArea
            [PortSyncDesktop.Native]::Place($handle,$panel.Compact,$mouse.X,$mouse.Y,$area.Left,$area.Top,$area.Right,$area.Bottom,$gap)
        }
        function Place-Panel($panel,$motionElement=$null) {
            $window = $panel.Window
            $mouse = [Windows.Forms.Cursor]::Position
            $panel.Anchor = $mouse
            $area = [Windows.Forms.Screen]::FromPoint($mouse).WorkingArea
            $handle = [Windows.Interop.WindowInteropHelper]::new($window).EnsureHandle()
            $source = [Windows.Interop.HwndSource]::FromHwnd($handle)
            # Move to the target display first so WPF can adopt its scale.
            [PortSyncDesktop.Native]::Place($handle,$panel.Compact,$mouse.X,$mouse.Y,$area.Left,$area.Top,$area.Right,$area.Bottom,10)
            $zoom = if ($source -and $source.CompositionTarget) { $source.CompositionTarget.TransformToDevice.M11 } else { 1.0 }
            if ($zoom -le 0) { $zoom = 1.0 }
            Fit-Panel $panel $area.Width $area.Height $zoom
            $panel.Display="$area/$zoom"
            $window.Show()
            $window.UpdateLayout()
            Move-Panel $panel $mouse
            if ($motionElement) { Show-PanelMotion $motionElement }
            $null = $window.Activate()
        }
        function Open-Details([string]$targetPage='') {
            if ($popup.Window.IsVisible) { $popup.Window.Hide() }
            if ($menu.Window.IsVisible) { $menu.Window.Hide() }
            if ($targetPage -and $targetPage -ne $view.Page) { Set-Page $targetPage }
            if (!$details.Window.IsVisible) {
                $target = switch ($view.Page) {
                    'Health' { $details.Health }
                    'Vault' { $details.Vault }
                    'Plan' { $details.Plan }
                    'Settings' { $details.Preferences }
                    default { $details.ContentArea }
                }
                Place-Panel $details $target
                if ($view.Page -eq 'Health') { $view.HealthDirty=$true; Update-Health }
            } else { $null = $details.Window.Activate() }
        }
        function Open-Popup {
            if ($view.Dismissed) {
                $elapsed=$view.Dismissed.ElapsedMilliseconds
                $view.Dismissed=$null
                $at=[Windows.Forms.Cursor]::Position
                if ($elapsed -lt [Windows.Forms.SystemInformation]::DoubleClickTime -and
                    [math]::Abs($view.DismissAt.X-$at.X) -le 6 -and [math]::Abs($view.DismissAt.Y-$at.Y) -le 6) { return }
            }
            if ($menu.Window.IsVisible) { $menu.Window.Hide() }
            if ($popup.Window.IsVisible) { $popup.Window.Hide() }
            else { Place-Panel $popup $popup.ContentArea }
        }
        function Refresh-TrayMenu {
            $good = [bool]$view.Good
            $menu.MenuDot.Fill = Get-Brush $(if ($Shared.Options.Paused) { '#AD98FF' } elseif ($view.Idle) { '#B4C9F4' } elseif ($good) { '#55F2BF' } else { '#FF859F' })
            $menu.MenuStatus.Text = if ($Shared.Options.Paused) { 'Port sync paused' } elseif ($view.Idle) { 'Standby' } elseif ($good -and $Shared.Options.Source -ne 'Proton') { 'Ports match' } elseif ($good) { 'Port verified' } else { 'Port unverified' }
            $canCopy = $good -and !$view.Masked -and $view.ListeningValue -cmatch '\A[0-9]{1,5}\z'
            $menu.MenuSync.IsEnabled=$Shared.Snapshot.CanSync -and !$Shared.Checking -and !$view.Busy -and !$view.ConfirmAction
            $menu.MenuCopy.IsEnabled = $canCopy
            $menu.MenuCopyText.Text = if ($canCopy -and $view.CopiedValue -ceq $view.ListeningValue -and [datetimeoffset]::UtcNow -lt $view.CopiedUntil) { 'Port copied' } else { 'Copy port' }
            $menu.MenuPrivacyText.Text = if ($view.Masked) { 'Show ports' } else { 'Hide ports' }
            $menu.MenuBackupFlag.Text = $details.BackupFlag.Text
            $s = $Shared.Backup.Snapshot
            $menu.MenuBackupNow.IsEnabled = [bool]($s -and $s.Plan.Enabled -and !$Shared.Backup.Failed -and !$view.Pending -and $s.Code -notin @('Running','Conflict','Drop'))
            $menu.MenuSettings.IsEnabled = !($view.Busy)
        }
        function Open-TrayMenu {
            if ($popup.Window.IsVisible) { $popup.Window.Hide() }
            if ($menu.Window.IsVisible) { $menu.Window.Hide(); return }
            Refresh-TrayMenu
            Place-Panel $menu $menu.MenuBody
        }
        function Set-PortNumber {
            param($Panel,[string]$Key,[string]$Value)
            $label=$Panel[$Key]
            if ($label.Text -ceq $Value) { return }
            $ink=$Panel[$Key+'Ink']
            # The caller already applied privacy and freshness checks. Clear
            # the previous drawing even for masks, missing values or errors.
            $ink.Data=$null
            $ink.Width=1
            $label.Text=$Value
            $label.Opacity=1
            if ($Value -cnotmatch '\A[0-9]{1,5}\z') { return }
            try {
                $group=[Windows.Media.GeometryGroup]::new()
                $x=0
                foreach ($digit in $Value.ToCharArray()) {
                    $figure=$Panel.Window.Resources['Figure'+$digit].Clone()
                    # A narrower advance for 1 keeps repeated stems together.
                    $narrow=$digit -eq [char]'1'
                    $bearing=if ($narrow) { -5 } else { 1 }
                    $figure.Transform=[Windows.Media.TranslateTransform]::new(($x+$bearing),0)
                    $group.Children.Add($figure)
                    $x+=if ($narrow) { 68 } else { 86 }
                }
                $group.Freeze()
                $ink.Width=$x
                $ink.Data=$group
                # Keep the current text available to Windows screen readers.
                $label.Opacity=0
            } catch {
                $ink.Data=$null
                $label.Opacity=1
            }
        }
        function Set-Palette($panel,[bool]$good) {
            if ($good) {
                $primary='#55F2BF'
                $panel.Heading.Text='Port verified'
                $outline='M18,2 L33,7.5 V20.5 Q33,27.25 18,34 Q3,27.25 3,20.5 V7.5 Z'
                $glyph='M8.4,18 L10.7,15.7 15.9,20.9 25.9,10.9 28.2,13.2 15.9,25.5 Z'
                $link='M57,13 H39 L43,9 M39,19 H57 L53,23'
            } else {
                $primary='#FF859F'
                $panel.Heading.Text='Port unverified'
                $outline='M17,2.8 H19 L34,31 V32 H2 V31 Z'
                $glyph='M16.5,12 H19.5 V22 H16.5 Z M16.5,25 H19.5 V28 H16.5 Z'
                $link='M37,16 H42 M54,16 H59 M51,9 L45,23'
            }
            $panel.Frame.Data=[Windows.Media.Geometry]::Parse($outline)
            $panel.Trace.Data=$panel.Frame.Data
            $panel.Mark.Data=[Windows.Media.Geometry]::Parse($glyph)
            $panel.LinkMark.Data=[Windows.Media.Geometry]::Parse($link)
            if ($Shared.Options.Paused) {
                $primary='#B49BFF'
                $panel.Heading.Text='Sync paused'
                $panel.Frame.Data=[Windows.Media.Geometry]::Parse('M18,2 L33,7.5 V20.5 Q33,27.25 18,34 Q3,27.25 3,20.5 V7.5 Z')
                $panel.Trace.Data=$panel.Frame.Data
                $panel.Mark.Data=[Windows.Media.Geometry]::Parse('M12,11 H16 V24 H12 Z M20,11 H24 V24 H20 Z')
            } elseif ($view.Idle) {
                $primary='#B4C9F4'
                $panel.Heading.Text='Standby'
                $panel.Frame.Data=[Windows.Media.Geometry]::Parse('M18,2 A16,16 0 1 1 17.99,2 Z')
                $panel.Trace.Data=$panel.Frame.Data
                $panel.Mark.Data=[Windows.Media.Geometry]::Parse('M16.5,8 H19.5 V17 L26,21 L24.4,23.5 L16.5,18.8 Z')
            } elseif ($good -and $Shared.Options.Source -ne 'Proton') { $panel.Heading.Text='Ports match' }
            $panel.Notice.Background=Get-Brush $(if ($view.Idle -or $Shared.Options.Paused) { '#201E38' } else { '#301C31' })
            $panel.Notice.BorderBrush=Get-Brush $primary
            $panel.Reason.Foreground=Get-Brush $(if ($view.Idle -or $Shared.Options.Paused) { '#DCD8EC' } else { '#FFD0DB' })
            $panel.Window.Resources['Accent']=Get-Brush $primary
            $panel.Matched.Visibility=if ($good -and $panel.Compact) { 'Visible' } else { 'Collapsed' }
            $panel.Notice.Visibility=if ($good) { 'Collapsed' } else { 'Visible' }
            $panel.Reason.Visibility=$panel.Notice.Visibility
            $panel.Compare.Margin=if ($good) { [Windows.Thickness]::new(0.0) } else { [Windows.Thickness]::new(0,12,0,0) }
        }
        function Dispose-Art($art) {
            if ($art) { foreach ($part in $art.Values) { $part.Dispose() } }
        }
        function Set-PanelPulse($panel,[bool]$verified) {
            # Each window runs at most one storyboard. Switching removes the old
            # clocks first, including the moving signal on a lost verification.
            $next=$null
            if (!$view.Closing -and !$view.Contrast -and $view.Motion -and ($panel.Compact -or $view.Page -ne 'Settings') -and $panel.Window.IsVisible -and [Windows.SystemParameters]::ClientAreaAnimation) {
                if (!$panel.Compact -and $view.Page -ne 'Sync') {
                    if ($view.Page -eq 'Vault' -and $Shared.Backup.Snapshot -and $Shared.Backup.Snapshot.Code -eq 'Running') { $next=$panel.CopyPulse }
                } elseif (!$Shared.Options.Paused -and !$view.Idle) { $next=if ($verified) { $panel.VerifiedPulse } else { $panel.WarningPulse } }
            }
            if ([object]::ReferenceEquals($panel.Playing,$next)) { return }
            try {
                if ($panel.Playing) { $panel.Playing.Remove($panel.Window) }
                $panel.Playing=$next
                if ($next) { $next.Begin($panel.Window,$true) }
            } catch {
                # Motion is optional. Keep the static status and sync working.
                if ($panel.Playing) {
                    try { $panel.Playing.Remove($panel.Window) } catch {}
                }
                $panel.Playing=$panel.VerifiedPulse=$panel.WarningPulse=$null
            }
        }
