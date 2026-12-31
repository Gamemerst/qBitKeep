#Requires -Version 5.1
# Offline lifecycle tests. No real login, Startup folder, or process changes.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:passed = 0
function Check([bool]$Result, [string]$Label) {
    if (!$Result) { throw "FAILED: $Label" }
    $script:passed++
}
function Reject([scriptblock]$Action,[string]$Pattern) {
    $rejected = $false
    try { $null = & $Action } catch {
        if ($_.Exception.Message -notlike $Pattern) { throw }
        $rejected = $true
    }
    Check $rejected $Pattern
}

$script:ownerId = ''
$script:lease = $null
$script:up = $false
$script:ready = $false
$script:logins = $script:checks = $script:syncCount = $script:decrypts = $script:closed = 0
$script:failure = ''
$script:fixture = [pscustomobject]@{
    Port=65432; Name='ProtonVPN'; Key='x'; IP='10.2.0.2'; Expires=[datetimeoffset]::UtcNow.AddSeconds(40)
}
function Get-ClientIdentity { $script:ownerId }
function Get-VerifiedMapping($State) {
    if (!$script:up) { $State.Key=''; return }
    $State.Key='x'
    return $script:lease
}
function New-LocalSession($Port) {
    return @{ Owner=''; Port=$Port; LoggedIn=$false; Rejected=$false }
}
function Close-LocalSession($Session) { if ($Session) { $script:closed++ } }
function Read-Login {
    $script:decrypts++
    return @{Port=8181; Options=(New-WatcherOptions 8181); Form=[Text.Encoding]::ASCII.GetBytes('username=test&password=example')}
}
function Read-LoginForm { return ,([Text.Encoding]::ASCII.GetBytes('username=test&password=example')) }
function Invoke-LocalApi($Session,$Route,$Form,[switch]$Probe) {
    if ($Probe) {
        $script:checks++
        if (!$script:ready) { Stop-Sync 'Listener unavailable.' }
    } elseif ($Route -eq 'auth/login') {
        $script:logins++
        if ([Text.Encoding]::ASCII.GetString($Form) -cne 'username=test&password=example') { throw 'unexpected form' }
        if ($script:failure -eq 'login') { $Session.Rejected=$true; Stop-Sync 'Rejected.' }
        $Session.LoggedIn=$true
    } else { throw 'Unexpected API method' }
}
function Sync-Mapping($Session,$State,$Mapping,$Preview) {
    if (!$Session.LoggedIn -or $Preview -or $Session.Owner -cne $script:ownerId) { throw 'invalid sync' }
    if ($script:failure -eq 'expired') { Stop-Sync 'Session expired.' }
    if ($script:failure -eq 'private') { throw 'private error with a fake password' }
    $script:syncCount++
    return 'Done.'
}
function Cycle { Invoke-WatchCycle $worker @{} 8181 }

$worker = New-WatchState
Check ((Cycle) -like '*qBittorrent*') 'both apps absent'
$script:up=$true
$script:lease=$script:fixture
Check ((Cycle) -like '*qBittorrent*') 'VPN started first'
Check ($script:checks -eq 0 -and $script:syncCount -eq 0) 'no access without qBittorrent'
$script:up=$false
$script:ownerId='101/1000'
1..50 | ForEach-Object { $null = Cycle }
Check ((Cycle) -like '*Proton VPN*') 'qBittorrent waits beyond the old 120s limit'
Check ($script:logins -eq 0) 'no login without tunnel'
$script:up=$true
$script:lease=$null
Check ((Cycle) -like '*fresh*') 'wait for fresh log'
$script:lease=$script:fixture
Check ((Cycle) -like '*Listener unavailable*') 'late listener'
Check ($script:decrypts -eq 0) 'no login read on failed listener probe'
Check ($worker.Delay -eq 5) 'first retry is five seconds'
foreach ($delay in 10,20,40,60) { $null=Cycle; Check ($worker.Delay -eq $delay) 'retry sequence' }
Check ((Get-TrayTip 'qBitKeep: Sample') -eq 'qBitKeep - Sample') 'no internal tooltip prefix'
1..10 | ForEach-Object { $null = Cycle }
Check ($worker.Delay -eq 60) 'retry cap'
$script:ready=$true
Check ((Cycle) -eq 'Port verified.') 'automatic sync when both ready'
Check ($worker.Delay -eq 5 -and $worker.Failures -eq 0) 'backoff cleared'
Check ($script:syncCount -eq 1 -and $script:logins -eq 1) 'login and first update'
$live = New-TraySnapshot $worker (Cycle) 8181
Check ($live.Verified -and $live.Listening -eq '65432') 'recent duplicate preserves confirmed state'
Check ($script:syncCount -eq 1) 'duplicate mapping skipped'
$script:lease.Port=60000
$null=Cycle
Check ($script:syncCount -eq 2 -and $script:logins -eq 1) 'port change reuses session'
$script:lease.Expires=$script:lease.Expires.AddSeconds(30)
$null=Cycle
Check ($script:syncCount -eq 3) 'new refresh checks port again'
$script:ownerId='101/2000'
$null=Cycle
Check ($script:logins -eq 2 -and $script:syncCount -eq 4) 'restart even with same PID and same port'
$script:ownerId=''
$null=Cycle
Check (!(New-TraySnapshot $worker 'Port verified.' 8181).Verified) 'process exit clears confirmation'
Check (!$worker.Session -and !$worker.Tunnel.Key) 'close discards session and tunnel generation'
$script:ownerId='404/4040'
$null=Cycle
Check ($script:syncCount -eq 5) 'qBittorrent reopened'
$script:up=$false
$null=Cycle
Check (!$worker.Session -and !$worker.Last) 'tunnel down invalidates session'
$script:up=$true
$null=Cycle
Check ($script:syncCount -eq 6) 'VPN reconnect'
$script:failure='expired'
$script:lease.Port=49000
Check ((Cycle) -like '*expired*') 'expired session'
Check (!$worker.Session -and !$worker.Blocked) 'expired session allows new login'
$script:failure=''
Check ((Cycle) -eq 'Port verified.') 'reconnect after expiry'
$count=$script:syncCount
$worker.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(-16)
$null=Cycle
Check ($script:syncCount -eq $count+1) 'a cached mapping triggers another readback after 15 seconds'
$worker.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(60)
Check (!(New-TraySnapshot $worker 'Port verified.' 8181).Verified) 'future readbacks do not verify after clock rollback'
$null=Cycle
Check ($script:syncCount -eq $count+2) 'clock rollback forces another readback'
$worker.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(-21)
Check (!(New-TraySnapshot $worker 'Port verified.' 8181).Verified) 'readback older than 20 seconds cannot show green'
$script:lease=$null
$null=Cycle
Check ($null -ne $worker.Session) 'brief renewal gap keeps one login'
$worker.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(-91)
$null=Cycle
Check (!$worker.Session -and !$worker.Last) 'idle session closed without ongoing forwarding'
$script:lease=$script:fixture
$script:lease.Expires=[datetimeoffset]::UtcNow.AddSeconds(1)
$count=$script:logins
Check ((Cycle) -like '*fresh*' -and $script:logins -eq $count) 'no login for a lease about to expire'
$script:lease.Expires=[datetimeoffset]::UtcNow.AddSeconds(40)
$null=Cycle
$worker.Tunnel.Key='old-tunnel'
$script:lease=$null
$null=Cycle
Check (!$worker.Session) 'switching tunnels closes the session'
$script:lease=$script:fixture
$null=Cycle
$script:failure='private'
$script:lease.Port=51000
Check ((Cycle) -notlike '*private*') 'no raw failure text'
$script:failure='login'
Check ((Cycle) -like 'Login rejected.*') 'credential refusal recorded'
$count=$script:logins
1..8 | ForEach-Object { $null=Cycle }
Check ($worker.Blocked -and !$worker.Session -and $script:logins -eq $count) 'never repeatedly submit bad credentials'

function Get-Tunnel { if ($script:up) { return $script:fixture } }
function Get-SafePort { if ($script:failure -eq 'unsafe') { Stop-Sync 'Binding refused.' }; return 12345 }
function Protect-Login { $script:protected++; return ,([byte[]](44,12,1)) }
$script:protected = 0
$script:up=$false
Reject { Get-SetupLogin 8181 } '*connect Proton*'
$script:up=$true
Reject { Get-SetupLogin 8181 } '*Rejected*'
$script:failure='unsafe'
Reject { Get-SetupLogin 8181 } '*Binding refused*'
Check ($script:protected -eq 0) 'setup does not save rejected login or unsafe configuration'
$script:failure=''
$cipher = Get-SetupLogin 8181
Check ($cipher -is [byte[]] -and $cipher.Length -eq 3 -and $script:protected -eq 1) 'setup returns one protected byte array'

$temp = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$paths = @{
    Root=$temp; Profile=Join-Path $temp 'login.dpapi'; Script=Join-Path $temp 'My script.ps1'
    State=Join-Path $temp 'state.txt'; Shortcut=Join-Path $temp 'Example.lnk'
}
$launch = Get-LaunchArguments $paths
Check ($launch.Contains('"' + $paths.Script + '" -Auto')) 'shortcut quotes path and runs auto mode'
Check ($launch -notmatch 'Bypass|password|username|EncodedCommand') 'no secrets or policy override'
Check ($launch -match '-NonInteractive' -and $launch -match '-NoProfile') 'noninteractive launch'
$validLink = @{TargetPath=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName; Arguments=$launch; WorkingDirectory=$paths.Root}
Check (Test-StartupLink $paths $validLink) 'known shortcut and working directory'
$validLink.WorkingDirectory='unrelated'
Check (!(Test-StartupLink $paths $validLink)) 'reject unexpected working directory'
$validLink.WorkingDirectory=$paths.Root
$validLink.TargetPath=Join-Path $temp 'unrelated.exe'
Check (!(Test-StartupLink $paths $validLink)) 'reject unrelated target even with matching arguments'
function Stop-Watcher {}
try {
    $null=[IO.Directory]::CreateDirectory($temp)
    $worker = New-WatchState
    Set-WatchState $worker $paths 'Waiting for qBittorrent.'
    Set-WatchState $worker $paths 'Port verified.'
    Check ((Get-WatchState $paths) -ceq 'Port verified.') 'only latest state retained'
    [IO.File]::WriteAllBytes($paths.Profile,$cipher)
    [IO.File]::WriteAllText($paths.Script,'test file')
    $other=Join-Path $temp 'unrelated.txt'
    [IO.File]::WriteAllText($other,'keep')
    Remove-Watcher $paths
    Check ([IO.File]::Exists($other)) 'unrelated file retained'
    Check (![IO.File]::Exists($paths.State) -and ![IO.File]::Exists($paths.Profile) -and ![IO.File]::Exists($paths.Script)) 'installed data removed'
    Remove-Watcher $paths
    Check ([IO.File]::Exists($other)) 'repeat removal safe'
} finally {
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $true) }
}
# Simulate the setup path with temporary files and stubbed Windows integration.
function Assert-TrayLayout { if ($script:badLayout) { Stop-Sync 'Invalid Windows layout' } }
$script:badLayout=$false
function Get-SetupHost { 'C:\Program Files\PowerShell\7\pwsh.exe' }
function Write-StartupLink {
    param($Paths,$ShellPath)
    if ($script:linkFailure) { throw 'Shortcut unavailable' }
    [IO.File]::WriteAllText($Paths.Shortcut,(Get-LaunchArguments $Paths))
}
function Start-Process {
    param($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle)
    $script:initial=[IO.File]::ReadAllText($paths.State)
    $script:launches++
    $script:launch = $ArgumentList
    $script:style = $WindowStyle
    [IO.File]::WriteAllText($paths.State,'Waiting for applications.')
}
function Test-Watcher { return $true }
$script:linkFailure=$false
$script:launches=0
$paths.Legacy=Join-Path $temp 'original.vbs'
$source = Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1'
try {
    $null=[IO.Directory]::CreateDirectory($temp)
    [IO.File]::WriteAllText($paths.Legacy,'fixture')
    Reject { Install-Watcher $paths 8181 $source } '*original VBS launcher*'
    [IO.File]::Delete($paths.Legacy)
    Reject { Install-Watcher $paths 0 $source -KeepLogin } '*No complete automatic*'
    $script:failure='login'
    Reject { Install-Watcher $paths 8181 $source } '*Rejected*'
    Check (![IO.File]::Exists($paths.Profile) -and !$script:launches) 'failed preflight writes nothing'
    $script:failure=''
    $script:linkFailure=$true
    Reject { Install-Watcher $paths 8181 $source } '*could not write*'
    Check (![IO.File]::Exists($paths.Profile) -and ![IO.File]::Exists($paths.Script)) 'first setup failure cleans up'
    $script:linkFailure=$false
    $realReady=(Get-Command Wait-TrayReady).ScriptBlock
    function Wait-TrayReady { $false }
    Reject { Install-Watcher $paths 8181 $source } '*confirm startup*'
    Check (![IO.File]::Exists($paths.Profile) -and ![IO.File]::Exists($paths.Shortcut) -and
        ![IO.File]::Exists($paths.Script) -and ![IO.File]::Exists($paths.State)) 'failed first launch removes new login, script, state and shortcut'
    Set-Item Function:Wait-TrayReady $realReady
    $script:launches=0
    Install-Watcher $paths 8181 $source
    Check ($script:launches -eq 1 -and $script:style -eq 'Hidden') 'starts in tray without persistent console'
    Check ($script:launch -ceq [IO.File]::ReadAllText($paths.Shortcut)) 'same arguments at sign-in and setup'
    Check ([IO.File]::ReadAllText($paths.Script) -ceq [IO.File]::ReadAllText($source)) 'stable copy independent of downloads'
    Check ([IO.File]::ReadAllBytes($paths.Profile).Length -eq 3) 'only mock protected bytes written'
    $legacy = '-NoLogo -NoProfile -NonInteractive -WindowStyle Minimized -File "' + $paths.Script + '" -Auto'
    Check (Test-LaunchArguments $paths $legacy) 'accept previous release startup shortcut'
    Check (Test-LaunchArguments $paths $launch) 'accept current shortcut'
    Check (!(Test-LaunchArguments $paths ($launch + ' -other'))) 'reject unexpected arguments'
    Check ($launch -match '-WindowStyle Hidden') 'console hidden for tray UI'
    # Stand in for the Windows COM shortcut reader.
    function Assert-InstallPaths($Paths) {
        if (!(Test-LaunchArguments $Paths ([IO.File]::ReadAllText($Paths.Shortcut)))) { throw 'unexpected arguments' }
    }
    [IO.File]::WriteAllText($paths.Shortcut, $legacy)
    [IO.File]::WriteAllText($paths.Script,'old script')
    [IO.File]::WriteAllBytes($paths.Profile,[byte[]](1,2,3,4))
    [IO.File]::WriteAllText($paths.State,'Login rejected. Run -Install again.')
    Reject { Install-Watcher $paths 0 $source -KeepLogin -Changes @{Port=18888} } '*rejected login*'
    Check ($script:launches -eq 1) 'blocked endpoint change refused without launch'
    Install-Watcher $paths 0 $source -KeepLogin
    Check ($script:initial -eq 'Login rejected. Starting.') 'upgrade retains a blocked login'
    [IO.File]::WriteAllText($paths.Shortcut,$legacy)
    [IO.File]::WriteAllText($paths.Script,'old script')
    [IO.File]::WriteAllText($paths.State,'Port verified.')
    $script:linkFailure=$true
    Reject { Install-Watcher $paths 0 $source -KeepLogin } '*Previous files restored*'
    Check ([IO.File]::ReadAllText($paths.Script) -ceq 'old script') 'rollback restores the script'
    Check ([IO.File]::ReadAllText($paths.Shortcut) -ceq $legacy) 'rollback restores the shortcut'
    $script:linkFailure=$false
    $script:badLayout=$true
    Reject { Install-Watcher $paths 0 $source -KeepLogin } '*Invalid Windows layout*'
    Check ([IO.File]::ReadAllText($paths.Script) -ceq 'old script') 'failed preflight leaves old script alone'
    $script:badLayout=$false
    $script:canStart=$false
    function Wait-TrayReady { $script:canStart }
    Reject { Install-Watcher $paths 0 $source -KeepLogin } '*waiting for the tray*Previous files restored*'
    Check ([IO.File]::ReadAllText($paths.Shortcut) -ceq $legacy) 'failed tray startup rolls back shortcut'
    Reject { Install-Watcher $paths 8181 $source } '*Previous files restored*'
    Check (([IO.File]::ReadAllBytes($paths.Profile) -join ',') -eq '1,2,3,4') 'failed reinstall restores previous encrypted profile'
    Check ([IO.File]::ReadAllText($paths.Script) -ceq 'old script' -and [IO.File]::ReadAllText($paths.Shortcut) -ceq $legacy) 'failed reinstall preserves script and shortcut'
    $script:canStart=$true
    $before=$script:logins
    Install-Watcher $paths 0 $source -KeepLogin
    Check ($script:logins -eq $before) 'upgrade never asks for a new login'
    Check (([IO.File]::ReadAllBytes($paths.Profile) -join ',') -eq '1,2,3,4') 'encrypted profile untouched'
    Check ([IO.File]::ReadAllText($paths.Shortcut) -ceq $launch) 'upgrade changes startup command'
    Check ([IO.File]::ReadAllText($paths.Script) -ceq [IO.File]::ReadAllText($source)) 'upgrade installs new script'
    # Endpoint overrides run the anonymous probe before stopping the watcher.
    $overrides=@{Address='*'; Port=19090; Interval=7}
    $script:ready=$false
    $count=$script:launches
    Reject { Install-Watcher $paths 0 $source -KeepLogin -Changes $overrides } '*Listener unavailable*'
    Check ($script:launches -eq $count) 'failed Web UI change leaves current startup alone'
    function Set-ProfileOptions($Paths,$Current,$Next) {
        $script:received=$Next
        [IO.File]::WriteAllBytes($Paths.Profile, [byte[]](8,9))
    }
    $script:ready=$true
    $script:canStart=$false
    Reject { Install-Watcher $paths 0 $source -KeepLogin -Changes $overrides } '*Previous files restored*'
    Check (([IO.File]::ReadAllBytes($paths.Profile) -join ',') -eq '1,2,3,4') 'upgrade rolls back a changed endpoint'
    $script:canStart=$true
    Install-Watcher $paths 0 $source -KeepLogin -Changes $overrides
    Check ($script:received.Port -eq 19090 -and $script:received.Address -eq '*' -and $script:received.Interval -eq 7) 'upgrade endpoint overrides'
    Check ($script:logins -eq $before -and $script:received.Motion -and !$script:received.Hide) 'upgrade preserves login and display settings'
    Check ((Get-TrayTip ('x' * 200)).Length -eq 63) 'tooltip fits Windows PowerShell NotifyIcon'
    Check ((Get-TrayTip 'Port verified.') -ceq 'qBitKeep - Port verified.') 'readable tray tooltip'
    $artwork = Get-TrayArtwork
    Check ($artwork.Length -eq 1150 -and [BitConverter]::ToInt32($artwork,14) -eq 1128) 'complete ICO image'
    Check ([BitConverter]::ToInt32($artwork,18) -eq 22 -and $artwork[6] -eq 16) 'correct ICO directory'

    # Rendering at the actual icon size should never involve a 16px bitmap resize.
    foreach ($size in @(16,20,24,28,32,36,40,48,64,96,128)) {
        $mask = 4 * [math]::Ceiling($size/32.0) * $size
        foreach ($status in @($true,$false)) {
            $ico=Get-TrayArtwork $status $size
            Check ($ico[6] -eq $size -and $ico[7] -eq $size -and [BitConverter]::ToInt32($ico,26) -eq $size -and [BitConverter]::ToInt32($ico,30) -eq 2*$size) "native ICO size $size"
            Check ($ico.Length -eq 62 + 4*$size*$size + $mask -and [BitConverter]::ToInt32($ico,14) -eq $ico.Length-22) "complete image and mask $size"
            $alpha = @(for ($i=65; $i -lt 62+4*$size*$size; $i+=4) { $ico[$i] })
            Check ($alpha[-1] -eq 0 -and $alpha -contains 255 -and ($alpha -gt 0 -lt 255).Count -gt 4) "antialiased perimeter $size"
            if ($status) {
                # ICO scans from the bottom. The quadratic base should still
                # cover over half of the width three sixteenths up the icon.
                $start=[int][math]::Floor(3*$size/16)*$size
                $coverage=($alpha[$start..($start+$size-1)] | Measure-Object -Sum).Sum
                Check ($coverage -gt 0.55*255*$size) "full lower shield at $size"
            }
            # Sample the center of the check or exclamation stroke.
            $x=if ($status) { [int][math]::Floor(9*$size/16) } else { [int]($size/2) }
            $accent=62+4*([int]($size/2)*$size+$x)
            Check (($ico[$accent+1] -gt $ico[$accent+2]) -eq $status) "correct status color $size"
        }
        $base=Get-TrayArtwork $false $size
        $rise=[PortSyncDesktop.Native]::Artwork($false,$size,1)
        $peak=[PortSyncDesktop.Native]::Artwork($false,$size,2)
        Check ($base[$accent+1] -lt $rise[$accent+1] -and $rise[$accent+1] -lt $peak[$accent+1] -and $peak[$accent+2] -gt $peak[$accent+1]) "red ramp at $size"
        $stable=$true
        for ($i=65;$i -lt 62+4*$size*$size;$i+=4) {
            if ($base[$i] -ne $rise[$i] -or $base[$i] -ne $peak[$i]) { $stable=$false; break }
        }
        Check $stable "warning frames keep the same contour at $size"
    }
    Check ([PortSyncDesktop.Native]::Clamp(-50,-1920,0,368) -eq -368) 'popup stays on the left monitor'
    Check ([PortSyncDesktop.Native]::Clamp(860,0,900,500) -eq 400) 'popup stays above the taskbar'
    [xml]$layout=Get-TrayLayout
    $names=@($layout.SelectNodes('//*[@Name]') | ForEach-Object { $_.GetAttribute('Name') })
    Check ($names.Count -eq ($names | Sort-Object -Unique).Count) 'layout has unique control names'
    Check ($layout.Window.UseLayoutRounding -eq 'True' -and $layout.Window.SizeToContent -eq 'Height') 'layout rounding and measured height'
    Check ($null -eq $layout.SelectSingleNode('//*[@Source or @UriSource]')) 'layout does not load file or internet resources'
    foreach ($key in 'Vault','Plan') {
        $panel=$layout.SelectSingleNode("//*[@Name='$key']")
        Check (!$panel.HasAttribute('FontFamily') -and $panel.HasAttribute('TextElement.FontFamily')) "attached font on $key"
    }
    $stories=$layout.Window.'Window.Resources'.Storyboard
    Check ($stories.Count -eq 3 -and $stories[2].GetAttribute('x:Key') -eq 'CopyPulse') 'one timeline per status and a backup indicator'
    $pulse,$alert,$copyPulse=$stories
    Check ($pulse.GetAttribute('x:Key') -eq 'VerifiedPulse' -and $pulse.RepeatBehavior -eq 'Forever') 'controllable verification timeline'
    Check ($pulse.GetAttribute('Timeline.DesiredFrameRate') -eq '30' -and [timespan]::Parse($pulse.Duration).TotalMilliseconds -eq 2800) 'bounded frame rate and cadence'
    $wave=$layout.SelectSingleNode('//*[@Name="PulseWave"]')
    $badge=$layout.SelectSingleNode('//*[@Name="PulseBadge"]')
    Check ($wave.ParentNode.IsHitTestVisible -eq 'False' -and $badge.ParentNode -eq $wave.ParentNode) 'status mark is decorative'
    Check ($wave.Opacity -eq '0' -and $badge.SelectSingleNode('*[@Name="Mark"]').Fill -eq '{DynamicResource Accent}') 'the static fallback has no rings'
    foreach ($part in @($wave,$badge)) {
        $tracks=@($pulse.SelectNodes("*") | Where-Object { $_.GetAttribute('Storyboard.TargetName') -eq $part.Name })
        $scale=@($tracks | Where-Object { $_.GetAttribute('Storyboard.TargetProperty') -like '*ScaleTransform*' })
        Check ($part.RenderTransformOrigin -eq '0.5,0.5' -and $scale.Count -eq 2) 'centered two-axis transform'
        Check ($scale[0].OuterXml.Replace('ScaleX','ScaleY') -eq $scale[1].OuterXml) 'equal X/Y motion preserves geometry'
    }
    $fade=$pulse.SelectSingleNode('*[@Storyboard.TargetProperty="Opacity"]')
    Check ($fade.FirstChild.Value -eq '0' -and $fade.LastChild.Value -eq '0') 'ripple fades to zero before each repeat'
    Check ($scale[0].FirstChild.Value -eq '1' -and $scale[0].LastChild.Value -eq '1') 'check returns to resting size'

    Check ($alert.GetAttribute('x:Key') -eq 'WarningPulse' -and $alert.RepeatBehavior -eq 'Forever') 'controllable warning pulse'
    Check ($alert.GetAttribute('Timeline.DesiredFrameRate') -eq '30' -and [timespan]::Parse($alert.Duration).TotalMilliseconds -eq 3600) 'warning cadence'
    Check ($alert.SelectNodes('*[@Storyboard.TargetName="Signal"]').Count -eq 0) 'no warning animates a matched link'
    $warningTracks=@($alert.SelectNodes('*[@Storyboard.TargetName="PulseBadge"]'))
    Check ($warningTracks.Count -eq 2 -and $warningTracks[0].OuterXml.Replace('ScaleX','ScaleY') -eq $warningTracks[1].OuterXml) 'warning uses a balanced scale'
    Check (($warningTracks[0].ChildNodes.Value -join ',') -eq '1,1.07,1,1.04,1') 'warning returns to normal between beats'
    $warningTrace=$alert.SelectSingleNode('*[@Storyboard.TargetName="PulseWave" and @Storyboard.TargetProperty="Opacity"]')
    Check ($warningTrace.FirstChild.Value -eq '0' -and $warningTrace.LastChild.Value -eq '0') 'warning trace fades fully'
    Check ($names -contains 'Frame' -and $names -contains 'Trace' -and $names -contains 'LinkMark') 'status uses vector paths and a separate connection glyph'
    $flow=$pulse.SelectNodes('*[@Storyboard.TargetName="Signal"]')
    Check ($flow.Count -eq 2 -and $flow[0].To -eq '90') 'verified connector is part of the same timeline'
    Check ($flow[1].FirstChild.Value -eq '0' -and $flow[1].LastChild.Value -eq '0') 'signal starts and ends transparent'
    Check ($null -ne $layout.SelectSingleNode('//*[@Name="ContentArea"]/*[local-name()="StackPanel.RenderTransform"]')) 'entrance is a render transform'
    Check ($layout.SelectNodes('//*[local-name()="Window.Icon"]//*[local-name()="GeometryDrawing"]').Count -ge 4) 'application icon is local vector art'
    Check ($layout.SelectNodes('//*[@Name="Panorama"]//*[local-name()="Path"]').Count -ge 20) 'scenic header is local vector art'
    Check ($layout.SelectNodes('//*[local-name()="Image.Source"]/*[local-name()="Binding" and @Path="Icon"]').Count -eq 1) 'window and title bar use the same emblem'
    Check ($layout.SelectNodes('//*[local-name()="Window.Icon"]//*[local-name()="LinearGradientBrush"]').Count -eq 3) 'folded gradient emblem'
    $digits=$layout.Window.'Window.Resources'.PathGeometry
    Check ($digits.Count -eq 10 -and ($digits.Figures | Sort-Object -Unique).Count -eq 10) 'ten distinct local numeral paths'
    Check ((($digits | ForEach-Object { $_.GetAttribute('x:Key') }) -join ' ') -eq ((0..9 | ForEach-Object { "Figure$_" }) -join ' ')) 'every numeric key available'
    foreach ($key in @('Port','Forwarded','Listening')) {
        $field=$layout.SelectSingleNode("//*[@Name='$key']")
        $drawing=$layout.SelectSingleNode("//*[@Name='${key}Ink']")
        Check ($drawing.Height -eq '104' -and $drawing.ParentNode.ParentNode -eq $field.ParentNode -and
            $field.LocalName -eq 'TextBlock' -and $drawing.ParentNode.IsHitTestVisible -eq 'False') "text and decorative figures paired for $key"
    }
    Check ($layout.Window.FontFamily -eq 'Segoe UI Variable Text, Segoe UI, Arial') 'modern Windows typography fallback'
    [xml]$menuLayout=Get-TrayMenuLayout
    $menuNames=@($menuLayout.SelectNodes('//*[@Name]') | ForEach-Object { $_.GetAttribute('Name') })
    Check ($menuNames.Count -eq ($menuNames | Sort-Object -Unique).Count) 'tray menu has unique control names'
    Check ($null -eq $menuLayout.SelectSingleNode('//*[@Source or @UriSource]')) 'tray menu loads no external resources'
    Check ($menuNames -contains 'MenuDetails' -and $menuNames -contains 'MenuCopy' -and $menuNames -contains 'MenuPrivacy' -and $menuNames -contains 'MenuExit') 'tray menu exposes core actions'
    Check ($layout.SelectSingleNode('//*[@Name="StartPrivate"]').Style -eq '{StaticResource Option}') 'StartPrivate uses dark checkbox style'
    Check ($layout.SelectSingleNode('//*[@Name="Motion"]').Style -eq '{StaticResource Option}') 'Motion uses dark checkbox style'
    Check ($null -ne $layout.SelectSingleNode('//*[@Name="Preferences"]/*[local-name()="StackPanel.RenderTransform"]')) 'settings view uses render transform entrance'
    Check ($names -contains 'PortCopy' -and $names -contains 'ForwardedCopy' -and $names -contains 'ListeningCopy' -and $names -contains 'ConfirmBar' -and $names -contains 'CompactBackupAlert' -and $names -contains 'AddressAdvice') 'click-to-copy ports, inline confirmation, backup alert and advice controls present'
    $heading=$layout.SelectSingleNode('//*[@Name="Heading"]')
    Check ($heading.FontWeight -eq 'Normal' -and $heading.FontSize -eq '25') 'lighter status heading'
    $number=$layout.Window.'Window.Resources'.Style | Where-Object { $_.GetAttribute('x:Key') -eq 'Number' }
    Check ($number.SelectSingleNode('*[@Property="FontFamily"]').Value -eq 'Bahnschrift, Arial, Segoe UI') 'native time and number fallback'
    Check ($number.SelectSingleNode('*[@Property="FontSize"]').Value -eq '30' -and $number.SelectSingleNode('*[@Property="Typography.NumeralAlignment"]').Value -eq 'Tabular') 'tabular native fallback'
    Check ($names -contains 'QuickTime' -and $names -contains 'Compare' -and $names -contains 'Notice') 'both compact and detailed fields present'
    Check ($layout.SelectSingleNode('//*[@Name="Privacy"]').ToolTip -like '*Ctrl+H*') 'shortcut indicated on privacy control'

    function Set-VerifiedFixture($Worker) {
        $Worker.Tunnel.Key='private-identity'
        $Worker.Tunnel.Name='ProtonVPN'
        $Worker.Owner='private-process'
        $Worker.Last='private-mapping'
        $Worker.Expires=[datetimeoffset]::UtcNow.AddSeconds(40)
        $Worker.Forwarded=$Worker.Listening=61000
        $Worker.VerifiedAt=[datetimeoffset]::UtcNow
    }
    $green = Get-TrayArtwork $true
    Check ($green.Length -eq $artwork.Length -and ($green -join ',') -ne ($artwork -join ',')) 'distinct icons'
    $sample = New-WatchState
    Check (!(New-TraySnapshot $sample 'Starting.' 0).Verified) 'red until first verification'
    Set-VerifiedFixture $sample
    $sample.Session = @{ Cookie='private-login' }
    $snap = New-TraySnapshot $sample 'Port verified.' 18181
    Check ($snap.Verified -and $snap.Forwarded -eq '61000' -and $snap.Listening -eq '61000') 'green on match'
    Check ($snap.Adapter -eq 'ProtonVPN' -and $snap.Client -eq 'Running' -and $snap.Web -eq 'Local port 18181') 'connection details'
    Check (($snap.Values -join ' ') -notmatch 'private-' -and !$snap.ContainsKey('Session')) 'display data excludes secrets'
    Check (!(New-TraySnapshot $sample 'Waiting for Proton VPN.' 18181).Verified) 'waiting overrides old match'
    $sample.Blocked=$true
    Check (!(New-TraySnapshot $sample 'Port verified.' 18181).Verified) 'blocked checks cannot appear verified'
    $sample.Blocked=$false
    $sample.Owner=''
    Check (!(New-TraySnapshot $sample 'Port verified.' 18181).Verified) 'red without qBittorrent'
    Set-VerifiedFixture $sample
    $sample.Listening=60999
    Check (!(New-TraySnapshot $sample 'Port verified.' 18181).Verified) 'red on mismatched ports'
    Set-VerifiedFixture $sample
    $sample.Expires=[datetimeoffset]::UtcNow.AddSeconds(-1)
    $old = New-TraySnapshot $sample 'Port verified.' 18181
    Check (!$old.Verified -and $old.Forwarded -eq '--' -and $old.Listening -eq '--') 'stale ports cleared'
    Check ($old.Tip -notlike '*Port verified*' -and $old.LastVerified -ne 'Not yet') 'historical time only'

    Check ($names -contains 'Privacy' -and $names -contains 'PrivacyText' -and $names -contains 'Slash') 'shared layout has privacy controls'
    $sample=New-WatchState
    $waiting=New-TraySnapshot $sample 'Waiting for Proton VPN.' 8181
    Check (!$waiting.Verified -and $waiting.Status -like '*P2P*') 'VPN waiting state gives a recovery step'
    $sample.Blocked=$true
    $paused=New-TraySnapshot $sample 'Login rejected.' 8181
    Check ($paused.Summary -eq 'Login required' -and $paused.Status -like '*-Install*') 'blocked login gives a recovery step'

    # A paused watcher retains its rejection marker and does not read credentials.
    $stop=[Threading.ManualResetEvent]::new($true)
    $script:fakeUI=@{Snapshot=$null}
    function Start-Tray { return @{UI=$script:fakeUI; Task=@{IsCompleted=$false}} }
    function Close-Tray($Tray,$Stop) { $null=$Stop.Set() }
    try {
        $before=$script:decrypts
        [IO.File]::WriteAllText($paths.State,'Login rejected. Run -Install again.')
        Invoke-TrayWatcher $paths $sample $stop 0
        Check ((Get-WatchState $paths) -like 'Login rejected.*') 'blocked watcher keeps rejection marker on startup'
        Check ((Invoke-WatchCycle $sample $paths 0) -like 'Login rejected.*' -and $script:decrypts -eq $before) 'no saved login read while blocked'
    } finally { $stop.Dispose() }
    Check ($snap.Tip -notmatch '61000|18181') 'hover tooltip omits port numbers'

    # Simulate a tray exit while a verified sync finishes.
    $script:fakeUI=@{Snapshot=$null}
    function Start-Tray { return @{UI=$script:fakeUI; Task=@{IsCompleted=$false}} }
    function Close-Tray($Tray,$Stop) { $script:trayClosed=$true; $null=$Stop.Set() }
    function Invoke-WatchCycle($Worker) {
        Set-VerifiedFixture $Worker
        $null=$script:signal.Set()
        return 'Port verified.'
    }
    $script:signal=[Threading.ManualResetEvent]::new($false)
    try {
        $script:trayClosed=$false
        Invoke-TrayWatcher $paths (New-WatchState) $script:signal 8181
        Check ($script:fakeUI.Snapshot.Verified) 'status delivered to tray'
        Check ($script:fakeUI.Snapshot.Tip -eq 'qBitKeep - Port verified.') 'hover text updated'
        Check $script:trayClosed 'tray disposal after exit'
        function Start-Tray { throw 'fixture: unavailable tray' }
        Reject { Invoke-TrayWatcher $paths (New-WatchState) $script:signal 8181 } '*unavailable tray*'
        Check ((Get-WatchState $paths) -like 'Tray or watcher error.*') 'UI error recorded without private diagnostics'
    } finally { $script:signal.Dispose() }
} finally {
    if ([IO.Directory]::Exists($temp)) { [IO.Directory]::Delete($temp, $true) }
}
# Exercise each setup menu route without touching the real installer.
function Get-StartupPaths { return @{} }
function Read-Host($Prompt) { return $script:answers.Dequeue() }
function Install-Watcher($paths,$port,$source,[switch]$KeepLogin,$Changes=@{}) {
    $script:installOptions=$Changes
    $script:action="$port/$KeepLogin/$($Changes['Source'])"
}
foreach ($choice in @('Q','1','2','3','invalid')) {
    $script:answers=[Collections.Queue]::new()
    $script:answers.Enqueue($choice)
    $script:answers.Enqueue('18181')
    $script:action=''
    Start-SetupMenu 'sample.ps1'
    $expected=switch ($choice) { '1' {'18181/False/'} '2' {'8080/False/Backups'} '3' {'0/True/'} default {''} }
    Check ($script:action -ceq $expected) "setup choice $choice"
}
$script:answers=[Collections.Queue]::new()
$script:answers.Enqueue('1')
$script:answers.Enqueue('invalid')
Reject {Start-SetupMenu 'sample.ps1'} '*Web UI port*'
foreach ($case in @(@('6','Example','18181'),@('7','Example','10.2.0.1','','18181'),@('7','Example','10.2.0.1','45001','18181'))) {
    $script:answers=[Collections.Queue]::new()
    foreach ($answer in $case) { $script:answers.Enqueue($answer) }
    Start-SetupMenu 'test.ps1'
    Check (!$script:answers.Count -and $script:installOptions.Adapter -ceq 'Example') 'native menu consumes the right prompts'
    if ($case[0] -eq '6') { Check ($script:action -ceq '18181/False/PIA') 'PIA menu' }
    else {
        Check ($script:action -ceq '18181/False/PMP' -and $script:installOptions.Gateway -ceq $case[2] -and
            $script:installOptions.FixedPort -ceq $case[3]) 'NAT-PMP fixed or dynamic menu'
    }
}
foreach ($choice in '4','5') {
    $path=Join-Path ([IO.Path]::GetTempPath()) 'assigned port.txt'
    $script:answers=[Collections.Queue]::new()
    foreach ($answer in $choice,'VPN adapter',$(if ($choice -eq '4') {'43210'} else {$path}),'18181') { $script:answers.Enqueue($answer) }
    Start-SetupMenu 'test.ps1'
    Check ($script:installOptions.Adapter -ceq 'VPN adapter') 'menu uses the selected VPN'
    if ($choice -eq '4') {
        Check ($script:action -ceq '18181/False/Fixed' -and $script:installOptions.FixedPort -eq 43210) 'fixed port menu'
    } else {
        Check ($script:action -ceq '18181/False/File' -and $script:installOptions.PortFile -eq $path) 'port file menu'
    }
}
Write-Host "PASS: $script:passed automatic startup checks."
