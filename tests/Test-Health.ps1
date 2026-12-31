#Requires -Version 5.1
# No interactive notifications, network calls, secrets or actual Startup writes.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:passed=0
function Check([bool]$ok,[string]$label) {
    if (!$ok) { throw "FAILED: $label" }
    $script:passed++
}
$tray=(Get-Command Start-Tray).ScriptBlock.Ast
foreach ($name in 'Register-HealthEvent','Get-BackupMessage','Get-WarningText') {
    $node=$tray.Find({
        param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
    },$true)
    . ([scriptblock]::Create($node.Extent.Text))
}

# Match network prefixes against the local HTTP address, never the remote VM.
$pc='192.168.56.1'
foreach ($case in @(
    @($pc,'192.168.56.7/24','Subnet'),@($pc,'192.168.56.7/32',''),
    @($pc,'192.168.56.1/32','Host'),@($pc,'192.168.56.1','Host'),
    @($pc,'192.168.56.0/31','Subnet'),@($pc,'192.168.56.2/31',''),
    @($pc,'0.0.0.0/0','Subnet'),@($pc,'192.168.57.0/24',''),
    @($pc,'192.168.57.0/23','Subnet'),@($pc,'192.168.56.256/24',''),
    @($pc,'192.168.56.7/33',''),@($pc,'192.168.56.1/32,192.168.56.0/24','Subnet'),
    @($pc,"private-data`r`n192.168.56.0/24",'Subnet'),@($pc,'192.168.56.1/032',''),
    @('*','127.0.0.1','Host'),@('*','192.168.56.0/24',''),@('*','127.0.0.0/24','Subnet'),
    @('127.0.0.1','::1/128',''),@($pc,('x'*65537),'')
)) {
    Check ("$(Get-WhitelistMatch $case[0] $case[1])" -ceq $case[2]) 'IPv4 whitelist membership'
}
$privacy=[pscustomobject]@{bypass_local_auth=$true;bypass_auth_subnet_whitelist_enabled=$true;bypass_auth_subnet_whitelist='192.168.56.0/24'}
Check ((Get-LoginConflict @{Address=$pc} $privacy) -eq 'Subnet') 'localhost setting does not apply to adapter'
Check ((Get-LoginConflict @{Address='*'} $privacy) -eq 'Local') 'wildcard means local HTTP'
$privacy.bypass_auth_subnet_whitelist='127.0.0.1/32'
Check ((Get-LoginConflict @{Address='*'} $privacy) -eq 'Both') 'both local exceptions identified'
$privacy.bypass_local_auth='true'
$privacy.bypass_auth_subnet_whitelist_enabled=1
Check (!(Get-LoginConflict @{Address='*'} $privacy)) 'malformed flags cannot explain the grant'
Check (!(Get-LoginConflict @{Address='*'} $null)) 'null response has no known cause'
foreach ($kind in 'Subnet','Host','Local','Both','Whitelist','Scope','Unknown') {
    $w=New-WatchState
    $w.Failures=1
    try { Stop-AccessConflict $kind } catch { $w.AccessIssue=$_.Exception.Data['AccessIssue'] }
    $snap=New-TraySnapshot $w $w.AccessIssue.Text 18181
    $snap.Status='private-data 192.168.56.1'
    $notice=Get-WarningText $false 'Healthy' $snap.Summary $snap
    Check ($snap.Summary -ceq $w.AccessIssue.Title -and $snap.Tip.Contains($snap.Summary) -and $snap.Tip.Length -le 63) "specific hover $kind"
    Check ($notice -ceq $w.AccessIssue.Alert -and $notice -notmatch 'private-data|192\.168|18181|qBitKeep:') "safe notification $kind"
    Check (!(New-TraySnapshot $w 'Checking new settings...' 18181).AccessIssue) "no stale notice $kind"
}
Check ((Get-WarningText $true 'Conflict' 'unrelated' @{}) -match 'before replacing') 'backup conflict alert'
Check ((Get-WarningText $false 'Off' 'Waiting for login limit' @{}) -match 'retry time') 'rate limit alert'
Check ((Get-WarningText $false 'Off' 'Watcher delayed' $snap) -match 'stopped reporting') 'old access conflict does not override a stalled watcher'
Check ((Get-WarningText $false 'Off' 'Client check failed' @{AccessIssue=$null;Status='private-data. Bind qBittorrent to the VPN.'}) -match '^VPN binding') 'sanitized binding alert'

$now=[datetimeoffset]::UtcNow
$view=@{Events=[Collections.Generic.List[string]]::new()}
$channel=@{Label='';Sent=$false;Last=$null;Since=$null}
Check (!(Register-HealthEvent $channel 'Normal' $false $false $now)) 'normal state'
Check (!(Register-HealthEvent $channel 'Broken' $true $false $now)) 'initial grace'
Check (!(Register-HealthEvent $channel 'Broken' $true $false $now.AddSeconds(119))) 'no premature alert'
Check (Register-HealthEvent $channel 'Broken' $true $false $now.AddSeconds(120)) 'persistent fault'
$channel.Last=$now.AddSeconds(120)
$channel.Sent=$true
Check (!(Register-HealthEvent $channel 'Broken' $true $true $now.AddHours(1))) 'one notification per incident'
Check ($view.Events.Count -eq 2) 'duplicate states collapsed'
Check (!(Register-HealthEvent $channel 'Clear' $false $false $now.AddMinutes(3))) 'reset on recovery'
Check (!(Register-HealthEvent $channel 'New issue' $true $true $now.AddMinutes(4))) 'cooldown'
Check (Register-HealthEvent $channel 'New issue' $true $true $now.AddMinutes(32)) 'cooldown ends'
$backup=@{Label='';Sent=$false;Last=$null;Since=$null}
Check (Register-HealthEvent $backup 'Conflict' $true $true $now) 'immediate separate backup alert'
foreach ($i in 1..10) { $null=Register-HealthEvent $channel "Change $i" $false $false $now }
Check ($view.Events.Count -eq 8 -and $view.Events[0].EndsWith('Change 10') -and $view.Events[7].EndsWith('Change 3')) 'eight newest transitions'
foreach ($code in 'Access','Locked','LongPath','Full','Offline','ClientOpen','Missing','Storage','Interrupted','Partial','Damaged','Review','Reverted','NoRecord','NoFiles','Drive','Roaming','Local') {
    Check ((Get-BackupMessage $code) -ne (Get-BackupMessage 'Unknown')) "specific advice for $code"
}
foreach ($alerts in $true,$false) {
    $options=New-WatcherOptions 18181 '*' 10 $true $true $alerts
    $header=Get-ProfileHeader $options
    $login=Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($header+[char]10+'username=test&password=sample'))
    Check ($login.Options.Alerts -eq $alerts -and $login.Options.Hide -and $login.Options.Interval -eq 10) 'notification preference round trip'
}
$legacy=Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes('18181'+[char]10+'username=test&password=sample'))
Check $legacy.Options.Alerts 'old installs default to fault alerts'
$doc=[xml](Get-TrayLayout)
foreach ($id in 'Health','HealthTab','Recovery','Recover','RecoveryActions','ApplyRestore','RestoreGroups','RestorePlugins','ClearEvents','Alerts','RestorePaths') {
    Check ($doc.SelectNodes("//*[@Name='$id']").Count -eq 1) "unique control $id"
}
$fixture=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
try {
    $null=[IO.Directory]::CreateDirectory($fixture)
    $fresh=Resolve-WatcherPaths $fixture $fixture 'test'
    Check ($fresh.Script -eq (Join-Path (Join-Path $fixture 'qBitKeep') 'qBitKeep.ps1') -and $fresh.Shortcut -like '*qBitKeep.lnk') 'fresh qBitKeep install'
    $upstream=Get-UpstreamName
    $link=Join-Path $fixture "$upstream Hardened.lnk"
    [IO.File]::WriteAllText($link,'fixture')
    $old=Resolve-WatcherPaths $fixture $fixture 'test'
    Check ($old.Shortcut -eq $link -and $old.Desktop -like "*$upstream.exe" -and $old.Script -like "*$upstream.ps1" -and $old.Signal -eq $fresh.Signal) 'legacy upgrade stays in place'
    [IO.File]::WriteAllText($fresh.Shortcut,'fixture')
    $conflict=$false
    try { Resolve-WatcherPaths $fixture $fixture 'test' } catch { $conflict=$_.Exception.Message -like '*Both qBitKeep*' }
    Check $conflict 'never silently overwrite two profiles'
} finally { if ([IO.Directory]::Exists($fixture)) { [IO.Directory]::Delete($fixture,$true) } }
$paths=@{Root='Test';Script='Test\qBitKeep.ps1';Desktop='Test\qBitKeep.exe'}
$link=@{WorkingDirectory='Test';TargetPath=$paths.Desktop;Arguments='-Auto'}
Check (Test-StartupLink $paths $link) 'desktop host exact link'
$link.Arguments='-Auto extra'
Check (!(Test-StartupLink $paths $link)) 'desktop host rejects extra args'
$source=Join-Path (Split-Path $PSScriptRoot) 'desktop'
$hash=[Security.Cryptography.SHA256]::Create()
try {
    foreach ($ext in 'cs','ico') {
        $file=Join-Path $source "qBitKeep.$ext"
        if ($ext -eq 'cs') { $bytes=[Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($file).Replace([string][char]13,'')) }
        else { $bytes=[IO.File]::ReadAllBytes($file) }
        $digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','')
        Check ((Get-Command Build-DesktopHost).ScriptBlock.ToString().Contains($digest)) "desktop $ext digest"
    }
} finally { $hash.Dispose() }

# A fresh startup only suppresses expected waiting states.
$worker=New-WatchState
foreach ($waiting in 'Waiting for Proton VPN.','Waiting for a fresh Proton port refresh.','Waiting for a current provider port.','Waiting for the selected VPN adapter.') {
    $worker.Started=[datetimeoffset]::UtcNow
    Check (New-TraySnapshot $worker $waiting 8080).Idle "standby for $waiting"
    $worker.Started=$worker.Started.AddSeconds(-61)
    Check (!(New-TraySnapshot $worker $waiting 8080).Idle) "grace expired for $waiting"
}
$worker.Started=[datetimeoffset]::UtcNow
Check (!(New-TraySnapshot $worker 'Web UI error' 8080).Idle) 'real errors still visible'
$worker.VerifiedAt=$worker.Started
Check (!(New-TraySnapshot $worker 'Waiting for Proton VPN.' 8080).Idle) 'grace ends after first match'
Check (Test-QuickSync $worker) 'quick sync allowed'
foreach ($flag in 'Blocked','Failures','Paused','RetryLoginAfter') {
    $sample=New-WatchState
    switch ($flag) {
        'Paused' { $sample.Options.Paused=$true }
        'RetryLoginAfter' { $sample.RetryLoginAfter=[datetimeoffset]::UtcNow.AddMinutes(1) }
        default { $sample[$flag]=1 }
    }
    Check (!(Test-QuickSync $sample)) "no quick sync with $flag"
}
foreach ($name in 'Get-ConnectionLabel','Get-SupportSummary') {
    $node=$tray.Find({
        param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
    },$true)
    . ([scriptblock]::Create($node.Extent.Text))
}
$Shared=@{Options=$worker.Options;Checking=$false;Blocked=$false}
$worker.Tunnel.Key=$worker.Owner=$worker.Last=$worker.Tunnel.Name='private-sample'
$worker.Forwarded=$worker.Listening=61000
$worker.Expires=$worker.VerifiedAt.AddMinutes(2)
$worker.Peer=@{Label='Connected';At=$worker.VerifiedAt;Port=61000}
$data=New-TraySnapshot $worker 'Port verified.' 18181
$view=@{Good=$data.Verified;Previous=$data;BackupCode='private-sample'}
Check ((Get-ConnectionLabel $data $data.Checked) -eq 'Connected') 'fresh result'
Check ((Get-SupportSummary) -match 'Ports match') 'summary includes local match'
$data.Peer.Label=$data.Status='private-sample'
Check ((Get-SupportSummary) -notmatch 'private-sample|61000|18181|127\.0\.0\.1') 'no server data, addresses or ports'
$data.Peer.Label='Disconnected'
$data.Peer.At=$data.Checked.AddSeconds(-60)
Check ((Get-ConnectionLabel $data $data.Checked) -eq 'No sample') 'sample expires in a minute'
$data.Peer.At=$data.Checked
Check ((Get-ConnectionLabel $data $data.Expires) -eq 'No sample') 'expired port'
Check ((Get-ConnectionLabel $data $data.Checked.AddSeconds(-1)) -eq 'No sample') 'backwards clock'
$view.Good=$false
Check ((Get-ConnectionLabel $data $data.Checked) -eq 'No sample') 'lost match'
function Invoke-LocalApi { return $script:response }
foreach ($value in 'connected','firewalled','disconnected','unsupported','CONNECTED',42,$null,@('connected','firewalled')) {
    $script:response=[pscustomobject]@{connection_status=$value;other='private-sample'}
    $label=if ($value -is [string] -and $value -cin 'connected','firewalled','disconnected') { $value } else { 'Unavailable' }
    $result=Get-PeerSample @{} 61000
    Check ($result.Label -eq $label -and $result.Count -eq 3) 'restricted connection sample'
}
# Drive the callback without altering a real network interface.
$pulse=New-NetworkPulse
try {
    $method=$pulse.GetType().GetMethod('Changed',[Reflection.BindingFlags]'NonPublic,Instance')
    foreach ($index in 1..6) { $method.Invoke($pulse,@($null,[eventargs]::Empty)) }
    Check (!$pulse.Signal.WaitOne(100)) 'no early network wake'
    Check ($pulse.Signal.WaitOne(4000)) 'network wakes worker'
    Check (!$pulse.Signal.WaitOne(50)) 'burst coalesced'
    $method.Invoke($pulse,@($null,[eventargs]::Empty))
} finally { $pulse.Dispose(); $pulse.Dispose() }

# Exercise the actual wait loop using synthetic address, manual and stop signals.
$script:cycle=0
$script:observed=@()
$script:fakeStop=[Threading.ManualResetEvent]::new($false)
function New-NetworkPulse {
    $script:network=[pscustomobject]@{Signal=[Threading.AutoResetEvent]::new($false)}
    $script:network|Add-Member ScriptMethod Dispose { $this.Signal.Dispose() }
    return $script:network
}
function Start-Tray($stop,$options,$wake) {
    $script:ui=@{Checking=$false;Wake=$wake;Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new()
        Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()}
    return @{UI=$script:ui;Task=@{IsCompleted=$false}}
}
function Invoke-SettingsRequest($paths,$worker,$request) {
    if ($request.Action -ne 'Detect') { throw 'Unexpected queued action' }
    return @{Kind='Detected'}
}
function Set-WatchState {}
function Close-Tray {}
function Invoke-WatchCycle($w) {
    $script:cycle++
    $script:observed+=@($w.Last)
    $w.Tunnel.Key=$w.Last=$w.Owner='fixture'
    $w.Listening=$w.Forwarded=61000
    $w.Delay=5
    $w.VerifiedAt=[datetimeoffset]::UtcNow
    $w.Expires=$w.VerifiedAt.AddMinutes(1)
    switch ($script:cycle) {
        1 { $null=$script:network.Signal.Set() }
        2 { $script:ui.Commands.Enqueue(@{Action='Detect'}); $script:ui.Checking=$true; $null=$script:ui.Wake.Set() }
        3 { $null=$script:fakeStop.Set() }
        default { throw 'Unexpected wake' }
    }
    return 'Port verified.'
}
$script:response=[pscustomobject]@{connection_status='connected'}
try {
    Invoke-TrayWatcher @{Root='dummy'} (New-WatchState) $script:fakeStop 8080
    $answer=$null
    Check ($script:ui.Commands.IsEmpty -and $script:ui.Responses.TryDequeue([ref]$answer) -and $answer.Kind -eq 'Detected') 'settings and manual check share a wake'
    Check ($script:cycle -eq 3 -and ($script:observed -join '') -eq '') 'manual and network wake both invalidate match cache'
    Check (!$script:ui.Checking -and $script:ui.Snapshot.Peer.Label -eq 'Connected') 'manual check posts a result'
} finally { $script:fakeStop.Dispose() }
Write-Host "PASS: $script:passed health and desktop checks."
