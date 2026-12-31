#Requires -Version 5.1
# Offline settings, listener, privacy and migration tests. No credentials or live services.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:passed=0
function Check([bool]$Ok,[string]$Label) {
    if (!$Ok) { throw "FAILED: $Label" }
    $script:passed++
}
function Reject([scriptblock]$Action,[string]$Label) {
    $failed=$false
    try { $null=& $Action }
    catch {
        if (!$_.Exception.Data['PortSync']) { throw }
        $failed=$true
    }
    Check $failed $Label
}
foreach ($bad in @('','0','1','10.0.0','10.00.0.1','192.168.0.300','172.32.0.1','172.15.0.1','127.0.0.2',
    '100.64.1.1','8.8.8.8','169.254.169.254','example.test','localhost','::1','http://127.0.0.1','10.1.1.1:80',
    '127.0.0.1@10.0.0.1','10.1.1.1/','10.1.1.1#x',"127.0.0.1`n","10.1.1.1`n",' 127.0.0.1','[::]')) {
    Reject { New-WatcherOptions 18181 $bad } 'invalid or remote IP'
}
foreach ($bad in @('0','1023','65536','08080','-1','8080.5','1e4','+8080',"18181`n")) {
    Reject { New-WatcherOptions $bad } 'invalid port'
}
foreach ($bad in @('','0','1','11','-2','3.2','2e0',' 5')) {
    Reject { New-WatcherOptions 8080 '*' $bad } 'unsafe interval'
}
foreach ($address in @('127.0.0.1','*','::','0.0.0.0','192.168.56.1','10.3.4.5','172.16.0.1','172.31.255.1')) {
    $options=New-WatcherOptions 65535 $address 10 $true $false
    $expected=if ($address -in @('*','0.0.0.0','::')) { '127.0.0.1' } else { $address }
    $session=New-LocalSession 65535 $address
    try {
        Check ($session.Client.BaseAddress.AbsoluteUri -ceq "http://${expected}:65535/") 'pinned numeric destination'
        Check ($session.Client.DefaultRequestHeaders.Referrer -eq $session.Client.BaseAddress) 'matching referrer'
    } finally { Close-LocalSession $session }
    $header=Get-ProfileHeader $options
    $bytes=[Text.Encoding]::ASCII.GetBytes($header+"`nusername=x&password=y")
    $result=Read-LoginBytes $bytes -HeaderOnly
    Check (!$result.ContainsKey('Form') -and (Get-ProfileHeader $result.Options) -ceq $header) 'profile header round trip'
}
foreach ($header in @('v1|8080|*|5|0|1','v2|8080|*|5|2|1','v2|8080|*|5|1|0|extra','v2|8080|8.8.8.8|5|0|1',
    'v2|100|*|5|0|1','v2|18181|127.0.0.1|0|1|0','v2|18181|127.0.0.1|5|1','v2|18181|0.0.0.0|5|1|1')) {
    Reject { Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($header+"`nusername=x&password=y")) } 'invalid profile'
}
function Listener($IP,$Owner=42) { [pscustomobject]@{LocalAddress=$IP;OwningProcess=$Owner} }
function Get-NativeListeners { return $null }
function Get-NetTCPConnection { $script:listeners }
function Get-Process {
    [pscustomobject]@{Path=$script:pathToApp; SessionId=$script:sessionID; Id=42; StartTime=$script:stamp}
}
function Test-LocalIPv4($Address) { return $Address -eq '192.168.56.1' -and $script:local }
$script:stamp=Get-Date
$script:sessionID=[Diagnostics.Process]::GetCurrentProcess().SessionId
$script:local=$true
# Stand in for Windows ProgramFiles on Linux, without overriding file helpers outside this block.
& {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        function Join-Path($Path,$ChildPath) { "C:\Program Files\$ChildPath" }
    }
    $script:pathToApp=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'qBittorrent\qbittorrent.exe'
    $s=@{Address='*';Port=18181;Owner=''}
    foreach ($ip in @('::','0.0.0.0')) {
        $script:listeners=Listener $ip
        Assert-Listener $s
        Check ($s.Owner -like '42/*') 'wildcard owner pinned'
        Reject { Assert-Listener @{Address='127.0.0.1';Port=18181;Owner=''} } 'no silent wildcard opt-in'
    }
    $script:listeners=@((Listener '::'),(Listener '0.0.0.0'))
    Assert-Listener $s
    Check ((Get-WebListener 18181).Address -eq '*') 'same-owner dual stack'
    $script:listeners[1].OwningProcess=81
    Reject { Assert-Listener $s } 'different wildcard owners'
    $script:listeners=@((Listener '::'),(Listener '192.168.56.1'))
    Reject { Assert-Listener $s } 'mixed wildcard and private address'
    $script:listeners=Listener '192.168.56.1'
    Reject { Assert-Listener $s } 'wildcard opt-in still requires a matching listener'
    $s.Address='192.168.56.1'
    Assert-Listener $s
    $worker=New-WatchState
    $r=Invoke-SettingsRequest @{} $worker @{ Action='Detect';Port='18181' }
    Check ($r.Kind -eq 'Detected' -and $r.Address -ceq $s.Address -and $worker.Options.Address -ceq '127.0.0.1') 'detect only proposes a local binding'
    $script:local=$false
    Reject { Assert-Listener $s } 'address no longer assigned'
    $script:local=$true
    $script:listeners=Listener '192.168.56.101'
    Reject { Assert-Listener $s } 'guest address refused'
    $script:listeners=Listener '192.168.56.1'
    $script:stamp=$script:stamp.AddSeconds(1)
    Reject { Assert-Listener $s } 'restarted process'
    $script:sessionID++
    Reject { Get-WebListener 18181 } 'different Windows session'
    $script:sessionID--
    $script:pathToApp='fake.exe'
    Reject { Get-WebListener 18181 } 'different executable'
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$paths=@{Root=$dir; Profile=(Join-Path $dir 'test.dpapi'); State=(Join-Path $dir 'test.txt')}
# The OS encryption functions are exercised separately on Windows. Here
# reversible dummy data lets us inspect exact bytes and failed transactions.
function Assert-InstallPaths {}
function Protect-ProfileBytes([byte[]]$Bytes) {
    if ($script:failProtect) { throw 'synthetic failure with private detail' }
    return ,$Bytes.Clone()
}
function Read-ProfileBytes($Paths) { return ,([IO.File]::ReadAllBytes($Paths.Profile)) }
function Invoke-LocalApi($Session,$Route,$Form,[switch]$Probe) {
    if (!$Probe -or $Form -or $Route -ne 'app/preferences') { throw 'unexpected authenticated request' }
    $script:probes++
    if (!$script:allow) { Stop-Sync 'Test probe rejected.' }
}
$script:probes=0
$script:failProtect=$false
$script:allow=$false
$fake='username=test%20user&password=test%21%2B'
try {
    $null=[IO.Directory]::CreateDirectory($dir)
    $legacy="18181`n$fake"
    [IO.File]::WriteAllText($paths.Profile,$legacy)
    $worker=New-WatchState (Read-Login $paths -HeaderOnly).Options
    $original=$worker.Options
    $worker.Last='old'
    $worker.Listening=61234
    $worker.VerifiedAt=[datetimeoffset]::UtcNow
    $request=@{Action='Save';Address='*';Port='18080';Interval='8';Hide=$true;Motion=$false}
    $r=Invoke-SettingsRequest $paths $worker $request
    Check ($r.Kind -eq 'Error' -and $script:probes -eq 1 -and $worker.Options.Port -eq 18181) 'failed probe rejects edit'
    Check ([IO.File]::ReadAllText($paths.Profile) -ceq $legacy) 'failed probe preserves previous bytes'
    $script:allow=$true
    $script:failProtect=$true
    $r=Invoke-SettingsRequest $paths $worker $request
    Check ($r.Kind -eq 'Error' -and $r.Note -notlike '*private detail*' -and $worker.Last -eq 'old') 'encryption failure is private and leaves worker untouched'
    Check ([IO.File]::ReadAllText($paths.Profile) -ceq $legacy) 'failed encryption preserves previous bytes'
    $script:failProtect=$false
    $r=Invoke-SettingsRequest $paths $worker $request
    Check ($r.Kind -eq 'Saved' -and $r.Changed -and $worker.Options.Port -eq 18080 -and $worker.Options.Address -eq '*') 'live endpoint change'
    Check (!$worker.VerifiedAt -and !$worker.Last -and !$worker.Listening) 'old verification discarded'
    $saved=Read-Login $paths
    Check ([Text.Encoding]::ASCII.GetString($saved.Form) -ceq $fake -and $saved.Options.Hide -and !$saved.Options.Motion -and $saved.Options.Interval -eq 8) 'legacy migration retains login and saves settings'
    Check ([IO.Directory]::GetFiles($dir).Length -eq 1) 'no leftover staging files'
    Reject { Set-ProfileOptions $paths $original $saved.Options } 'stale editor rejected'
    $request.Interval='2'
    $r=Invoke-SettingsRequest $paths $worker $request
    Check ($r.Kind -eq 'Saved' -and !$r.Changed -and $script:probes -eq 3 -and $worker.Options.Interval -eq 2) 'preference-only save skips network'
    $worker.Blocked=$true
    $r=Invoke-SettingsRequest $paths $worker $request
    Check ($r.Kind -eq 'Error' -and $script:probes -eq 3) 'blocked login not retried by settings'
    Check ($r.Note -notlike 'qBitKeep:*') 'no internal prefix in settings'
    function Get-SourceTunnel { return @{Name='test';IP='10.0.0.1'} }
    function Get-SafePort { if (!$script:allow) {Stop-Sync 'Binding failed.'}; return 60900 }
    function Invoke-LocalApi($Session,$Route,$Form,[switch]$Probe) {
        if (!$Probe) { $script:formBuffer=$Form }
        if (!$Probe -and ($Route -ne 'auth/login' -or [Text.Encoding]::ASCII.GetString($Form) -cne 'username=sample&password=new%2B')) {throw 'Bad credentials supplied'}
    }
    $old=[IO.File]::ReadAllBytes($paths.Profile)
    foreach ($ok in $false,$true) {
        $script:allow=$ok
        $secret=[Security.SecureString]::new()
        foreach ($c in 'new+'.ToCharArray()) { $secret.AppendChar($c) }
        $login=@{Action='Login';User='sample';Secret=$secret;Port='18080';Address='*'}
        $reply=Invoke-SettingsRequest $paths $worker $login
        Check ($script:formBuffer -is [byte[]] -and ($script:formBuffer -ne 0).Count -eq 0) 'login buffer cleared after failed and successful updates'
        Check (!$login.ContainsKey('Secret') -and !$login.ContainsKey('User') -and ($reply.Values -join '|') -notmatch 'sample|new%2B') 'credential editor cleans request'
        if (!$ok) {
            Check ($reply.Kind -eq 'Error' -and $worker.Blocked -and [Convert]::ToBase64String($old) -eq [Convert]::ToBase64String([IO.File]::ReadAllBytes($paths.Profile))) 'invalid binding preserves old login'
        } else {
            Check ($reply.Kind -eq 'Saved' -and !$worker.Blocked -and [Text.Encoding]::ASCII.GetString((Read-Login $paths).Form) -ceq 'username=sample&password=new%2B') 'verified login replaces old form'
        }
    }
    function Invoke-LocalApi($Session,$Route,$Form,[switch]$Probe) { $script:probes++ }
    $worker.Blocked=$false
    # Simulate a pending settings save while the worker is in backoff.
    function Start-Tray($stop,$options,$wake) {
        $script:ui=@{Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new(); Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()}
        $script:ui.Commands.Enqueue(@{Action='Save';Address='127.0.0.1';Port='19090';Interval='3';Hide=$false;Motion=$true})
        $null=$wake.Set()
        return @{UI=$script:ui;Task=@{IsCompleted=$false}}
    }
    function Close-Tray {}
    function Invoke-WatchCycle($Worker,$Paths,$Port) {
        $script:cycles++
        if ($script:cycles -gt 1) { $script:lastPort=$Port; $null=$script:stop.Set() }
        $Worker.Delay=60
        return 'Waiting for qBittorrent.'
    }
    $script:cycles=0
    $script:stop=[Threading.ManualResetEvent]::new($false)
    try { Invoke-TrayWatcher $paths $worker $script:stop 18080 }
    finally { $script:stop.Dispose() }
    Check ($script:cycles -eq 2 -and $script:lastPort -eq 19090 -and $script:ui.Responses.ToArray()[0].Kind -eq 'Saved') 'worker wakes and retries on new endpoint'
    Check ($script:ui.Options.Interval -eq 3 -and !$script:ui.Options.ContainsKey('Form')) 'editor receives settings only'
    Check ([IO.File]::ReadAllText($paths.State) -notmatch '19090|127\.0|username|password') 'no address, port or credentials in state file'
} finally {
    if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir,$true) }
}
Write-Host "PASS: $script:passed settings checks."
