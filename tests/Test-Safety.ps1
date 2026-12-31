#Requires -Version 5.1
# Standalone, offline regression suite. Run in a separate PowerShell process.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:passed = 0
function Check([bool]$Result, [string]$Label) {
    if (!$Result) { throw "FAILED: $Label" }
    $script:passed++
}
function Reject([scriptblock]$Test, [string]$Label, [string]$Pattern='*') {
    $failed = $false
    try { $null = & $Test } catch {
        $failed = $_.Exception.Message -like $Pattern
        if (!$failed) { throw }
    }
    Check $failed $Label
}

$secret=[Security.SecureString]::new()
$sample='pass +&%='+[char]0x00E9+[char]0xD83D+[char]0xDE00
foreach ($c in $sample.ToCharArray()) { $secret.AppendChar($c) }
$bytes=ConvertTo-LoginForm 'a+b' $secret
Check ($bytes -is [byte[]] -and [Text.Encoding]::ASCII.GetString($bytes) -ceq ('username=a%2Bb&password='+[Net.WebUtility]::UrlEncode($sample))) 'UTF-8 credentials encoded in clearable bytes'
$loginForm = 'username=a%2Bb&password=c%26d%3D'
$loginBytes = [Text.Encoding]::UTF8.GetBytes("18181`n$loginForm")
$header = Read-LoginBytes $loginBytes -HeaderOnly
Check ($header.Port -eq 18181 -and $header.Options.Address -eq '127.0.0.1' -and $header.Options.Interval -eq 5 -and !$header.ContainsKey('Form')) 'port lookup excludes form'
$stored=(Read-LoginBytes $loginBytes).Form
Check ($stored -is [byte[]] -and [Text.Encoding]::ASCII.GetString($stored) -ceq $loginForm) 'escaped form round trip'
foreach ($bad in @("1023`n$loginForm","65536`n$loginForm","8080`nusername=&password=a","8080`nusername=a&password=",
        "18181`n$loginForm&other=1","18181`n$loginForm`r","18181`n$loginForm`n","8080$loginForm","80xx`n$loginForm","8080`nusername=a&passcode=a")) {
    Reject { Read-LoginBytes ([Text.Encoding]::UTF8.GetBytes($bad)) -HeaderOnly } 'reject malformed profile even during upgrade' '*Invalid saved*'
}

$now = [datetimeoffset]::Parse('2026-07-25T01:25:30Z')
$after = $now.AddSeconds(-75)
$prefix = '2026-07-25T01:25:29.141Z | INFO  | PROCESS.COMM | '
$detail = "Received PortForwarding Status 'SleepingUntilRefresh' triggered at '7/25/2026 01:25:29', Port pair 63368->63368, expiring in 00:01:00 at 7/25/2026 01:26:29 | {}"
$line = $prefix + $detail + "`r`n"
$change = "2026-07-25T01:25:29.144Z | INFO | APP | Port forwarding port changed from '' to '63368'.`n"
$updated = "2026-07-25T01:25:29.150Z | INFO | APP | Port forwarding status changed from 'PortMappingCommunication' to 'SleepingUntilRefresh'.`n"
$disconnect = "2026-07-25T01:25:29.147Z | INFO | APP | [CONNECTION_PROCESS] Status updated to Disconnected.`n"
function Parse-Lease([string]$Sample) { Find-LiveMapping $Sample $after $now }

Check ((Parse-Lease ("stray PortForwarding Status`n"+$line)).Port -eq 63368) 'later lease supersedes malformed line'
Check (!(Parse-Lease ($line+"stray PortForwarding Status`n"))) 'never reuse a lease across a malformed event'
Check ((Parse-Lease ($line+$line.Replace('.141Z','.140Z'))).Port -eq 63368) 'one millisecond of log jitter'
Check ((Find-LiveMapping $line $after $now.AddSeconds(48)).Port -eq 63368) 'refresh jitter within lease'
Check (!(Find-LiveMapping $line $after $now.AddSeconds(55))) 'never trust final five seconds'
$early=$line.Replace('.141Z','.143Z')
Check ((Parse-Lease ($change+$early)).Port -eq 63368) 'first grant one millisecond behind announcement'
Check ((Parse-Lease ($updated+$line.Replace('.141Z','.149Z'))).Port -eq 63368) 'status ahead of grant'
Check ((Parse-Lease ($line.Replace('63368','45678')+$change+$early)).Port -eq 63368) 'new grant one millisecond behind change'
Check (!(Parse-Lease ($disconnect+$line.Replace('.141Z','.146Z')))) 'jitter cannot defeat disconnect'
Check (!(Parse-Lease ($change.Replace('63368','')+$early))) 'jitter cannot defeat revocation'
Check (!(Parse-Lease ($change.Replace('63368','44444')+$early))) 'jitter cannot defeat changed port'
Check ((Parse-Lease $line).Port -eq 63368) 'refresh with CRLF'
Check ((Parse-Lease ($line + $change + $updated)).Port -eq 63368) 'consistent app events'
Check ((Parse-Lease ($line.Replace("01:25:29.141Z","03:25:29.141+02:00"))).Port -eq 63368) 'offset timestamp'
Check ((Parse-Lease ($line.Replace('63368','1024'))).Port -eq 1024) 'lower valid bound'
Check ((Parse-Lease ($line.Replace('63368','65535'))).Port -eq 65535) 'upper valid bound'
Check (!(Parse-Lease $change)) 'port number alone is insufficient'
Check (!(Parse-Lease ($line + $disconnect))) 'later disconnect'
Check (!(Parse-Lease ($line + $change.Replace('63368','')))) 'port cleared'
Check (!(Parse-Lease ($line + $change.Replace('63368','33333')))) 'inconsistent app event'
Check (!(Parse-Lease ($line + $updated.Replace('SleepingUntilRefresh','Error')))) 'mapping error'
Check (!(Parse-Lease ($line + $prefix + "Received VPN Status 'Reconnecting'`n"))) 'VPN transition'
Check (!(Parse-Lease ($line + $prefix + "Received PortForwarding Status 'Unknown'`n"))) 'unexpected newer status'
Check (!(Parse-Lease ($line + 'partial record'))) 'partial last record'
Check (!(Parse-Lease ($line + "bad time | Status updated to Disconnected`n"))) 'malformed event time'
Check (!(Parse-Lease ($line + $line.Replace('29.141Z','28.100Z')))) 'out of order'
Check (!(Parse-Lease ($line.Replace('29.141Z','31.100Z')))) 'future lease'
Check (!(Parse-Lease ($line.Replace('25:29.141Z','24:30.100Z')))) 'old lease'
Check (!(Parse-Lease ($line.Replace('00:01:00','00:00:05')))) 'short lease'
Check (!(Parse-Lease ($line.Replace('->63368','->63369')))) 'mismatched port pair'
Check (!(Parse-Lease ($line.Replace('PROCESS.COMM','APP')))) 'wrong log category'
Check (!(Find-LiveMapping $line $now $now)) 'lease predates tunnel observation'
foreach ($p in @('0','22','1023','65536','9999999999999999','-5000','12x45')) {
    Check (!(Parse-Lease ($line.Replace('63368',$p)))) "invalid port $p"
}
foreach ($bad in @('Stopped','Error','DestroyPortMappingCommunication','PortMappingCommunication','Expired','Unknown')) {
    Check (!(Parse-Lease ($line.Replace('SleepingUntilRefresh',$bad)))) "non-live status $bad"
}

# Keep test paths under a unique temp directory.
$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$saveLocal = $env:LOCALAPPDATA
try {
    $env:LOCALAPPDATA = $dir
    $file = Join-Path $dir 'Proton\Proton VPN\Logs\client-logs.txt'
    $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
    [IO.File]::WriteAllText($file, (('x' * 300000) + "`n" + $line))
    Check ((Read-ProtonTail) -ceq $line) 'bounded read drops first partial record'
} finally {
    $env:LOCALAPPDATA = $saveLocal
    if ([IO.Directory]::Exists($dir)) { [IO.Directory]::Delete($dir, $true) }
}

$script:tunnel = [pscustomobject]@{ Id='guid1'; Name='ProtonVPN'; IP='10.2.0.2' }
function Get-Tunnel { return $script:tunnel }
function Read-ProtonTail { return $script:sample }
$state = @{ Key=''; After=$after }
$script:sample = $line
Check (!(Get-VerifiedMapping $state)) 'first tunnel observation'
Check (!(Get-VerifiedMapping $state)) 'old session unseen'
$state.After = [datetimeoffset]::UtcNow.AddSeconds(-10)
$script:sample = $line.Replace('2026-07-25T01:25:29.141Z',[datetime]::UtcNow.AddSeconds(-1).ToString('o'))
Check ((Get-VerifiedMapping $state).Port -eq 63368) 'live snapshot'
$script:tunnel.IP = '10.2.0.3'
Check (!(Get-VerifiedMapping $state)) 'new address invalidates snapshot'
$script:tunnel = $null
Check (!(Get-VerifiedMapping $state)) 'no adapter'
Check ($state.Key -eq '') 'loss invalidates generation'

$script:listener = [pscustomobject]@{LocalAddress='0.0.0.0'; OwningProcess=1}
function Get-NativeListeners { return $null }
function Get-NetTCPConnection { $script:listener }
function Get-Process {
    [pscustomobject]@{Path=$script:procPath; SessionId=[Diagnostics.Process]::GetCurrentProcess().SessionId; Id=1; StartTime=$script:stamp}
}
$script:stamp = Get-Date
$session = @{Port=8080;Address='127.0.0.1';Owner=''}
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    function Join-Path { param([string]$Path,[string]$ChildPath) "C:\Program Files\$ChildPath" }
}
$script:procPath=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'qBittorrent\qbittorrent.exe'
Reject { Assert-Listener $session } 'wildcard listener' '*dedicated*'
$script:listener.LocalAddress='127.0.0.1'
$script:procPath='C:\Users\Public\qbittorrent.exe'
Reject { Assert-Listener $session } 'wrong executable' '*standard*'
$script:procPath=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'qBittorrent\qbittorrent.exe'
Assert-Listener $session
Check ($session.Owner.Length -gt 0) 'process identity pinned'
$script:stamp = $script:stamp.AddSeconds(1)
Reject { Assert-Listener $session } 'process restart' '*restarted*'
$script:listener=@($script:listener,$script:listener)
Reject { Assert-Listener $session } 'more than one listener' '*dedicated*'
& {
    $saved=$script:listener
    try {
        $script:listener=$saved[0]
        function Get-Process { throw [UnauthorizedAccessException]::new('private') }
        Reject { Get-WebListener 18080 } 'inaccessible listener' '*non-administrator*'
    } finally { $script:listener=$saved }
}

$script:lease = [pscustomobject]@{Name='ProtonVPN'; Key='a'; IP='10.2.0.2'; Port=63368; Expires=[datetimeoffset]::UtcNow.AddMinutes(1)}
$script:active = $script:lease
$script:config = [pscustomobject]@{
    web_ui_address='127.0.0.1'; web_ui_port=8080; bypass_local_auth=$false
    bypass_auth_subnet_whitelist_enabled=$false; web_ui_upnp=$false; web_ui_reverse_proxy_enabled=$false
    upnp=$false; web_ui_csrf_protection_enabled=$true; web_ui_host_header_validation_enabled=$true
    web_ui_clickjacking_protection_enabled=$true; listen_port=10000
    current_network_interface='qtTunnel'; current_interface_address=''
}
$script:writes = 0
$script:ignoreWrite = $false
function Get-VerifiedMapping { $script:active }
function Invoke-LocalApi($Session, $Route, $Form) {
    switch ($Route) {
        'app/networkInterfaceList' { [pscustomobject]@{name='ProtonVPN';value='qtTunnel'} }
        'app/preferences' { $script:config }
        'app/setPreferences' {
            Check ([Net.WebUtility]::UrlDecode($Form) -ceq 'json={"listen_port":63368}') 'only listening port is posted'
            $script:writes++
            if (!$script:ignoreWrite) { $script:config.listen_port = 63368 }
        }
        default { throw 'Unexpected route' }
    }
}
function Try-Sync { Sync-Mapping $session $state $script:lease $false }
$script:config.current_interface_address='0.0.0.0'
Check ((Get-SafePort $session $script:lease) -eq 10000) 'all IPv4 on the verified adapter'
$script:config.current_interface_address='::'
Reject { Get-SafePort $session $script:lease } 'no IPv6 wildcard on IPv4 mapping'
$script:config.current_interface_address=''
$unsafe = @{
    web_ui_address='*'; web_ui_port=9000; bypass_local_auth=$true; bypass_auth_subnet_whitelist_enabled=$true
    web_ui_upnp=$true; web_ui_reverse_proxy_enabled=$true; upnp=$true; web_ui_csrf_protection_enabled=$false
    web_ui_host_header_validation_enabled=$false; web_ui_clickjacking_protection_enabled=$false
    current_network_interface=''; current_interface_address='192.168.1.12'; listen_port=-1
}
foreach ($name in $unsafe.Keys) {
    $original = $script:config.$name
    $script:config.$name = $unsafe[$name]
    Reject { Try-Sync } "unsafe $name" 'qBitKeep:*'
    $script:config.$name = $original
}
$script:config.current_network_interface='ethernet'
Reject { Try-Sync } 'wrong interface' '*Bind*'
$script:config.current_network_interface='qtTunnel'
$script:config.bypass_local_auth='false'
Reject { Try-Sync } 'malformed bool' '*bypass*'
$script:config.bypass_local_auth=$false
$script:active=$null
Reject { Try-Sync } 'tunnel vanished before submit' '*mapping changed*'
$script:active=$script:lease.PSObject.Copy()
$script:active.Key='b'
Reject { Try-Sync } 'changed adapter' '*mapping changed*'
$script:active=$script:lease
$session.Port=63368
Reject { Try-Sync } 'port conflict' '*conflicts*'
$session.Port=8080
Check ((Sync-Mapping $session $state $script:lease $true) -like 'Dry run*') 'preview'
Check ($script:writes -eq 0) 'all refusals and dry run made zero writes'
Check ((Try-Sync) -like 'Port updated*') 'verified write'
Check ((Try-Sync) -like 'Port already*') 'matching port skipped'
Check ($script:writes -eq 1) 'one write only'
$script:config.listen_port=10000
$script:ignoreWrite=$true
Reject { Try-Sync } 'server ignored the update' '*did not confirm*'

Check (!(Parse-Lease ($line.Replace('00:01:00','99:01:00')))) 'invalid time span'
Check (!(Parse-Lease ($line.Replace('INFO','WARN')))) 'unexpected severity'
Check (!(Parse-Lease ($line + $line.Replace('01:25:29','01:20:29')))) 'out of order event from before start'
Check (!(Parse-Lease ($line.Replace('INFO','INFO | APP | copied record')))) 'nested log text'

function New-AdapterFixture([string]$Name, [string]$IP) {
    $a = [pscustomobject]@{Name=$Name; OperationalStatus='Up'; Id='abc'; Address=[ipaddress]$IP}
    $a | Add-Member -MemberType ScriptMethod -Name GetIPProperties -Value {
        [pscustomobject]@{UnicastAddresses=@([pscustomobject]@{Address=$this.Address})}
    }
    return $a
}
foreach ($name in @('ProtonVPN','ProTUN','ProtonVPN TUN')) {
    $a = New-AdapterFixture $name '10.2.0.2'
    Check ((Select-Tunnel @($a)).IP -eq '10.2.0.2') $name
}
Check (!(Select-Tunnel @($a,$a))) 'ambiguous tunnels'
$a.OperationalStatus = 'Down'
Check (!(Select-Tunnel @($a))) 'inactive tunnel'
Check (!(Select-Tunnel @((New-AdapterFixture 'ProtonVPN copy' '10.2.0.2')))) 'similar name'
Check (!(Select-Tunnel @((New-AdapterFixture 'ProtonVPN' '192.168.1.1')))) 'LAN address'
Check (!(Select-Tunnel @((New-AdapterFixture 'ProtonVPN' 'fe80::1')))) 'IPv6 only'

# Exercise the orchestration loop with no network, process lookup, or real sleeps.
function Assert-Platform {}
function Start-Sleep {}
function New-LocalSession { $script:opens++; return @{Port=8080} }
function Connect-LocalApi { $script:logins++ }
function Close-LocalSession { if ($args[0]) { $script:closes++ } }
function Get-VerifiedMapping {
    if ($script:queue.Count -eq 0) { throw 'end of fixture' }
    $script:queue.Dequeue()
}
function Sync-Mapping($Session,$State,$Mapping,$Preview) {
    $script:syncs++
    $script:dry = $Preview
    return 'simulated sync'
}
$script:queue=[Collections.Queue]::new()
$script:opens=$script:logins=$script:closes=$script:syncs=0
$script:queue.Enqueue($null)
$script:queue.Enqueue($script:lease)
Check ((Start-PortSync $true $false $false 8080 10) -eq 63368) 'read-only output'
Check ($script:opens -eq 0 -and $script:syncs -eq 0) 'read-only skips Web UI entirely'
$script:queue.Enqueue($script:lease)
Start-PortSync $false $true $false 8080 10
Check ($script:syncs -eq 1 -and $script:dry) 'dry run reaches preview only'
Check ($script:closes -eq 1) 'session cleanup on success'
$script:queue.Enqueue($script:lease)
$script:queue.Enqueue($script:lease)
$script:queue.Enqueue($null)
$second = $script:lease.PSObject.Copy()
$second.Port = 60000
$script:queue.Enqueue($second)
Reject { Start-PortSync $false $false $true 8080 10 } 'watch fixture ended' 'end of fixture'
Check ($script:syncs -eq 3 -and !$script:dry) 'watch skips duplicate, resumes with new mapping'
Check ($script:closes -eq 2) 'watch cleanup after exception'
$script:queue.Enqueue($null)
Reject { Start-PortSync $false $false $false 8080 0 } 'timeout' '*No fresh port*'
Check ($script:syncs -eq 3 -and $script:closes -eq 3) 'timeout makes no update and closes session'
Write-Host "PASS: $script:passed safety checks."
