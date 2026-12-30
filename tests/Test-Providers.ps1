#Requires -Version 5.1
# Temporary local files and mock interfaces only.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:count=0
function Check([bool]$ok,[string]$name) {
    if (!$ok) { throw "Failed $name" }
    $script:count++
}
function Reject([scriptblock]$f,[string]$name) {
    $caught=$false
    try { $null=& $f } catch {
        if (!$_.Exception.Data['PortSync']) { throw }
        $caught=$true
    }
    Check $caught $name
}
$testRoot=Join-Path ([IO.Path]::GetTempPath()) ('Providers-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($testRoot)
$portPath=Join-Path $testRoot 'lease.txt'
try {
    $legacy=New-WatcherOptions 18181
    Check (!$legacy.Skip -and $legacy.Source -ceq 'Proton' -and !$legacy.Paused) 'secure upgrade'
    $nic='VPN '+[char]0xE4+' | Tunnel'
    $fixed=New-WatcherOptions 18181 -Source Fixed -Adapter $nic -FixedPort 43333
    $file=New-WatcherOptions 18181 -Source File -Adapter $nic -PortFile $portPath -MaxAge 120 -Skip 5
    $readOptions=New-WatcherOptions 8080 -Source Fixed -Adapter $nic -FixedPort 8080 -PortOnlyMode
    Check ($readOptions.FixedPort -eq 8080) 'read-only has no Web UI collision'
    $state=New-WatchState $fixed
    $state.Tunnel.Key='test'
    $state.Forwarded=43333
    $state.Expires=[datetimeoffset]::MaxValue
    $snap=New-TraySnapshot $state 'Checking.' 18181
    Check (!$snap.Verified -and ($snap.Expires-$snap.Checked).TotalSeconds -eq 20) 'unverified fixed port expires'
    $testPaths=@{State=(Join-Path $testRoot 'status.txt')}
    Set-WatchState $state $testPaths 'Port verified.'
    Check ((Get-WatchState $testPaths) -eq 'Ports match. Provider forwarding unconfirmed.') 'accurate local status'
    $noLogin=New-WatcherOptions 18181 -Source Backups
    function Protect-ProfileBytes([byte[]]$Bytes) { return ,$Bytes.Clone() }
    $fake='username=test&password=demo'
    foreach ($o in $legacy,$fixed,$file,$noLogin) {
        $form=if ($o.Source -eq 'Backups') { '' } else { $fake }
        $bytes=Protect-Login ([Text.Encoding]::ASCII.GetBytes($form)) 18181 $o
        $r=Read-LoginBytes $bytes
        Check ([Text.Encoding]::ASCII.GetString($r.Form) -ceq $form -and $r.Options.Adapter -ceq $o.Adapter -and $r.Options.Source -ceq $o.Source) 'settings round trip'
        Check ($r.Options.Skip -eq $o.Skip -and $r.Options.PortFile -ceq $o.PortFile -and $r.Options.FixedPort -eq $o.FixedPort) 'source fields'
        Check (!(Read-LoginBytes $bytes -HeaderOnly).ContainsKey('Form')) 'no login in settings'
    }
    Reject { Read-LoginBytes (Protect-Login ([byte[]]::new(0)) 18181 $fixed) } 'empty login refused'
    Reject { Read-LoginBytes (Protect-Login ([Text.Encoding]::ASCII.GetBytes($fake)) 18181 $noLogin) } 'no credentials in backups-only profile'
    Reject { Get-PortSourceOptions 'Adapter' 14444 $portPath } 'ambiguous mode'
    Reject { Get-PortSourceOptions '' 14444 '' } 'missing adapter'
    foreach ($n in '0','1023','18181','65536','-5','1.23','+3000') {
        Reject { New-WatcherOptions 18181 -Source Fixed -Adapter nic -FixedPort $n } "invalid forward $n"
    }
    foreach ($n in '14','3601','-5') {
        Reject { New-WatcherOptions 18181 -Source File -Adapter nic -PortFile $portPath -MaxAge $n } 'bad expiry'
    }
    foreach ($n in 'relative','\\remote\share\file.txt','\\?\X:\test','https://example.invalid/port') {
        Reject { Validate-PortPath $n } 'block unsafe path'
    }
    $candidate=[pscustomobject]@{Name=$nic;Id='a';OperationalStatus='Up';NetworkInterfaceType='Tunnel'}
    $candidate | Add-Member ScriptMethod GetIPProperties { @{UnicastAddresses=@(@{Address=[ipaddress]$script:ip})} }
    $script:ip='172.17.1.3'
    Check ((Select-CustomTunnel @($candidate) $nic).IP -eq $script:ip) 'non-Proton IPv4'
    Check (!(Select-CustomTunnel @($candidate,$candidate) $nic)) 'ambiguous adapter'
    Check (!(Select-CustomTunnel @($candidate) '*')) 'exact match only'
    foreach ($bad in '127.0.0.1','0.0.0.0','::1','169.254.0.1','224.0.0.1') {
        $script:ip=$bad
        Check (!(Select-CustomTunnel @($candidate) $nic)) 'invalid network address'
    }
    $script:ip='100.85.7.9'
    $script:active=Select-CustomTunnel @($candidate) $nic
    function Get-SourceTunnel { $script:active }
    function Read-ProtonTail { throw 'Wrong provider' }
    $tunnel=(New-WatchState $fixed).Tunnel
    $map=Get-VerifiedMapping $tunnel
    Check ($map.Port -eq 43333 -and $map.Name -ceq $nic) 'fixed forward'
    Assert-SameMapping $tunnel $map
    $script:active.IP='172.22.0.9'
    Reject { Assert-SameMapping $tunnel $map } 'disconnect during sync'
    $tunnel=(New-WatchState $file).Tunnel
    [IO.File]::WriteAllText($portPath,'43000')
    Check (!(Get-VerifiedMapping $tunnel)) 'connection boundary'
    $tunnel.After=[datetimeoffset]::UtcNow.AddSeconds(-15)
    foreach ($bad in '123','1023','00001','65536','43000 x','43000,50000',('43000'+[char]10+'3'),' 11111','2147-') {
        [IO.File]::WriteAllText($portPath,$bad)
        Reject { Get-VerifiedMapping $tunnel } 'invalid file contents'
    }
    foreach ($ending in '',([string][char]10),([string][char]13+[char]10)) {
        [IO.File]::WriteAllText($portPath,'43210'+$ending)
        $r=Get-VerifiedMapping $tunnel
        Check ($r.Port -eq 43210 -and $r.Expires -gt [datetimeoffset]::UtcNow) 'fresh lease'
    }
    [IO.File]::WriteAllText($portPath,'43211')
    Reject { Assert-SameMapping $tunnel $r } 'recheck before posting'
    [IO.File]::SetLastWriteTimeUtc($portPath,[datetime]::UtcNow.AddMinutes(1))
    Check (!(Get-VerifiedMapping $tunnel)) 'future timestamp'
    [IO.File]::SetLastWriteTimeUtc($portPath,[datetime]::UtcNow.AddSeconds(-125))
    $tunnel.After=[datetimeoffset]::UtcNow.AddMinutes(-5)
    Check (!(Get-VerifiedMapping $tunnel)) 'expired'
    $tunnel.After=[datetimeoffset]::UtcNow
    [IO.File]::SetLastWriteTimeUtc($portPath,[datetime]::UtcNow.AddSeconds(-10))
    Check (!(Get-VerifiedMapping $tunnel)) 'prior connection'
    [IO.File]::Delete($portPath)
    Reject { Get-VerifiedMapping $tunnel } 'missing file'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        $other=Join-Path $testRoot 'other'
        [IO.File]::WriteAllText($other,'41234')
        $null=[IO.File]::CreateSymbolicLink($portPath,$other)
        Reject { Get-VerifiedMapping $tunnel } 'symlink blocked'
    }
    function Get-ClientIdentity { throw 'No qBittorrent lookup expected' }
    function New-LocalSession { throw 'No local HTTP expected' }
    Check ((Invoke-WatchCycle (New-WatchState $noLogin) @{} 18181) -eq 'Port sync paused.') 'no Web UI for backups only'
    Check (!(Read-LoginBytes (Get-SetupLogin 18181 $noLogin)).Form) 'no credentials requested'
    $worker=New-WatchState $legacy
    $script:saves=0
    function Set-ProfileOptions { $script:saves++ }
    $req=@{Action='Save'; Skip=3; Adapter=$nic;Source='Fixed';FixedPort=43333}
    $q=Invoke-SettingsRequest @{} $worker $req
    Check ($q.Kind -eq 'Confirm' -and !$script:saves -and !$worker.Options.Skip) 'no changes before consent'
    Check ($q.Note -match 'Torrent' -and $q.Note -match 'Web UI' -and $q.Note -notmatch 'proxy') 'specific consequences'
    $r=Invoke-SettingsRequest @{} $worker $q.Request
    Check ($r.Kind -eq 'Saved' -and $worker.Options.Skip -eq 3 -and $worker.Tunnel.Options.Source -eq 'Fixed') 'confirmed'
    Check ((Invoke-SettingsRequest @{} $worker $req).Kind -eq 'Saved') 'no repeat prompt'
    $req.Skip=7
    $q=Invoke-SettingsRequest @{} $worker $req
    Check ($q.Kind -eq 'Confirm' -and $q.Note -notmatch 'UPnP' -and $q.Note -match 'proxy') 'additional exception'
    $req.Skip=0
    Check ((Invoke-SettingsRequest @{} $worker $req).Kind -eq 'Saved' -and !$worker.Options.Skip) 'restore defaults'
    $prefs=[pscustomobject]@{web_ui_address='127.0.0.1'; web_ui_port=18181; current_network_interface='vpn'
        current_interface_address='';listen_port=17000; bypass_local_auth=$false; bypass_auth_subnet_whitelist_enabled=$false
        web_ui_upnp=$false;upnp=$false;web_ui_reverse_proxy_enabled=$false;web_ui_csrf_protection_enabled=$true
        web_ui_host_header_validation_enabled=$true;web_ui_clickjacking_protection_enabled=$true}
    function Invoke-LocalApi($session,$route) {
        if ($route -eq 'app/preferences') { return $prefs }
        if ($route -eq 'app/networkInterfaceList') { return [pscustomobject]@{name=$nic;value='vpn'} }
        throw 'Unexpected write'
    }
    $session=@{Port=18181;Address='127.0.0.1';Skip=0}
    $bit=1
    foreach ($name in 'upnp','web_ui_upnp','web_ui_reverse_proxy_enabled','web_ui_clickjacking_protection_enabled') {
        $prefs.$name=!$prefs.$name
        Reject { Get-SafePort $session $map } 'enabled by default'
        $session.Skip=$bit
        Check ((Get-SafePort $session $map) -eq 17000) 'selected exception only'
        $session.Skip=0
        $prefs.$name=!$prefs.$name
        $bit*=2
    }
    $session.Skip=15
    foreach ($name in 'bypass_local_auth','bypass_auth_subnet_whitelist_enabled','web_ui_csrf_protection_enabled','web_ui_host_header_validation_enabled') {
        $prefs.$name=!$prefs.$name
        Reject { Get-SafePort $session $map } 'mandatory protections'
        $prefs.$name=!$prefs.$name
    }
    $req.Skip=16
    $q=Invoke-SettingsRequest @{} $worker $req
    Check ($q.Kind -eq 'Confirm' -and $q.Note -match 'without a password' -and $q.Note -notmatch 'UPnP' -and !$worker.Options.Skip) 'warn before trusting a VM'
    Check ((Invoke-SettingsRequest @{} $worker $q.Request).Kind -eq 'Saved') 'explicit VM consent'
    $header=Get-ProfileHeader $worker.Options
    $loaded=Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($header+[char]10+'username=test&password=sample'))
    Check ($loaded.Options.Skip -eq 16) 'VM consent retained in profile'
    Check ((Invoke-SettingsRequest @{} $worker $req).Kind -eq 'Saved') 'no repeated consent'
    function Test-LocalIPv4($Address) { return $Address -eq '192.168.56.1' }
    $session.Skip=16
    Check ((Get-SafePort $session $map) -eq 17000) 'no list required when disabled'
    $prefs.bypass_auth_subnet_whitelist_enabled=$true
    Reject { Get-SafePort $session $map } 'whitelist missing'
    $prefs|Add-Member NoteProperty bypass_auth_subnet_whitelist '192.168.56.7/32'
    foreach ($invalid in '','*','127.0.0.1','0.0.0.0/0','192.168.56.1','192.168.56.7/24','10.1.0.4/31','192.168.56.7,10.0.0.5',
        "192.168.56.7`n10.0.0.2","10.0.0.3`n",'172.32.0.2','::1','::ffff:10.0.1.1','8.8.8.8','010.2.3.4','10.0.0.256','10.2',
        '10.2.3.4/32 ','10.0.0.1/0','10.2.3.4/032',42,$null,@('10.1.1.2')) {
        $prefs.bypass_auth_subnet_whitelist=$invalid
        Reject { Get-SafePort $session $map } 'invalid or non-guest entry'
    }
    foreach ($valid in '192.168.56.7/32','172.16.0.4','172.31.255.254/32','10.11.2.3') {
        $prefs.bypass_auth_subnet_whitelist=$valid
        Check ((Get-SafePort $session $map) -eq 17000) 'one remote private IPv4'
    }
    $session.Skip=0
    Reject { Get-SafePort $session $map } 'valid VM still requires explicit exception'
    $session.Skip=31
    $prefs.bypass_auth_subnet_whitelist_enabled='true'
    Reject { Get-SafePort $session $map } 'whitelist flag type'
    $prefs.bypass_auth_subnet_whitelist_enabled=$true
    $prefs.bypass_local_auth=$true
    Reject { Get-SafePort $session $map } 'no localhost bypass with explicit exception'
    $prefs.bypass_local_auth=$false
    $prefs.bypass_auth_subnet_whitelist='192.168.56.0/24'
    $session.Skip=48
    Check ((Get-SafePort $session $map) -eq 17000) 'separately approved whitelist scope'
    $session.Anonymous=$true
    Reject { Get-SafePort $session $map } 'broad list does not waive login'
    $session.Skip=304
    Check ((Get-SafePort $session $map) -eq 17000) 'explicit local and broad whitelist permissions'
    $prefs.bypass_auth_subnet_whitelist_enabled=$false
    Reject { Get-SafePort $session $map } 'anonymous access unexplained'
    $session.Skip=256
    $prefs.bypass_local_auth=$true
    Check ((Get-SafePort $session $map) -eq 17000) 'localhost exemption alone'
    $prefs.bypass_local_auth=$false
    $session.Anonymous=$false
    foreach ($key in 'web_ui_csrf_protection_enabled','web_ui_host_header_validation_enabled') {
        $bit=if ($key -eq 'web_ui_csrf_protection_enabled') { 64 } else { 128 }
        $prefs.$key=$false
        $session.Skip=511-$bit
        Reject { Get-SafePort $session $map } 'browser protections remain independent'
        $session.Skip=$bit
        Check ((Get-SafePort $session $map) -eq 17000) 'one targeted browser preference'
        $prefs.$key=$true
    }
    $all=New-WatcherOptions 18181 -Skip 511
    Check (!(Read-LoginBytes (Protect-Login ([byte[]]::new(0)) 18181 $all)).Form) 'explicit passwordless profile'
    Reject { New-WatcherOptions 18181 -Skip 32 } 'no latent scope exception'
    $req.Skip=511
    $q=Invoke-SettingsRequest @{} $worker $req
    Check ($q.Kind -eq 'Confirm' -and $q.Note -match 'CSRF' -and $q.Note -match 'Host header' -and $q.Note -match 'local login' -and $q.Note -match 'Whitelist scope' -and $q.Note -notmatch 'Whitelisted IPs') 'review only new risks'
    Check ((Invoke-SettingsRequest @{} $worker $q.Request).Kind -eq 'Saved') 'save combined preferences'
    Check ((Invoke-SettingsRequest @{} $worker $req).Kind -eq 'Saved') 'no repeat consent'
    $session.Skip=511
    $prefs.current_network_interface=''
    Reject { Get-SafePort $session $map } 'mandatory VPN binding'
} finally { [IO.Directory]::Delete($testRoot,$true) }
Write-Host "PASS: $script:count provider and protection checks."
