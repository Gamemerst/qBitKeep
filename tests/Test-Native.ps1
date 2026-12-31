#Requires -Version 5.1
# No user profiles, external services, actual mappings or process restarts.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
function Check($test,$name) { if (!$test) { throw "Failed $name" } }
function Reject([scriptblock]$f) {
    try { $null=& $f } catch { if (!$_.Exception.Data['PortSync']) { throw }; return }
    throw "Unexpected success $f"
}
foreach ($bad in '', 'Inactive','0000','888','65536','40000 other','Port: 55000') { Reject { Resolve-PiaValue $bad } }
Check ((Resolve-PiaValue "48280`r`n") -eq 48280) 'PIA reply'
foreach ($bad in '0.0.0.0','10.1','127.0.0.1','169.254.0.1','172.32.0.1','10.1.2.256','vpn.invalid','224.1.2.3') {
    Reject { New-WatcherOptions 18181 -Source PMP -Adapter 'Example' -Gateway $bad -FixedPort 45001 }
}
$cfg=New-WatcherOptions 18181 -Source PMP -Adapter 'Example' -Gateway '10.2.3.1' -FixedPort 45001
$pia=New-WatcherOptions 18181 -Source PIA -Adapter 'PIA WireGuard' -Rebind $true -Restart $true
$portable=New-WatcherOptions 18181 -ClientPath 'C:\Apps\portable\qbittorrent.exe' -ClientHash ('A'*64)
$dynamic=New-WatcherOptions 18181 -Source PMP -Adapter 'Example' -Gateway '10.2.3.1'
Check (!$dynamic.FixedPort -and !$dynamic.PortFile) 'dynamic source'
foreach ($o in $cfg,$pia,$portable,$dynamic) {
    $header=Get-ProfileHeader $o
    $record=Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($header+"`nusername=test&password=fixture"))
    Check ($header.StartsWith('v6|') -and (Get-ProfileHeader $record.Options) -ceq $header) 'encoded settings'
    $legacy=Get-LegacyHeader $o
    $old=Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($legacy+"`nusername=test&password=fixture"))
    Check ((Get-ProfileHeader $old.Options) -ceq $header) 'migrated v4 and v5'
}
$special=New-WatcherOptions 18181 -Source PIA -Adapter "O'Brien <A&B>"
$json=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String((Get-ProfileHeader $special).Substring(3)))
function Read-TestHeader([string]$text) {
    $value='v6|'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text))
    return Read-LoginBytes ([Text.Encoding]::ASCII.GetBytes($value+"`nusername=test&password=fixture"))
}
$escaped=$json.Replace("'",'\u0027').Replace('&','\u0026').Replace('<','\u003c').Replace('>','\u003e')
Check ((Read-TestHeader $escaped).Options.Adapter -ceq $special.Adapter) 'escaped JSON data'
Reject { Read-TestHeader $json.Replace('{','{"Extra":true,') }
Reject { Read-TestHeader $json.Replace('{','{"Port":18181,') }
Reject { Read-TestHeader $json.Replace('"Port":18181,','') }
Reject { Read-TestHeader $json.Replace('"Port":18181','"Port":"18181"') }
Reject { Read-TestHeader $json.Replace('"Rebind":false','"Rebind":0') }
Reject { New-WatcherOptions 18181 -ClientPath $portable.ClientPath -ClientHash $portable.ClientHash -Restart $true }
Initialize-BackupEngine
foreach ($proto in 1,2) {
    $packet=[PortSyncLocal.Pmp]::Packet($proto,45001,0,60)
    Check (($packet -join ',') -eq "0,$proto,0,0,175,201,0,0,0,0,0,60") 'wire format'
    $reply=[byte[]]@(0,(128+$proto),0,0,0,0,0,5,175,201,175,202,0,0,0,60)
    Check (([PortSyncLocal.Pmp]::Parse($reply,$proto,45001)).Port -eq 45002) 'dynamic grant'
    foreach ($idx in 0,1,2,3,8,9,15) {
        $fault=$reply.Clone(); $fault[$idx]=if ($fault[$idx]) { 0 } else { 1 }
        try { $null=[PortSyncLocal.Pmp]::Parse($fault,$proto,45001); throw 'bad reply accepted' }
        catch [IO.InvalidDataException] {}
    }
}
$script:vpn=[pscustomobject]@{Id='mock';Name='Example';IP='10.2.3.4'}
function Get-SourceTunnel { return $script:vpn }
$script:grants=0
function Request-PmpLease { $script:grants++;return @{Port=45001;Lifetime=120} }
$w=New-WatchState $cfg
Reject { Get-VerifiedMapping $w.Tunnel }
$w.Tunnel.Authorized=$w.Tunnel.Key
$m=Get-VerifiedMapping $w.Tunnel
$w.Tunnel.Authorized=$false
Assert-SameMapping $w.Tunnel $m
Check ($script:grants -eq 1) 'lease reuse'
$m.Renew=[datetimeoffset]::UtcNow.AddSeconds(-1)
$m.Duration=0
Assert-SameMapping $w.Tunnel $m
Check ($script:grants -eq 1 -and !$w.Tunnel.Authorized) 'renewal boundary does not authorize or renew during a write'
$expiry=$m.Expires
$m.Expires=[datetimeoffset]::UtcNow.AddSeconds(1)
Reject { Assert-SameMapping $w.Tunnel $m }
$m.Expires=$expiry
$w.Forwarded=45001
$w.Expires=[datetimeoffset]::MaxValue
Reset-WatchSession $w
Check (!$w.Forwarded -and $w.Expires -eq [datetimeoffset]::MinValue) 'no published preflight after a failed request'
$script:vpn.IP='10.2.3.5'
Reject { Assert-SameMapping $w.Tunnel $m }
$script:connected=$true
function Invoke-PiaQuery($query) {
    if ($query -eq 'connectionstate') { if ($script:connected) { return 'Connected' }; return 'Disconnected' }
    return '45001'
}
$w=New-WatchState $pia
$m=Get-VerifiedMapping $w.Tunnel
Check ($m.Port -eq 45001) 'piactl lease'
$w.Tunnel.Native=$null
$script:connected=$false
Reject { Get-VerifiedMapping $w.Tunnel }
$script:connected=$true
$m=Get-VerifiedMapping $w.Tunnel
$w.Owner='10/123456'
$w.Forwarded=45001
Check (!(Test-RestartDue $w 'Firewalled')) 'no orange restart'
$w.RestartClock=[pscustomobject]@{Elapsed=[timespan]::Zero}
Check (!(Test-RestartDue $w 'Disconnected')) 'cooldown'
foreach ($second in 60,120,179) {
    $w.RestartClock.Elapsed=[timespan]::FromSeconds($second)
    Check (!(Test-RestartDue $w 'Disconnected')) 'continuous observation'
}
$w.RestartClock.Elapsed=[timespan]::FromSeconds(181)
Check (Test-RestartDue $w 'Disconnected') 'sustained outage'
Check (!(Test-RestartDue $w 'Disconnected')) 'one attempt only'
$fields=@{current_network_interface='q';current_interface_address='10.2.3.1';web_ui_address='127.0.0.1';web_ui_port=18181
    listen_port=45001;upnp=$false;web_ui_upnp=$false;web_ui_clickjacking_protection_enabled=$true;web_ui_csrf_protection_enabled=$true
    web_ui_host_header_validation_enabled=$true;web_ui_reverse_proxy_enabled=$false;bypass_local_auth=$false;bypass_auth_subnet_whitelist_enabled=$false}
$script:writes=0
function Invoke-LocalApi($Session,$Route,$Form,$State,$Mapping) {
    switch ($Route) {
        'app/preferences' { [pscustomobject]$fields }
        'app/networkInterfaceList' { [pscustomobject]@{name='Example';value='q'} }
        'app/setPreferences' {
            Assert-SameMapping $State $Mapping
            $json=[Net.WebUtility]::UrlDecode($Form.Substring(5))
            Check ($json -ceq '{"current_interface_address":"10.2.3.5"}') 'address only'
            $fields.current_interface_address='10.2.3.5'
            $script:writes++
        }
    }
}
$session=@{Address='127.0.0.1';Port=18181;Rebind=$false}
Reject { Get-SafePort $session $m $w.Tunnel }
$session.Rebind=$true
$fields.current_network_interface='other'
Reject { Get-SafePort $session $m $w.Tunnel }
$fields.current_network_interface='q'
Check ((Get-SafePort $session $m $w.Tunnel) -eq 45001 -and $script:writes -eq 1) 'repair and readback'
'PASS native VPN leases, pin settings, guarded repair and disconnect policy'

$exe='C:\Program Files\qBittorrent\qbittorrent.exe'
$prefix='"'+$exe+'"'
foreach ($bare in $exe,$prefix) {
    Check ((Get-RestartArguments $bare $exe) -ceq '') 'bare client'
}
foreach ($pair in '"--profile=" "--configuration="','"--profile=D:\My Profiles\One" "--configuration=Main profile"','"--profile=C:/VPN/Settings" "--configuration="','"--profile=" "--configuration=Home"') {
    Check ((Get-RestartArguments ($prefix+' '+$pair) $exe) -ceq $pair) 'preserve exact profile pair'
}
foreach ($bad in '"--profile="','"--configuration=" "--profile="','"--profile=..\profile" "--configuration="',
    '"--profile=\\host\share" "--configuration="','"--profile=D:\Data\" "--configuration="',
    '"--profile=D:\Data" "--configuration=..\oops"','"--profile=" "--configuration=" --webui-port=8081',
    '"--profile=" "--configuration=" "magnet:example"','"--profile=" "--configuration=" "--profile="',
    '"--profile=D:\A\..\B" "--configuration="','"--profile=" "--configuration=bad\"') {
    Reject { Get-RestartArguments ($prefix+' '+$bad) $exe }
}
Reject { Get-RestartArguments ('"C:\Other\qbittorrent.exe" '+$pair) $exe }
Reject { Get-RestartArguments ($prefix+' '+$pair+[char]10) $exe }
'PASS Windows startup profile preservation and unsupported argument rejection'
