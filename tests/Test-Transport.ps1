#Requires -Version 5.1
# Isolated IPv4 loopback only. Never send a request to an actual gateway.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Initialize-BackupEngine

function Test-Exchange([bool]$Deny,[bool]$NoAck=$false) {
    $gateway=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([ipaddress]::Loopback,0))
    $gateway.Client.ReceiveTimeout=5000
    $client=[Net.Sockets.UdpClient]::new()
    $server=[PowerShell]::Create()
    try {
        $client.Connect($gateway.Client.LocalEndPoint)
        $serve={
            param($socket,$reject,$silent)
            $ErrorActionPreference='Stop'
            $sender=[Net.IPEndPoint]::new([ipaddress]::Any,0)
            $events=@()
            for ($i=0;$i -lt $(if ($reject) { 3 } else { 6 });$i++) {
                $packet=$socket.Receive([ref]$sender)
                $events+=('{0}/{1}/{2}/{3}' -f $packet[1],(256*$packet[4]+$packet[5]),(256*$packet[6]+$packet[7]),$packet[11])
                if (!$reject -and $i -eq 0) { continue }
                # Lose the first deletion request. The client must wait for a
                # zero-lifetime reply before trying the assigned port.
                if ($packet[11] -eq 0 -and ($silent -or $reject -or $i -eq 2)) { continue }
                $reply=[byte[]]@(0,(128+$packet[1]),0,0,0,0,0,1,$packet[4],$packet[5],175,202,0,0,0,60)
                if ($packet[11] -eq 0) {
                    # A delayed discovery grant is not an acknowledgement.
                    $null=$socket.Send($reply,$reply.Length,$sender)
                    $reply[10]=$reply[11]=$reply[15]=0
                }
                if ($reject -and $packet[1] -eq 1) { $reply[3]=2 }
                $null=$socket.Send($reply,$reply.Length,$sender)
            }
            $events -join ','
        }
        $null=$server.AddScript($serve.ToString()).AddArgument($gateway).AddArgument($Deny).AddArgument($NoAck)
        $pending=$server.BeginInvoke()
        if ($Deny) {
            try { $null=[PortSyncLocal.Pmp]::Acquire($client,45002,45001,8080);throw 'UDP denial ignored' }
            catch [IO.InvalidDataException] { if ($_.Exception.GetBaseException().Message -ne 'Rejected 2') {throw} }
            $expected='2/45002/45002/60,1/45002/45002/60,2/45002/0/0'
        } elseif ($NoAck) {
            try { $null=[PortSyncLocal.Pmp]::Acquire($client,0,45001,8080);throw 'rebound without release acknowledgement' }
            catch [IO.InvalidDataException] { if ($_.Exception.GetBaseException().Message -ne 'Release') {throw} }
            $expected='2/45001/0/60,2/45001/0/60,'+('2/45001/0/0,'*3)+'2/45001/0/0'
        } else {
            $mapping=[PortSyncLocal.Pmp]::Acquire($client,0,45001,8080)
            if ($mapping.Port -ne 45002 -or $mapping.Lifetime -gt 60) {throw 'Invalid dynamic lease'}
            $expected='2/45001/0/60,2/45001/0/60,2/45001/0/0,2/45001/0/0,2/45002/45002/60,1/45002/45002/60'
        }
        $observed=$server.EndInvoke($pending)
        if ($server.HadErrors -or "$observed" -cne $expected) {throw "Unexpected loopback sequence $observed"}
    } finally { $client.Dispose(); $gateway.Dispose(); $server.Dispose() }
}
Test-Exchange $false
Test-Exchange $true
Test-Exchange $false $true

$client=[Diagnostics.Process]::new()
try {
    $client.StartInfo.FileName=[Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $client.StartInfo.UseShellExecute=$false
    $client.StartInfo.RedirectStandardOutput=$true
    $client.StartInfo.RedirectStandardError=$true
    $client.StartInfo.Arguments='-NoProfile -NonInteractive -Command "[Console]::Error.Write((''x''*262144));[Console]::Write(''45001'')"'
    $null=$client.Start()
    if ([PortSyncLocal.ClientOutput]::Read($client,15000) -ne '45001') { throw 'Child streams blocked' }
} finally { $client.Dispose() }
'PASS real UDP loopback, dropped packet, dynamic assignment, partial mapping cleanup and large error pipe'
