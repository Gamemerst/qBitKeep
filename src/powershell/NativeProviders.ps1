# Native providers only consume the explicitly chosen active tunnel.
function Resolve-PiaValue([string]$Text) {
    $value=$Text.Trim()
    if ($value -cnotmatch '\A[1-9][0-9]{3,4}\z' -or [int]$value -lt 1024 -or [int]$value -gt 65535) {
        Stop-Sync 'PIA has no usable forwarded port. Connect to a forwarding region and enable Request Port Forwarding.'
    }
    return [int]$value
}

function Invoke-PiaQuery([ValidateSet('connectionstate','portforward')][string]$Query) {
    Initialize-BackupEngine
    $exe=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Private Internet Access\piactl.exe'
    try { $lock=[PortSyncBackup.CopyJob]::OpenPrivate($exe,$false) }
    catch { Stop-Sync 'PIA control tool unavailable. Install the Windows client in its default Program Files folder.' }
    $process=[Diagnostics.Process]::new()
    try {
        $info=$process.StartInfo
        $info.FileName=$exe
        $info.WorkingDirectory=[IO.Path]::GetDirectoryName($exe)
        $info.Arguments='get '+$Query
        $info.UseShellExecute=$false
        $info.CreateNoWindow=$true
        $info.RedirectStandardOutput=$true
        $info.RedirectStandardError=$true
        if (!$process.Start()) { throw 'PIA' }
        try { return [PortSyncLocal.ClientOutput]::Read($process,3000) }
        catch [TimeoutException] { Stop-Sync 'PIA control tool timed out. Check the client service.' }
    } catch {
        if ($_.Exception.Data['PortSync']) { throw }
        Stop-Sync 'PIA control tool could not read the connection. Check the client installation and service.'
    } finally { $lock.Dispose(); $process.Dispose() }
}

function Test-PmpGateway([string]$Address) {
    $parsed=$null
    if (![Net.IPAddress]::TryParse($Address,[ref]$parsed) -or $parsed.ToString() -cne $Address) { return $false }
    return $Address -match '\A(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)'
}

function Request-PmpLease($Vpn,[string]$Gateway,[int]$Port,[int]$Listening,[int]$WebPort) {
    Initialize-BackupEngine
    if (!(Test-PmpGateway $Gateway) -or $Gateway -eq $Vpn.IP -or !(Test-PmpGateway $Vpn.IP)) {
        Stop-Sync 'Choose the private IPv4 gateway inside the VPN tunnel and a separate private tunnel address.'
    }
    $nic=@([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Id -eq $Vpn.Id -and $_.OperationalStatus -eq 'Up' })
    if ($nic.Count -ne 1) { Stop-Sync 'NAT-PMP tunnel changed. Reconnect the VPN.' }
    $index=$nic[0].GetIPProperties().GetIPv4Properties().Index
    $adapter=@(Get-NetAdapter -IncludeHidden -InterfaceIndex $index -ErrorAction Stop)
    if ($adapter.Count -ne 1 -or $adapter[0].HardwareInterface -ne $false -or $adapter[0].Name -ne $Vpn.Name) {
        Stop-Sync 'NAT-PMP requires a virtual VPN adapter. Physical network connections are refused.'
    }
    $udp=[Net.Sockets.UdpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try {
        # Windows IP_UNICAST_IF takes the interface index in network byte order.
        $udp.Client.SetSocketOption([Net.Sockets.SocketOptionLevel]::IP,[Net.Sockets.SocketOptionName]31,[Net.IPAddress]::HostToNetworkOrder([int]$index))
        $udp.Client.Bind([Net.IPEndPoint]::new([Net.IPAddress]::Parse($Vpn.IP),0))
        $udp.Client.ReceiveTimeout=1500
        $endpoint=[Net.IPEndPoint]::new([Net.IPAddress]::Parse($Gateway),5351)
        $udp.Connect($endpoint)
        return [PortSyncLocal.Pmp]::Acquire($udp,$Port,$Listening,$WebPort)
    } catch {
        $reason=$_.Exception.GetBaseException()
        if ($reason -is [TimeoutException]) { Stop-Sync 'No NAT-PMP reply after four attempts. Verify UDP 5351 on the selected tunnel.' }
        if ($reason -is [IO.InvalidDataException]) {
            switch -Regex ($reason.Message) {
                '^Rejected [0-9]+$' { Stop-Sync ("NAT-PMP gateway rejected the request. Result "+$reason.Message.Substring(9)+'. Check VPN forwarding support.') }
                '^Local$' { Stop-Sync 'Choose a torrent listening port above 1023, separate from the Web UI.' }
                '^Web$' { Stop-Sync 'The assigned port conflicts with the Web UI. Choose another Web UI port.' }
                '^Release$' { Stop-Sync 'The gateway did not acknowledge the first mapping release. No new port was applied. Check dynamic port support.' }
                '^Mismatch$' { Stop-Sync 'VPN gateway cannot map both TCP and UDP to the same listening port. Try a different port or source.' }
                default { Stop-Sync 'NAT-PMP returned an invalid port or a lease shorter than 30 seconds.' }
            }
        }
        if ($_.Exception.Data['PortSync']) { throw }
        Stop-Sync 'NAT-PMP failed on the selected tunnel. Verify the gateway address, UDP 5351 and forwarding support.'
    } finally { $udp.Dispose() }
}

function Get-NativeLease($State,$Vpn,[string]$Key) {
    $now=[datetimeoffset]::UtcNow
    $opt=$State.Options
    if ($State['Native'] -and $State.Native.Key -ceq $Key -and $now -ge $State.Native.Start -and
        $now -lt $State.Native.Renew -and $State.Native.Clock.Elapsed.TotalSeconds -lt $State.Native.Duration) {
        return $State.Native
    }
    $previous=$State['Native']
    $State.Native=$null
    $clock=[Diagnostics.Stopwatch]::StartNew()
    if ($opt.Source -eq 'PIA') {
        if ((Invoke-PiaQuery 'connectionstate') -cne 'Connected') { Stop-Sync 'PIA is not connected. Waiting for the VPN client.' }
        $port=Resolve-PiaValue (Invoke-PiaQuery 'portforward')
        $ttl=25
        $duration=15
    } else {
        $port=$opt.FixedPort
        if ($State['Authorized'] -cne $Key) { Stop-Sync 'NAT-PMP is waiting for a verified local Web UI and VPN binding.' }
        # Renew an existing dynamic mapping on the same tunnel and port.
        if (!$port -and $previous -and $previous.Key -ceq $Key -and
            $previous.Port -eq $State['Listening'] -and
            [PortSyncLocal.Pmp]::Usable($previous.Start,$previous.Expires,$now,$previous.Clock.Elapsed)) {
            $port=$previous.Port
        }
        $lease=Request-PmpLease $Vpn $opt.Gateway $port ([int]$State['Listening']) $opt.Port
        $port=$lease.Port
        $ttl=$lease.Lifetime
        $now=[datetimeoffset]::UtcNow
        $clock.Restart()
        $duration=$ttl/2
    }
    $State.Native=[pscustomobject]@{Port=$port;Key=$Key;Name=$Vpn.Name;IP=$Vpn.IP;Start=$now;Clock=$clock;Duration=$duration
        Renew=$now.AddSeconds($duration);Expires=$now.AddSeconds($ttl)}
    return $State.Native
}

function Get-ClientPin([string]$Path) {
    if (!$Path -or $Path.Length -gt 248 -or $Path -notmatch '\A[A-Za-z]:\\.+\\qbittorrent\.exe\z') {
        Stop-Sync 'Choose a full local path ending in qbittorrent.exe.'
    }
    Initialize-BackupEngine
    try {
        $stream=[PortSyncBackup.CopyJob]::OpenPrivate($Path,$false)
        try {
            if ($stream.Length -gt 512MB) { throw 'Size' }
            return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        } finally { $stream.Dispose() }
    } catch { Stop-Sync 'Cannot verify the selected qBittorrent executable. Use a regular file on a fixed local drive without links.' }
}


function Test-RestartDue($Worker,[string]$Label) {
    if (!$Worker['RestartPolicy']) {
        Initialize-BackupEngine
        $Worker.RestartPolicy=[PortSyncLocal.RestartPolicy]::new()
        $Worker.RestartClock=[Diagnostics.Stopwatch]::StartNew()
    }
    $enabled=$Worker.Options.Restart -and !$Worker.Options.ClientPath
    return $Worker.RestartPolicy.Observe($Label,$enabled,$Worker.Owner,$Worker.Tunnel.Key,$Worker.Forwarded,$Worker.RestartClock.Elapsed)
}

function Get-RestartArguments([string]$CommandLine,[string]$Executable) {
    Initialize-BackupEngine
    $result=[PortSyncLocal.RestartPolicy]::Arguments($CommandLine,$Executable)
    if ($null -eq $result) {
        Stop-Sync 'Restart skipped. Use the standard client alone or its built-in Start with Windows option. Other arguments cannot be replayed safely.'
    }
    return $result
}

function Invoke-ClientRestart($Worker,$Mapping,$Stop=$null) {
    if ($Stop -and $Stop.WaitOne(0)) { return }
    $number=[int]($Worker.Owner.Split('/')[0])
    $proc=Get-Process -Id $number -ErrorAction Stop
    try {
        $exe=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'qBittorrent\qbittorrent.exe'
        $cmd=Get-CimInstance Win32_Process -Filter "ProcessId=$number" -ErrorAction Stop
        $restartArgs=Get-RestartArguments $cmd.CommandLine $exe
        if ($proc.Path -ne $exe -or
            $Worker.Owner -cne ('{0}/{1}' -f $proc.Id,$proc.StartTime.Ticks) -or
            (Get-SafePort $Worker.Session $Mapping) -ne $Mapping.Port) {
            Stop-Sync 'Restart skipped. The standard client process or verified port changed.'
        }
        if ($Stop -and $Stop.WaitOne(0)) { return }
        Invoke-LocalApi $Worker.Session 'app/shutdown' '' -State $Worker.Tunnel -Mapping $Mapping
        $result=[PortSyncLocal.ShutdownWait]::Wait($proc,$Stop)
        if ($result -eq 'Cancelled') { return }
        if ($result -eq 'TimedOut') {
            Stop-Sync 'qBittorrent is still closing after 60 seconds. If it exits later, open it manually. No forced exit or second launch attempted.'
        }
        if (Get-ClientIdentity) { return }
        $vpn=Get-SourceTunnel $Worker.Options
        if (!$vpn -or ('{0}|{1}|{2}' -f $vpn.Id,$vpn.Name,$vpn.IP) -cne $Mapping.Key) {
            Stop-Sync 'The VPN changed during shutdown. Reconnect and open qBittorrent manually.'
        }
        $start=[Diagnostics.ProcessStartInfo]::new($exe)
        $start.UseShellExecute=$false
        $start.Arguments=$restartArgs
        $start.WorkingDirectory=[IO.Path]::GetDirectoryName($exe)
        if (($Stop -and $Stop.WaitOne(0)) -or (Get-ClientIdentity)) { return }
        $child=[Diagnostics.Process]::Start($start)
        $child.Dispose()
    } finally { $proc.Dispose() }
}

function Get-InboundEvidence($Worker) {
    try {
        $owner=[int]($Worker.Owner.Split('/')[0])
        $tunnel=Get-SourceTunnel $Worker.Options
        if (!$tunnel) { return 'Tunnel unavailable.' }
        $active=@(Get-NetTCPConnection -State Established -LocalPort $Worker.Listening -LocalAddress $tunnel.IP -OwningProcess $owner -ErrorAction SilentlyContinue)
        if ($active.Count) { return 'Active TCP connection on this VPN port. External reachability untested.' }
        return 'No active TCP connection on this port. External reachability unknown.'
    } catch { return 'Local TCP sample unavailable.' }
}
