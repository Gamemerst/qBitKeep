function Read-ProtonTail {
    $file = Join-Path $env:LOCALAPPDATA 'Proton\Proton VPN\Logs\client-logs.txt'
    Initialize-BackupEngine
    $stream = [PortSyncBackup.CopyJob]::OpenShared($file)
    try {
        $length = $stream.Length
        $size = [int][Math]::Min([long]262144, $length)
        $stream.Position = $length - $size
        $bytes = [byte[]]::new($size)
        $pos = 0
        while ($pos -lt $size) {
            $n = $stream.Read($bytes, $pos, $size - $pos)
            if ($n -eq 0) { return }
            $pos += $n
        }
        $text = [Text.Encoding]::UTF8.GetString($bytes)
        if ($size -lt $length) {
            $first = $text.IndexOf("`n")
            if ($first -lt 0) { return }
            $text = $text.Substring($first + 1)
        }
        return $text.TrimStart([char]0xfeff)
    } finally { $stream.Dispose() }
}

function Find-LiveMapping {
    param([string]$Text, [datetimeoffset]$After, [datetimeoffset]$Now)
    Initialize-BackupEngine
    return [PortSyncLocal.ProtonLog]::Read($Text,$After,$Now)
}

function Get-Tunnel {
    Select-Tunnel ([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces())
}

function Select-Tunnel {
    param([object[]]$Candidates)
    # Accept the documented Windows adapter names only. Reject ambiguous tunnels.
    $adapters = @($Candidates |
        Where-Object { $_.Name -in @('ProtonVPN','ProtonVPN TUN','ProTUN') -and $_.OperationalStatus -eq 'Up' })
    if ($adapters.Count -ne 1) { return }
    $a = $adapters[0]
    $ips = @($a.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address } |
        Where-Object { $_.AddressFamily -eq 'InterNetwork' -and $_.ToString() -match '^10\.' })
    if ($ips.Count -ne 1) { return }
    return [pscustomobject]@{ Name=$a.Name; Id=$a.Id; IP=$ips[0].ToString() }
}

function Select-CustomTunnel {
    param([object[]]$Candidates,[string]$Name)
    # Never infer a tunnel from the default route or a partial name.
    $chosen=$null
    foreach ($a in $Candidates) {
        if (![string]::Equals($a.Name,$Name,[StringComparison]::OrdinalIgnoreCase) -or $a.OperationalStatus -ne 'Up') { continue }
        if ($chosen -or $a.NetworkInterfaceType -eq 'Loopback') { return }
        $chosen=$a
    }
    if (!$chosen) { return }
    $addr=$null
    foreach ($item in $chosen.GetIPProperties().UnicastAddresses) {
        $ip=$item.Address
        if ($ip.AddressFamily -ne 'InterNetwork') { continue }
        $bytes=$ip.GetAddressBytes()
        if ($bytes[0] -in 0,127 -or $bytes[0] -ge 224 -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254)) { continue }
        if ($addr) { return }
        $addr=$ip.ToString()
    }
    if ($addr) { return [pscustomobject]@{Name=$chosen.Name;Id=$chosen.Id;IP=$addr} }
}

function Get-SourceTunnel($Options) {
    if (!$Options -or $Options.Source -eq 'Proton') { return Get-Tunnel }
    if ($Options.Source -notin @('Fixed','File','PIA','PMP')) { return }
    return Select-CustomTunnel ([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) $Options.Adapter
}

function Validate-PortPath([string]$Path) {
    if (!$Path -or $Path.Length -gt 248 -or $Path -match '[\p{Cc}\p{Cf}]') { Stop-Sync 'Choose a plain local port file.' }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT) {
        if ($Path -cnotmatch '\A[A-Za-z]:\\[^\\/:*?"<>|]+(?:\\[^\\/:*?"<>|]+)*\z' -or
            $Path -match '(?:^|\\)(?:con|aux|prn|nul|com[1-9]|lpt[1-9])(?:[.\\]|$)|[. ](?:\\|$)|~[0-9]+(?:[.\\]|$)') {
            Stop-Sync 'Use a full path on a local drive. Network paths, devices and relative paths are blocked.'
        }
    } elseif (!$Path.StartsWith('/') -or $Path.StartsWith('//') -or $Path -match '/\.\.?(/|$)') {
        Stop-Sync 'Use an absolute local path for the VPN port file.'
    }
}
function Get-FileLease {
    param($Options,[datetimeoffset]$After)
    Validate-PortPath $Options.PortFile
    try {
        Initialize-BackupEngine
        $port=[PortSyncBackup.CopyJob]::ReadPort($Options.PortFile,$After.UtcDateTime.Ticks,$Options.MaxAge)
        if (!$port) { return }
        return [pscustomobject]@{Port=[int]$port[0];Expires=[datetimeoffset]::new($port[1],[timespan]::Zero)}
    } catch {
        $e=$_.Exception.GetBaseException()
        if ($e -is [PortSyncBackup.Problem] -and $e.Code -eq 'Format') {
            Stop-Sync 'The VPN port file must contain only a decimal port from 1024 to 65535 and an optional final newline.'
        }
        if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) {
            Stop-Sync 'VPN port file missing. Check the selected path and start the provider helper.'
        }
        if ($e -is [PortSyncBackup.Problem] -and $e.Code -eq 'Unsafe') {
            Stop-Sync 'The VPN port file must be a regular file on a fixed local disk, without links or cloud placeholders.'
        }
        Stop-Sync 'Cannot read the VPN port file. Check permissions and whether the provider helper is still writing it.'
    }
}

function Get-ProtectionNotice([int]$newlySkipped) {
    Initialize-BackupEngine
    $lines=@()
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::TorrentUPnP) { $lines+='Torrent UPnP can expose the listening port through your router.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::WebUPnP) { $lines+='Web UI UPnP can expose the control panel to the internet.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::ReverseProxy) { $lines+='A misconfigured reverse proxy can expose the Web UI or trust forged headers.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::Clickjacking) { $lines+='Without clickjacking protection, other pages can disguise Web UI actions.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::WebUIWhitelist) { $lines+='Whitelisted IPs can control qBittorrent without a password. Reassigned IPs pass access to a new device.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::WhitelistScope) { $lines+='Expanding whitelist scope to a /24 covers 256 addresses. Every device in an allowed range can control qBittorrent. If this PC is included, requiring a local login stops sync. Use /32 for one VM.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::CSRF) { $lines+='Without CSRF protection, malicious sites may trigger actions through your browser session.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::HostHeader) { $lines+='Without Host header checks, DNS rebinding can expose the Web UI to a malicious site.' }
    if ($newlySkipped -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin) { $lines+='Without local login, other apps and users on this PC can control qBittorrent. Saved credentials stay encrypted and unused while access is anonymous.' }
    return ($lines -join [Environment]::NewLine)
}

function Get-PortSourceOptions {
    param([string]$VpnAdapter,[string]$ForwardedPort,[string]$PortFile,[int]$MaxAge=120)
    if (!$VpnAdapter -and !$ForwardedPort -and !$PortFile) { return @{Source='Proton'} }
    if (!$VpnAdapter -or (!$ForwardedPort -and !$PortFile) -or ($ForwardedPort -and $PortFile)) {
        Stop-Sync 'Specify -VpnAdapter with either -ForwardedPort or -PortFile.'
    }
    if ($PortFile) { return @{Source='File'; Adapter=$VpnAdapter; PortFile=$PortFile; MaxAge=$MaxAge} }
    return @{Source='Fixed'; Adapter=$VpnAdapter; FixedPort=$ForwardedPort}
}


function Get-VerifiedMapping {
    param($State)
    $options=$State['Options']
    $vpn = Get-SourceTunnel $options
    $State.Name = if ($vpn) { $vpn.Name } else { '' }
    if (!$vpn) { $State.Key=''; $State.Native=$null; return }
    $key = '{0}|{1}|{2}' -f $vpn.Id,$vpn.Name,$vpn.IP
    if ($key -ne $State.Key) {
        $State.Key = $key
        $State.After = [datetimeoffset]::UtcNow
        $State.Native=$null
        if (!$options -or $options.Source -notin 'Fixed','PIA','PMP') { return }
    }
    if ($options -and $options.Source -in 'PMP','PIA') {
        if ($options.Source -eq 'PMP' -and $State['Preflight'] -and
            (!$State['Native'] -or [datetimeoffset]::UtcNow -ge $State.Native.Renew -or [datetimeoffset]::UtcNow -lt $State.Native.Start -or
                $State.Native.Clock.Elapsed.TotalSeconds -ge $State.Native.Duration)) {
            return [pscustomobject]@{Port=$options.FixedPort;Key=$key;Name=$vpn.Name;IP=$vpn.IP;Expires=[datetimeoffset]::MaxValue}
        }
        return Get-NativeLease $State $vpn $key
    }
    if ($options -and $options.Source -eq 'Fixed') {
        return [pscustomobject]@{Port=$options.FixedPort; Key=$key; Name=$vpn.Name; IP=$vpn.IP; Expires=[datetimeoffset]::MaxValue}
    }
    if ($options -and $options.Source -eq 'File') {
        $lease=Get-FileLease $options $State.After
        if ($lease) { return [pscustomobject]@{Port=$lease.Port; Key=$key; Name=$vpn.Name; IP=$vpn.IP; Expires=$lease.Expires} }
        return
    }
    try { $text = Read-ProtonTail }
    catch {
        $State.Key=''
        $e=$_.Exception.GetBaseException()
        if ($e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]) {
            Stop-Sync 'Proton VPN client log is missing. Open Proton VPN on this account and check that client logging is available.'
        }
        if ($e -is [UnauthorizedAccessException]) { Stop-Sync 'Windows denied access to the Proton VPN client log. Check this user account and log permissions.' }
        Stop-Sync 'Could not read the Proton VPN client log. It may be rotating or locked. Wait for a new port announcement.'
    }
    if (!$text) { return }
    $lease = Find-LiveMapping $text $State.After ([datetimeoffset]::UtcNow)
    if ($lease) {
        return [pscustomobject]@{ Port=$lease.Port; Key=$key; Name=$vpn.Name; IP=$vpn.IP; Expires=$lease.Expires }
    }
}

# A binding describes the local qBittorrent listener, never a remote API host.
