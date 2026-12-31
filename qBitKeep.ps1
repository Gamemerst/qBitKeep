#Requires -Version 5.1
<#
.SYNOPSIS
Sync a forwarded VPN port to a VPN-bound qBittorrent or run local backups only.
.DESCRIPTION
See README.md for one-time setup. -Install opts in to per-user startup,
encrypted local credentials and a notification area icon. Use -Status or -Remove.
Use -Upgrade to replace an existing automatic installation and keep the login.
Right-click the tray icon for Settings. -WebUiAddress and -WebUiPort match
the listener on this PC. -PollSeconds sets the automatic check interval.
Run -PortOnly without the Web UI. -DryRun performs authenticated checks.
Watch mode uses one login and exits on API or binding errors.
#>
[CmdletBinding(DefaultParameterSetName='Sync')]
param(
    [Parameter(ParameterSetName='Setup', Mandatory=$true)][switch]$Setup,
    [Parameter(ParameterSetName='Install')][switch]$BackupOnly,
    [Parameter(ParameterSetName='Install')][string]$ClientPath,
    [Parameter(ParameterSetName='Install')][ValidateSet('PIA','PMP')][string]$NativeSource,
    [Parameter(ParameterSetName='Install')][string]$VpnGateway,
    [Parameter(ParameterSetName='Install')][ValidateSet('TorrentUPnP','WebUPnP','ReverseProxy','Clickjacking','WebUIWhitelist','WhitelistScope','CSRF','HostHeader','LocalLogin')][string[]]$SkipCheck,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$VpnAdapter,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$ForwardedPort,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$PortFile,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][ValidateRange(15,3600)][int]$PortFileMaxAge=120,
    [Parameter(ParameterSetName='Read', Mandatory=$true)][switch]$PortOnly,
    [Parameter(ParameterSetName='Sync')][switch]$DryRun,
    [Parameter(ParameterSetName='Sync')][switch]$Watch,
    [Parameter(ParameterSetName='Install', Mandatory=$true)][switch]$Install,
    [Parameter(ParameterSetName='Upgrade', Mandatory=$true)][switch]$Upgrade,
    [Parameter(ParameterSetName='Status', Mandatory=$true)][switch]$Status,
    [Parameter(ParameterSetName='Remove', Mandatory=$true)][switch]$Remove,
    [Parameter(ParameterSetName='CheckHost', Mandatory=$true)][switch]$CheckHost,
    [Parameter(ParameterSetName='Auto', Mandatory=$true)][switch]$Auto,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Install')]
    [Parameter(ParameterSetName='Upgrade')]
    [ValidateRange(1024,65535)][int]$WebUiPort = 8080,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [Alias('WebUiIP')][string]$WebUiAddress = '127.0.0.1',
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [ValidateRange(2,10)][int]$PollSeconds = 5,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [ValidateSet('Desktop','PowerShell')][string]$WatcherHost,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')]
    [ValidateRange(1,3600)][int]$TimeoutSeconds = 120
)

if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw 'qBitKeep requires FullLanguage mode. Check application control policy with your administrator.'
}
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-Sync {
    param([string]$Reason,[hashtable]$AccessIssue)
    # Only local messages with known route names and numeric statuses reach the top-level handler.
    $errorInfo = [InvalidOperationException]::new("qBitKeep: $Reason")
    $errorInfo.Data['PortSync'] = $true
    if ($AccessIssue) { $errorInfo.Data['AccessIssue']=$AccessIssue }
    throw $errorInfo
}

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
function ConvertTo-WebBinding {
    param([string]$Address)
    if ($Address -cin @('*','0.0.0.0','::')) { return '*' }
    if ($Address -ceq '127.0.0.1') { return $Address }
    $ip=$null
    if ($Address -cnotmatch '\A(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)[0-9.]+\z' -or
        ![Net.IPAddress]::TryParse($Address,[ref]$ip) -or $ip.ToString() -cne $Address) {
        Stop-Sync 'Use 127.0.0.1, a private IPv4 on this PC, or * for all interfaces.'
    }
    return $Address
}

function Test-LocalIPv4 {
    param([string]$Address)
    foreach ($adapter in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ($adapter.OperationalStatus -ne 'Up') { continue }
        foreach ($ip in $adapter.GetIPProperties().UnicastAddresses) {
            if ($ip.Address.ToString() -ceq $Address) { return $true }
        }
    }
    return $false
}

function Get-CurrentSessionId {
    $self=[Diagnostics.Process]::GetCurrentProcess()
    try { return $self.SessionId }
    finally { $self.Dispose() }
}

function Get-NativeListeners([int]$Port) {
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Win32NT -and ('PortSyncLocal.Listener' -as [type])) {
        try { return ,([PortSyncLocal.Listener]::ForPort($Port)) } catch { return $null }
    }
}
function Get-WebListener {
    param([ValidateRange(1024,65535)][int]$Port,$Pin=$null)
    $listeners=Get-NativeListeners $Port
    try {
        if ($null -eq $listeners) { $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction Stop) }
        if (!$listeners.Count) { throw 'No listener' }
    }
    catch { Stop-Sync 'No Web UI listener found. Check qBittorrent, its port and Windows networking permissions.' }
    $ambiguous='Use a dedicated Web UI port with one qBittorrent listener.'
    if (!$listeners.Count -or $listeners.Count -gt 2) { Stop-Sync $ambiguous }
    $binding=ConvertTo-WebBinding $listeners[0].LocalAddress
    if ($listeners.Count -eq 2 -and ($binding -ne '*' -or
        $listeners[0].OwningProcess -ne $listeners[1].OwningProcess -or
        $listeners[0].LocalAddress -eq $listeners[1].LocalAddress -or
        $listeners[1].LocalAddress -notin @('::','0.0.0.0'))) { Stop-Sync $ambiguous }
    if ($binding -notin @('127.0.0.1','*') -and !(Test-LocalIPv4 $binding)) {
        Stop-Sync 'The Web UI address must belong to an active adapter on this PC.'
    }
    $proc=$null
    try {
        try {
            $proc=Get-Process -Id $listeners[0].OwningProcess -ErrorAction Stop
            $image=$proc.Path
            $started=$proc.StartTime
            $sessionId=$proc.SessionId
            if (!$image -or !$started) { throw 'Unavailable' }
        } catch {
            Stop-Sync 'Cannot inspect the Web UI owner. Run qBittorrent and qBitKeep as the same non-administrator Windows user. If qBittorrent just restarted, retry.'
        }
        $expected = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'qBittorrent\qbittorrent.exe'
        if ($Pin -and $Pin['ClientPath']) {
            $expected=$Pin.ClientPath
            $identity='{0}/{1}' -f $proc.Id,$started.Ticks
            if ($image -ine $expected) { Stop-Sync 'This listener does not belong to the selected portable client.' }
            $cached=Get-Variable -Scope Script -Name VerifiedPortable -ValueOnly -ErrorAction SilentlyContinue
            $token=$identity+'|'+$expected+'|'+$Pin.ClientHash
            if ($cached -cne $token) {
                if ((Get-ClientPin $expected) -cne $Pin.ClientHash) { Stop-Sync 'Portable executable changed. Verify its source and pin it again using -Install -ClientPath.' }
                $script:VerifiedPortable=$token
            }
        }
        if ($image -ne $expected -or $sessionId -ne (Get-CurrentSessionId)) {
            Stop-Sync 'The listener is not the standard qBittorrent installation in this Windows session.'
        }
        return @{ Address=$binding; Owner=('{0}/{1}' -f $proc.Id,$started.Ticks) }
    } finally {
        if ($proc -is [IDisposable]) { $proc.Dispose() }
    }
}

function Assert-Listener {
    param($Session)
    $pin=if ($Session -is [hashtable]) { $Session['Pin'] }
    $listener=Get-WebListener $Session.Port $pin
    if ($listener.Address -cne $Session.Address) {
        if ($listener.Address -eq '*') {
            Stop-Sync 'qBittorrent listens on all interfaces. For a dedicated local Web UI set Tools > Options > Web UI > IP address to 127.0.0.1, apply and retry. For intentional VM access restrict the firewall first and specify -WebUiAddress "*".'
        }
        Stop-Sync 'Web UI address mismatch. Check Tools > Options > Web UI in qBittorrent. Match the dedicated listener with -WebUiAddress and -WebUiPort or use Detect address in an installed watcher.'
    }
    if ($Session.Owner -and $Session.Owner -ne $listener.Owner) { Stop-Sync 'qBittorrent restarted. Run the sync again.' }
    $Session.Owner = $listener.Owner
}

function New-LocalSession {
    param([ValidateRange(1024,65535)][int]$Port,[string]$Address='127.0.0.1')
    $Address=ConvertTo-WebBinding $Address
    $destination=if ($Address -eq '*') { '127.0.0.1' } else { $Address }
    Add-Type -AssemblyName System.Net.Http
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $handler.UseDefaultCredentials = $false
    $handler.UseCookies = $true
    $handler.CookieContainer = [Net.CookieContainer]::new()
    $client = [Net.Http.HttpClient]::new($handler)
    $client.BaseAddress = [uri]("http://${destination}:$Port/")
    $client.DefaultRequestHeaders.Referrer = $client.BaseAddress
    $client.Timeout = [timespan]::FromSeconds(5)
    $client.MaxResponseContentBufferSize = 1048576
    return @{ Port=$Port; Address=$Address; Client=$client; Cookies=$handler.CookieContainer; Owner=''; LoggedIn=$false; Rejected=$false }
}

# Match the IPv4 destination used by New-LocalSession, including loopback for
# wildcard listeners. Never expose a client address or an entry in diagnostics.
function Get-WhitelistMatch([string]$Address,$List) {
    if ($List -isnot [string] -or $List.Length -gt 65536) { return }
    if ($Address -eq '*') { $Address='127.0.0.1' }
    $hostIP=$null
    if (![Net.IPAddress]::TryParse($Address,[ref]$hostIP) -or $hostIP.AddressFamily -ne 'InterNetwork') { return }
    $local=$hostIP.GetAddressBytes()
    $single=$false
    foreach ($raw in ($List -split '[,\r\n]')) {
        $entry=$raw.Trim()
        if ($entry -cnotmatch '\A([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/(0|[1-9]|[12][0-9]|3[0-2]))?\z') { continue }
        $ip=$null
        if (![Net.IPAddress]::TryParse($Matches[1],[ref]$ip) -or $ip.ToString() -cne $Matches[1]) { continue }
        $bits=if ($Matches.ContainsKey(2)) { [int]$Matches[2] } else { 32 }
        $network=$ip.GetAddressBytes()
        $same=$true
        for ($i=0; $i*8 -lt $bits; $i++) {
            $shift=[math]::Max(0,8*($i+1)-$bits)
            if (($network[$i] -shr $shift) -ne ($local[$i] -shr $shift)) { $same=$false; break }
        }
        if ($same -and $bits -lt 32) { return 'Subnet' }
        if ($same) { $single=$true }
    }
    if ($single) { return 'Host' }
}

function Get-LoginConflict($Session,$Preferences) {
    if ($null -eq $Preferences) { return }
    $props=$Preferences.PSObject.Properties
    $local=$props['bypass_local_auth'] -and $Preferences.bypass_local_auth -is [bool] -and
        $Preferences.bypass_local_auth -and $Session.Address -in @('127.0.0.1','*')
    $listed=$props['bypass_auth_subnet_whitelist_enabled'] -and $Preferences.bypass_auth_subnet_whitelist_enabled -is [bool] -and
        $Preferences.bypass_auth_subnet_whitelist_enabled
    $match=if ($listed -and $props['bypass_auth_subnet_whitelist']) {
        Get-WhitelistMatch $Session.Address $Preferences.bypass_auth_subnet_whitelist
    }
    if ($local -and $match) { return 'Both' }
    if ($local) { return 'Local' }
    if ($match) { return $match }
}

function Get-AccessHelp([string]$Kind) {
    switch ($Kind) {
        'Subnet' { return @{
            Title='Subnet includes this PC'
            Text='A qBittorrent whitelist range skips login for this PC. Use the VM address with /32. To keep the range, review "Require a login from this PC" in Settings > Security.'
            Alert='A whitelist range skips login on this PC. Use the VM address with /32 or review "Require a login from this PC" in Settings > Security.'
        } }
        'Host' { return @{
            Title='This PC is whitelisted'
            Text='qBittorrent exempts the watcher address from login. Remove this PC from the whitelist and enter the VM address instead. Check the local login rule in Settings > Security.'
            Alert='This PC is on the Web UI whitelist. Use the VM address or review "Require a login from this PC" in Settings > Security.'
        } }
        'Both' { return @{
            Title='Two login exceptions'
            Text='Both localhost bypass and the whitelist exempt this PC. In qBittorrent Web UI, turn off localhost bypass and keep only the VM address with /32.'
            Alert='Both localhost bypass and the whitelist cover this PC. Review both in qBittorrent Web UI.'
        } }
        'Local' { return @{
            Title='Localhost bypass is on'
            Text='In qBittorrent > Web UI, clear "Bypass authentication for clients on localhost". To allow passwordless access here, review "Require a login from this PC" in Settings > Security.'
            Alert='qBittorrent skips login for localhost. Turn off localhost bypass or review "Require a login from this PC" in Settings > Security.'
        } }
        'Whitelist' { return @{
            Title='Whitelist is enabled'
            Text='qBittorrent allows IP exceptions. Turn them off in Web UI or clear "Web UI IP whitelist disabled" in Settings > Security.'
            Alert='The watcher requires the IP whitelist to be off. Check qBittorrent Web UI or Settings > Security.'
        } }
        'Scope' { return @{
            Title='Single IP limit'
            Text='The watcher requires one private VM address or /32. For multiple addresses or a subnet, review "Limit whitelist to one private IPv4 address" in Settings > Security.'
            Alert='The Web UI whitelist does not meet the single private IP limit. Review its entries or the limit in Security.'
        } }
        default { return @{
            Title='Login was skipped'
            Text='The Web UI returned HTTP 200 without a login. The cause is unclear. Check the endpoint, localhost bypass, IP whitelist and proxy settings. No password was sent.'
            Alert='The Web UI replied without requiring login. Check the endpoint, localhost bypass, whitelist and proxy settings.'
        } }
    }
}

function Stop-AccessConflict([string]$Kind) {
    $help=Get-AccessHelp $Kind
    Stop-Sync $help.Text -AccessIssue $help
}


function Assert-WebCookie($Session,$Route,$status) {
    $destination = [uri]::new($Session.Client.BaseAddress, 'api/v2/app/preferences')
    $cookies = $Session.Cookies.GetCookies($destination)
    if ($cookies.Count -ne 1 -or !$cookies[0].HttpOnly -or $cookies[0].Path -cne '/' -or
        [string]::IsNullOrWhiteSpace($cookies[0].Value)) {
        if ($Route -eq 'auth/login') { $Session.Rejected = $true }
        Stop-Sync "Web UI $Route returned HTTP $status without a usable session cookie. Check local HTTP and cookie settings."
    }
}

function Invoke-LocalApi {
    param($Session, [ValidateSet('app/preferences','app/networkInterfaceList','transfer/info','app/setPreferences','app/shutdown','auth/login','auth/logout')][string]$Route,
          $Form, [switch]$Probe, $State, $Mapping)
    Assert-Listener $Session
    # Recheck after Windows listener inspection, immediately before the only write.
    if ($Route -eq 'app/shutdown' -and (!$State -or !$State.Options['Restart'] -or $State.Options['ClientPath'])) {
        Stop-Sync 'Automatic shutdown was not authorized for this client.'
    }
    if ($Route -in 'app/setPreferences','app/shutdown') { Assert-SameMapping $State $Mapping }
    $path = "api/v2/$Route"
    $body = $response = $null
    try {
        if ($Route -in @('auth/login','auth/logout','app/setPreferences','app/shutdown')) {
            if ($Route -eq 'auth/login') {
                if ($Form -isnot [byte[]] -or !$Form.Length) { Stop-Sync 'Invalid Web UI login form.' }
                $body=[Net.Http.ByteArrayContent]::new($Form)
                $body.Headers.ContentType=[Net.Http.Headers.MediaTypeHeaderValue]::new('application/x-www-form-urlencoded')
            } else {
                $body = [Net.Http.StringContent]::new($Form, [Text.Encoding]::UTF8, 'application/x-www-form-urlencoded')
            }
            $response = $Session.Client.PostAsync($path, $body).GetAwaiter().GetResult()
        } else {
            $response = $Session.Client.GetAsync($path).GetAwaiter().GetResult()
        }
        $status = [int]$response.StatusCode
        if ($Probe) {
            Initialize-BackupEngine
            if ($status -eq 200 -and $Route -eq 'app/preferences' -and ([int]$Session['Skip'] -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin)) {
                # qBittorrent grants this PC access without login. Never submit
                # credentials. Confirm the grant again in Get-SafePort before sync.
                Assert-WebCookie $Session $Route $status
                $Session.Anonymous=$true
                $Session.LoggedIn=$true
                return
            }
            if ($status -eq 200) {
                # Diagnose from this bounded reply only. Never authenticate,
                # retry with fewer protections or accept an unexpected grant.
                $kind=$null
                try {
                    $bodyText=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                    $prefs=ConvertFrom-Json -InputObject $bodyText -ErrorAction Stop
                    $kind=Get-LoginConflict $Session $prefs
                } catch { $kind=$null }
                Stop-AccessConflict $kind
            }
            if ($status -notin @(401,403)) {
                Stop-Sync "Web UI probe $Route returned HTTP $status. Check the Web UI port, local HTTP endpoint and proxy settings."
            }
            # An anonymous denial must never set a cookie.
            if ($Session.Cookies.Count -ne 0) {
                Stop-Sync 'Unexpected cookie before login. Check the local Web UI.'
            }
            return
        }
        # Don't log response bodies, cookies, passwords, or server-supplied errors.
        if ($Route -eq 'auth/login') {
            # Older qBittorrent returns 200 with "Ok.". Newer versions can
            # complete a login with 204 and only a Set-Cookie header.
            if ($status -in @(403,429)) {
                $Session.LoginLimited=$true
                Stop-Sync "Web UI auth/login returned HTTP $status. Wait for the temporary ban or rate limit to expire."
            }
            if ($status -in @(400,401)) {
                $Session.Rejected = $true
                Stop-Sync "Web UI $Route returned HTTP $status. Check the Web UI login and any temporary sign-in ban."
            }
            if ($status -eq 200) {
                $value = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if ($value.Trim() -cne 'Ok.') {
                    $Session.Rejected = $true
                    Stop-Sync 'Web UI auth/login did not confirm login (HTTP 200). Check the Web UI credentials.'
                }
            } elseif ($status -ne 204) {
                Stop-Sync "Unexpected HTTP $status from Web UI $Route."
            }
            Assert-WebCookie $Session $Route $status
            # Installation and sync also require authenticated interface and
            # preference reads before saving a login or changing a port.
            $Session.LoggedIn = $true
            return
        }
        if ($status -eq 204 -and $Route -in @('app/setPreferences','auth/logout','app/shutdown')) { return }
        if ($status -ne 200) {
            $tip=switch ($status) {
                { $_ -in @(401,403) } { 'Session expired or denied. Verify cookie and Host header settings.' }
                404 { 'The API route is missing. Check the Web UI port and qBittorrent version.' }
                429 { 'Too many requests. Wait for the Web UI rate limit to clear.' }
                { $_ -ge 300 -and $_ -lt 400 } { 'Redirect refused. Use the direct local qBittorrent listener.' }
                { $_ -ge 500 } { 'qBittorrent reported an internal error. Check the client log.' }
                default { 'Check session and API compatibility.' }
            }
            Stop-Sync "Web UI $Route returned HTTP $status. $tip"
        }
        if ($Route -in @('app/preferences','app/networkInterfaceList','transfer/info')) {
            $value = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            try { return ($value | ConvertFrom-Json -ErrorAction Stop) }
            catch { Stop-Sync "Invalid JSON from Web UI $Route (HTTP $status)." }
        }
    } catch {
        if ($_.Exception.Data['PortSync']) { throw }
        $cause=$_.Exception.GetBaseException()
        if ($cause -is [OperationCanceledException] -or $cause -is [TimeoutException]) {
            Stop-Sync "Web UI $Route exceeded five seconds. Check whether qBittorrent is responsive."
        }
        if ($cause -is [Net.Sockets.SocketException]) { Stop-Sync "Web UI $Route lost the local connection. Check the listener and restart qBittorrent if needed." }
        Stop-Sync "Web UI $Route could not read a valid local HTTP reply. Check HTTP settings and the 1 MB response limit."
    } finally {
        if ($response) { $response.Dispose() }
        if ($body) { $body.Dispose() }
    }
}

function Read-LoginForm {
    $user = Read-Host 'qBittorrent Web UI username'
    if ([string]::IsNullOrWhiteSpace($user)) { Stop-Sync 'Username required.' }
    $secret = Read-Host 'qBittorrent Web UI password (not your VPN password)' -AsSecureString
    return ConvertTo-LoginForm $user $secret
}

function ConvertTo-LoginForm {
    param([string]$User,[Security.SecureString]$Secret)
    $ptr = [IntPtr]::Zero
    $chars = $raw = $encoded = $prefix = $null
    try {
        if ([string]::IsNullOrWhiteSpace($User)) { Stop-Sync 'Username required.' }
        if (!$Secret.Length) { Stop-Sync 'Password required.' }
        # Never convert the password or the complete form to an immutable string.
        $chars=[char[]]::new($Secret.Length)
        $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($Secret)
        [Runtime.InteropServices.Marshal]::Copy($ptr,$chars,0,$chars.Length)
        $raw=[Text.Encoding]::UTF8.GetBytes($chars)
        $encoded=[Net.WebUtility]::UrlEncodeToBytes($raw,0,$raw.Length)
        $prefix=[Text.Encoding]::ASCII.GetBytes('username='+[Net.WebUtility]::UrlEncode($User)+'&password=')
        $bytes=[byte[]]::new($prefix.Length+$encoded.Length)
        $prefix.CopyTo($bytes,0)
        $encoded.CopyTo($bytes,$prefix.Length)
        return ,$bytes
    } finally {
        if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
        foreach ($buffer in $chars,$raw,$encoded,$prefix) {
            if ($null -ne $buffer) { [Array]::Clear($buffer,0,$buffer.Length) }
        }
        $Secret.Dispose()
    }
}

function Connect-LocalApi {
    param($Session)
    Invoke-LocalApi $Session 'app/preferences' -Probe
    if (!$Session['Anonymous']) {
        $form=Read-LoginForm
        try { Invoke-LocalApi $Session 'auth/login' $form }
        finally { [Array]::Clear($form,0,$form.Length) }
    }
}


function Close-LocalSession {
    param($Session)
    if ($Session) {
        try {
            if ($Session.LoggedIn) { Invoke-LocalApi $Session 'auth/logout' '' }
        } catch { Write-Warning 'Could not confirm logout. The local session may last until timeout.' }
        finally { $Session.Client.Dispose() }
    }
}

function Test-PrivateClientEntry($Preferences,$Session) {
    # Read the effective list on every full check. Do not copy its contents
    # to the profile, error messages, clipboard or notification history.
    $field=$Preferences.PSObject.Properties['bypass_auth_subnet_whitelist']
    if (!$field -or $field.Value -isnot [string] -or $field.Value.Length -gt 18 -or
        $field.Value -cnotmatch '\A([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/32)?\z') { return $false }
    $address=$Matches[1]
    try {
        $ip=ConvertTo-WebBinding $address
        return $ip -notin @('*','127.0.0.1',$Session.Address) -and !(Test-LocalIPv4 $ip)
    } catch { return $false }
}

function Get-SafePort {
    param($Session, $Mapping, $RepairState=$null, [switch]$InspectOnly)
    $interfaces = @(Invoke-LocalApi $Session 'app/networkInterfaceList')
    $prefs = Invoke-LocalApi $Session 'app/preferences'
    foreach ($field in 'web_ui_address','web_ui_port','current_network_interface','current_interface_address','listen_port') {
        if (!$prefs -or !$prefs.PSObject.Properties[$field]) {
            Stop-Sync "Web UI preferences omitted $field. Check your qBittorrent Web API version."
        }
    }
    if ($prefs.web_ui_address -isnot [string] -or (ConvertTo-WebBinding $prefs.web_ui_address) -cne $Session.Address) {
        Stop-Sync 'The Web UI address differs from the listener. Use Detect address in Settings after applying qBittorrent changes.'
    }
    if (($prefs.web_ui_port -isnot [int] -and $prefs.web_ui_port -isnot [long]) -or $prefs.web_ui_port -ne $Session.Port) {
        Stop-Sync 'The Web UI port differs from the saved port. Copy the Web UI port from qBittorrent into Settings.'
    }
    $rules=[ordered]@{
        bypass_local_auth='Disable authentication bypass for localhost in Web UI settings.'
        bypass_auth_subnet_whitelist_enabled=$null # Has its own scope and login diagnostics.
        web_ui_upnp='Turn off UPnP / NAT-PMP for the Web UI in qBittorrent.'
        web_ui_reverse_proxy_enabled='Disable reverse proxy support in Web UI settings for this direct local connection.'
        upnp='Turn off router port forwarding (UPnP / NAT-PMP) in qBittorrent Connection settings.'
        web_ui_csrf_protection_enabled='Enable CSRF protection in Web UI settings.'
        web_ui_host_header_validation_enabled='Enable Host header validation in Web UI settings.'
        web_ui_clickjacking_protection_enabled='Enable clickjacking protection in Web UI settings.'
    }
    Initialize-BackupEngine
    $skips=if ($Session -is [hashtable]) { [int]$Session['Skip'] } else { 0 }
    # A whitelist edit can exempt an already signed-in watcher. Check the
    # actual address used here even if the existing session cookie still works.
    if (!($skips -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin)) {
        $kind=Get-LoginConflict $Session $prefs
        if ($kind) { Stop-AccessConflict $kind }
    }
    $optional=@{upnp=[int][PortSyncLocal.WebExceptionFlags]::TorrentUPnP;web_ui_upnp=[int][PortSyncLocal.WebExceptionFlags]::WebUPnP;web_ui_reverse_proxy_enabled=[int][PortSyncLocal.WebExceptionFlags]::ReverseProxy;web_ui_clickjacking_protection_enabled=[int][PortSyncLocal.WebExceptionFlags]::Clickjacking
        web_ui_csrf_protection_enabled=[int][PortSyncLocal.WebExceptionFlags]::CSRF;web_ui_host_header_validation_enabled=[int][PortSyncLocal.WebExceptionFlags]::HostHeader}
    $problems=foreach ($field in $rules.Keys) {
        if ($optional.ContainsKey($field) -and ($skips -band $optional[$field])) { continue }
        $required=$field -like '*_protection_enabled' -or $field -eq 'web_ui_host_header_validation_enabled'
        if (!$prefs.PSObject.Properties[$field] -or $prefs.$field -isnot [bool]) {
            "Unsupported or missing Web UI preference ($field)."
        } elseif ($field -eq 'bypass_local_auth' -and ($skips -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin)) {
            continue
        } elseif ($field -eq 'bypass_auth_subnet_whitelist_enabled' -and $prefs.$field) {
            if (!($skips -band [int][PortSyncLocal.WebExceptionFlags]::WebUIWhitelist)) { Stop-AccessConflict 'Whitelist' }
            if (!($skips -band [int][PortSyncLocal.WebExceptionFlags]::WhitelistScope) -and !(Test-PrivateClientEntry $prefs $Session)) { Stop-AccessConflict 'Scope' }
        } elseif ($prefs.$field -ne $required) { $rules[$field] }
    }
    if ($problems) { Stop-Sync ($problems -join ' ') }
    if ($Session -is [hashtable] -and $Session['Anonymous']) {
        $loopback=$Session.Address -in @('127.0.0.1','*') -and $prefs.bypass_local_auth
        $listed=($skips -band [int][PortSyncLocal.WebExceptionFlags]::UnrestrictedList) -eq [int][PortSyncLocal.WebExceptionFlags]::UnrestrictedList -and $prefs.bypass_auth_subnet_whitelist_enabled
        if (!($skips -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin) -or !($loopback -or $listed)) {
            Stop-Sync 'Unexpected anonymous Web UI access. Check the localhost login and IP whitelist in qBittorrent.'
        }
    }
    $current = $prefs.listen_port
    if (($current -isnot [int] -and $current -isnot [long]) -or $current -lt 0 -or $current -gt 65535) {
        Stop-Sync 'Unrecognized listen_port in Web UI preferences.'
    }
    # Qt can report a Windows LUID instead of a GUID. Resolve the live Qt
    # identifier, never trust the saved display name by itself.
    $bound = $prefs.current_network_interface
    if ($bound -isnot [string] -or [string]::IsNullOrWhiteSpace($bound)) {
        Stop-Sync 'No network interface is selected. Bind qBittorrent to your VPN adapter under Advanced.'
    }
    if (!$interfaces.Count -or @($interfaces | Where-Object { !$_ -or !$_.PSObject.Properties['value'] -or !$_.PSObject.Properties['name'] }).Count) {
        Stop-Sync 'The Web UI returned an incomplete interface list. Check qBittorrent and its Web API version.'
    }
    $selected = @($interfaces | Where-Object { $_.value -is [string] -and $_.value -ceq $bound })
    if ($selected.Count -ne 1) { Stop-Sync 'Saved network interface is missing or ambiguous. Bind qBittorrent to the selected VPN adapter in Advanced.' }
    if ($selected[0].name -isnot [string] -or $selected[0].name -ne $Mapping.Name) {
        Stop-Sync 'Wrong network interface. Bind qBittorrent to the selected VPN interface in Advanced.'
    }
    if ($prefs.current_interface_address -isnot [string] -or ($prefs.current_interface_address -and $prefs.current_interface_address -cne '0.0.0.0' -and $prefs.current_interface_address -ne $Mapping.IP)) {
        $oldIp=$newIp=$null
        if (!$RepairState -or $Session -isnot [hashtable] -or !$Session['Rebind'] -or $prefs.current_interface_address -isnot [string] -or
            ![Net.IPAddress]::TryParse($prefs.current_interface_address,[ref]$oldIp) -or $oldIp.AddressFamily -ne 'InterNetwork' -or
            ![Net.IPAddress]::TryParse($Mapping.IP,[ref]$newIp) -or $newIp.AddressFamily -ne 'InterNetwork') {
            Stop-Sync 'The optional bind IP is stale. Keep the VPN interface selected and update its IP in Advanced.'
        }
        if (!$InspectOnly) {
            if ($RepairState['LastRepair'] -and $RepairState.LastRepair.Elapsed.TotalMinutes -lt 5) {
                Stop-Sync 'Binding repair is cooling down. Confirm the VPN address under Advanced.'
            }
            $RepairState.LastRepair=[diagnostics.stopwatch]::StartNew()
            $form='json='+[Net.WebUtility]::UrlEncode((ConvertTo-Json @{current_interface_address=$newIp.ToString()} -Compress))
            Invoke-LocalApi $Session 'app/setPreferences' $form -State $RepairState -Mapping $Mapping
            return Get-SafePort $Session $Mapping
        }
    }
    return [int]$current
}

function Assert-SameMapping {
    param($State, $Expected)
    if ($State['Options'] -and $State.Options.Source -eq 'PMP') {
        # Validation cannot acquire or renew a mapping. The next authorized
        # watcher cycle handles renewal after fresh Web UI and tunnel checks.
        $vpn=Get-SourceTunnel $State.Options
        $lease=$State['Native']
        if (!$vpn -or !$lease -or ![object]::ReferenceEquals($lease,$Expected) -or
            ('{0}|{1}|{2}' -f $vpn.Id,$vpn.Name,$vpn.IP) -cne $lease.Key -or
            ![PortSyncLocal.Pmp]::Usable($lease.Start,$lease.Expires,[datetimeoffset]::UtcNow,$lease.Clock.Elapsed)) {
            Stop-Sync 'NAT-PMP lease expired or the VPN changed during sync. Waiting for a fresh check.'
        }
        return
    }
    $actual = Get-VerifiedMapping $State
    if (!$actual -or $actual.Key -ne $Expected.Key -or $actual.Port -ne $Expected.Port -or
        $actual.Expires -le [datetimeoffset]::UtcNow.AddSeconds(2)) {
        Stop-Sync 'VPN or mapping changed during sync. Check both applications before retrying.'
    }
}

function Sync-Mapping {
    param($Session, $State, $Mapping, [bool]$Preview)
    if ($Mapping.Port -eq $Session.Port) { Stop-Sync 'Forwarded port conflicts with the Web UI port.' }
    $old = if (!$Preview -and $State['Options'] -and $State.Options['Rebind']) { Get-SafePort $Session $Mapping $State }
        else { Get-SafePort $Session $Mapping }
    Assert-SameMapping $State $Mapping
    if ($old -eq $Mapping.Port) { return 'Port already matches.' }
    if ($Preview) { return "Dry run: would change the listening port from $old to $($Mapping.Port)." }
    $json = '{"listen_port":' + [string]$Mapping.Port + '}'
    $form = 'json=' + [Net.WebUtility]::UrlEncode($json)
    Invoke-LocalApi $Session 'app/setPreferences' $form -State $State -Mapping $Mapping
    $new = Get-SafePort $Session $Mapping
    Assert-SameMapping $State $Mapping
    if ($new -ne $Mapping.Port) { Stop-Sync 'qBittorrent did not confirm the new listening port.' }
    return 'Port updated and verified in qBittorrent preferences.'
}

function Assert-Platform {
    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Stop-Sync 'PowerShell language restrictions prevent loading the app. Contact your administrator.'
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop' -and
        (Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue) -lt 528040) {
        Stop-Sync 'Windows PowerShell requires .NET Framework 4.8 or newer. Install supported Windows updates first.'
    }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or ![Environment]::Is64BitProcess) {
        Stop-Sync 'Use 64-bit PowerShell on Windows.'
    }
}

function Start-PortSync {
    param([bool]$ReadOnly, [bool]$Preview, [bool]$Continuous, [int]$Port, [int]$WaitSeconds, [string]$Address='127.0.0.1',$Options=$null)
    Assert-Platform
    $session = $null
    try {
        if (!$ReadOnly) {
            $session = New-LocalSession $Port $Address
            Connect-LocalApi $session
        }
        $state = @{ Key=''; After=[datetimeoffset]::MinValue; Options=$Options }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $waiting = $false
        $last = ''
        $checked = [Diagnostics.Stopwatch]::StartNew()
        do {
            if ($waiting -and $timer.Elapsed.TotalSeconds -ge $WaitSeconds) {
                if ($Options -and $Options.Source -ne 'Proton') { Stop-Sync 'No fresh port. Check the selected VPN adapter and port source. Files must be updated after connection.' }
                Stop-Sync 'No fresh port. Check the Proton adapter, P2P server, port forwarding and log format.'
            }
            $mapping = Get-VerifiedMapping $state
            if (!$mapping) {
                if (!$waiting) {
                    $timer.Restart()
                    Write-Host 'Waiting for the selected VPN adapter and a current forwarded port...'
                    $waiting = $true
                    $last = ''
                }
            } else {
                if ($ReadOnly) { Write-Output $mapping.Port; return }
                $waiting = $false
                $identity = '{0}/{1}/{2}' -f $mapping.Key,$mapping.Port,$mapping.Expires.UtcDateTime.Ticks
                # Fixed assignments have no lease renewal to prompt another readback.
                if ($last -ne $identity -or ($Options -and $Options.Source -ne 'Proton' -and $checked.Elapsed.TotalSeconds -ge 15)) {
                    $checked.Restart()
                    Write-Host (Sync-Mapping $session $state $mapping $Preview)
                    $last = $identity
                }
                if (!$Continuous) { return }
            }
            Start-Sleep -Seconds 2
        } while ($true)
    } finally { Close-LocalSession $session }
}

# Automatic startup is opt-in. Manual modes never touch the saved profile.
function Get-StartupPaths {
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    $startup = [Environment]::GetFolderPath('Startup')
    if (!$base -or !$startup -or ![IO.Directory]::Exists($startup)) {
        Stop-Sync 'Windows user folders are unavailable.'
    }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Resolve-WatcherPaths $base $startup $sid
}

# Match the upstream launcher to prevent two watchers from running at sign-in.
function Get-UpstreamName { return 'ProtonPortSync' }

function Resolve-WatcherPaths([string]$base,[string]$startup,[string]$sid) {
    # Upgrade in place. Keep one startup entry, one profile and the existing rollback path.
    $upstream=Get-UpstreamName
    $old=Join-Path $base "$upstream-Hardened"
    $oldLink=Join-Path $startup "$upstream Hardened.lnk"
    $root=Join-Path $base 'qBitKeep'
    $shortcut=Join-Path $startup 'qBitKeep.lnk'
    $name='qBitKeep'
    if ([IO.File]::Exists($oldLink) -or [IO.File]::Exists((Join-Path $old 'login.dpapi'))) {
        if ([IO.File]::Exists($shortcut) -or [IO.File]::Exists((Join-Path $root 'login.dpapi'))) {
            Stop-Sync 'Both qBitKeep and an older installation exist. Check Startup and preserve both profiles before continuing.'
        }
        $root=$old
        $shortcut=$oldLink
        $name=$upstream
    }
    return @{
        Root = $root
        Script = Join-Path $root "$name.ps1"
        Desktop = Join-Path $root "$name.exe"
        Profile = Join-Path $root 'login.dpapi'
        State = Join-Path $root 'state.txt'
        Shortcut = $shortcut
        Legacy = Join-Path $startup "$upstream.vbs"
        Signal = "Local\$upstream-Hardened-$sid"
    }
}

function New-WatcherOptions {
    param([string]$Port,[string]$Address='127.0.0.1',[string]$Interval='5',[bool]$Hide=$false,[bool]$Motion=$true,[bool]$Alerts=$true,
        [string]$Source='Proton',[string]$Adapter='',[string]$FixedPort='0',[string]$PortFile='',
        [string]$MaxAge='120',[ValidateRange(0,511)][int]$Skip=0,[bool]$Paused=$false,[switch]$PortOnlyMode,
        [string]$ClientPath='', [string]$ClientHash='', [bool]$Restart=$false, [bool]$Rebind=$false, [string]$Gateway='')
    if ($Port -cnotmatch '\A[1-9][0-9]{3,4}\z' -or [int]$Port -lt 1024 -or [int]$Port -gt 65535) {
        Stop-Sync 'Enter the Web UI port as a number from 1024 to 65535.'
    }
    if ($Interval -cnotmatch '\A(?:[2-9]|10)\z') { Stop-Sync 'Enter a check interval from 2 to 10 seconds.' }
    if ($Source -cnotin @('Proton','Fixed','File','Backups','PIA','PMP')) { Stop-Sync 'Choose a supported port source.' }
    if ($Source -in @('Fixed','File','PIA','PMP')) {
        if (!$Adapter -or $Adapter.Length -gt 128 -or $Adapter.Trim() -cne $Adapter -or $Adapter -match '[\p{Cc}\p{Cf}]') {
            Stop-Sync 'Enter the exact Windows name of your VPN network adapter.'
        }
    } else { $Adapter='' }
    if ($Source -eq 'PMP' -and (!$FixedPort -or $FixedPort -ceq '0')) {
        $FixedPort=0
    } elseif ($Source -in 'Fixed','PMP') {
        if ($FixedPort -cnotmatch '\A[1-9][0-9]{3,4}\z' -or [int]$FixedPort -lt 1024 -or [int]$FixedPort -gt 65535) {
            Stop-Sync 'Enter the fixed port assigned by your VPN, from 1024 to 65535.'
        }
        if (!$PortOnlyMode -and [int]$Port -eq [int]$FixedPort) { Stop-Sync 'Choose different ports for the Web UI and the VPN forward.' }
    } else { $FixedPort=0 }
    if ($Source -ne 'PMP') { $Gateway='' }
    if ($Source -eq 'File') {
        Validate-PortPath $PortFile
        if ($MaxAge -cnotmatch '\A[1-9][0-9]{1,3}\z' -or [int]$MaxAge -lt 15 -or [int]$MaxAge -gt 3600) {
            Stop-Sync 'The provider file expiry must be 15 to 3600 seconds.'
        }
    } elseif ($Source -eq 'PMP') {
        $PortFile=''
        if (!(Test-PmpGateway $Gateway)) { Stop-Sync 'Enter the private IPv4 address of the NAT-PMP gateway inside your VPN tunnel.' }
        $MaxAge=120
    } else { $PortFile=''; $MaxAge=120 }
    if ($ClientPath -or $ClientHash) {
        if ($ClientPath -notmatch '\A[A-Za-z]:\\.+\\qbittorrent\.exe\z' -or $ClientPath.Length -gt 248 -or $ClientHash -cnotmatch '\A[A-F0-9]{64}\z') {
            Stop-Sync 'Invalid portable client pin. Reinstall with the trusted local executable.'
        }
        if ($Restart) { Stop-Sync 'Automatic restart is only supported for the standard installation.' }
    }
    Initialize-BackupEngine
    if (($Skip -band [int][PortSyncLocal.WebExceptionFlags]::WhitelistScope) -and !($Skip -band [int][PortSyncLocal.WebExceptionFlags]::WebUIWhitelist)) { Stop-Sync 'WhitelistScope also requires WebUIWhitelist.' }
    if ($Source -eq 'Backups') { $Paused=$true; $Skip=0 }
    return @{Port=[int]$Port; Address=(ConvertTo-WebBinding $Address); Interval=[int]$Interval; Hide=$Hide; Motion=$Motion; Alerts=$Alerts
        Source=$Source;Adapter=$Adapter;FixedPort=[int]$FixedPort;PortFile=$PortFile;MaxAge=[int]$MaxAge;Skip=$Skip;Paused=$Paused
        Gateway=$Gateway;ClientPath=$ClientPath;ClientHash=$ClientHash;Restart=$Restart;Rebind=$Rebind}
}

function Get-ProfileHeader($Options) {
    # One bounded, versioned JSON object followed by a newline and the login form.
    # Canonical ASCII envelope keeps credential delimiters unambiguous.
    $fields=[ordered]@{}
    foreach ($key in 'Port','Address','Interval','Hide','Motion','Alerts','Source','Adapter','FixedPort',
        'PortFile','Gateway','MaxAge','Skip','Paused','ClientPath','ClientHash','Restart','Rebind') {
        $fields[$key]=$Options[$key]
    }
    $json=ConvertTo-Json $fields -Compress -Depth 2
    return 'v6|'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}

# Read-only migration checks for the old pipe-delimited formats.
function Get-LegacyHeader {
    param($Options)
    if ($Options['ClientPath'] -or $Options['Restart'] -or $Options['Rebind']) {
        $basic=$Options.Clone()
        $basic.Restart=$basic.Rebind=$false
        $basic.ClientHash=$basic.ClientPath=''
        $pathText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Options.ClientPath))
        return (@('v5',$pathText,$Options.ClientHash,[int]$Options.Restart,[int]$Options.Rebind,(Get-LegacyHeader $basic)) -join '|')
    }
    if ($Options['Source'] -and ($Options.Source -ne 'Proton' -or $Options.Paused -or $Options.Skip)) {
        $adapterText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Options.Adapter))
        $pathText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($(if ($Options.Source -eq 'PMP') { $Options.Gateway } else { $Options.PortFile })))
        return (@('v4',$Options.Port,$Options.Address,$Options.Interval,[int]$Options.Hide,[int]$Options.Motion,
            [int]$Options.Alerts,$Options.Source,$adapterText,$Options.FixedPort,$pathText,$Options.MaxAge,
            $Options.Skip,[int]$Options.Paused) -join '|')
    }
    $header='v2|{0}|{1}|{2}|{3}|{4}' -f $Options.Port,$Options.Address,$Options.Interval,[int]$Options.Hide,[int]$Options.Motion
    if ($Options.ContainsKey('Alerts') -and !$Options.Alerts) { return 'v3'+$header.Substring(2)+'|0' }
    return $header
}

function Protect-ProfileBytes {
    param([byte[]]$Bytes)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    return ,([Security.Cryptography.ProtectedData]::Protect($Bytes, $null, 'CurrentUser'))
}

function Protect-Login {
    param([byte[]]$Form, [int]$Port, $Options)
    if (!$Options) { $Options=New-WatcherOptions $Port }
    $prefix=[Text.Encoding]::UTF8.GetBytes((Get-ProfileHeader $Options) + "`n")
    $bytes=[byte[]]::new($prefix.Length+$Form.Length)
    $prefix.CopyTo($bytes,0)
    $Form.CopyTo($bytes,$prefix.Length)
    try { return ,(Protect-ProfileBytes $bytes) }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Read-LoginBytes {
    param([byte[]]$Plain, [switch]$HeaderOnly)
    # Check field boundaries without materializing the form during startup or edits.
    $split = [Array]::IndexOf($Plain,[byte]10)
    $amp = [Array]::IndexOf($Plain,[byte]38)
    $none=($split -gt 0 -and $Plain.Length -eq $split+1)
    if ($split -lt 4 -or $split -gt 8192 -or (!$none -and ($amp -lt ($split + 11) -or $Plain.Length -lt ($amp + 11) -or
        [Array]::LastIndexOf($Plain,[byte]38) -ne $amp -or
        [Array]::LastIndexOf($Plain,[byte]10) -ne $split -or $Plain -contains [byte]13 -or
        [Text.Encoding]::ASCII.GetString($Plain, $split+1, 9) -cne 'username=' -or
        [Text.Encoding]::ASCII.GetString($Plain, $amp, 10) -cne '&password='))) {
        Stop-Sync 'Invalid saved login. Run -Install again.'
    }
    $header=[Text.Encoding]::ASCII.GetString($Plain,0,$split)
    try {
        if ($header.StartsWith('v6|')) {
            Initialize-BackupEngine
            $values=[PortSyncLocal.ProfileHeader]::Decode($header)
            $options=New-WatcherOptions @values
            # Reject ignored fields or coerced values. JSON order and escaping
            # depend on the host, so compare the decoded scalars.
            foreach ($field in $values.Keys) {
                if (![object]::Equals($values[$field],$options[$field])) { throw 'Bad profile' }
            }
        } else {
            $originalHeader=$header
            $extras=@{}
            if ($header.StartsWith('v5|')) {
                $prefix=$header -csplit '\|',6
                if ($prefix.Length -ne 6) { throw 'Bad profile' }
                $extras=@{ClientPath=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($prefix[1]))
                    ClientHash=$prefix[2];Restart=$prefix[3] -ceq '1';Rebind=$prefix[4] -ceq '1'}
                $header=$prefix[5]
            }
            if ($header.StartsWith('v4|')) {
                $fields=$header.Split([char]124)
                if ($fields.Length -ne 14) { throw 'Bad profile' }
                $utf=[Text.UTF8Encoding]::new($false,$true)
                $nic=$utf.GetString([Convert]::FromBase64String($fields[8]))
                $path=$utf.GetString([Convert]::FromBase64String($fields[10]))
                $gateway=if ($fields[7] -eq 'PMP') { $path } else { '' }
                $options=New-WatcherOptions $fields[1] $fields[2] $fields[3] ($fields[4] -eq '1') ($fields[5] -eq '1') ($fields[6] -eq '1') $fields[7] $nic $fields[9] $path $fields[11] $fields[12] ($fields[13] -eq '1') -Gateway $gateway
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } elseif ($header -cmatch '\A[0-9]{4,5}\z') {
                # Original port-only header. Preserve the loopback-only default.
                $options=New-WatcherOptions $header
            } elseif ($header -cmatch '\Av3\|([0-9]+)\|([0-9.*]+)\|([0-9]+)\|([01])\|([01])\|0\z') {
                $options=New-WatcherOptions $Matches[1] $Matches[2] $Matches[3] ($Matches[4] -eq '1') ($Matches[5] -eq '1') $false
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } elseif ($header -cmatch '\Av2\|([0-9]+)\|([0-9.*]+)\|([0-9]+)\|([01])\|([01])\z') {
                $options=New-WatcherOptions $Matches[1] $Matches[2] $Matches[3] ($Matches[4] -eq '1') ($Matches[5] -eq '1')
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } else { throw 'Bad profile' }
            if ($extras.Count) {
                foreach ($field in $extras.Keys) { $options[$field]=$extras[$field] }
                $options=New-WatcherOptions @options
                if ((Get-LegacyHeader $options) -cne $originalHeader) { throw 'Bad profile' }
            }
        }
    } catch { Stop-Sync 'Invalid saved Web UI settings. Run -Install again.' }
    if ((!$none -and $options.Source -eq 'Backups') -or
        ($none -and $options.Source -ne 'Backups' -and !($options.Skip -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin))) { Stop-Sync 'Invalid saved login. Run -Install again.' }
    $login = @{ Port=$options.Port; Options=$options }
    if (!$HeaderOnly) {
        $login.Form=[byte[]]::new($Plain.Length-$split-1)
        [Array]::Copy($Plain,$split+1,$login.Form,0,$login.Form.Length)
    }
    return $login
}

function Read-ProfileBytes {
    param($Paths)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    if ([IO.FileInfo]::new($Paths.Profile).Length -gt 65536) {
        Stop-Sync 'Unexpected saved login size. Run -Install again.'
    }
    Initialize-BackupEngine
    $cipher = [PortSyncBackup.CopyJob]::ReadPrivate($Paths.Profile,65536)
    return ,([Security.Cryptography.ProtectedData]::Unprotect($cipher, $null, 'CurrentUser'))
}

function Read-Login {
    param($Paths, [switch]$HeaderOnly)
    $plain=Read-ProfileBytes $Paths
    try { return Read-LoginBytes $plain -HeaderOnly:$HeaderOnly }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
}

function Set-ProfileOptions {
    param($Paths,$Current,$Next)
    Assert-InstallPaths $Paths
    $plain=Read-ProfileBytes $Paths
    $updated=$null
    try {
        $prior=(Read-LoginBytes $plain -HeaderOnly).Options
        if ((Get-ProfileHeader $prior) -cne (Get-ProfileHeader $Current)) {
            Stop-Sync 'Another session changed these settings. Restart the watcher.'
        }
        $start=[Array]::IndexOf($plain,[byte]10)
        if ($start -eq $plain.Length-1 -and $Next.Source -ne 'Backups' -and !($Next.Skip -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin)) {
            Stop-Sync 'Enable login in qBittorrent and use General > Update Web UI login before requiring a saved login.'
        }
        $header=[Text.Encoding]::ASCII.GetBytes((Get-ProfileHeader $Next))
        $updated=[byte[]]::new($header.Length+$plain.Length-$start)
        [Array]::Copy($header,$updated,$header.Length)
        [Array]::Copy($plain,$start,$updated,$header.Length,$plain.Length-$start)
        $blob=Protect-ProfileBytes $updated
    } finally {
        [Array]::Clear($plain,0,$plain.Length)
        if ($updated) { [Array]::Clear($updated,0,$updated.Length) }
    }
    Write-ProtectedProfile $Paths $blob
}

function Write-ProtectedProfile($Paths,[byte[]]$blob) {
    Initialize-BackupEngine
    Assert-InstallPaths $Paths
    if ($blob.Length -gt 65536) { Stop-Sync 'Settings would exceed the saved profile size limit.' }
    # Replace the encrypted file atomically. Never write a plaintext copy.
    [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Profile,$blob)
}

function Get-SetupLogin {
    param([int]$Port,$Options,[Management.Automation.PSCredential]$Credentials=$null)
    if (!$Options) { $Options=New-WatcherOptions $Port }
    if ($Options.Source -eq 'Backups') { return ,(Protect-Login ([byte[]]::new(0)) $Port $Options) }
    $vpn = Get-SourceTunnel $Options
    if (!$vpn -and $Options.Source -ne 'Proton') { Stop-Sync 'Connect the selected VPN. Check its exact Windows adapter name and ensure it has one usable IPv4 address.' }
    if (!$vpn) { Stop-Sync 'For setup only, connect Proton VPN to a P2P server first.' }
    $session = New-LocalSession $Port $Options.Address
    $session.Pin=$Options
    $session.Skip=$Options.Skip
    $form=$null
    try {
        Invoke-LocalApi $session 'app/preferences' -Probe
        if ($session['Anonymous']) {
            if ($Credentials) { Stop-Sync 'This PC is exempt from login. Require login in qBittorrent before updating the saved password.' }
            $null=Get-SafePort $session $vpn
            return ,(Protect-Login ([byte[]]::new(0)) $Port $Options)
        }
        $form = if ($Credentials) { ConvertTo-LoginForm $Credentials.UserName $Credentials.Password } else { Read-LoginForm }
        Invoke-LocalApi $session 'auth/login' $form
        $null = Get-SafePort $session $vpn
        return ,(Protect-Login $form $Port $Options)
    } finally {
        if ($null -ne $form) { [Array]::Clear($form,0,$form.Length) }
        Close-LocalSession $session
    }
}

function New-WatchState {
    param($Options)
    if (!$Options) { $Options=New-WatcherOptions 8080 }
    return @{
        Options = $Options
        Tunnel = @{ Options=$Options; Key=''; Name=''; After=[datetimeoffset]::MinValue }
        Started = [datetimeoffset]::UtcNow
        Peer = $null
        Forwarded = 0
        Listening = 0
        Expires = [datetimeoffset]::MinValue
        VerifiedAt = $null
        Session = $null
        Last = ''
        Owner = ''
        Delay = $Options.Interval
        Failures = 0
        AccessIssue = $null
        LoginReason = ''
        RetryLoginAfter = [datetimeoffset]::MinValue
        Blocked = $false
        Code = ''
    }
}

function Reset-WatchSession {
    param($Worker)
    Close-LocalSession $Worker.Session
    $Worker.Peer = $null
    if ($Worker['RestartPolicy']) { $Worker.RestartPolicy.Interrupt() }
    $Worker.SampleClock=$null
    $Worker.Session = $null
    $Worker.Last = ''
    $Worker.Listening = 0
    $Worker.Forwarded = 0
    $Worker.Expires = [datetimeoffset]::MinValue
}

function Get-ClientIdentity {
    $sessionId = Get-CurrentSessionId
    $all = [Diagnostics.Process]::GetProcessesByName('qbittorrent')
    if (!$all.Length) { return }
    try {
        $apps = @(foreach ($p in $all) { if ($p.SessionId -eq $sessionId) { $p } })
        if ($apps.Count -gt 1) { Stop-Sync 'Multiple qBittorrent processes are running in this session. Leave just the intended instance open.' }
        if ($apps.Count -eq 1) {
            try { return ('{0}/{1}' -f $apps[0].Id,$apps[0].StartTime.Ticks) }
            catch { Stop-Sync 'Cannot inspect qBittorrent startup time. Run both apps in the same Windows account without elevation.' }
        }
    } finally {
        foreach ($p in $all) { if ($p -is [IDisposable]) { $p.Dispose() } }
    }
}

function New-NetworkPulse {
    # Native event threads have no PowerShell runspace. Only signal the worker.
    Initialize-BackupEngine
    return [PortSyncDesktop.NetworkPulse]::new()
}

function Test-QuickSync($Worker) {
    return !$Worker.Options.Paused -and !$Worker.Blocked -and !$Worker.Failures -and
        [datetimeoffset]::UtcNow -ge $Worker.RetryLoginAfter
}

function Get-PeerSample($Session,[int]$Port) {
    # Optional, read-only and local. Never retain transfer totals or server text.
    $label='Unavailable'
    try {
        $info=Invoke-LocalApi $Session 'transfer/info'
        if ($info -is [pscustomobject] -and $info.connection_status -is [string]) {
            switch -CaseSensitive ($info.connection_status) {
                'connected'    { $label='Connected' }
                'firewalled'   { $label='Firewalled' }
                'disconnected' { $label='Disconnected' }
            }
        }
    } catch {}
    return @{Label=$label; At=[datetimeoffset]::UtcNow; Port=$Port}
}


function Invoke-WatchCycle {
    param($Worker, $Paths, [int]$Port, $Stop=$null)
    $Worker.AccessIssue=$null
    $Worker.Delay = $Worker.Options.Interval
    if ($Worker.Blocked) {
        $Worker.Delay=30
        return ('Login rejected. '+$Worker.LoginReason+' Update the Web UI login in Settings.').Trim()
    }
    if ($Worker.Options.Paused) {
        $Worker.Delay=60
        return 'Port sync paused.'
    }
    $Worker.Forwarded = 0
    $Worker.Expires = [datetimeoffset]::MinValue
    $remaining=($Worker.RetryLoginAfter-[datetimeoffset]::UtcNow).TotalSeconds
    if ($remaining -gt 0) {
        $Worker.Delay=[int][math]::Min(60.0,[math]::Ceiling($remaining))
        return 'Web UI login temporarily limited. Next attempt at '+$Worker.RetryLoginAfter.ToLocalTime().ToString('HH:mm:ss')+'.'
    }
    try {
        $stage='checking qBittorrent in this session'
        $owner = Get-ClientIdentity
        if (!$owner -or $owner -ne $Worker.Owner) {
            Reset-WatchSession $Worker
            $Worker.Owner = [string]$owner
        }
        if (!$owner) {
            $Worker.Tunnel.Native=$null
            $Worker.Tunnel.Key = ''
            return 'Waiting for qBittorrent.'
        }
        $stage=if ($Worker.Options.Source -eq 'Proton') { 'reading the Proton adapter and client log' }
            else { 'checking the configured VPN adapter and port source' }
        $previousTunnel = $Worker.Tunnel.Key
        $pmp=$Worker.Options.Source -eq 'PMP'
        $Worker.Tunnel.Preflight=$pmp
        try { $mapping = Get-VerifiedMapping $Worker.Tunnel }
        finally { $Worker.Tunnel.Preflight=$false }
        if ($Worker.Session -and $previousTunnel -ne $Worker.Tunnel.Key) {
            Reset-WatchSession $Worker
        }
        $now = [datetimeoffset]::UtcNow
        if (!$mapping) {
            $Worker.Last = ''
            # Short renewal gaps are normal. Do not leave a live Web UI session
            # indefinitely when forwarding stops with the adapter still up.
            if ($Worker.Session -and (!$Worker.VerifiedAt -or $now -lt $Worker.VerifiedAt -or
                ($now - $Worker.VerifiedAt).TotalSeconds -ge 90)) { Reset-WatchSession $Worker }
            if (!$Worker.Tunnel.Key) {
                Reset-WatchSession $Worker
                if ($Worker.Options.Source -ne 'Proton') { return 'Waiting for the selected VPN adapter.' }
                return 'Waiting for Proton VPN.'
            }
            if ($Worker.Options.Source -ne 'Proton') { return 'Waiting for a current provider port.' }
            return 'Waiting for a fresh Proton port refresh.'
        }
        # Never publish a preflight as a lease, even on an error or timeout.
        if (!$pmp -or $mapping.Expires -ne [datetimeoffset]::MaxValue) {
            $Worker.Forwarded = $mapping.Port
            $Worker.Expires = $mapping.Expires
        }
        $Worker.Tunnel.Name = $mapping.Name
        $id = '{0}/{1}/{2}' -f $mapping.Key,$mapping.Port,$mapping.Expires.UtcDateTime.Ticks
        # Limit caching to 15 s. At slower intervals refresh before the
        # next poll could overrun the independent 20-second UI expiry.
        $cacheSeconds=[math]::Min(15,19-$Worker.Options.Interval)
        # A changed lease always forces a full binding and preference check.
        if ($id -eq $Worker.Last -and $Worker.Session -and $Worker.VerifiedAt -and
            $now -ge $Worker.VerifiedAt -and ($now - $Worker.VerifiedAt).TotalSeconds -lt $cacheSeconds) {
            return 'Port verified.'
        }
        if ($mapping.Expires -le $now.AddSeconds(2)) {
            $Worker.Last = ''
            if ($Worker.Options.Source -ne 'Proton') { return 'Waiting for a current provider port.' }
            return 'Waiting for a fresh Proton port refresh.'
        }
        if (!$Worker.Session) {
            $stage='opening the local Web UI listener'
            $Worker.Session = New-LocalSession $Port $Worker.Options.Address
            $Worker.Session.Owner = $owner
            $Worker.Session.Pin=$Worker.Options
            $Worker.Session.Skip=$Worker.Options.Skip
            Invoke-LocalApi $Worker.Session 'app/preferences' -Probe
            if (!$Worker.Session['Anonymous']) {
                $stage='decrypting the saved login for this Windows account. Run -Install if the profile was moved'
                $profileData = Read-Login $Paths
                try {
                    if ($profileData.Port -ne $Port -or $profileData.Options.Address -cne $Worker.Options.Address) {
                        Stop-Sync 'Saved endpoint changed. Restart the watcher.'
                    }
                    if (!$profileData.Form) { Stop-Sync 'The Web UI now requires login. Use Settings > General > Update Web UI login.' }
                    $stage='signing in to the qBittorrent Web UI'
                    Invoke-LocalApi $Worker.Session 'auth/login' $profileData.Form
                } finally {
                    if ($profileData.Form -is [byte[]]) { [Array]::Clear($profileData.Form,0,$profileData.Form.Length) }
                    $profileData = $null
                }
            }
        }
        $stage='checking Web UI preferences, VPN binding and listening port'
        $Worker.Session.Rebind=$Worker.Options.Rebind
        if ($pmp) {
            $Worker.Tunnel.Listening=Get-SafePort $Worker.Session $mapping $Worker.Tunnel -InspectOnly
            $Worker.Tunnel.Authorized=$mapping.Key
            try { $lease=Get-VerifiedMapping $Worker.Tunnel } finally { $Worker.Tunnel.Authorized=$false }
            if (!$lease -or $lease.Key -ne $mapping.Key) { Stop-Sync 'NAT-PMP tunnel changed. Waiting for a fresh lease.' }
            $mapping=$lease
            $Worker.Forwarded=$lease.Port
            $Worker.Expires=$mapping.Expires
            $id='{0}/{1}/{2}' -f $mapping.Key,$mapping.Port,$mapping.Expires.UtcDateTime.Ticks
        }
        $null = Sync-Mapping $Worker.Session $Worker.Tunnel $mapping $false
        # Sync-Mapping returns only after observing a matching listening port.
        if ($Worker.Options.Restart -and (!$Worker['SampleClock'] -or $Worker.SampleClock.Elapsed.TotalSeconds -ge 30)) {
            $Worker.SampleClock=[Diagnostics.Stopwatch]::StartNew()
            $Worker.Peer=Get-PeerSample $Worker.Session $mapping.Port
            if (Test-RestartDue $Worker $Worker.Peer.Label) {
                Invoke-ClientRestart $Worker $mapping $Stop
                Reset-WatchSession $Worker
                return 'Requested one clean restart. Waiting for qBittorrent.'
            }
        }
        $verifiedAt = [datetimeoffset]::UtcNow
        if ($verifiedAt -lt $now -or $verifiedAt -ge $mapping.Expires) {
            $Worker.Last = ''
            if ($Worker.Options.Source -ne 'Proton') { return 'Waiting for a current provider port.' }
            return 'Waiting for a fresh Proton port refresh.'
        }
        $Worker.Listening = $mapping.Port
        $Worker.VerifiedAt = $verifiedAt
        $Worker.Last = $id
        $Worker.Failures = 0
        return 'Port verified.'
    } catch {
        if ('PortSyncLocal.Diagnostics' -as [type]) { [PortSyncLocal.Diagnostics]::Record('Poll',$_.Exception) }
        $reason = "Check failed while $stage. Retrying automatically."
        $Worker.AccessIssue=$_.Exception.Data['AccessIssue']
        if ($_.Exception.Data['PortSync']) { $reason = $_.Exception.Message -replace '^qBitKeep: ','' }
        if ($Worker.Session -and $Worker.Session['LoginLimited']) {
            Reset-WatchSession $Worker
            $Worker.RetryLoginAfter=[datetimeoffset]::UtcNow.AddMinutes(15)
            $Worker.Delay=60
            return 'Web UI login temporarily limited. Next attempt at '+$Worker.RetryLoginAfter.ToLocalTime().ToString('HH:mm:ss')+'.'
        }
        if ($Worker.Session -and $Worker.Session.Rejected) {
            $Worker.Blocked = $true
            $Worker.LoginReason=if ($_.Exception.Data['PortSync']) { $reason } else { 'Check the Web UI password, cookie settings and temporary ban list.' }
            $reason = 'Login rejected. '+$Worker.LoginReason+' Update the Web UI login in Settings.'
        }
        Reset-WatchSession $Worker
        $Worker.Failures = [Math]::Min([int]$Worker.Failures + 1, 5)
        $Worker.Delay = @(5,10,20,40,60)[$Worker.Failures-1]
        return $reason
    }
}

function Set-WatchState {
    param($Worker, $Paths, [string]$Text)
    if ($Text -ceq 'Port verified.' -and $Worker.Options.Source -in @('Fixed','File')) {
        $Text='Ports match. Provider forwarding unconfirmed.'
    }
    if ($Text -eq $Worker.Code) { return }
    # A single current message, with no history, addresses, ports or credentials.
    Initialize-BackupEngine
    [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.State,[Text.Encoding]::UTF8.GetBytes($Text))
    $Worker.Code = $Text
    Write-Host $Text
}

function Open-WatchSignal {
    param($Paths)
    try { return [Threading.EventWaitHandle]::OpenExisting($Paths.Signal) }
    catch [Threading.WaitHandleCannotBeOpenedException] { return $null }
}

function Test-Watcher {
    param($Paths)
    $handle = Open-WatchSignal $Paths
    if (!$handle) { return $false }
    $handle.Dispose()
    return $true
}

function Stop-Watcher {
    param($Paths)
    $handle = Open-WatchSignal $Paths
    if (!$handle) { return }
    try { $null = $handle.Set() } finally { $handle.Dispose() }
    $wait = [Diagnostics.Stopwatch]::StartNew()
    while (Test-Watcher $Paths) {
        if ($wait.Elapsed.TotalSeconds -gt 45) { Stop-Sync 'Watcher is still closing. Wait, then retry.' }
        Start-Sleep -Milliseconds 250
    }
}

function Wait-DesktopExit($Paths) {
    if (!$Paths.ContainsKey('Desktop') -or ![IO.File]::Exists($Paths.Desktop)) { return }
    $apps=@(Get-Process -Name ([IO.Path]::GetFileNameWithoutExtension($Paths.Desktop)) -ErrorAction SilentlyContinue)
    try {
        foreach ($app in $apps) {
            if ($app.Path -eq $Paths.Desktop -and !$app.WaitForExit(10000)) {
                Stop-Sync 'The desktop host is still closing. Wait for the watcher to exit before upgrading or removing it.'
            }
        }
    } finally { foreach ($app in $apps) { $app.Dispose() } }
}

function Get-WatchState {
    param($Paths)
    if ([IO.File]::Exists($Paths.State)) {
        # Allow the worker to atomically replace the file during -Status and startup.
        Initialize-BackupEngine
        $stream = [PortSyncBackup.CopyJob]::OpenShared($Paths.State)
        try {
            if ($stream.Length -gt 4096) { Stop-Sync 'Unexpected local status file size.' }
            $reader = [IO.StreamReader]::new($stream)
            try { return $reader.ReadToEnd() }
            finally { $reader.Dispose() }
        } finally { $stream.Dispose() }
    }
    return 'Starting.'
}

# Publish a new display-only snapshot after each poll. Do not share the session,
# raw log, credentials, IP addresses, or the mutable watcher with the UI thread.
function New-TraySnapshot {
    param($Worker, [string]$Message, [int]$Port)
    $now = [datetimeoffset]::UtcNow
    $Message=$Message -replace '^qBitKeep: ',''
    $fresh = $Worker.Expires -gt $now
    # The UI must independently drop a cached match if the worker stalls.
    $validUntil = $Worker.Expires
    if ($Worker.VerifiedAt -and $Worker.VerifiedAt.AddSeconds(20) -lt $validUntil) {
        $validUntil = $Worker.VerifiedAt.AddSeconds(20)
    }
    $confirmed = $Message -ceq 'Port verified.' -and !$Worker.Blocked -and $fresh -and
        $Worker.VerifiedAt -and $Worker.VerifiedAt -le $now -and $now -lt $validUntil -and
        $Worker.Owner -and $Worker.Last -and $Worker.Tunnel.Key -and
        $Worker.Forwarded -gt 0 -and $Worker.Listening -eq $Worker.Forwarded
    if (!$confirmed -and $Message -ceq 'Port verified.') {
        $Message = 'Waiting for fresh port confirmation.'
    }
    # Normal startup order varies. Never mute a login, binding or other error.
    $starting=!$Worker.VerifiedAt -and $now -ge $Worker.Started -and $now -lt $Worker.Started.AddSeconds(60) -and
        $Message -in @('Waiting for the selected VPN adapter.','Waiting for a current provider port.',
                       'Waiting for Proton VPN.','Waiting for a fresh Proton port refresh.')
    $access=if ($Worker['AccessIssue'] -and $Message -ceq $Worker.AccessIssue.Text) { $Worker.AccessIssue }
    $detail = $Message
    $summary = 'Checking local settings'
    if ($Worker.Options.Paused) {
        $summary='Port sync paused'
        $detail=if ($Worker.Options.Source -eq 'Backups') { 'Backups only. Run -Install with Web UI settings to enable port sync.' } else { 'Resume port sync in Settings. Backup scheduling is independent.' }
    } elseif ($Message -eq 'Waiting for the selected VPN adapter.') {
        $summary='Waiting for VPN adapter'
        $detail='Check the adapter name in Settings. Connect your VPN and confirm that it has one usable IPv4 address.'
    } elseif ($Message -eq 'Waiting for a current provider port.') {
        $summary='Waiting for a current port'
        $detail='A local port file must be refreshed after connecting and before its expiry. Check the provider helper.'
    } elseif ($confirmed -and $Worker.Options.Source -ne 'Proton') {
        $summary='Ports match'
        $detail=switch ($Worker.Options.Source) {
            'PMP' { 'VPN gateway granted TCP and UDP leases. Local port and adapter verified.' }
            'PIA' { 'PIA reported this port. Local port and adapter verified.' }
            default { 'qBittorrent matches the selected port. Forwarding at the provider is unconfirmed.' }
        }
    } elseif ($confirmed) {
        $summary = 'Proton VPN and qBittorrent use the same port.'
        $detail = $summary
    } elseif ($Message -like 'Web UI login temporarily limited.*') {
        $summary='Waiting for login limit'
        $detail=$Message
    } elseif ($Worker.Blocked) {
        $summary = 'Login required'
        $detail = if ($Worker.LoginReason) { $Message } else { 'Update the Web UI login in Settings or run -Install with your Web UI port.' }
    } elseif ($Message -eq 'Waiting for qBittorrent.') {
        $summary = 'Waiting for qBittorrent'
        $detail = 'Open one copy of qBittorrent. Sync will start automatically.'
    } elseif ($Message -eq 'Waiting for Proton VPN.') {
        $summary = 'Waiting for Proton VPN'
        $detail = 'Connect to a P2P server with port forwarding enabled. Sync will resume automatically.'
    } elseif ($Message -eq 'Waiting for a fresh Proton port refresh.') {
        $summary = 'Waiting for a port'
        $detail = 'Waiting for a fresh lease. If this persists, check Proton VPN port forwarding and reconnect to a P2P server.'
    } elseif ($access) {
        $summary=$access.Title
        $detail=$access.Text+" Retry in $($Worker.Delay) s."
    } elseif ($Worker.Failures) {
        $summary=if ($Message -like '*Web UI*') { 'Web UI check failed' }
            elseif ($Message -match 'Proton|VPN|port file') { 'VPN check failed' }
            elseif ($Message -like '*qBittorrent*') { 'Client check failed' }
            else { 'Automatic retry scheduled' }
        $detail=($Message -replace '^qBitKeep: ','')+" Retry in $($Worker.Delay) s."
    }
    if (!$confirmed) {
        $validUntil = $Worker.Expires
        # Never let a stalled check leave an unverified port available to copy indefinitely.
        if ($validUntil -gt $now.AddSeconds(20)) { $validUntil=$now.AddSeconds(20) }
    }
    $last = if ($Worker.VerifiedAt) { $Worker.VerifiedAt.ToLocalTime().ToString('MMM d, HH:mm:ss') } else { 'Not yet' }
    $adapter = if ($Worker.Tunnel.Key -and $Worker.Tunnel.Name) { $Worker.Tunnel.Name } else { 'Not confirmed' }
    $client = if ($Worker.Owner) { 'Running' } else { 'Not detected' }
    if ($Worker.Blocked) { $adapter = $client = 'Checks paused' }
    $forwarded = if ($fresh -and $Worker.Forwarded -and $Worker.Tunnel.Key -and !$Worker.Blocked) { [string]$Worker.Forwarded } else { '--' }
    $listening = if ($confirmed) { [string]$Worker.Listening } else { '--' }
    $web = if ($Worker.Blocked) { 'Paused' } elseif (!$Port) { 'Starting' }
        elseif ($Worker.Options.Address -eq '*') { "All interfaces / $Port" }
        elseif ($Worker.Options.Address -eq '127.0.0.1') { "Local port $Port" }
        else { "Adapter port $Port" }
    if ($Worker.Options.Paused) { $web=$adapter=$client='Paused' }
    $poll = if ($Worker.Options.Paused) { 'Paused' } elseif ($Worker.Blocked) { 'Paused until setup' } else { "Every $($Worker.Delay) s" }
    return @{
        Verified=[bool]$confirmed; Expires=$validUntil; Checked=$now
        AccessIssue=$access; CanSync=(Test-QuickSync $Worker)
        Peer=$(if ($confirmed) { $Worker.Peer })
        Idle=(!$Worker.Blocked -and !$Worker.Options.Paused -and ($starting -or $Message -in @('Starting.','Waiting for qBittorrent.','Checking new settings...')))
        Status=$detail; Summary=$summary; Tip=$(if ($access) { Get-TrayTip $access.Title } elseif ($confirmed -and $Worker.Options.Source -ne 'Proton') { 'qBitKeep - Ports match' } else { Get-TrayTip $Message }); Adapter=$adapter; Client=$client
        Forwarded=$forwarded; Listening=$listening; Web=$web; Poll=$poll
        LastCheck=$now.ToLocalTime().ToString('HH:mm:ss'); LastVerified=$last
    }
}

# The UI thread opts into native monitor pixels before any HWND is created.
# Keep all native calls and artwork self-contained, with no downloaded assets.
function Initialize-TrayGraphics {
    Initialize-BackupEngine

}

function Get-TrayArtwork {
    param([bool]$Verified=$false,[int]$Size=16)
    Initialize-TrayGraphics
    return ,([PortSyncDesktop.Native]::Artwork($Verified,$Size))
}

function Initialize-BackupEngine {
    if ('PortSyncBackup.CopyJob' -as [type]) { return }
    # bundle: Storage.cs
    $compilerOptions=@{}
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $compilerOptions.ReferencedAssemblies=@('System.dll','System.Core.dll','System.Xml.dll','System.Runtime.Serialization.dll')
    }
    Add-Type @compilerOptions -TypeDefinition @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Threading;
using System.Text.RegularExpressions;

namespace PortSyncLocal {
    public sealed class Listener {
        public string LocalAddress {get; private set;}
        public int OwningProcess {get; private set;}
        [DllImport("iphlpapi.dll",SetLastError=true)]
        static extern uint GetExtendedTcpTable(IntPtr table,ref int length,bool ordered,int family,int kind,uint reserved);

        // Ask Windows for local listening sockets only. Return just the
        // configured Web UI port. Never retain results between API calls.
        static void Read(int port,int family,List<Listener> found) {
            int size=0;
            const int listeners=3;
            const uint insufficientBuffer=122, noData=232, notSupported=50;
            const int ipv6=23;
            uint status=GetExtendedTcpTable(IntPtr.Zero,ref size,false,family,listeners,0);
            if (status==noData || (family==ipv6 && status==notSupported) || (status==0 && size<=4)) return;
            if (status!=insufficientBuffer && status!=0) throw new IOException();
            for (int attempt=0;attempt<3;attempt++) {
                if (size<4 || size>4194304) throw new IOException();
                int capacity=size;
                IntPtr ptr=Marshal.AllocHGlobal(size);
                try {
                    uint result=GetExtendedTcpTable(ptr,ref size,false,family,listeners,0);
                    if (result==insufficientBuffer) continue;
                    if (result==noData || (family==ipv6 && result==notSupported) || (result==0 && size==0)) return;
                    if (result!=0 || size>capacity || size<4) throw new IOException();
                    // MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
                    int count=Marshal.ReadInt32(ptr), stride=family==2?24:56;
                    if (count<0 || count>(size-4)/stride) throw new IOException();
                    for (int i=0;i<count;i++) {
                        int off=4+i*stride, p=off+(family==2?8:20);
                        if ((Marshal.ReadByte(ptr,p)*256+Marshal.ReadByte(ptr,p+1))!=port) continue;
                        var addr=new byte[family==2?4:16];
                        Marshal.Copy(IntPtr.Add(ptr,off+(family==2?4:0)),addr,0,addr.Length);
                        found.Add(new Listener { LocalAddress=new System.Net.IPAddress(addr).ToString(),
                            OwningProcess=Marshal.ReadInt32(ptr,off+stride-4) });
                    }
                    return;
                } finally { Marshal.FreeHGlobal(ptr); }
            }
            throw new IOException();
        }
        public static Listener[] ForPort(int port) {
            if (port<1024 || port>65535) throw new ArgumentOutOfRangeException("port");
            var found=new List<Listener>();
            Read(port,2,found);
            Read(port,23,found);
            return found.ToArray();
        }
    }
}

namespace PortSyncBackup {
    [Flags]
    public enum FileGroup { Settings=1, Progress=2, Feeds=4, Plugins=8, GeoIP=16 }

    // Only explicit local reviews display relative names. No file names
    // in persistent history, notifications or error messages.
    public sealed class Problem : Exception {
        public string Code;
        public Problem(string code) : base(code) { Code = code; }
    }

    public sealed partial class CopyJob {
        static readonly bool Windows = Path.DirectorySeparatorChar == '\\';
        static readonly StringComparison Ignore = StringComparison.OrdinalIgnoreCase;
        const int OpenExisting=3;
        const uint ReadAttributes=0x80, InspectLink=0x02200000;
        const uint RecallOrOffline=0x00400000 | 0x00040000 | (uint)FileAttributes.Offline;
        const uint CloudMask=0xFFFF0FFF, CloudTag=0x9000001A;
        const uint PictureExcluded=RecallOrOffline | (uint)(FileAttributes.Hidden|FileAttributes.System);
        public static void Cleanup(string file) {
            try { File.Delete(file); }
            catch(Exception error) { PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error); }
        }
        const long MaxFile = 512L * 1024 * 1024;
        readonly WaitHandle stop;
        readonly Hashtable bus;
        readonly List<Item> items = new List<Item>();
        readonly Dictionary<string,string> previous = new Dictionary<string,string>();
        readonly HashSet<string> keys = new HashSet<string>();
        string target, config, data, database;
        long total;
        int visited;
        public int Torrents, Resume, Changed;
        public long Bytes { get { return total; } }
        public int Count { get { return items.Count; } }
        public bool Icon;
        public string Manifest, Known, Pending, ReviewId;
        public readonly List<string> Differences=new List<string>();
        bool reconciling;
        int copyMask;
        public CopyJob(WaitHandle signal, Hashtable shared) { stop=signal; bus=shared; }

        [StructLayout(LayoutKind.Sequential)]
        struct TagInfo { public uint Attributes, Tag; }
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfoNative {
            public uint Attributes, CreateLow, CreateHigh, AccessLow, AccessHigh,
                WriteLow, WriteHigh, Serial, High, Low, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string file, uint access, int share,
            IntPtr security, int creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out TagInfo tag, int size);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfoNative info);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);

        // Inspect the same object that will supply or receive bytes. Request the
        // normalized DOS name, never FILE_NAME_OPENED (which can hide redirects).
        static FileInfoNative Verify(SafeFileHandle file, string expected, bool directory, bool cloud) {
            FileInfoNative info;
            if (file.IsInvalid || !GetFileInformationByHandle(file,out info) ||
                ((info.Attributes & (uint)FileAttributes.Directory)!=0)!=directory ||
                (!directory && info.Links!=1)) throw new Problem("Unsafe");
            if ((info.Attributes & (uint)FileAttributes.ReparsePoint)!=0) {
                TagInfo tag;
                if (!cloud || !GetFileInformationByHandleEx(file,9,out tag,8) ||
                    (tag.Tag & CloudMask)!=CloudTag) throw new Problem("Unsafe");
            }
            var path=new StringBuilder(512);
            uint n=GetFinalPathNameByHandleW(file,path,(uint)path.Capacity,0);
            if (n==0 || n>=path.Capacity || !String.Equals(path.ToString(),@"\\?\"+Path.GetFullPath(expected),Ignore))
                throw new Problem("Unsafe");
            return info;
        }

        // Hold the parent without delete sharing during staging and publication.
        // Refuse junctions, including an unexpected change since the tree walk.
        public static SafeFileHandle PinFolder(string path,bool cloud) {
            if (!Windows) return null;
            var h=CreateFileW(path,ReadAttributes,3,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero);
            try { Verify(h,path,true,cloud); return h; }
            catch { h.Dispose(); throw; }
        }

        static FileStream OpenChecked(string path,bool create,bool cloud,bool picture) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            var stream=create
                ? new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)
                : new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.SequentialScan);
            try {
                if (Windows) {
                    var info=Verify(stream.SafeFileHandle,path,false,cloud);
                    if (picture && (info.Attributes & PictureExcluded)!=0) throw new Problem("Unsafe");
                }
                return stream;
            } catch { stream.Dispose(); throw; }
        }

        public static FileStream OpenPrivate(string path,bool create) {
            path=Canonical(path);
            CheckPrivateFile(path);
            return OpenChecked(path,create,false,false);
        }

        public static FileStream OpenShared(string path) {
            path=Canonical(path);
            CheckPrivateFile(path);
            var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            try {
                if (Windows) Verify(stream.SafeFileHandle,path,false,false);
                return stream;
            } catch { stream.Dispose(); throw; }
        }

        public static void WritePrivateAtomic(string path,byte[] data) {
            path=Canonical(path);
            CheckPrivateFile(path);
            string parent=Path.GetDirectoryName(path);
            using(PinFolder(parent,false)) {
                string temp=Path.Combine(parent,Path.GetRandomFileName());
                bool mine=false;
                try {
                    using(var output=OpenPrivate(temp,true)) {
                        mine=true;
                        output.Write(data,0,data.Length);
                        output.Flush(true);
                    }
                    if(File.Exists(path)) {
                        // A shared read handle cannot pin a name. Close it before
                        // ReplaceFileW so the old file is not held delete-pending.
                        using(OpenShared(path)) { }
                        File.Replace(temp,path,null);
                    } else File.Move(temp,path);
                    mine=false;
                } finally { if(mine) Cleanup(temp); }
            }
        }

        public static byte[] ReadPrivate(string path,int limit) {
            using (var input=OpenPrivate(path,false)) {
                if (input.Length>limit) throw new Problem("Limit");
                byte[] data=new byte[(int)input.Length];
                int pos=0;
                while (pos<data.Length) {
                    int n=input.Read(data,pos,data.Length-pos);
                    if (n==0) throw new EndOfStreamException();
                    pos+=n;
                }
                return data;
            }
        }

        internal static FileStream OpenPicture(string path) {
            return OpenChecked(path,false,false,true);
        }


        [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
        [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong ticks);
        public static long SleepMillis() {
            ulong awake;
            if (!Windows || !QueryUnbiasedInterruptTime(out awake)) return 0;
            return (long)GetTickCount64() - (long)(awake/10000);
        }

        // Cloud Files placeholders are reparse points, too. Permit only the
        // Windows cloud tag family on the explicitly chosen destination.
        static bool Cloud(string path) {
            if (!Windows) return false;
            using (SafeFileHandle h=CreateFileW(path,0,7,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) {
                TagInfo t;
                return !h.IsInvalid && GetFileInformationByHandleEx(h,9,out t,8)
                    && (t.Tag & CloudMask)==CloudTag;
            }
        }
        static bool Check(string path, bool cloud, bool directory, bool optional) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            FileAttributes a;
            try { a=File.GetAttributes(path); }
            catch (FileNotFoundException) { if (optional) return false; throw; }
            catch (DirectoryNotFoundException) { if (optional) return false; throw; }
            if ((a & FileAttributes.ReparsePoint)!=0 && !(cloud && Cloud(path))) throw new Problem("Unsafe");
            if (((a & FileAttributes.Directory)!=0)!=directory) throw new Problem("Unsafe");
            return true;
        }
        static string Canonical(string path) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) throw new Problem("Paths");
            if (Windows) {
                if (path.Length<4 || !((path[0]>='A' && path[0]<='Z') || (path[0]>='a' && path[0]<='z')) || path[1]!=':' || path[2]!='\\' || path.IndexOf(':',2)>=0 ||
                    path.Contains("/") || new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed)
                    throw new Problem("Unsafe");
                foreach (string piece in path.Substring(3).TrimEnd('\\').Split('\\')) SafeLeaf(piece);
            }
            foreach (char c in path)
                if (Char.IsControl(c) || (c>=0x202A && c<=0x202E) || (c>=0x2066 && c<=0x2069))
                    throw new Problem("Unsafe");
            string full=Path.GetFullPath(path);
            if (full.Length<=Path.GetPathRoot(full).Length) throw new Problem("Unsafe");
            return full.TrimEnd(Path.DirectorySeparatorChar);
        }
        static bool Tree(string path, bool cloud, bool create) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            var parts=new Stack<string>();
            for (var d=new DirectoryInfo(path); d.Parent!=null; d=d.Parent) parts.Push(d.FullName);
            while (parts.Count>0) {
                string part=parts.Pop();
                if (!Check(part,cloud,true,true)) {
                    if (!create) return false;
                    Directory.CreateDirectory(part);
                    Check(part,cloud,true,false);
                }
            }
            return true;
        }
        // Both folder dialogs must validate typed paths before any existence
        // probe. An unchecked UNC path can trigger a Windows network login.
        public static string PickerStart(string path, bool destination) {
            try {
                string full=Canonical(path);
                return Tree(full,destination,false) ? full : "";
            } catch (Exception) { return ""; }
        }
        public static long[] ReadPort(string path,long after,int maxAge) {
            string full=Canonical(path);
            if (!Tree(Path.GetDirectoryName(full),false,false)) throw new DirectoryNotFoundException();
            Check(full,false,false,false);
            long stamp=File.GetLastWriteTimeUtc(full).Ticks;
            using (var input=OpenChecked(full,false,false,false)) {
                if (Windows) {
                    FileInfoNative info;
                    if (!GetFileInformationByHandle(input.SafeFileHandle,out info) ||
                        DateTime.FromFileTimeUtc(((long)info.WriteHigh<<32)|info.WriteLow).Ticks!=stamp) return null;
                }
                if (input.Length<4 || input.Length>7) throw new Problem("Format");
                int value=0, digits=0, next;
                while ((next=input.ReadByte())>=48 && next<=57) {
                    if (++digits>5 || (value==0 && next==48)) throw new Problem("Format");
                    value=value*10+next-48;
                }
                if (next==13) { next=input.ReadByte(); if (next!=10) throw new Problem("Format"); }
                if ((next!=-1 && next!=10) || input.ReadByte()!=-1 || value<1024 || value>65535)
                    throw new Problem("Format");
                long now=DateTime.UtcNow.Ticks;
                if (stamp!=File.GetLastWriteTimeUtc(full).Ticks || stamp<=after || stamp>now ||
                    maxAge<15 || maxAge>3600 || now-stamp>=TimeSpan.FromSeconds(maxAge).Ticks) return null;
                return new long[]{value,stamp+TimeSpan.FromSeconds(maxAge).Ticks};
            }
        }
        public static string PrepareBuildRoot(string path) {
            string root=Canonical(path);
            Tree(root,false,true);
            return root;
        }
        public static void CheckPrivateFile(string path) {
            if (!Tree(Canonical(Path.GetDirectoryName(path)),false,false)) throw new Problem("Paths");
            Check(path,false,false,true);
        }
        static bool Overlap(string a,string b) {
            string x=a+Path.DirectorySeparatorChar, y=b+Path.DirectorySeparatorChar;
            return x.StartsWith(y,Ignore) || y.StartsWith(x,Ignore);
        }
        public static string[] Validate(string roaming,string local,string folder,string privateRoot) {
            string c=Canonical(roaming), d=Canonical(local), f=Canonical(folder);
            string t=Path.Combine(f,"qBittorrent");
            // Match the independence required by the restore path.
            string state=Canonical(privateRoot);
            if (Overlap(c,d) || Overlap(c,state) || Overlap(d,state) ||
                Overlap(f,c) || Overlap(f,d) || Overlap(f,state)) throw new Problem("Unsafe");
            if (String.Equals(Path.GetFileName(f),"qBittorrent",Ignore)) throw new Problem("Parent");
            if (Overlap(t,c) || Overlap(t,d)) throw new Problem("Unsafe");
            if (!Tree(c,false,false)) throw new Problem("Roaming");
            if (!Tree(d,false,false)) throw new Problem("Local");
            if (!Tree(f,true,false)) throw new Problem("Drive");
            Tree(t,true,false);
            if (!Check(Path.Combine(c,"qBittorrent.ini"),false,false,true)) throw new Problem("Paths");
            return new string[]{c,d,f};
        }
        public static string DetectDrive(string home) {
            string found="";
            string root=Path.Combine(Canonical(home),"Proton Drive");
            if (!Tree(root,true,false)) return "";
            var dirs=new List<string>(); dirs.Add(root);
            foreach (string child in Directory.EnumerateDirectories(root)) {
                if (dirs.Count>64) return "";
                dirs.Add(child);
            }
            foreach (string dir in dirs) {
                string candidate=Path.Combine(dir,"My files");
                if (Tree(candidate,true,false)) {
                    if (found.Length>0) return "";
                    found=candidate;
                }
            }
            return found;
        }

        // Recovery is an overlay of one verified selection, never a mirror.
        // The file list comes from the local DPAPI ledger, not from Drive.
        bool recovery, rollingBack;
        int group, selection;
        string liveConfig, liveData, safety;
        readonly List<Item> applied=new List<Item>();
        public int ReplaceCount, CreateCount, Groups;
        public string RecoveryId;
        bool committed;
        static void ClientClosed() {
            var clients=System.Diagnostics.Process.GetProcessesByName("qbittorrent");
            foreach (var p in clients) p.Dispose();
            if (clients.Length!=0) throw new Problem("ClientOpen");
        }
        void CheckClosed() {
            ClientClosed();
            if ((selection&2)==0) return;
            string db=Path.Combine(liveData,"torrents.db");
            if (Tree(liveData,false,false)) {
                bool exists=Check(db,false,false,true);
                if (exists && database==null) throw new Problem("Storage");
                foreach (string suffix in new string[]{"-wal","-shm","-journal"})
                    if (Check(db+suffix,false,false,true)) throw new Problem("Database");
            }
            CheckDatabase();
        }
        static void SafeLeaf(string leaf) {
            if (leaf.EndsWith(" ") || leaf.EndsWith(".") || leaf.Contains(":") ||
                leaf.Contains("\\") || leaf.Contains("/") || leaf.Length==0 ||
                System.Text.RegularExpressions.Regex.IsMatch(leaf,@"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)|~[0-9]+(\.|$)"))
                throw new Problem("Unsafe");
            foreach (char c in leaf) if (Char.IsControl(c) || (c>=0x202A && c<=0x202E) ||
                (c>=0x2066 && c<=0x2069)) throw new Problem("Unsafe");
        }
        static void ParseLedger(string prior,Dictionary<string,string> map) {
            if (prior==null || prior.Length>12900000) throw new Problem("Profile");
            foreach (string entry in prior.Split(new char[]{'\n'},StringSplitOptions.RemoveEmptyEntries)) {
                if (entry.Length!=128 || map.ContainsKey(entry.Substring(0,64))) throw new Problem("Profile");
                foreach (char c in entry) if (!(c>='0' && c<='9' || c>='A' && c<='F')) throw new Problem("Profile");
                map.Add(entry.Substring(0,64),entry.Substring(64));
            }
        }
        void LoadLedger(string prior) { ParseLedger(prior,previous); }
        static string Ledger(Dictionary<string,string> map) {
            var result=new StringBuilder();
            foreach (var pair in map) result.Append(pair.Key).Append(pair.Value).Append('\n');
            return result.ToString();
        }
        // The protected write-ahead record names only expected hashes. Resolve
        // it from the destination, never from a possibly changed live profile.
        public void Reconcile(string folder,int mask,string active,string known,string pending) {
            reconciling=recovery=true;
            selection=mask;
            target=Path.Combine(Canonical(folder),"qBittorrent");
            if (!Tree(target,true,false)) {
                if (active.Length!=0 || known.Length!=0) throw new Problem("Drive");
                Manifest=Known="";
                return;
            }
            config=Path.Combine(target,Relative(false)); data=Path.Combine(target,Relative(true));
            LoadLedger(pending);
            var current=new Dictionary<string,string>();
            var other=new Dictionary<string,string>();
            ParseLedger(active,current);
            ParseLedger(known,other);
            Scan(mask);
            foreach (var f in items) {
                if (Digest(f.Source,true,null)!=f.Digest) continue;
                if (current.ContainsKey(f.Key)) current[f.Key]=f.Digest;
                else other[f.Key]=f.Digest;
            }
            Manifest=Ledger(current);
            Known=Ledger(other);
            Array.Clear(buffer,0,buffer.Length);
        }
        public void Preview(string roaming,string local,string folder,string privateRoot,
                int mask,int selected,string ledger) {
            if (recovery || items.Count!=0 || selected<1 || mask<1 || mask>31 || (selected&mask)!=selected)
                throw new Problem("Selection");
            recovery=true; selection=selected;
            ClientClosed();
            LoadLedger(ledger);
            if (previous.Count==0) throw new Problem("NoRecord");
            liveConfig=Canonical(roaming); liveData=Canonical(local);
            string drive=Canonical(folder), root=Canonical(privateRoot);
            if (Overlap(liveConfig,liveData) || Overlap(drive,root) || Overlap(drive,liveConfig) ||
                Overlap(drive,liveData) || Overlap(root,liveConfig) || Overlap(root,liveData)) throw new Problem("Unsafe");
            Tree(liveData,false,false); Tree(liveConfig,false,false);
            if (!Tree(root,false,false)) throw new Problem("Paths");
            target=Path.Combine(drive,"qBittorrent");
            config=Path.Combine(target,Relative(false)); data=Path.Combine(target,Relative(true));
            if (!Tree(target,true,false)) throw new Problem("Drive");
            Tree(config,true,false); Tree(data,true,false);
            bus["Progress"]="Reading the protected file list";
            Scan(mask);
            if (keys.Count!=previous.Count) throw new Problem("Missing");
            if (Count==0 || Groups!=selection) throw new Problem("NoFiles");
            int i=0;
            foreach (var f in items) {
                Progress("Checking recovery",i++);
                if (Digest(f.Source,true,null)!=f.Digest) throw new Problem("Damaged");
                f.Before=LiveDigest(f.Dest);
                if (f.Before==null) { CreateCount++; Differences.Add("Add   "+f.RelativePath); }
                else if (f.Before!=f.Digest) { ReplaceCount++; Differences.Add("Replace   "+f.RelativePath); }
            }
            CheckClosed();
            RecoveryId=DateTime.UtcNow.ToString("yyyyMMdd-HHmmss",System.Globalization.CultureInfo.InvariantCulture)
                +"-"+Guid.NewGuid().ToString("N").Substring(0,8);
            safety=Path.Combine(root,"Recovery",RecoveryId);
        }
        string LiveDigest(string path) {
            if (!Tree(Path.GetDirectoryName(path),false,false) || !Check(path,false,false,true)) return null;
            return Digest(path,false,null);
        }
        void Prepare(Item f) {
            if (Digest(f.Source,true,null)!=f.Digest || LiveDigest(f.Dest)!=f.Before)
                throw new Problem("Review");
            if (f.Before==null || f.Before==f.Digest) return;
            f.Back=Path.Combine(safety,f.RelativePath);
            Tree(Path.GetDirectoryName(f.Back),false,true);
            using (var output=OpenChecked(f.Back,true,false,false)) {
                if (Digest(f.Dest,false,output)!=f.Before) throw new Problem("Review");
                output.Flush(true);
            }
            if (LiveDigest(f.Back)!=f.Before) throw new Problem("Verify");
        }
        void Publish(Item f,bool undo) {
            string parent=Path.GetDirectoryName(f.Dest);
            Tree(parent,false,true);
            using (PinFolder(parent,false)) {
                string tmp=Path.Combine(parent,".portsync-"+Guid.NewGuid().ToString("N")+".tmp");
                string expected=undo ? f.Before : f.Digest;
                string original=undo ? f.Digest : f.Before;
                bool mine=false;
                try {
                    using (var output=OpenChecked(tmp,true,false,false)) {
                        mine=true;
                        if (Digest(undo?f.Back:f.Source,!undo,output)!=expected) throw new Problem("Review");
                        output.Flush(true);
                    }
                    if (LiveDigest(tmp)!=expected || LiveDigest(f.Dest)!=original) throw new Problem("Review");
                    Cancel();
                    ClientClosed();
                    if (original==null) File.Move(tmp,f.Dest);
                    else File.Replace(tmp,f.Dest,null);
                    mine=false;
                    if (!undo) applied.Add(f);
                    if (LiveDigest(f.Dest)!=expected) throw new Problem("Verify");
                } finally { if (mine && File.Exists(tmp)) Cleanup(tmp); }
            }
        }
        bool Rollback() {
            rollingBack=true;
            bool ok=true;
            for (int i=applied.Count-1;i>=0;i--) {
                Item f=applied[i];
                try {
                    ClientClosed();
                    if (LiveDigest(f.Dest)!=f.Digest) { ok=false; continue; }
                    if (f.Before==null) {
                        using (PinFolder(Path.GetDirectoryName(f.Dest),false)) {
                            if (LiveDigest(f.Dest)!=f.Digest) { ok=false; continue; }
                            File.Delete(f.Dest);
                        }
                    }
                    else Publish(f,true);
                } catch (Exception) { ok=false; }
            }
            return ok;
        }
        public void Restore() {
            if (committed || safety==null || !recovery || Count==0) throw new Problem("Review");
            committed=true;
            try {
                CheckClosed();
                if (Tree(safety,false,false)) throw new Problem("Unsafe");
                int i=0;
                foreach (var f in items) { Progress("Securing originals",i++); Prepare(f); }
                CheckClosed();
                i=0;
                foreach (var f in items) {
                    Cancel();
                    Progress("Restoring",i++);
                    if (f.Before!=f.Digest) {
                        if (f.Before!=null && LiveDigest(f.Back)!=f.Before) throw new Problem("Verify");
                        Publish(f,false);
                        Changed++;
                    }
                }
                i=0;
                foreach (var f in items) {
                    Progress("Checking restored files",i++);
                    if (LiveDigest(f.Dest)!=f.Digest) throw new Problem("Verify");
                }
                CheckClosed();
            } catch (Exception) {
                if (applied.Count!=0) throw new Problem(Rollback() ? "Reverted" : "Partial");
                throw;
            } finally { Array.Clear(buffer,0,buffer.Length); }
        }

        class Item {
            public string Source, Dest, Key, Digest, Before, Back, RelativePath;
            public long Size, Stamp;
        }
        void Cancel() {
            object cancel=bus["Cancel"];
            if (!rollingBack && (stop.WaitOne(0) || Object.Equals(cancel,true)
                || (cancel!=null && Object.ReferenceEquals(cancel,bus["Snapshot"])))) throw new Problem("Cancelled");
        }
        static string Hex(byte[] hash) { return BitConverter.ToString(hash).Replace("-",""); }
        static string Key(string relative) {
            using (var h=SHA256.Create()) return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(relative.ToUpperInvariant())));
        }
        void Add(string source,string relative) {
            Cancel();
            string key=Key(relative);
            if (recovery && !previous.ContainsKey(key)) return;
            if (!keys.Add(key)) throw new Problem("Unsafe");
            if (recovery && (selection&group)==0) return;
            Check(source,recovery,false,false);
            var file=new FileInfo(source);
            if (file.Length>MaxFile || items.Count>=100000 || (total+=file.Length)>16L*1024*1024*1024)
                throw new Problem("Limit");
            if (file.Length==0 && (file.Name.Equals("qBittorrent.ini",Ignore) ||
                file.Extension.Equals(".fastresume",Ignore) || file.Extension.Equals(".torrent",Ignore)
                || file.Name.Equals("torrents.db",Ignore))) throw new Problem("Empty");
            string dest=Path.Combine(target,relative);
            if (!recovery) Groups|=group;
            if (recovery && !reconciling) {
                bool isLocal=source.StartsWith(data+Path.DirectorySeparatorChar,Ignore);
                string part=source.Substring((isLocal ? data : config).Length+1);
                dest=Canonical(Path.Combine(isLocal?liveData:liveConfig,part));
                Groups|=group;
            }
            items.Add(new Item { Source=source, Dest=dest, Key=key, RelativePath=relative,
                Digest=recovery ? previous[key] : null,
                Size=file.Length, Stamp=file.LastWriteTimeUtc.Ticks });
        }
        static string Relative(bool local) {
            return Path.Combine("AppData",local?"Local":"Roaming","qBittorrent");
        }
        void Files(bool local,string sub,string[] extensions,int depth) {
            string dir=Path.Combine(local?data:config,sub);
            if (!Tree(dir,recovery,false)) return;
            foreach (string name in Directory.EnumerateFileSystemEntries(dir)) {
                Cancel();
                if (++visited>120000) throw new Problem("Limit");
                var a=File.GetAttributes(name);
                if ((a & FileAttributes.ReparsePoint)!=0 && !(recovery && Cloud(name))) throw new Problem("Unsafe");
                string leaf=Path.GetFileName(name);
                SafeLeaf(leaf);
                if ((a & FileAttributes.Directory)!=0) {
                    if (depth>0 && !leaf.Equals("__pycache__",Ignore))
                        Files(local,Path.Combine(sub,leaf),extensions,depth-1);
                    continue;
                }
                string ext=Path.GetExtension(name);
                foreach (string allowed in extensions) {
                    if (!allowed.Equals(ext,Ignore)) continue;
                    if (ext.Equals(".torrent",Ignore)) Torrents++;
                    if (ext.Equals(".fastresume",Ignore)) Resume++;
                    Add(name,Path.Combine(Relative(local),sub,leaf));
                    break;
                }
            }
        }
        void CheckDatabase() {
            if (database==null) return;
            foreach (string suffix in new string[]{"-wal","-shm","-journal"})
                if (Check(database+suffix,false,false,true)) throw new Problem("Database");
            var clients=System.Diagnostics.Process.GetProcessesByName("qbittorrent");
            foreach (var process in clients) process.Dispose();
            if (clients.Length!=0) throw new Problem("Database");
        }
        void Scan(int mask) {
            group=1;
            if ((mask & (int)FileGroup.Settings)!=0) {
                foreach (string leaf in new string[]{"qBittorrent.ini","qBittorrent-data.ini","categories.json",
                    "tags.json","watched_folders.json","watched_folders.ini","qBittorrent.conf"}) {
                    string path=Path.Combine(config,leaf);
                    if (Check(path,recovery,false,true)) Add(path,Path.Combine(Relative(false),leaf));
                }
            }
            group=2;
            if ((mask & (int)FileGroup.Progress)!=0) {
                Files(true,"BT_backup",new string[]{".torrent",".fastresume"},0);
                string db=Path.Combine(data,"torrents.db");
                if (onlinePath!=null && !recovery) {
                    Check(db,false,false,false);
                    Add(onlinePath,Path.Combine(Relative(true),"torrents.db"));
                } else if (Check(db,recovery,false,true)) {
                    if (!reconciling && (!recovery || ((selection&2)!=0 && previous.ContainsKey(Key(Path.Combine(Relative(true),"torrents.db")))))) {
                        database=db;
                        CheckDatabase();
                    }
                    Add(db,Path.Combine(Relative(true),"torrents.db"));
                }
                // A new profile may have no torrents. The count-drop guard below
                // still protects a populated profile that unexpectedly becomes empty.
            }
            group=4;
            if ((mask & (int)FileGroup.Feeds)!=0) {
                Files(false,"rss",new string[]{".json",".ini",".xml"},4);
                Files(true,"rss",new string[]{".json",".ini",".xml"},4);
            }
            group=8;
            if ((mask & (int)FileGroup.Plugins)!=0) Files(true,"nova3",new string[]{".py",".json",".ini"},4);
            group=16;
            if ((mask & (int)FileGroup.GeoIP)!=0) Files(true,"GeoDB",new string[]{".mmdb"},0);
            if (!recovery && items.Count==0) throw new Problem("Empty");
        }
        // All reads are bounded. FileShare.Read rejects an app still writing.
        string Digest(string path, bool destination, Stream output) {
            Cancel();
            if (!Tree(Path.GetDirectoryName(path),destination,false)) {
                if (destination) return null;
                throw new Problem("Paths");
            }
            if (!Check(path,destination,false,destination)) return null;
            using (var input=OpenChecked(path,false,destination,false))
            using (var hash=SHA256.Create()) {
                if (input.Length>MaxFile) throw new Problem("Limit");
                int n;
                while ((n=input.Read(buffer,0,buffer.Length))!=0) {
                    Cancel();
                    hash.TransformBlock(buffer,0,n,null,0);
                    if (output!=null) output.Write(buffer,0,n);
                }
                hash.TransformFinalBlock(buffer,0,0);
                return Hex(hash.Hash);
            }
        }
        readonly byte[] buffer=new byte[65536];
        void Write(Item f) {
            string parent=Path.GetDirectoryName(f.Dest);
            Tree(parent,true,true);
            using (PinFolder(parent,true)) {
                string tmp=Path.Combine(parent,".portsync-"+Guid.NewGuid().ToString("N")+".tmp");
                using (var output=OpenChecked(tmp,true,true,false)) {
                    try {
                        if (Digest(f.Source,false,output)!=f.Digest) throw new Problem("Changing");
                        output.Flush(true);
                    } catch { output.Dispose(); Cleanup(tmp); throw; }
                }
                try {
                    if (Digest(tmp,true,null)!=f.Digest) throw new Problem("Verify");
                    if (Digest(f.Dest,true,null)!=f.Before) throw new Problem("Conflict");
                    Cancel();
                    // Publish each complete file at a stable path. Never delete and
                    // recreate a destination as a fallback on unsupported providers.
                    if (f.Before==null) File.Move(tmp,f.Dest);
                    else File.Replace(tmp,f.Dest,null);
                    Changed++;
                } finally { if (File.Exists(tmp)) Cleanup(tmp); }
                if (Digest(f.Dest,true,null)!=f.Digest) throw new Problem("Verify");
            }
        }
        bool SetIcon() {
            // Use the icon embedded in the installed client. Never execute it,
            // link to a network icon, or overwrite an existing customization.
            if (!Windows) return false;
            string exe=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"qBittorrent","qbittorrent.exe");
            if (!File.Exists(exe)) return false;
            Tree(target,true,true);
            using (PinFolder(target,true)) {
                string ini=Path.Combine(target,"desktop.ini");
                const string spec="[.ShellClassInfo]\r\nIconResource=%ProgramFiles%\\qBittorrent\\qbittorrent.exe,0\r\n";
                if (Check(ini,true,false,true)) {
                    using (var file=OpenChecked(ini,false,true,false))
                    using (var reader=new StreamReader(file))
                        if (file.Length>1024 || reader.ReadToEnd()!=spec) return false;
                } else {
                    using (var file=OpenChecked(ini,true,true,false))
                    using (var writer=new StreamWriter(file,Encoding.Unicode)) writer.Write(spec);
                    File.SetAttributes(ini,FileAttributes.Hidden|FileAttributes.System);
                }
                if ((File.GetAttributes(target)&FileAttributes.ReadOnly)==0)
                    File.SetAttributes(target,File.GetAttributes(target)|FileAttributes.ReadOnly);
                return true;
            }
        }
        void Progress(string phase,int index) {
            if (index%16==0 || index==items.Count) bus["Progress"]=phase+"  /  "+index+" of "+items.Count;
        }
        public void PlanCopy(string roaming,string local,string folder,string privateRoot,int mask,
                string prior,string known,int torrentCount,int resumeCount,bool repair,string approval) {
            string[] paths=Validate(roaming,local,folder,privateRoot);
            config=paths[0]; data=paths[1]; target=Path.Combine(paths[2],"qBittorrent");
            if (mask<1 || mask>31) throw new Problem("Empty");
            copyMask=mask;
            LoadLedger(prior);
            LoadLedger(known);
            bus["Progress"]="Checking source health";
            Scan(mask);
            bool drop=(mask & (int)FileGroup.Progress)!=0 && (Torrents*4<torrentCount*3 || Resume*4<resumeCount*3);
            bool conflict=false;
            if (drop) Differences.Add("Torrents "+torrentCount+" to "+Torrents+"   /   Resume files "+resumeCount+" to "+Resume);
            int i=0;
            var pending=new StringBuilder();
            foreach (var f in items) {
                Progress("Comparing",i++);
                f.Digest=Digest(f.Source,false,null);
                f.Before=Digest(f.Dest,true,null);
                string old;
                previous.TryGetValue(f.Key,out old);
                previous.Remove(f.Key);
                if (f.Before==f.Digest) continue;
                bool unexpected=f.Before!=null && old!=f.Before;
                conflict|=unexpected;
                pending.Append(f.Key).Append(f.Digest).Append('\n');
                Differences.Add((unexpected?"Conflict   ":f.Before==null?"Add   ":"Update   ")+f.RelativePath);
            }
            CheckDatabase();
            // Excluded keys are for conflict detection only. They must never
            // reappear in recovery unless selected and verified in a full run.
            if (previous.Count+items.Count>100000) throw new Problem("Limit");
            Known=Ledger(previous);
            Pending=pending.ToString();
            if (conflict || drop || repair) {
                var identity=new List<string>();
                foreach (var f in items) identity.Add(f.Key+f.Digest+(f.Before??"-"));
                identity.Sort(StringComparer.Ordinal);
                using (var hash=SHA256.Create())
                    ReviewId=Hex(hash.ComputeHash(Encoding.ASCII.GetBytes(String.Join("\n",identity.ToArray()))));
                if (!repair || ReviewId!=approval)
                    throw new Problem(conflict?"Conflict":drop?"Drop":"Review");
            }
        }
        public void CommitCopy() {
            if (Pending==null || committed) throw new Problem("Review");
            committed=true;
            int mask=copyMask;
            int i=0;
            var next=new StringBuilder();
            foreach (var f in items) {
                Cancel();
                Progress("Verifying",i++);
                if (f.Digest!=f.Before) Write(f);
                next.Append(f.Key).Append(f.Digest).Append('\n');
            }
            foreach (var f in items) {
                Cancel();
                var info=new FileInfo(f.Source);
                if (!info.Exists || info.Length!=f.Size || info.LastWriteTimeUtc.Ticks!=f.Stamp) throw new Problem("Changing");
            }
            // A new or removed torrent during a long pass invalidates the result.
            var end=new CopyJob(stop,bus);
            end.config=config; end.data=data; end.target=target;
            end.onlinePath=onlinePath;
            end.Scan(mask);
            if (!keys.SetEquals(end.keys)) throw new Problem("Changing");
            CheckDatabase();
            Progress("Verified",i);
            Manifest=next.ToString();
            try { Icon=SetIcon(); } catch (Exception) { Icon=false; }
            Array.Clear(buffer,0,buffer.Length);
        }
    }
}

namespace PortSyncDesktop {
    public static class Pictures {
        // Restrict discovery to one explicitly selected folder. Never use a
        // shell preview, URL, file association, embedded thumbnail or SVG.
        public static bool Local(string path,bool file) {
            if (String.IsNullOrEmpty(path) || path.Length>248 || !Regex.IsMatch(path,@"\A[A-Za-z]:\\") ||
                path.IndexOfAny(new char[]{'\0','/','\r','\n','*','?','|','<' ,'>','"'})>=0 ||
                path.IndexOf(':',2)>=0 || path.Length<=3) return false;
            try {
                if (Path.GetFullPath(path)!=path || new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed) return false;
                string parent=path.Substring(0,3);
                foreach(string part in path.Substring(3).Split('\\')) {
                    if (part.Length==0 || part.EndsWith(".") || part.EndsWith(" ") ||
                        Regex.IsMatch(part,@"(?i)\A(?:CON|PRN|AUX|NUL|COM\d|LPT\d)(?:\.|\z)")) return false;
                    parent=Path.Combine(parent,part);
                    var attr=File.GetAttributes(parent);
                    if ((attr & (FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.System|
                        FileAttributes.Hidden|(FileAttributes)0x440000))!=0) return false;
                    if (((attr&FileAttributes.Directory)!=0)==(file && parent==path)) return false;
                }
                return true;
            } catch { return false; }
        }
        static bool Picture(string path) { return Regex.IsMatch(path,@"(?i)\.(png|jpe?g)\z"); }
        public static string[] List(string folder) {
            if (!Local(folder,false)) throw new IOException();
            List<string> files=new List<string>();
            int seen=0;
            foreach(string path in Directory.EnumerateFiles(folder)) {
                if (++seen>256) break;
                if (Picture(path) && Local(path,true)) files.Add(path);
            }
            files.Sort(StringComparer.OrdinalIgnoreCase);
            return files.ToArray();
        }
        static int Word(byte[] b,int i) { return b[i]*256+b[i+1]; }
        public static int[] Bounds(byte[] b) {
            if (b==null || b.Length<32 || b.Length>8388608) throw new InvalidDataException();
            int w=0,h=0;
            if (BitConverter.ToString(b,0,16)=="89-50-4E-47-0D-0A-1A-0A-00-00-00-0D-49-48-44-52" &&
                Word(b,16)==0 && Word(b,20)==0 && (b[24]<=8 || (b[24]==16 && (b[25]==0 || b[25]==2 || b[25]==4 || b[25]==6)))) {
                w=Word(b,18); h=Word(b,22);
            } else if (Word(b,0)==0xffd8) {
                for(int i=2; i+9<b.Length && i<262144;) {
                    if (b[i++]!=255) break;
                    int tag=b[i++];
                    if (tag==255) { i--; continue; }
                    int len=Word(b,i);
                    if (len<2 || i+len>b.Length || tag==0xda || tag==0xd9) break;
                    if (tag==192 || tag==194) {
                        if (len<8 || b[i+2]!=8) break;
                        h=Word(b,i+3); w=Word(b,i+5); break;
                    }
                    i+=len;
                }
            }
            if (w<1 || h<1 || w>8192 || h>8192 || (long)w*h>20000000) throw new InvalidDataException();
            return new int[]{w,h};
        }
        public static byte[] Read(string path) {
            if (!Local(path,true) || !Picture(path)) throw new IOException();
            using(var input=PortSyncBackup.CopyJob.OpenPicture(path)) {
                if(input.Length<32 || input.Length>8388608) throw new InvalidDataException();
                byte[] data=new byte[(int)input.Length];
                int pos=0;
                while(pos<data.Length) {
                    int count=input.Read(data,pos,data.Length-pos);
                    if(count<1) throw new EndOfStreamException();
                    pos+=count;
                }
                Bounds(data);
                return data;
            }
        }
    }
}

// Encrypted, self-contained profile snapshots. No external archiver, executable
// metadata, command arguments or temporary plaintext on the synced drive.
namespace PortSyncBackup {
    public sealed partial class CopyJob {
        const long ArchiveLimit=17L*1024*1024*1024;
        static readonly byte[] Magic=Encoding.ASCII.GetBytes("QBK14001");
        static readonly Encoding Utf=new UTF8Encoding(false,true);
        public string Fingerprint, ArchiveHash;
        public long ArchiveBytes;
        readonly List<string> scratchFiles=new List<string>();
        string stage;
        static byte[] ReadExact(Stream s,int count) {
            byte[] b=new byte[count]; int n=0;
            while (n<count) {
                int k=s.Read(b,n,count-n);
                if (k==0) throw new Problem("Damaged");
                n+=k;
            }
            return b;
        }
        static bool Same(byte[] x,byte[] y) {
            if (x.Length!=y.Length) return false;
            int d=0;
            for(int i=0;i<x.Length;i++) d|=x[i]^y[i];
            return d==0;
        }
        static readonly byte[] CurrentMagic=Encoding.ASCII.GetBytes("QBK14002");
        const int CurrentHeader=73, TagLength=32;
        const byte LegacyEncoding=1, Utf8Encoding=2;

        static void Clear(Array data) { if(data!=null) Array.Clear(data,0,data.Length); }

        static byte[] Derive(System.Security.SecureString secret,byte[] salt,byte encoding,bool creating) {
            if(secret==null || secret.Length<12 || secret.Length>256) throw new Problem("Password");
            char[] chars=new char[secret.Length];
            byte[] bytes=null;
            IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(secret);
            try {
                Marshal.Copy(ptr,chars,0,chars.Length);
                if(encoding==LegacyEncoding) {
                    // Preserve the original UTF-16 code units, including legacy edge cases.
                    bytes=new byte[chars.Length*2];
                    Marshal.Copy(ptr,bytes,0,bytes.Length);
                } else {
                    if(encoding!=Utf8Encoding) throw new Problem("Damaged");
                    int scalars=0;
                    bool varied=false;
                    int first=-1;
                    for(int i=0;i<chars.Length;i++) {
                        int scalar=chars[i];
                        if(Char.IsHighSurrogate(chars[i])) {
                            if(i+1>=chars.Length || !Char.IsLowSurrogate(chars[i+1])) throw new Problem("Password");
                            scalar=Char.ConvertToUtf32(chars[i],chars[i+1]);
                            i++;
                        } else if(Char.IsLowSurrogate(chars[i])) throw new Problem("Password");
                        if(first<0) first=scalar;
                        if(first!=scalar) varied=true;
                        scalars++;
                    }
                    if(creating && (scalars<12 || !varied)) throw new Problem("Password");
                    bytes=Utf.GetBytes(chars);
                }
                var method=typeof(Rfc2898DeriveBytes).GetMethod("Pbkdf2", new Type[]{
                    typeof(byte[]),typeof(byte[]),typeof(int),typeof(HashAlgorithmName),typeof(int)});
                if(method!=null) return (byte[])method.Invoke(null,new object[]{bytes,salt,600000,HashAlgorithmName.SHA256,32});
                // Windows PowerShell uses Framework 4.8, which lacks the static method.
                using(var kdf=(Rfc2898DeriveBytes)Activator.CreateInstance(typeof(Rfc2898DeriveBytes),bytes,salt,600000,HashAlgorithmName.SHA256))
                    return kdf.GetBytes(32);
            } finally {
                Marshal.ZeroFreeGlobalAllocUnicode(ptr);
                Clear(bytes);
                Clear(chars);
            }
        }

        // Only pass this short-lived buffer to DPAPI. Never serialize it into JSON.
        public static byte[] CreateKey(System.Security.SecureString secret,System.Security.SecureString confirm) {
            byte[] salt=new byte[16], a=null, b=null;
            using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(salt);
            try {
                a=Derive(secret,salt,Utf8Encoding,true);
                b=Derive(confirm,salt,Utf8Encoding,true);
                if(!Same(a,b)) throw new Problem("Password");
                byte[] key=new byte[49];
                key[0]=Utf8Encoding;
                salt.CopyTo(key,1);
                a.CopyTo(key,17);
                return key;
            } finally { Clear(a); Clear(b); }
        }
        public static byte[] UpgradeKey(string old) {
            string[] pieces=old.Split('.');
            if(pieces.Length!=2) throw new Problem("Profile");
            byte[] salt=Convert.FromBase64String(pieces[0]);
            byte[] master=Convert.FromBase64String(pieces[1]);
            try {
                if(salt.Length!=16 || master.Length!=32) throw new Problem("Profile");
                byte[] key=new byte[49];
                key[0]=LegacyEncoding;
                salt.CopyTo(key,1);
                master.CopyTo(key,17);
                return key;
            } finally { Clear(master); }
        }
        static byte[] Unpack(byte[] key,byte[] salt,byte encoding) {
            if(key==null || key.Length!=49 || key[0]!=encoding) throw new Problem("Unlock");
            for(int i=0;i<16;i++) if(salt[i]!=key[i+1]) throw new Problem("Unlock");
            byte[] master=new byte[32];
            Buffer.BlockCopy(key,17,master,0,32);
            return master;
        }
        // RFC 5869 SHA-256 extract, then a single expand block per purpose.
        static byte[] Extract(byte[] master,byte[] nonce) {
            try { using(var mac=new HMACSHA256(nonce)) return mac.ComputeHash(master); }
            finally { Clear(master); }
        }
        static byte[] Subkey(byte[] master,string purpose,bool legacy) {
            string label=legacy?"QBK14001 "+purpose:"QBK14002 "+purpose+"\u0001";
            using(var mac=new HMACSHA256(master)) return mac.ComputeHash(Encoding.ASCII.GetBytes(label));
        }
        static Aes Cipher(byte[] master,byte[] iv,bool legacy) {
            Aes aes=Aes.Create();
            byte[] key=Subkey(master,"encryption",legacy);
            try {
                aes.Mode=CipherMode.CBC;
                aes.Padding=PaddingMode.PKCS7;
                aes.Key=key;
                aes.IV=iv;
                return aes;
            } catch { aes.Dispose(); throw; }
            finally { Clear(key); }
        }
        byte[] HashRange(Stream s,long left,HashAlgorithm alg) {
            s.Position=0;
            while(left>0) {
                Cancel();
                int n=s.Read(buffer,0,(int)Math.Min(buffer.Length,left));
                if(n<1) throw new Problem("Damaged");
                alg.TransformBlock(buffer,0,n,null,0); left-=n;
            }
            alg.TransformFinalBlock(buffer,0,0);
            return alg.Hash;
        }
        byte[] Tag(Stream s,long length,byte[] master,bool legacy) {
            byte[] key=Subkey(master,"authentication",legacy);
            try {
                using(var mac=new HMACSHA256(key)) return HashRange(s,length,mac);
            } finally { Clear(key); }
        }
        static string Versions(string folder) {
            return Path.Combine(Canonical(folder),"qBittorrent","Versions");
        }
        internal static bool ValidArchiveName(string id) {
            return id!=null && Regex.IsMatch(id,@"\A[0-9]{8}-[0-9]{6}-[0-9a-f]{32}\.qbk\z");
        }
        public static string VersionPath(string folder,string id) {
            if(!ValidArchiveName(id)) throw new Problem("Profile");
            return Path.Combine(Versions(folder),id);
        }
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref byte info,uint size);

        void VerifyDigest(Stream input,string digest) {
            using(var hash=SHA256.Create()) {
                if(input.Length>ArchiveLimit || Hex(HashRange(input,input.Length,hash))!=digest)
                    throw new Problem("Damaged");
            }
        }
        public void VerifyVersion(string folder,string id,string digest,bool prune) {
            string path=VersionPath(folder,id);
            if (!Tree(Versions(folder),true,false)) throw new Problem("Missing");
            using(PinFolder(Versions(folder),true)) {
                if(!Check(path,true,false,prune)) return;
                if(prune && Windows) {
                    // Mark exactly the verified object for deletion while holding it
                    // against writes and renames. Never reopen by name on Windows.
                    const uint ReadAndDelete=0x80010000;
                    const uint SequentialScan=0x08000000;
                    // Inspect metadata without recalling an online-only archive.
                    using(var metadata=CreateFileW(path,ReadAttributes,7,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) {
                        if((Verify(metadata,path,false,true).Attributes & RecallOrOffline)!=0)
                            throw new Problem("Offline");
                    }
                    using(var h=CreateFileW(path,ReadAndDelete,1,IntPtr.Zero,OpenExisting,SequentialScan,IntPtr.Zero)) {
                        Verify(h,path,false,true);
                        using(var input=new FileStream(h,FileAccess.Read,65536)) {
                            VerifyDigest(input,digest);
                            Cancel();
                            const int FileDispositionInfo=4;
                            byte remove=1;
                            if(!SetFileInformationByHandle(h,FileDispositionInfo,ref remove,1)) throw new Problem("Prune");
                        }
                    }
                    return;
                }
                using(var input=OpenChecked(path,false,true,false)) VerifyDigest(input,digest);
                // Portable test harness. The application requires Windows.
                if(prune) { Cancel(); File.Delete(path); }
            }
        }
        public void PlanVersion(string roaming,string local,string folder,string root,int mask,string prior,
                int torrents,int resume,bool repair,string approval) {
            string[] paths=Validate(roaming,local,folder,root);
            config=paths[0]; data=paths[1]; target=Versions(folder);
            if(mask<1 || mask>31) throw new Problem("Selection");
            Scan(mask);
            LoadLedger(prior);
            var entries=new List<string>();
            int index=0;
            foreach(var f in items) {
                Progress("Checking changes",index++);
                f.Digest=Digest(f.Source,false,null);
                entries.Add(f.Key+f.Digest);
                string old;
                if(!previous.TryGetValue(f.Key,out old) || old!=f.Digest) {
                    Differences.Add((old==null?"Add   ":"Update   ")+f.RelativePath);
                    Changed++;
                }
                previous.Remove(f.Key);
            }
            entries.Sort(StringComparer.Ordinal);
            Manifest=String.Join("\n",entries.ToArray())+"\n";
            using(var hash=SHA256.Create()) Fingerprint=Hex(hash.ComputeHash(Encoding.ASCII.GetBytes(Manifest)));
            if(previous.Count>0) Differences.Add("Removed from selection   "+previous.Count);
            if(repair || previous.Count*4>Count+previous.Count ||
               ((mask&2)!=0 && (Torrents*4<torrents*3 || Resume*4<resume*3))) {
                ReviewId=Fingerprint;
                if(!repair || approval!=Fingerprint) throw new Problem(repair?"Review":"Drop");
            }
            copyMask=mask;
            CheckDatabase();
        }
        public string SaveVersion(string folder,byte[] key,long budget) {
            if(Manifest==null || committed || target!=Versions(folder)) throw new Problem("Review");
            if(key==null || key.Length!=49 || (key[0]!=LegacyEncoding && key[0]!=Utf8Encoding)) throw new Problem("Profile");
            long payload=8+Bytes;
            foreach(var f in items) {
                int nameLength=Utf.GetByteCount(f.RelativePath);
                if(nameLength>2048) throw new Problem("LongPath");
                payload+=12+nameLength;
            }
            long required=CurrentHeader+(payload/16+1)*16+TagLength;
            if(required>ArchiveLimit || (budget>0 && required>budget)) throw new Problem("Budget");
            committed=true;
            Tree(target,true,true);
            string id=DateTime.UtcNow.ToString("yyyyMMdd-HHmmss",System.Globalization.CultureInfo.InvariantCulture)
                +"-"+Guid.NewGuid().ToString("N")+".qbk";
            string final=VersionPath(folder,id);
            string temp=final+".part";
            byte[] salt=new byte[16], nonce=new byte[32], iv=new byte[16];
            Buffer.BlockCopy(key,1,salt,0,16);
            using(var rng=RandomNumberGenerator.Create()) { rng.GetBytes(nonce); rng.GetBytes(iv); }
            byte[] master=null;
            bool created=false;
            using(PinFolder(target,true)) try {
                using(var stream=OpenChecked(temp,true,true,false)) {
                    created=true;
                    master=Extract(Unpack(key,salt,key[0]),nonce);
                    stream.Write(CurrentMagic,0,8);
                    stream.WriteByte(key[0]);
                    stream.Write(salt,0,16);
                    stream.Write(nonce,0,32);
                    stream.Write(iv,0,16);
                    using(var aes=Cipher(master,iv,false))
                    using(var enc=new CryptoStream(stream,aes.CreateEncryptor(),CryptoStreamMode.Write,true))
                    using(var writer=new BinaryWriter(enc,Utf,true)) {
                        writer.Write(Groups); writer.Write(Count);
                        int index=0;
                        foreach(var f in items) {
                            Progress("Encrypting",index++);
                            byte[] name=Utf.GetBytes(f.RelativePath.Replace('\\','/'));
                            if(name.Length>2048) throw new Problem("LongPath");
                            writer.Write(name.Length); writer.Write(name); writer.Write(f.Size);
                            if(Digest(f.Source,false,enc)!=f.Digest) throw new Problem("Changing");
                        }
                    }
                    ArchiveBytes=stream.Length+32;
                    if(ArchiveBytes>ArchiveLimit || (budget>0 && ArchiveBytes>budget)) throw new Problem("Budget");
                    byte[] tag=Tag(stream,stream.Length,master,false);
                    stream.Write(tag,0,32); stream.Flush(true);
                    using(var sha=SHA256.Create()) ArchiveHash=Hex(HashRange(stream,stream.Length,sha));
                }
                var check=new CopyJob(stop,bus);
                check.config=config; check.data=data; check.target=target; check.onlinePath=onlinePath; check.Scan(copyMask);
                if(!keys.SetEquals(check.keys)) throw new Problem("Changing");
                foreach(var f in items) {
                    var fi=new FileInfo(f.Source);
                    if(!fi.Exists || f.Size!=fi.Length || f.Stamp!=fi.LastWriteTimeUtc.Ticks) throw new Problem("Changing");
                }
                CheckDatabase(); Cancel();
                File.Move(temp,final); created=false;
                VerifyVersion(folder,id,ArchiveHash,false);
                return id;
            } finally {
                Array.Clear(buffer,0,buffer.Length); Clear(master);
                if(created) Cleanup(temp);
            }
        }
        // Never pass the trailing MAC into the CBC reader.
        sealed class Bounded : Stream {
            readonly Stream input;
            long left;
            internal Bounded(Stream source,long size) { input=source; left=size; }
            public override int Read(byte[] b,int off,int count) {
                int n=input.Read(b,off,(int)Math.Min(left,count)); left-=n; return n;
            }
            public override bool CanRead {get{return true;}}
            public override bool CanWrite {get{return false;}}
            public override bool CanSeek {get{return false;}}
            public override long Length {get{throw new NotSupportedException();}}
            public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
            public override void Flush(){}
            public override long Seek(long offset,SeekOrigin origin){throw new NotSupportedException();}
            public override void SetLength(long size){throw new NotSupportedException();}
            public override void Write(byte[] b,int off,int n){throw new NotSupportedException();}
        }
        public void ClearStage() {
            if(stage==null) return;
            foreach(string path in scratchFiles) {
                try {
                    string dir=Path.GetDirectoryName(path);
                    if(Tree(dir,false,false)) using(PinFolder(dir,false)) {
                        if(Check(path,false,false,true)) File.Delete(path);
                    }
                    while(dir.StartsWith(stage+Path.DirectorySeparatorChar,Ignore)) {
                        Directory.Delete(dir,false);
                        dir=Path.GetDirectoryName(dir);
                    }
                } catch(IOException) {} catch(UnauthorizedAccessException) {} catch(Problem) {}
            }
            try { Directory.Delete(stage,false); } catch(IOException) {} catch(UnauthorizedAccessException) {}
            stage=null;
        }
        public void PreviewVersion(string file,byte[] key,System.Security.SecureString password,string roaming,
                                   string local,string root,int selected) {
            ClientClosed();
            string path=Canonical(file);
            root=Canonical(root);
            if(!path.EndsWith(".qbk",Ignore) || !Tree(Path.GetDirectoryName(path),true,false)) throw new Problem("Paths");
            Check(path,true,false,false);
            if(Overlap(root,Canonical(roaming)) || Overlap(root,Canonical(local))) throw new Problem("Unsafe");
            byte[] master=null;
            try {
                var ledger=new Dictionary<string,string>();
                int mask;
                using(var input=OpenChecked(path,false,true,false)) {
                    if(input.Length<88 || input.Length>ArchiveLimit) throw new Problem("Damaged");
                    byte[] magic=ReadExact(input,8);
                    bool legacy=Same(magic,Magic);
                    if(!legacy && !Same(magic,CurrentMagic)) throw new Problem("Damaged");
                    int header=legacy?40:CurrentHeader;
                    long length=input.Length-header-TagLength;
                    if(length<16) throw new Problem("Damaged");
                    byte encoding=legacy?LegacyEncoding:ReadExact(input,1)[0];
                    var salt=ReadExact(input,16);
                    var nonce=legacy?null:ReadExact(input,32);
                    var iv=ReadExact(input,16);
                    master=password!=null?Derive(password,salt,encoding,false):Unpack(key,salt,encoding);
                    if(!legacy) master=Extract(master,nonce);
                    var tag=Tag(input,input.Length-TagLength,master,legacy);
                    if(!Same(tag,ReadExact(input,TagLength))) throw new Problem("Unlock");
                    input.Position=header;
                    stage=Path.Combine(root,"Preview-"+Guid.NewGuid().ToString("N"));
                    if(Tree(stage,false,false)) throw new Problem("Unsafe");
                    using(var aes=Cipher(master,iv,legacy))
                    using(var dec=new CryptoStream(new Bounded(input,length),aes.CreateDecryptor(),CryptoStreamMode.Read))
                    using(var reader=new BinaryReader(dec,Utf)) {
                        mask=reader.ReadInt32();
                        int count=reader.ReadInt32();
                        if(count<1 || count>100000 || mask<1 || mask>31) throw new Problem("Limit");
                        long sum=0;
                        for(int i=0;i<count;i++) {
                            Cancel();
                            int len=reader.ReadInt32();
                            if(len<1 || len>2048) throw new Problem("Unsafe");
                            string[] pieces=Utf.GetString(ReadExact(dec,len)).Split('/');
                            if(pieces.Length<4 || pieces.Length>10 || pieces[0]!="AppData" ||
                               (pieces[1]!="Roaming" && pieces[1]!="Local") || pieces[2]!="qBittorrent") throw new Problem("Unsafe");
                            foreach(string part in pieces) SafeLeaf(part);
                            string relative=Path.Combine(pieces);
                            string dest=Canonical(Path.Combine(stage,"qBittorrent",relative));
                            long remaining=reader.ReadInt64();
                            if(remaining<0 || remaining>MaxFile || (sum+=remaining)>16L*1024*1024*1024) throw new Problem("Limit");
                            string dir=Path.GetDirectoryName(dest);
                            Tree(dir,false,true);
                            using(PinFolder(dir,false))
                            using(var stream=OpenChecked(dest,true,false,false))
                            using(var sha=SHA256.Create()) {
                                scratchFiles.Add(dest);
                                while(remaining>0) {
                                    Cancel();
                                    int n=dec.Read(buffer,0,(int)Math.Min(remaining,buffer.Length));
                                    if(n==0) throw new Problem("Damaged");
                                    stream.Write(buffer,0,n); sha.TransformBlock(buffer,0,n,null,0); remaining-=n;
                                }
                                sha.TransformFinalBlock(buffer,0,0);
                                ledger.Add(Key(relative),Hex(sha.Hash));
                            }
                        }
                        if(dec.ReadByte()!=-1) throw new Problem("Damaged");
                    }
                }
                // Apply the same extension, group, conflict and rollback checks as a plain backup.
                string safe=Path.Combine(root,"Snapshots");
                Tree(safe,false,true);
                Preview(roaming,local,stage,safe,mask,selected,Ledger(ledger));
                safety=Path.Combine(root,"Recovery",RecoveryId);
            } catch { ClearStage(); throw; }
            finally { Array.Clear(buffer,0,buffer.Length); if(master!=null) Array.Clear(master,0,master.Length); }
        }
    }
}

// Opt-in only. Use the Windows SQLite engine's online backup API to copy
// committed pages (including WAL changes) instead of copying open files.
namespace PortSyncBackup {
    public sealed partial class CopyJob {
        string onlinePath;
        const string Engine="winsqlite3.dll";
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_open_v2(byte[] path,out IntPtr db,int flags,IntPtr vfs);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_close(IntPtr db);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern IntPtr sqlite3_backup_init(IntPtr output,string targetName,IntPtr input,string sourceName);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_backup_step(IntPtr job,int pages);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_backup_finish(IntPtr job);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_exec(IntPtr db,string sql,Result callback,IntPtr arg,IntPtr err);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        delegate int Result(IntPtr arg,int count,IntPtr values,IntPtr names);

        void Snapshot(string original,string temporary) {
            IntPtr input=IntPtr.Zero,output=IntPtr.Zero;
            const int ReadOnly=1, ReadWrite=2, PrivateCache=0x40000;
            try {
                if(sqlite3_open_v2(Utf.GetBytes(original+"\0"),out input,ReadOnly|PrivateCache,IntPtr.Zero)!=0 ||
                   sqlite3_open_v2(Utf.GetBytes(temporary+"\0"),out output,ReadWrite|PrivateCache,IntPtr.Zero)!=0)
                    throw new Problem("Database");
                var timer=System.Diagnostics.Stopwatch.StartNew();
                IntPtr copy=sqlite3_backup_init(output,"main",input,"main");
                if(copy==IntPtr.Zero) throw new Problem("Database");
                int finish;
                try {
                    for(;;) {
                        Cancel();
                        int rc=sqlite3_backup_step(copy,256);
                        if(new FileInfo(temporary).Length>MaxFile) throw new Problem("Limit");
                        if(rc==101) break; // SQLITE_DONE
                        if(timer.Elapsed.TotalSeconds>=15 || (rc!=0 && rc!=5 && rc!=6)) throw new Problem("Database");
                        if(rc!=0) Thread.Sleep(40);
                    }
                } finally { finish=sqlite3_backup_finish(copy); }
                if(finish!=0) throw new Problem("Database");
                bool valid=false;
                Result report=delegate(IntPtr arg,int count,IntPtr values,IntPtr names) {
                    valid=count==1 && Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values))=="ok";
                    return valid ? 0 : 1;
                };
                if(sqlite3_exec(output,"PRAGMA quick_check(1)",report,IntPtr.Zero,IntPtr.Zero)!=0 || !valid)
                    throw new Problem("Database");
            } finally {
                if(output!=IntPtr.Zero) sqlite3_close(output);
                if(input!=IntPtr.Zero) sqlite3_close(input);
            }
        }

        public bool BeginOnline(string local,string root) {
            string folder=Canonical(local);
            string dest=Canonical(root);
            if(Overlap(folder,dest) || !Tree(folder,false,false) || !Tree(dest,false,false)) throw new Problem("Unsafe");
            string file=Path.Combine(folder,"torrents.db");
            if(!Check(file,false,false,true)) return false;
            // A closed, settled database already has a safe file-copy path.
            bool active=false,wal=false,shm=false;
            foreach(var p in System.Diagnostics.Process.GetProcessesByName("qbittorrent")) { active=true; p.Dispose(); }
            foreach(string ext in new string[]{"-wal","-shm","-journal"}) {
                string side=file+ext;
                if(Check(side,false,false,true)) {
                    if(!Windows) throw new Problem("Database");
                    if(ext=="-journal") throw new Problem("Database");
                    if(ext=="-wal") wal=true;
                    if(ext=="-shm") shm=true;
                    using(var h=CreateFileW(side,ReadAttributes,3,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) Verify(h,side,false,false);
                    active=true;
                }
            }
            // Never ask SQLite to reconstruct a missing WAL index on the live profile.
            if(wal!=shm) throw new Problem("Database");
            if(!active) return false;
            if(!Windows || onlinePath!=null) throw new Problem("Database");
            using(PinFolder(dest,false))
            using(PinFolder(folder,false))
            using(var guard=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)) {
                Verify(guard.SafeFileHandle,file,false,false);
                if(guard.Length==0 || guard.Length>MaxFile) throw new Problem("Limit");
                bus["Progress"]="Checking committed SQLite pages";
                string path=Path.Combine(dest,"sqlite-"+Guid.NewGuid().ToString("N")+".tmp");
                using(OpenChecked(path,true,false,false)) onlinePath=path;
                try { Snapshot(file,path); }
                catch(DllNotFoundException) { throw new Problem("Database"); }
                catch(EntryPointNotFoundException) { throw new Problem("Database"); }
                foreach(string ext in new string[]{"-wal","-shm","-journal"})
                    if(Check(path+ext,false,false,true)) throw new Problem("Database");
                return true;
            }
        }
        public void EndOnline() {
            if(onlinePath==null) return;
            try { CleanupOnline(); }
            catch(Exception failure) { PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,failure); }
            finally { onlinePath=null; }
        }
        void CleanupOnline() {
            string parent=Path.GetDirectoryName(onlinePath);
            if(Tree(parent,false,false)) using(PinFolder(parent,false)) {
                foreach(string ext in new string[]{"-wal","-shm","-journal",""}) {
                    string path=onlinePath+ext;
                    if(Check(path,false,false,true)) Cleanup(path);
                }
            }
            onlinePath=null;
        }
    }
}

namespace PortSyncDesktop {
    using System;
    using System.Threading;
    using System.Net.NetworkInformation;

    public sealed class NetworkPulse : IDisposable {
        public readonly AutoResetEvent Signal = new AutoResetEvent(false);
        readonly object gate = new object();
        readonly Timer timer;
        bool closed;
        public NetworkPulse() {
            timer = new Timer(Notify, null, Timeout.Infinite, Timeout.Infinite);
            try { NetworkChange.NetworkAddressChanged += Changed; }
            catch { timer.Dispose(); Signal.Dispose(); throw; }
        }
        void Changed(object sender, EventArgs args) {
            lock (gate) {
                if (!closed) timer.Change(1500, Timeout.Infinite);
            }
        }
        void Notify(object state) {
            lock (gate) {
                if (!closed) Signal.Set();
            }
        }
        public void Dispose() {
            lock (gate) {
                if (closed) return;
                closed = true;
            }
            try { NetworkChange.NetworkAddressChanged -= Changed; }
            finally { timer.Dispose(); Signal.Dispose(); }
        }
    }
}

namespace PortSyncDesktop {
    using System;
    using System.IO;
    using System.Xml;
    using System.Runtime.InteropServices;
    using System.Collections.Generic;
    using System.Text.RegularExpressions;

    // Only the app's constant XAML is tokenized. All choices are assigned as
    // typed brushes or colors afterwards, never parsed as markup or URIs.
    public sealed class Palette {
        readonly int accent, paper, logo, ok, problem;
        public readonly Dictionary<string,string> Paints=new Dictionary<string,string>();
        public Palette(string[] rgb) {
            if (rgb==null || rgb.Length!=9) throw new ArgumentException("Palette");
            foreach(string color in rgb)
                if (color==null || !Regex.IsMatch(color,@"\A[0-9A-F]{6}\z")) throw new ArgumentException("RGB");
            accent=Number(rgb[0]); paper=Limit(Number(rgb[1]),.024);
            logo=Number(rgb[2]); ok=Number(rgb[3]); problem=Number(rgb[4]);
        }
        static int Number(string raw) { return Convert.ToInt32(raw,16); }
        static int Mix(int a,int b,double fraction) {
            double f=Math.Min(1,Math.Max(0,fraction));
            int c=0;
            for (int s=0;s<=16;s+=8) c|=(int)Math.Round(((a>>s)&255)*(1-f)+((b>>s)&255)*f)<<s;
            return c;
        }
        static double Linear(int value) {
            double x=(value&255)/255.0;
            return x<=.04045?x/12.92:Math.Pow((x+.055)/1.055,2.4);
        }
        static double Light(int c) { return .2126*Linear(c>>16)+.7152*Linear(c>>8)+.0722*Linear(c); }
        static int Limit(int c,double maximum) {
            while(Light(c)>maximum) c=Mix(c,0,.05);
            return c;
        }
        static int Bright(int c,double minimum) {
            while(Light(c)<minimum) c=Mix(c,0xffffff,.08);
            return c;
        }
        public static bool Dark(int rgb) { return Light(rgb)<.20; }
        public static int Glow(int rgb,int step) {
            return step==1 || step==2 ? Mix(rgb,Light(rgb)>.74?0x777777:0xffffff,step*.18) : rgb;
        }
        // Tone the original dark surfaces with the new hue. Preserve semantic
        // warnings, third-party logos and the full original Proton palette.
        int Tint(int c,bool emblem) {
            if (emblem) {
                if (logo==0x946aff) return c;
                if (c==0x946aff) return logo;
                if (c==0x5833db || c==0x613bff) return Mix(logo,0,.36);
                if (c==0x9169ff || c==0x7165ff) return Mix(logo,0,.13);
                return Mix(logo,0xffffff,c==0x43cbe9?.23:c==0xbea7ff?.42:.64);
            }
            if (c==0x55f2bf) return ok==c?c:Bright(ok,.48);
            if (logo!=0x946aff && (c==0x68ebc4 || c==0x79eccd || c==0xc6adff || c==0xbaabff || c==0xbfaff8))
                return Bright(logo,.55);
            if (c==0xff859f) return problem==c?c:Bright(problem,.44);
            if (accent==0x8362ff && paper==0x141126) return c;
            if (c==0x141126) return paper;
            if (c==0x8362ff || c==0x6945f5 || c==0x7654f7 || c==0x6846c6) {
                int fill=Bright(accent,.14);
                return Limit(fill,c==0x8362ff?.174:.119);
            }
            int r=c>>16,g=(c>>8)&255,b=c&255;
            if (b<=r || b<=g || c==0x5095f6 || c==0x987bff || c==0xc5abff || c==0x5333cb) return c;
            if (c==0x483778 || c==0x3b3061) return Limit(Mix(paper,accent,.31),.08);
            // Secondary labels are close to neutral even with a vivid preset.
            if (r>=151 && b-r<67 && b-g<71) {
                int gray=Math.Min(250,Math.Max(181,(r+g+b)/3));
                return Mix(gray*0x010101,Bright(accent,.55),.16);
            }
            if (c==0x463c6b || c==0x483f66 || c==0x413763) return Mix(paper,0xa5b4ca,.30);
            int top=Math.Max(g,r);
            double intensity=(top+b)/2.0;
            if (intensity<84) return Limit(Mix(paper,Limit(Bright(accent,.14),.42),Math.Max(0,(intensity-28)/235.0)),.052);
            if (intensity<145) return Mix(paper,Limit(Bright(accent,.22),.45),Math.Min(.65,intensity/210));
            if (intensity>=241) return c;
            int light=Bright(accent,.43);
            return Mix(light,0xffffff,(intensity-159)/111);
        }
        public string Ink(string hex,bool emblem) {
            string raw=hex.TrimStart('#');
            int n=raw.Length-6;
            return "#"+raw.Substring(0,n)+Tint(Number(raw.Substring(n)),emblem).ToString("X6");
        }
        static XmlDocument Template(string markup) {
            var document=new XmlDocument { PreserveWhitespace=true, XmlResolver=null };
            var settings=new XmlReaderSettings { DtdProcessing=DtdProcessing.Prohibit, XmlResolver=null };
            using(var input=new StringReader(markup))
            using(var reader=XmlReader.Create(input,settings)) document.Load(reader);
            return document;
        }
        static readonly HashSet<string> PaintAttributes=new HashSet<string> {
            "Background","Foreground","CaretBrush","BorderBrush","Stroke","Fill","Color","Value"
        };
        public static string Bind(string markup) {
            var document=Template(markup);
            bool styles=false;
            foreach(XmlElement element in document.SelectNodes("//*")) {
                if(element.LocalName=="Style") styles=true;
                if(element.SelectSingleNode("ancestor-or-self::*[local-name()='Window.Icon']")!=null) continue;
                foreach(XmlAttribute attr in element.Attributes) {
                    string value=attr.Value;
                    foreach(string id in new string[]{"Primary","Surface","Rim","Lilac"})
                        if(value=="{StaticResource "+id+"}") attr.Value="{DynamicResource Live"+id+"}";
                    if(!PaintAttributes.Contains(attr.Name) || (attr.Name=="Color" && !styles)) continue;
                    if(!Regex.IsMatch(value,@"\A#(?:[A-Fa-f0-9]{6}|[A-Fa-f0-9]{8})\z")) continue;
                    string prefix=attr.Name=="Color"?"Tone":"Ink";
                    attr.Value="{DynamicResource "+prefix+value.Substring(1)+"}";
                }
            }
            return document.OuterXml;
        }
        public void Define(string boundMarkup) {
            foreach(XmlAttribute attr in Template(boundMarkup).SelectNodes("//@*")) {
                Match m=Regex.Match(attr.Value,@"\A\{DynamicResource ((?:Ink|Tone)([0-9A-Fa-f]{6,8}))\}\z");
                if(m.Success) Paints[m.Groups[1].Value]=Ink(m.Groups[2].Value,false);
            }
        }
        // Return the physical work area in DIPs. Adapt to very narrow and
        // short desktops only after ordinary vertical scrolling is exhausted.
        public static double Fit(double width,double height,double design,double minimum) {
            if (width<=0 || height<=0 || design<=0 || minimum<=0) return 1;
            return Math.Min(1,Math.Min(Math.Max(1,width-32)/design,Math.Max(1,height-32)/minimum));
        }
    }

    // Display hints only. Never use an illustration to choose or trust a tunnel.
    // Only fixed resource identifiers and generated RGB values can reach WPF.
    public static class VpnMark {
        static readonly Regex separators=new Regex(@"[^\p{L}\p{Nd}]+");
        static readonly Dictionary<string,string> names=new Dictionary<string,string> {
            {"PROTONVPN","Proton"}, {"AIRVPN","Air"}, {"EDDIE","Air"},
            {"PIA","Pia"}, {"PIAVPN","Pia"}, {"PRIVATEINTERNETACCESS","Pia"},
            {"MULLVAD","Mullvad"}, {"MULLVADVPN","Mullvad"},
            {"WINDSCRIBE","Windscribe"}, {"WINDSCRIBEVPN","Windscribe"},
            {"IVPN","Ivpn"}, {"NORDVPN","Nord"}, {"NORDLYNX","Nord"},
            {"SURFSHARK","Surfshark"}, {"SURFSHARKVPN","Surfshark"},
            {"EXPRESSVPN","Express"}, {"CYBERGHOST","Ghost"}, {"CYBERGHOSTVPN","Ghost"},
            {"TORGUARD","TorGuard"}, {"HIDEME","HideMe"}, {"PRIVATEVPN","Private"},
            {"PUREVPN","Pure"}, {"AZIREVPN","Azire"}, {"OVPN","Ovpn"}
        };
        public static string ForAdapter(string name) {
            if (String.IsNullOrWhiteSpace(name) || name.Length>128) return "Tunnel";
            string upper=name.Trim().ToUpperInvariant();
            string words=" "+separators.Replace(upper," ")+" ";
            words=words.Replace(" PRIVATE INTERNET ACCESS "," PIA ").Replace(" HIDE ME "," HIDEME ")
                       .Replace(" CYBER GHOST "," CYBERGHOST ").Replace(" WIRE GUARD "," WIREGUARD ")
                       .Replace(" OPEN VPN "," OPENVPN ");
            string[] tokens=words.Split(new char[]{' '},StringSplitOptions.RemoveEmptyEntries);
            string protocol=null;
            for (int i=0;i<tokens.Length;i++) {
                string key=tokens[i], id;
                if (names.TryGetValue(key,out id)) return id;
                if (i+1<tokens.Length && tokens[i+1]=="VPN" && names.TryGetValue(key+"VPN",out id)) return id;
                if (key=="WIREGUARD") protocol="WireGuard";
                if (key=="OPENVPN") protocol="OpenVPN";
            }
            // Only a standalone protocol gets its own symbol. Keep custom tunnel
            // names distinct even if several use the same protocol or driver.
            if (protocol!=null && tokens.Length==1) return protocol;

            // Deterministic local artwork for renamed or unrecognized providers.
            // No custom names enter XAML, URLs, files or an unbounded icon cache.
            uint seed=2166136261u;
            foreach (char c in upper) seed=unchecked((seed^c)*16777619u);
            int rgb=0;
            for (int n=0;n<3;n++) rgb=(rgb<<8) | (120+(int)((seed>>(8*n))&127));
            return "Custom"+((seed>>24)&7).ToString()+"#"+rgb.ToString("X6");
        }
    }


    public static class Native {
        [DllImport("user32.dll")] static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);
        [DllImport("user32.dll")] static extern int GetSystemMetrics(int index);
        [DllImport("user32.dll")] static extern uint GetDpiForSystem();
        [DllImport("user32.dll")] static extern int GetSystemMetricsForDpi(int index, uint dpi);
        [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr handle, out Rect rect);
        [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr handle, IntPtr order, int x, int y, int w, int h, uint flags);
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr handle, int key, ref int value, int size);
        [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }

        public static IntPtr BeginDpi() {
            try {
                IntPtr old = SetThreadDpiAwarenessContext(new IntPtr(-4));
                return old != IntPtr.Zero ? old : SetThreadDpiAwarenessContext(new IntPtr(-3));
            } catch (EntryPointNotFoundException) { return IntPtr.Zero; }
        }
        public static void RestoreDpi(IntPtr old) {
            if (old != IntPtr.Zero) SetThreadDpiAwarenessContext(old);
        }
        public static int IconSize() {
            int size;
            try { size = GetSystemMetricsForDpi(49, GetDpiForSystem()); }
            catch (EntryPointNotFoundException) { size = GetSystemMetrics(49); }
            return Math.Max(16, Math.Min(128, size));
        }
        // Work area and window bounds are physical desktop coordinates, including
        // negative origins for displays to the left of the main screen.
        public static int Clamp(int at, int min, int max, int length) {
            return Math.Max(min, Math.Min(at, max - length));
        }
        public static void Place(IntPtr hwnd, bool compact, int x, int y, int l, int t, int r, int b, int gap) {
            Rect window;
            if (!GetWindowRect(hwnd, out window)) return;
            int w = window.Right-window.Left, h = window.Bottom-window.Top;
            int px = compact ? x-w+gap*2 : l+(r-l-w)/2;
            int py = compact ? (y-h-gap<t ? y+gap : y-h-gap) : t+(b-t-h)/2;
            SetWindowPos(hwnd, IntPtr.Zero, Clamp(px,l+gap,r-gap,w), Clamp(py,t+gap,b-gap,h),0,0,0x15);
            int dark = 1, rounded = 2, border = 0x00784452;
            try {
                DwmSetWindowAttribute(hwnd,20,ref dark,4);
                DwmSetWindowAttribute(hwnd,33,ref rounded,4);
                DwmSetWindowAttribute(hwnd,34,ref border,4);
            }
            catch (DllNotFoundException) { }
            catch (EntryPointNotFoundException) { }
        }

        public static void KeepVisible(IntPtr hwnd,int l,int t,int r,int b) {
            Rect frame;
            if (!GetWindowRect(hwnd,out frame)) return;
            int x=Clamp(frame.Left,l,r,frame.Right-frame.Left), y=Clamp(frame.Top,t,b,frame.Bottom-frame.Top);
            if (x!=frame.Left || y!=frame.Top) SetWindowPos(hwnd,IntPtr.Zero,x,y,0,0,0x15);
        }
        // Grid-aligned paths in 16-unit coordinates. A thin dark keyline
        // gives the same silhouette on both light and dark taskbars.
        static bool Shield(double x, double y, double inset) {
            // Vertical shoulders flow into the same quadratic base as the
            // in-window shield. Offset along its normal for an even rim.
            double t=Math.Max(0,(y-9.2)/6.2);
            double slope=14*t/6.2;
            return y >= .7+.36*x+1.06*inset &&
                   x <= 7*(1-t*t)-inset*Math.Sqrt(1+slope*slope);
        }
        static bool Triangle(double x, double y, double inset) {
            return y >= .66+inset && y <= 15.5-inset && x <= 7.65-inset &&
                   x <= .46+.525*y-1.13*inset;
        }
        public static byte[] Artwork(bool good, int size) {
            return Artwork(good,size,0);
        }
        public static byte[] Artwork(bool good, int size, int glow) {
            return Artwork(good,size,glow,-1);
        }
        public static byte[] Artwork(bool good, int size, int glow,int custom) {
            if (size<16 || size>128) throw new ArgumentOutOfRangeException("size");
            if (glow<0 || glow>4) throw new ArgumentOutOfRangeException("glow");
            int maskStride = ((size+31)/32)*4;
            int pixels = size*size*4;
            byte[] mask = new byte[maskStride*size];
            // The silhouette stays fixed throughout a warning pulse.
            int red = good ? 65 : 255, green = good ? 234 : 86+glow*27, blue = good ? 184 : 108+glow*20;
            if (glow==3) { red=174; green=152; blue=255; }
            if (glow==4) { red=161; green=184; blue=232; }
            if (custom>0xffffff || custom< -1) throw new ArgumentOutOfRangeException("custom");
            bool pale=custom>=0 && Palette.Dark(custom);
            if (custom>=0) {
                int rgb=Palette.Glow(custom,glow);
                red=rgb>>16; green=(rgb>>8)&255; blue=rgb&255;
            }
            double rim = size<=20 ? 1.5 : 1.35;
            double edge = Math.Min(.48, 9.0/size);
            using (var buffer = new MemoryStream()) using (var bin = new BinaryWriter(buffer)) {
                bin.Write(new byte[]{0,0,1,0,1,0,(byte)size,(byte)size,0,0,1,0,32,0});
                foreach (int field in new int[]{40+pixels+mask.Length,22,40,size,size*2,0x00200001,0,pixels,0,0,0,0}) bin.Write(field);
                // Direct 8x8 coverage at the requested size. No rescaled bitmaps.
                for (int row=0; row<size; row++) for (int col=0; col<size; col++) {
                    int inside=0, color=0;
                    for (int j=0;j<8;j++) for(int i=0;i<8;i++) {
                        double x=(col+(i+.5)/8)*16/size, y=(size-1-row+(j+.5)/8)*16/size;
                        double dx=Math.Abs(x-8);
                        if (glow==4) {
                            // A quiet clock for startup and a closed client.
                            double r=dx*dx+(y-8)*(y-8);
                            if (r>(7+edge)*(7+edge)) continue;
                            if ((r<=49 && r>=(7-rim)*(7-rim)) || (dx<.8 && y>4 && y<=8.7) ||
                                (x>=8 && x<11.5 && Math.Abs(y-8-.48*(x-8))<.87)) color++;
                        } else if (glow==3) {
                            if (!Shield(dx,y,-edge)) continue;
                            if ((dx>=1 && dx<=3 && y>=5 && y<=11) || (Shield(dx,y,0) && !Shield(dx,y,rim))) color++;
                        } else if (good) {
                            if (!Shield(dx,y,-edge)) continue;
                            // The two flat-ended strokes meet in a mitred corner.
                            bool check = Math.Abs(y-10.45+Math.Abs(x-7))<1.38 &&
                                         x+y>12.45 && x-y<6.25;
                            if (check || (Shield(dx,y,0) && !Shield(dx,y,rim))) color++;
                        } else {
                            if (!Triangle(dx,y,-edge)) continue;
                            bool mark = dx<1 && ((y>=6 && y<10) || (y>=11 && y<13));
                            if (mark || (Triangle(dx,y,0) && !Triangle(dx,y,rim))) color++;
                        }
                        inside++;
                    }
                    if (inside==0) {
                        mask[maskStride*row+col/8] |= (byte)(128>>(col%8));
                        bin.Write(0);
                    } else {
                        int ink=inside-color;
                        bin.Write((byte)((color*blue+ink*(pale?248:37))/inside));
                        bin.Write((byte)((color*green+ink*(pale?248:19))/inside));
                        bin.Write((byte)((color*red+ink*(pale?248:16))/inside));
                        bin.Write((byte)((inside*255+32)/64));
                    }
                }
                bin.Write(mask);
                bin.Flush();
                return buffer.ToArray();
            }
        }
    }
}

namespace PortSyncLocal {
    using System.Diagnostics;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading.Tasks;

    public enum Stage { Poll, Backup, Cleanup, Tray, Settings, Startup }
    public static class Diagnostics {
        static readonly Queue<string> log=new Queue<string>();
        public static void Record(Stage stage,Exception error) {
            if(error==null || !Enum.IsDefined(typeof(Stage),stage)) return;
            Exception root=error.GetBaseException();
            string kind=root.GetType().Name;
            switch(kind) {
                case "IOException": case "SocketException": case "TimeoutException":
                case "UnauthorizedAccessException": case "InvalidOperationException":
                case "InvalidDataException": case "ArgumentException": case "Win32Exception":
                case "CryptographicException": case "Problem": case "FileNotFoundException": break;
                default: kind="Exception"; break;
            }
            string row=DateTime.UtcNow.ToString("HH:mm:ss",System.Globalization.CultureInfo.InvariantCulture)
                +"Z  "+stage+"  "+kind+"  0x"+root.HResult.ToString("X8");
            lock(log) {
                if(log.Count>=32) log.Dequeue();
                log.Enqueue(row);
            }
        }
        public static string[] Snapshot() { lock(log) return log.ToArray(); }
        public static void Clear() { lock(log) log.Clear(); }
    }

    [Flags]
    public enum WebExceptionFlags {
        TorrentUPnP=1, WebUPnP=2, ReverseProxy=4, Clickjacking=8, WebUIWhitelist=16,
        WhitelistScope=32, CSRF=64, HostHeader=128, LocalLogin=256,
        UnrestrictedList=WebUIWhitelist|WhitelistScope
    }

    // Read through EOF even after the capture limit. Neither pipe may block the child.
    public static class ClientOutput {
        static async Task<string> Drain(StreamReader reader, bool capture) {
            char[] buffer=new char[1024];
            var text=new StringBuilder(101);
            for (;;) {
                int n=await reader.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false);
                if(n==0) return text.ToString();
                if(capture && text.Length<101) text.Append(buffer,0,Math.Min(n,101-text.Length));
            }
        }
        public static string Read(Process child,int timeout) {
            Task<string> output=Drain(child.StandardOutput,true);
            Task<string> error=Drain(child.StandardError,false);
            if (!child.WaitForExit(timeout)) {
                try { child.Kill(); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                throw new TimeoutException();
            }
            if(!Task.WaitAll(new Task[]{output,error},1000)) throw new TimeoutException();
            if(child.ExitCode!=0 || output.Result.Length>100) throw new InvalidDataException();
            return output.Result.Trim();
        }
    }

    public sealed class Lease {
        public readonly int Port, Lifetime;
        internal Lease(int port,int seconds) { Port=port; Lifetime=seconds; }
    }

    // The caller supplies a connected IPv4 socket pinned to the chosen VPN.
    public static class Pmp {
        const int Tcp=2, Udp=1, RequestedSeconds=60, MinSeconds=30;
        static int Word(byte[] bytes,int pos) { return 256*bytes[pos]+bytes[pos+1]; }
        static bool Valid(int port) { return port>=1024 && port<=65535; }
        public static byte[] Packet(int protocol,int local,int external,int seconds) {
            if((protocol!=Tcp && protocol!=Udp) || !Valid(local) || (external!=0 && !Valid(external))
                || seconds<0 || seconds>65535) throw new ArgumentException();
            return new byte[]{0,(byte)protocol,0,0,(byte)(local>>8),(byte)local,
                (byte)(external>>8),(byte)external,0,0,(byte)(seconds>>8),(byte)seconds};
        }
        public static Lease Parse(byte[] reply,int protocol,int local) {
            if(reply==null || reply.Length!=16 || reply[0]!=0 || reply[1]!=128+protocol
                || Word(reply,8)!=local) throw new InvalidDataException("Packet");
            int result=Word(reply,2);
            if(result!=0) throw new InvalidDataException("Rejected "+result);
            int port=Word(reply,10);
            long ttl=65536L*Word(reply,12)+Word(reply,14);
            if(!Valid(port) || ttl<MinSeconds) throw new InvalidDataException("Grant");
            return new Lease(port,(int)Math.Min(ttl,RequestedSeconds));
        }
        static Lease Exchange(UdpClient socket,int protocol,int local,int external,bool releasing=false) {
            byte[] packet=Packet(protocol,local,external,releasing ? 0 : RequestedSeconds);
            var remote=(IPEndPoint)socket.Client.RemoteEndPoint;
            // RFC 6886 exponential delays, bounded for an interactive watcher.
            for(int delay=250;delay<=2000;delay*=2) {
                socket.Send(packet,packet.Length);
                var timer=Stopwatch.StartNew();
                while(timer.ElapsedMilliseconds<delay) {
                    socket.Client.ReceiveTimeout=Math.Max(1,delay-(int)timer.ElapsedMilliseconds);
                    IPEndPoint from=new IPEndPoint(IPAddress.Any,0);
                    byte[] reply;
                    try { reply=socket.Receive(ref from); }
                    catch(SocketException e) {
                        if(e.SocketErrorCode==SocketError.TimedOut || e.SocketErrorCode==SocketError.WouldBlock) break;
                        throw;
                    }
                    if(!remote.Equals(from) || reply.Length!=16 || reply[0]!=0 ||
                       reply[1]!=128+protocol || Word(reply,8)!=local) continue;
                    if(Word(reply,2)!=0) throw new InvalidDataException("Rejected "+Word(reply,2));
                    bool released=Word(reply,12)==0 && Word(reply,14)==0;
                    // A delayed grant cannot confirm deletion and vice versa.
                    if(releasing) {
                        if(released) return null;
                        continue;
                    }
                    if(released) continue;
                    return Parse(reply,protocol,local);
                }
            }
            if(releasing) throw new InvalidDataException("Release");
            throw new TimeoutException();
        }

        // The renewal deadline is a scheduling hint. Check an in-flight write
        // against the actual lease using wall time and monotonic elapsed time.
        public static bool Usable(DateTimeOffset start, DateTimeOffset expiry, DateTimeOffset now,
                                  TimeSpan elapsed) {
            TimeSpan margin=TimeSpan.FromSeconds(2);
            return start<=now && expiry-now>margin && elapsed>=TimeSpan.Zero &&
                expiry-start>elapsed+margin;
        }

        static void Release(UdpClient socket,int protocol,int local) {
            // Never use internal port zero (delete-all).
            byte[] packet=Packet(protocol,local,0,0);
            try { socket.Send(packet,packet.Length); } catch(SocketException) {}
        }
        public static Lease Acquire(UdpClient socket,int preferred,int listening,int webPort) {
            int local=preferred==0?listening:preferred;
            if(!Valid(local) || local==webPort) throw new InvalidDataException("Local");
            var timer=Stopwatch.StartNew();
            Lease tcp=Exchange(socket,Tcp,local,preferred);
            if(preferred==0 && tcp.Port!=local) {
                // The client has only one port setting. Negotiate the new
                // internal port too, never advertise a translated mismatch.
                Exchange(socket,Tcp,local,0,true);
                if(tcp.Port==webPort) throw new InvalidDataException("Web");
                local=tcp.Port;
                tcp=Exchange(socket,Tcp,local,local);
            }
            Lease udp=null;
            try {
                if(tcp.Port!=local) throw new InvalidDataException("Mismatch");
                udp=Exchange(socket,Udp,local,local);
                if(udp.Port!=local) throw new InvalidDataException("Mismatch");
                int remaining=Math.Min(udp.Lifetime,tcp.Lifetime)-(int)Math.Ceiling(timer.Elapsed.TotalSeconds);
                if(remaining<20) throw new TimeoutException();
                return new Lease(local,remaining);
            } catch {
                if(udp!=null) Release(socket,Udp,local);
                Release(socket,Tcp,local);
                throw;
            }
        }
    }
}

// Shared code. Keep this file independent of WPF, PowerShell and the Windows host.
namespace PortSyncLocal {
    using System.Collections;
    using System.Diagnostics;
    using System.Globalization;
    using System.Runtime.Serialization.Json;
    using System.Xml;

    // Match decoded fields, even if two hosts escape or order them differently.
    // The form containing the credentials never reaches this reader.
    public static class ProfileHeader {
        static readonly string[] fields = {
            "Port","Address","Interval","Hide","Motion","Alerts","Source","Adapter","FixedPort",
            "PortFile","Gateway","MaxAge","Skip","Paused","ClientPath","ClientHash","Restart","Rebind"
        };
        static string Kind(string field) {
            switch (field) {
                case "Port": case "Interval": case "FixedPort": case "MaxAge": case "Skip":
                    return "number";
                case "Hide": case "Motion": case "Alerts": case "Paused": case "Restart": case "Rebind":
                    return "boolean";
                default: return "string";
            }
        }
        public static Hashtable Decode(string header) {
            if (header == null || header.Length > 8192 || !header.StartsWith("v6|",StringComparison.Ordinal))
                throw new InvalidDataException();
            byte[] bytes = Convert.FromBase64String(header.Substring(3));
            if (Convert.ToBase64String(bytes) != header.Substring(3)) throw new InvalidDataException();
            var result = new Hashtable(StringComparer.Ordinal);
            var limits = new XmlDictionaryReaderQuotas {
                MaxDepth=3, MaxStringContentLength=1024, MaxNameTableCharCount=1024
            };
            using (var reader=JsonReaderWriterFactory.CreateJsonReader(bytes,0,bytes.Length,
                        new UTF8Encoding(false,true),limits,null)) {
                if (reader.MoveToContent()!=XmlNodeType.Element || reader.GetAttribute("type")!="object")
                    throw new InvalidDataException();
                reader.ReadStartElement("root");
                while (reader.MoveToContent()==XmlNodeType.Element) {
                    string name=reader.LocalName;
                    if (Array.IndexOf(fields,name)<0 || result.ContainsKey(name) ||
                        reader.NamespaceURI.Length!=0 || reader.GetAttribute("type")!=Kind(name))
                        throw new InvalidDataException();
                    string text=reader.ReadElementContentAsString();
                    switch (Kind(name)) {
                        case "number":
                            int n;
                            if (!Int32.TryParse(text,NumberStyles.None,CultureInfo.InvariantCulture,out n)
                                || n.ToString(CultureInfo.InvariantCulture)!=text) throw new InvalidDataException();
                            result.Add(name,n);
                            break;
                        case "boolean":
                            if (text!="true" && text!="false") throw new InvalidDataException();
                            result.Add(name,text=="true");
                            break;
                        default: result.Add(name,text); break;
                    }
                }
                reader.ReadEndElement();
                if (!reader.EOF || result.Count!=fields.Length) throw new InvalidDataException();
            }
            return result;
        }
    }

    public static class BackupSchedule {
        // Calendar slots repeat by local date. Elapsed intervals advance in UTC,
        // including both occurrences of a repeated hour after daylight saving ends.
        public static string Slot(DateTimeOffset now, TimeZoneInfo zone, string time, int hours) {
            TimeSpan at;
            if (hours<0 || hours>720 || !TimeSpan.TryParseExact(time,@"hh\:mm",CultureInfo.InvariantCulture,out at))
                throw new ArgumentException("Schedule");
            if (hours==0 || hours==24 || hours==168) {
                DateTime wall=TimeZoneInfo.ConvertTime(now,zone).DateTime;
                DateTime start=wall.Date.Add(at);
                if (wall<start) start=start.AddDays(-1);
                if (hours==168) start=start.AddDays(-(((int)start.DayOfWeek+6)%7));
                return start.ToString(hours==168?"yyyyMMddHHmm":"yyyyMMdd",CultureInfo.InvariantCulture);
            }
            DateTime anchor=new DateTime(2000,1,3).Add(at);
            DateTime origin=anchor.Subtract(zone.GetUtcOffset(anchor));
            double intervals=Math.Floor((now.UtcDateTime-origin).TotalHours/hours);
            return origin.AddHours(intervals*hours).ToString("yyyyMMddHHmm",CultureInfo.InvariantCulture);
        }
    }

    // One instance belongs to one watcher. Only a continuous sequence of
    // matching observations can request a restart. Losing evidence resets the
    // timer but must not clear the cooldown or rearm an attempted restart.
    public sealed class RestartPolicy {
        string owner, tunnel;
        int port;
        bool attempted, tracking;
        TimeSpan first, last;
        TimeSpan? attemptedAt;
        public void Interrupt() { tracking=false; }
        public bool Observe(string status, bool enabled, string process, string adapter, int number, TimeSpan now) {
            if (status=="Connected") attempted=false;
            if (!enabled || status!="Disconnected" || attempted || String.IsNullOrEmpty(process) ||
                String.IsNullOrEmpty(adapter) || number<1024 || number>65535 || now<TimeSpan.Zero) {
                Interrupt();
                return false;
            }
            if (!tracking || owner!=process || tunnel!=adapter || port!=number ||
                now<last || now-last>TimeSpan.FromSeconds(65)) {
                tracking=true;
                owner=process;
                tunnel=adapter;
                port=number;
                first=last=now;
                return false;
            }
            last=now;
            if (now-first<TimeSpan.FromMinutes(3) ||
                (attemptedAt.HasValue && now-attemptedAt.Value<TimeSpan.FromMinutes(30))) return false;
            attemptedAt=now;
            attempted=true;
            Interrupt();
            return true;
        }

        // qBittorrent Preferences::setWinStartup emits a quoted pair, even
        // when both values are empty. Null refuses replay, "" means no args.
        public static string Arguments(string line,string executable) {
            if (String.IsNullOrEmpty(executable) || String.IsNullOrEmpty(line) || line.Length>32767 ||
                Regex.IsMatch(line,@"\p{Cc}")) return null;
            line=line.Trim(' ');
            string quoted="\""+executable+"\"";
            if (line.Equals(executable,StringComparison.OrdinalIgnoreCase) ||
                line.Equals(quoted,StringComparison.OrdinalIgnoreCase)) return "";
            if (!line.StartsWith(quoted+" ",StringComparison.OrdinalIgnoreCase)) return null;
            string args=line.Substring(quoted.Length+1);
            var pair=Regex.Match(args,@"\A""--profile=([^""]*)"" ""--configuration=([^""]*)""\z");
            if (!pair.Success) return null;
            string profile=pair.Groups[1].Value, config=pair.Groups[2].Value;
            if (profile.Length!=0) {
                if (!Regex.IsMatch(profile,@"\A[A-Za-z]:[\\/][^:*?""<>|]+\z")) return null;
                foreach (string leaf in profile.Substring(3).Split('\\','/'))
                    if (leaf.Length==0 || leaf.EndsWith(".",StringComparison.Ordinal) ||
                        leaf.EndsWith(" ",StringComparison.Ordinal)) return null;
            }
            if (Regex.IsMatch(config,@"[\\/:*?""<>|]|[. ]\z")) return null;
            return args;
        }
    }

    public enum ExitResult { Exited, Cancelled, TimedOut }
    public static class ShutdownWait {
        public const int TimeoutMs=60000;
        public static ExitResult Wait(Process process, WaitHandle stop) {
            return Until(process.WaitForExit,stop,TimeoutMs);
        }
        public static ExitResult Until(Func<int,bool> wait,WaitHandle stop,int timeoutMs) {
            var clock=Stopwatch.StartNew();
            while (stop==null || !stop.WaitOne(0)) {
                long remaining=timeoutMs-clock.ElapsedMilliseconds;
                if (remaining<=0) return ExitResult.TimedOut;
                if (wait((int)Math.Min(250L,remaining)))
                    return stop!=null && stop.WaitOne(0) ? ExitResult.Cancelled : ExitResult.Exited;
            }
            return ExitResult.Cancelled;
        }
    }

    public sealed class PortGrant {
        public readonly int Port;
        public readonly DateTimeOffset Expires;
        internal PortGrant(int port,DateTimeOffset expires) { Port=port; Expires=expires; }
    }
    public static class ProtonLog {
        static Regex Pattern(string value) {
            return new Regex(value,RegexOptions.CultureInvariant|RegexOptions.IgnoreCase,TimeSpan.FromMilliseconds(250));
        }
        static readonly Regex Relevant=Pattern(@"PortForwarding Status|Port forwarding (port|status) changed|Status updated to |Received VPN Status ");
        static readonly Regex Time=Pattern(@"^(?<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|[+-]\d\d:\d\d))\s*\|");
        static readonly Regex Tunnel=Pattern(@"Status updated to |Received VPN Status ");
        static readonly Regex Connected=Pattern(@"Status updated to Connected(?:\.|$)|Received VPN Status 'Connected'");
        static readonly Regex Changed=Pattern(@"changed from '[0-9]*' to '([1-9][0-9]{3,4})'\.");
        static readonly Regex Grant=Pattern(@"^[^|]+\|\s*INFO\s*\|\s*PROCESS\.COMM\s*\|\s*Received PortForwarding Status 'SleepingUntilRefresh' triggered at '[^']+', Port pair ([1-9][0-9]{3,4})->\1, expiring in (\d\d:[0-5]\d:[0-5]\d)(?:\.\d+)?(?:\s|$)");
        static bool Contains(string line,string part) {
            return line.IndexOf(part,StringComparison.OrdinalIgnoreCase)>=0;
        }
        public static PortGrant Read(string text, DateTimeOffset after, DateTimeOffset now) {
            if (String.IsNullOrEmpty(text) || text.Length>262144 || !text.EndsWith("\n",StringComparison.Ordinal))
                return null;
            PortGrant found=null;
            bool disconnected=false;
            int announced=0;
            DateTimeOffset last=DateTimeOffset.MinValue, barrier=last, changedAt=last, granted=last;
            using (var input=new StringReader(text)) {
                string line;
                while ((line=input.ReadLine())!=null) {
                    if (!Relevant.IsMatch(line)) continue;
                    DateTimeOffset stamp;
                    if (line.Length>4096 || !DateTimeOffset.TryParse(Time.Match(line).Groups["time"].Value,
                        CultureInfo.InvariantCulture,DateTimeStyles.None,out stamp)) {
                        found=null;
                        barrier=last;
                        continue;
                    }
                    if (stamp>now || (last-stamp).TotalMilliseconds>2) return null;
                    if (stamp<=after) continue;
                    if (stamp>last) last=stamp;
                    if (Tunnel.IsMatch(line)) {
                        found=null;
                        barrier=last;
                        // An older connection event cannot undo a newer disconnect.
                        disconnected=stamp<last || !Connected.IsMatch(line) || Contains(line,"Guest hole");
                        continue;
                    }
                    if (Contains(line,"Port forwarding port changed")) {
                        Match change=Changed.Match(line);
                        announced=change.Success?Int32.Parse(change.Groups[1].Value,CultureInfo.InvariantCulture):0;
                        changedAt=stamp;
                        if (announced==0) barrier=last;
                        if (found!=null && found.Port!=announced) found=null;
                        continue;
                    }
                    if (Contains(line,"Port forwarding status changed") && Contains(line,"to 'SleepingUntilRefresh'.")) continue;
                    Match lease=Grant.Match(line);
                    TimeSpan life;
                    if (disconnected || !lease.Success || !TimeSpan.TryParseExact(lease.Groups[2].Value,
                            @"hh\:mm\:ss",CultureInfo.InvariantCulture,out life)) {
                        found=null;
                        barrier=last;
                        continue;
                    }
                    int port=Int32.Parse(lease.Groups[1].Value,CultureInfo.InvariantCulture);
                    double seconds=Math.Min(55.0,life.TotalSeconds-5.0);
                    if (stamp<=barrier || port<1024 || port>65535 || seconds<=0 ||
                        (stamp<=changedAt && announced!=port) ||
                        (stamp<granted && found!=null && port!=found.Port)) {
                        found=null;
                        continue;
                    }
                    found=new PortGrant(port,stamp.AddSeconds(seconds));
                    granted=stamp;
                }
            }
            return found!=null && found.Expires>now?found:null;
        }
    }
}

namespace PortSyncBackup {
    // Pending deletion is a separate ledger. It never grants permission to
    // remove an unrecognized file or an active recovery point.
    public sealed class RetiredArchive {
        public string Id { get; private set; }
        public string Hash { get; private set; }
        public bool Deferred { get; private set; }
        internal RetiredArchive(string id,string hash,bool deferred) {
            Id=id;
            Hash=hash;
            Deferred=deferred;
        }
    }

    public sealed class RetirementQueue {
        public const int Capacity=128;
        readonly HashSet<string> active;
        readonly List<RetiredArchive> queue=new List<RetiredArchive>();
        readonly Dictionary<string,string> seen=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        public int Released { get; private set; }
        public int Deferred { get; private set; }
        public int Failures { get { return queue.Count-Deferred; } }
        public RetiredArchive[] Entries { get { return queue.ToArray(); } }

        public RetirementQueue(string[] retained) {
            active=new HashSet<string>(retained,StringComparer.OrdinalIgnoreCase);
        }

        public void Add(string id,string hash,bool deferred) {
            if (String.IsNullOrEmpty(id) || !CopyJob.ValidArchiveName(id) || hash==null ||
                !Regex.IsMatch(hash,@"\A[0-9A-F]{64}\z") || active.Contains(id)) throw new Problem("Profile");
            string prior;
            if (seen.TryGetValue(id,out prior)) {
                if (prior!=hash) throw new Problem("Profile");
                return;
            }
            seen.Add(id,hash);
            queue.Add(new RetiredArchive(id,hash,deferred));
            if (deferred) Deferred++;
            if (queue.Count>Capacity) {
                // Relinquish cleanup of the oldest online-only file first.
                // No file is touched. The UI reports the number left for manual review.
                int index=queue.FindIndex(item=>item.Deferred);
                if (index<0) index=0;
                if (queue[index].Deferred) Deferred--;
                queue.RemoveAt(index);
                Released++;
            }
        }

        public RetirementQueue Retry(Action<string,string> verifyAndRemove) {
            var pending=new RetirementQueue(new string[0]);
            bool stopped=false;
            foreach (var entry in queue) {
                bool deferred=entry.Deferred;
                if (!stopped) {
                    try {
                        verifyAndRemove(entry.Id,entry.Hash);
                        continue;
                    } catch (Problem problem) {
                        stopped=problem.Code=="Cancelled";
                        if (!stopped) deferred=problem.Code=="Offline";
                    } catch (IOException error) {
                        // Windows ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING and
                        // ERROR_FILE_OFFLINE. Keep both out of the error badge.
                        int code=error.HResult & 65535;
                        deferred=code==362 || code==4350;
                        if (!deferred) PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error);
                    } catch (UnauthorizedAccessException error) {
                        deferred=false;
                        PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error);
                    }
                }
                pending.Add(entry.Id,entry.Hash,deferred);
            }
            return pending;
        }

        public static int Keep(long[] newestFirst,int count,long budget) {
            if (count<1 || count>30 || budget<0) throw new Problem("Profile");
            long remaining=budget;
            int keep=0;
            foreach (long bytes in newestFirst) {
                if (bytes<=0) throw new Problem("Profile");
                if (keep==count || (budget!=0 && bytes>remaining)) break;
                if (budget!=0) remaining-=bytes;
                keep++;
            }
            if (keep==0) throw new Problem("Budget");
            return keep;
        }
    }

    public sealed partial class CopyJob {
        public RetirementQueue RetryCleanup(string folder,RetirementQueue retirements) {
            return retirements.Retry((id,digest)=>VerifyVersion(folder,id,digest,true));
        }
    }
}
'@
}

# This script block runs in a dedicated runspace. It is given no Web UI
# session, login or Proton credentials. The only persistent state is DPAPI.
function Invoke-BackupLoop {
    param($Bus,$Stop,[string]$Root,[switch]$LibraryOnly)
    $ErrorActionPreference='Stop'
    $profileFile=Join-Path $Root 'backup.dpapi'
    function New-Plan {
        return @{Enabled=$false;Daily=$true;At='03:00';Login=$true;Resume=$true;Mask=3
            Roaming='';Local='';Folder='';Hours=0;OnExit=$false;Online=$false;Keep=0;Cap=0;VaultKey=''}
    }
    function New-History {
        return @{Versions=@();Retire=@();Released=0;Fingerprint='';Manifest='';Known='';Pending='';PendingMask=0;Mixed=$false;Groups=0;Torrents=0;Resume=0;Verified=0L;Checked=0L;Count=0;Bytes=0L;Changed=0
            Day='';Code='New';RecoveryId='';Icon=$false;Reason=''}
    }
    function Find-DriveFolder([string]$provider) {
        $homeDir=[Environment]::GetFolderPath('UserProfile')
        try {
            if ($provider -eq 'Proton') { return [PortSyncBackup.CopyJob]::DetectDrive($homeDir) }
            if ($provider -eq 'OneDrive') {
                $candidate=if ($env:OneDriveConsumer) { $env:OneDriveConsumer } elseif (!$env:OneDriveCommercial) { $env:OneDrive }
                if (!$candidate) { $candidate=Join-Path $homeDir 'OneDrive' }
            } elseif ($provider -eq 'Dropbox') { $candidate=Join-Path $homeDir 'Dropbox' }
            else { return '' }
            return [PortSyncBackup.CopyJob]::PickerStart($candidate,$true)
        } catch { return '' }
    }
    function Get-Defaults {
        $p=New-Plan
        $p.Roaming=Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'qBittorrent'
        $p.Local=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'qBittorrent'
        try {
            $p.Folder=[PortSyncBackup.CopyJob]::DetectDrive([Environment]::GetFolderPath('UserProfile'))
        } catch { $p.Folder='' }
        return $p
    }
    function Check-Plan($p) {
        if ($p.At -cnotmatch '\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z') { throw 'Time' }
        if ($p.Mask -lt 1 -or $p.Mask -gt 31) { throw 'Selection' }
        foreach ($key in @('Enabled','Daily','Login','Resume')) {
            if ($p[$key] -isnot [bool]) { throw 'Profile' }
        }
        if ($p.Hours -lt 0 -or $p.Hours -gt 720 -or $p.Keep -lt 0 -or $p.Keep -gt 30 -or $p.Cap -lt 0 -or $p.Cap -gt 999999 -or $p.OnExit -isnot [bool] -or $p.Online -isnot [bool]) { throw 'Selection' }
        if ($p.Keep -and $p.VaultKey -cnotmatch '\A[A-Za-z0-9+/]{64,2048}={0,2}\z') { throw 'Password' }
        if ($p.Enabled) {
            $paths=[PortSyncBackup.CopyJob]::Validate($p.Roaming,$p.Local,$p.Folder,$Root)
            $p.Roaming,$p.Local,$p.Folder=$paths
        }
    }
    function Protect-Plan([byte[]]$bytes) {
        return ,([Security.Cryptography.ProtectedData]::Protect($bytes,$null,'CurrentUser'))
    }
    function Unprotect-Plan([byte[]]$bytes) {
        return ,([Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,'CurrentUser'))
    }
    function Protect-VaultKey([byte[]]$bytes) {
        try { return [Convert]::ToBase64String((Protect-Plan $bytes)) }
        finally { [Array]::Clear($bytes,0,$bytes.Length) }
    }
    function Open-VaultKey($p) {
        return ,(Unprotect-Plan ([Convert]::FromBase64String($p.VaultKey)))
    }
    function Get-Retirements($history) {
        $retained=[string[]]@(foreach ($entry in $history.Versions) { $entry.Id })
        $queue=[PortSyncBackup.RetirementQueue]::new($retained)
        foreach ($entry in $history.Retire) {
            $deferred=$entry.PSObject.Properties['Deferred'] -and $entry.Deferred -eq $true
            $queue.Add($entry.Id,$entry.Hash,$deferred)
        }
        return $queue
    }
    function Keep-DeferredArchives($plan,$history) {
        $kept=$history.Clone()
        $kept.Retire=@(foreach ($entry in $history.Retire) { if (!$entry.Deferred) { $entry } })
        # This action only relinquishes cleanup. It never opens the destination.
        Save-Plan $plan $kept
        return $kept
    }
    function Save-Plan($p,$h) {
        [PortSyncBackup.CopyJob]::CheckPrivateFile($profileFile)
        # Older builds must refuse a sealed plan instead of writing a plain mirror.
        $format=if ($p.Keep) { 3 } else { 1 }
        $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{Version=$format;Plan=$p;History=$h} -Compress -Depth 6))
        try { $blob=Protect-Plan $bytes }
        finally { [Array]::Clear($bytes,0,$bytes.Length) }
        if ($blob.Length -gt 32MB) { throw 'Limit' }
        [PortSyncBackup.CopyJob]::WritePrivateAtomic($profileFile,$blob)
    }
    function Read-Plan {
        $p=New-Plan
        $h=New-History
        [PortSyncBackup.CopyJob]::CheckPrivateFile($profileFile)
        if ([IO.File]::Exists($profileFile)) {
            if ([IO.FileInfo]::new($profileFile).Length -gt 32MB) { throw 'Profile' }
            $bytes=Unprotect-Plan ([PortSyncBackup.CopyJob]::ReadPrivate($profileFile,32MB))
            try { $doc=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes)) }
            finally { [Array]::Clear($bytes,0,$bytes.Length) }
            if ($doc.Version -notin 1,2,3) { throw 'Profile' }
            foreach ($key in @($p.Keys)) {
                if ($doc.Plan.PSObject.Properties[$key]) { $p[$key]=$doc.Plan.$key }
                elseif ($key -notin 'Hours','OnExit','Online','Keep','Cap','VaultKey') { throw 'Profile' }
            }
            foreach ($key in @($h.Keys)) {
                if ($doc.History.PSObject.Properties[$key]) { $h[$key]=$doc.History.$key }
                elseif ($key -notin @('RecoveryId','Known','Pending','PendingMask','Mixed','Groups','Versions','Retire','Released','Fingerprint')) { throw 'Profile' }
            }
            if ($h.RecoveryId -and $h.RecoveryId -cnotmatch '\A[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\z') { throw 'Profile' }
            if (($doc.Version -ge 2) -ne [bool]$p.Keep -or @($h.Versions).Count -gt 30) { throw 'Profile' }
            if ($h.Released -lt 0 -or $h.Released -gt [int]::MaxValue) { throw 'Profile' }
            $queue=Get-Retirements $h
            $h.Retire=$queue.Entries
            $h.Released+=$queue.Released
            if ($doc.Version -eq 2) {
                # One-time migration. Never return the old key string to the worker.
                $p.VaultKey=Protect-VaultKey ([PortSyncBackup.CopyJob]::UpgradeKey($p.VaultKey))
                $doc.Plan.VaultKey=$null
            }
            # Validate syntax without requiring the drive to have mounted yet.
            $copy=$p.Clone()
            if ($copy.Enabled -isnot [bool]) { throw 'Profile' }
            $copy.Enabled=$false
            Check-Plan $copy
            if ($doc.Version -eq 2) { Save-Plan $p $h }
        }
        return @{Plan=$p; History=$h}
    }
    function Get-Failure($failure) {
        [PortSyncLocal.Diagnostics]::Record('Backup',$failure.Exception)
        $ex=$failure.Exception.GetBaseException()
        if ($ex -is [PortSyncBackup.Problem]) { return $ex.Code }
        if ($ex -is [UnauthorizedAccessException]) { return 'Access' }
        if ($ex -is [IO.PathTooLongException]) { return 'LongPath' }
        if ($ex -is [IO.IOException]) {
            switch ($ex.HResult -band 65535) {
                32 { return 'Locked' }
                33 { return 'Locked' }
                39 { return 'Full' }
                112 { return 'Full' }
                362 { return 'Offline' }
                2 { return 'Missing' }
                3 { return 'Paths' }
            }
        }
        if ($ex.Message -cin @('Time','Selection','Limit','Profile','NoRecord','Review','Password','Budget','Unlock')) { return $ex.Message }
        return 'Unavailable'
    }
    function Show-BackupState($p,$h,[string]$code,[string]$reason='') {
        $summary=$h.Clone()
        $summary.Deferred=@(foreach ($entry in $h.Retire) { if ($entry.Deferred) { $entry.Id } }).Count
        foreach ($key in 'Manifest','Known','Pending','PendingMask','Retire','Fingerprint') { $summary.Remove($key) }
        if (!$reason) { $reason=$h.Reason }
        if (!$p.Enabled -and $code -notin @('Profile','Saving','Running','Partial','Interrupted','Restored','Reverted','Paused')) { $code='Off' }
        $publicPlan=$p.Clone()
        $publicPlan.Remove('VaultKey')
        $summary.Versions=@(foreach ($point in $h.Versions) {
            @{Id=$point.Id;Mask=$point.Mask;At=$point.At;Size=$point.Size;Count=$point.Count}
        })
        $changes=if ($code -in @('Conflict','Drop')) { $Bus['Differences'] }
        $Bus.Snapshot=@{Plan=$publicPlan;Summary=$summary;Code=$code;Reason=$reason;Differences=$changes}
    }
    function Get-DailyKey($p,[datetime]$now) {
        if (!$p.Enabled -or !$p.Daily) { return '' }
        return [PortSyncLocal.BackupSchedule]::Slot([datetimeoffset]$now,[TimeZoneInfo]::Local,$p.At,$p.Hours)
    }
    function Get-Schedule($p,$h,$clock,[datetime]$now,[long]$asleep) {
        if (!$p.Enabled) { return '' }
        if ($p.OnExit -or $clock['WaitDatabase']) {
            $clients=[Diagnostics.Process]::GetProcessesByName('qbittorrent')
            foreach ($client in $clients) { $client.Dispose() }
            if (!$clients.Length -and ($clock['Active'] -or ($clock['WaitDatabase'] -and $now -ge $clock.After))) {
                $clock.Trigger='Client exit'
                $clock.After=$now.AddSeconds(5)
                $clock.WaitDatabase=$false
            }
            $clock.Active=[bool]$clients.Length
        }
        if ($p.Resume -and $asleep -gt $clock.Sleep+1000) {
            $clock.Trigger='Wake'
            $clock.After=$now.AddSeconds(45)
        }
        $clock.Sleep=$asleep
        if ($now -lt $clock.After -or $clock['WaitDatabase']) { return '' }
        if ($clock.Trigger) { return $clock.Trigger }
        $day=Get-DailyKey $p $now
        if ($day -and $day -gt $h.Day -and $day -ne $clock['Suppressed']) { return 'Daily' }
        return ''
    }
    function Invoke-ScheduledCopy($plan,$history,$clock,$day,$repair,$approval) {
        # A partial, cancelled or failed run must remain due after a restart.
        $completed=Invoke-CopyPlan $plan $history $repair $approval
        if ($day) { $completed.Day=$day }
        $clock.Suppressed=''
        return $completed
    }
    function Resolve-Checkpoint($p,$h) {
        if (!$h.Pending) { return }
        if ($h.PendingMask -lt 1 -or $h.PendingMask -gt 31) { throw 'Profile' }
        $check=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $check.Reconcile($p.Folder,$h.PendingMask,$h.Manifest,$h.Known,$h.Pending)
        $h.Manifest=$check.Manifest
        $h.Known=$check.Known
        $h.Pending=''
        $h.PendingMask=0
        $h.Mixed=$true
        Save-Plan $p $h
    }
    function Invoke-VersionPlan($p,$h,$repair,$approval,$job) {
        $Bus.Differences=$null
        $list=@($h.Versions)
        if ($list.Count) {
            $latest=$list[0]
            $job.VerifyVersion($p.Folder,$latest.Id,$latest.Hash,$false)
        }
        try {
            $job.PlanVersion($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$h.Manifest,$h.Torrents,$h.Resume,$repair,[string]$approval)
        } catch {
            if ($job.ReviewId) { $Bus.Differences=@{Id=$job.ReviewId;Files=$job.Differences.ToArray()} }
            throw
        }
        $next=$h.Clone()
        if (!$list.Count -or $job.Fingerprint -cne $h.Fingerprint) {
            $key=Open-VaultKey $p
            try { $id=$job.SaveVersion($p.Folder,$key,([long]$p.Cap*1MB)) }
            finally { [Array]::Clear($key,0,$key.Length) }
            $list=@([pscustomobject]@{Id=$id;Hash=$job.ArchiveHash;Size=$job.ArchiveBytes;At=[datetime]::UtcNow.Ticks;Mask=$job.Groups;Count=$job.Count})+$list
        }
        $sizes=[long[]]@(foreach ($entry in $list) { $entry.Size })
        $keep=[PortSyncBackup.RetirementQueue]::Keep($sizes,$p.Keep,([long]$p.Cap*1MB))
        $next.Versions=@($list[0..($keep-1)])
        if (!$job.Changed -and $h.Fingerprint -and $h.Fingerprint -cne $job.Fingerprint) { $job.Changed=1 }
        $next.Fingerprint=$job.Fingerprint
        foreach ($k in 'Manifest','Groups','Count','Changed','Bytes','Torrents','Resume') { $next[$k]=$job.$k }
        $next.Verified=[datetime]::UtcNow.Ticks
        $next.Code='Healthy'
        # Record retirement intent before deleting anything. Replaying a
        # completed deletion is safe, including after a crash between saves.
        $retired=Get-Retirements $next
        for ($i=$keep;$i -lt $list.Count;$i++) {
            $retired.Add($list[$i].Id,$list[$i].Hash,$false)
        }
        $next.Released+=$retired.Released
        $next.Retire=$retired.Entries
        Save-Plan $p $next
        try {
            $pending=$job.RetryCleanup($p.Folder,$retired)
            $next.Retire=$pending.Entries
            if ($pending.Failures) { $next.Code='Prune' }
        } catch {
            # The new archive is already committed. Keep the complete retry
            # ledger on an unexpected cleanup error, never roll it back.
            [PortSyncLocal.Diagnostics]::Record('Cleanup',$_.Exception)
            $next.Code='Prune'
        }
        if ($LibraryOnly) { Save-Plan $p $next }
        return $next
    }
    function Invoke-CopyPlan($p,$h,[bool]$repair,$approval=$null) {
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        try {
            if ($p.Online -and ($p.Mask -band [int][PortSyncBackup.FileGroup]::Progress)) {
                Check-Plan $p
                $null=$job.BeginOnline($p.Local,$Root)
            }
            if ($p.Keep) { return Invoke-VersionPlan $p $h $repair $approval $job }
            return Invoke-Mirror $p $h $repair $approval $job
        } finally { $job.EndOnline() }
    }
    function Invoke-Mirror($p,$h,$repair,$approval,$job) {
        Resolve-Checkpoint $p $h
        $Bus.Differences=$null
        try {
            $job.PlanCopy($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$h.Manifest,$h.Known,$h.Torrents,$h.Resume,$repair,[string]$approval)
        } catch {
            if ($job.ReviewId) { $Bus.Differences=@{Id=$job.ReviewId;Files=$job.Differences.ToArray()} }
            throw
        }
        if ($job.Pending) {
            # Two durable writes per batch, independent of file count. A power
            # loss at any publication point leaves both trusted hashes available.
            $checkpoint=$h.Clone()
            $checkpoint.Pending=$job.Pending
            $checkpoint.PendingMask=$p.Mask
            $checkpoint.Code='Incomplete'
            $checkpoint.Mixed=$true
            Save-Plan $p $checkpoint
            $h.Pending=$job.Pending
            $h.PendingMask=$p.Mask
            $h.Mixed=$true
        }
        $job.CommitCopy()
        $new=$h.Clone()
        $new.Pending=''
        $new.PendingMask=0
        $new.Mixed=$false
        $new.Groups=$job.Groups
        $new.Known=$job.Known
        $new.Manifest=$job.Manifest
        if ($p.Mask -band [int][PortSyncBackup.FileGroup]::Progress) { $new.Torrents=$job.Torrents; $new.Resume=$job.Resume }
        $new.Verified=[datetime]::UtcNow.Ticks
        $new.Count=$job.Count
        $new.Changed=$job.Changed
        $new.Bytes=$job.Bytes
        $new.Icon=$job.Icon
        $new.Code='Healthy'
        # The service saves this together with the schedule and timing fields.
        if ($LibraryOnly) { Save-Plan $p $new }
        return $new
    }
    function Set-BackupPlan($p,$h,$next) {
        if (!$next.Enabled) {
            $next=$p.Clone()
            $next.Enabled=$false
        } else {
            if ($next['Secret']) {
                try { $next.VaultKey=Protect-VaultKey ([PortSyncBackup.CopyJob]::CreateKey($next.Secret,$next.Confirm)) }
                finally { $next.Secret.Dispose(); $next.Confirm.Dispose(); $next.Remove('Secret'); $next.Remove('Confirm') }
            } elseif ($next.Keep) { $next.VaultKey=$p.VaultKey }
            else { $next.VaultKey='' }
            Check-Plan $next
        }
        $n=$h.Clone()
        if ($next.VaultKey -cne $p.VaultKey -or $next.Folder -ne $p.Folder -or $next.Local -ne $p.Local -or $next.Roaming -ne $p.Roaming) {
            $n=New-History
        } elseif ($next.Mask -ne $p.Mask) {
            if ($next.Keep) { $n.Manifest=''; $n.Fingerprint=''; $n.Torrents=$n.Resume=0 }
            $n.Code='New'
            $n.Verified=0L
            $n.Count=$n.Changed=$n.Bytes=0
        }
        if ($next.Hours -ne $p.Hours -or $next.At -ne $p.At) { $n.Day="" }
        Save-Plan $next $n
        return @{Plan=$next; History=$n}
    }
    function New-RecoveryReview($p,$h,[int]$mask) {
        if ($p.Keep) { return New-VersionReview $p $h @{Mask=$mask;Index=0} }
        if (!$h.Verified -or !$h.Manifest) { throw 'NoRecord' }
        Resolve-Checkpoint $p $h
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $job.Preview($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$mask,$h.Manifest)
        $preview=@{Mask=$mask;Count=$job.Count;Bytes=$job.Bytes;Replace=$job.ReplaceCount;Create=$job.CreateCount
            Until=[datetimeoffset]::UtcNow.AddMinutes(5)}
        return @{Job=$job; Preview=$preview; Clock=[Diagnostics.Stopwatch]::StartNew()}
    }
    function New-VersionReview($p,$h,$choice) {
        $mask=$choice.Mask
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $dest=$p
        if (!$p.Roaming -or !$p.Local) {
            $dest=@{Roaming=(Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'qBittorrent')
                Local=(Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'qBittorrent')}
        }
        $key=$null
        $path=$choice['File']
        if (!$path) {
            if ($choice.Index -lt 0 -or $choice.Index -ge @($h.Versions).Count) { throw 'NoRecord' }
            $entry=$h.Versions[$choice.Index]
            if ($choice['Id'] -and $choice.Id -cne $entry.Id) { throw 'Review' }
            $path=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$entry.Id)
            $job.VerifyVersion($p.Folder,$entry.Id,$entry.Hash,$false)
            $key=Open-VaultKey $p
        }
        $Bus.Progress='Authenticating encrypted snapshot'
        try { $job.PreviewVersion($path,$key,$choice['Secret'],$dest.Roaming,$dest.Local,$Root,$mask) }
        finally {
            if ($key) { [Array]::Clear($key,0,$key.Length) }
            if ($choice['Secret']) { $choice.Secret.Dispose() }
        }
        $preview=@{Mask=$mask;Count=$job.Count;Bytes=$job.Bytes;Replace=$job.ReplaceCount;Create=$job.CreateCount
            Until=[datetimeoffset]::UtcNow.AddMinutes(5)}
        return @{Job=$job;Preview=$preview;Clock=[Diagnostics.Stopwatch]::StartNew()}
    }
    function Test-RecoveryReview($review,$approval) {
        return ($review -and [object]::ReferenceEquals($review.Preview,$approval) -and
            $review.Clock.Elapsed.TotalMinutes -lt 5 -and [datetimeoffset]::UtcNow -lt $review.Preview.Until)
    }
    function Invoke-Recovery($p,$h,$review,$approval) {
        if (!(Test-RecoveryReview $review $approval)) { throw 'Review' }
        # Commit the pause before touching the first profile file. A killed
        # process or a power loss must never start a reverse sync at sign-in.
        $saved=$p.Clone()
        $saved.Enabled=$false
        $record=$h.Clone()
        $record.Code='Interrupted'
        $record.RecoveryId=$review.Job.RecoveryId
        Save-Plan $saved $record
        $p.Enabled=$false
        $h.RecoveryId=$record.RecoveryId
        $h.Code='Interrupted'
        try {
            $review.Job.Restore()
            $h.Code='Restored'
        } catch {
            $failure=Get-Failure $_
            $h.Code=if ($failure -in @('Partial','Reverted')) { $failure } else { 'Paused' }
            throw
        } finally {
            try { Save-Plan $p $h } catch { $h.Code='Interrupted'; throw 'Profile' }
        }
    }
    function Invoke-RecoveryRequest($p,$h,$req,$state) {
        $Bus.Progress='Checking recovery requirements'
        Show-BackupState $p $h 'Running' 'Recovery'
        $result=@{Code='Unavailable'}
        try {
            $review=$state.Review
            $state.Review=$null
            if ($req.Action -eq 'Preview') {
                if ($review) { $review.Job.ClearStage() }
                $state.Review=if ($req.Plan -is [hashtable]) { New-VersionReview $p $h $req.Plan }
                    else { New-RecoveryReview $p $h $req.Plan }
                $result=@{Code='Preview';Info=$state.Review.Preview;Files=$state.Review.Job.Differences.ToArray()}
            } else {
                try { Invoke-Recovery $p $h $review $req.Plan } finally { if ($review) { $review.Job.ClearStage() } }
                $result=@{Code='Restored';Count=$review.Job.Changed;Replace=$review.Job.ReplaceCount}
            }
        } catch { $result=@{Code=(Get-Failure $_)} }
        finally {
            $Bus.Cancel=$false
            Show-BackupState $p $h $h.Code
            $result.Recovery=$true
            $Bus.Recovery=$result
            if ($LibraryOnly) { $Bus.Reply=$result }
            else { $Bus.Responses.Enqueue($result) }
        }
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    if ($LibraryOnly) { return }
    $recoveryState=@{Review=$null}
    try {
        $record=Read-Plan
        $plan=$record.Plan
        $hist=$record.History
        $clock=@{After=[datetime]::Now.AddSeconds(60);Sleep=[PortSyncBackup.CopyJob]::SleepMillis();Trigger=''}
        if ($plan.Login) { $clock.Trigger='Sign-in' }
        Show-BackupState $plan $hist $hist.Code
        while (!$Stop.WaitOne(0)) {
            $Bus.Cancel=$false
            $request=$null
            $null=$Bus.Commands.TryDequeue([ref]$request)
            if (!$Bus.Commands.IsEmpty) { $null=$Bus.Wake.Set() }
            if ($request -and $request.Action -eq 'Discard') {
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage(); $recoveryState.Review=$null }
                $Bus.Recovery=$null
                continue
            }
            $reason=''
            $repair=$false
            $approval=$null
            if ($request) {
                if ($request.Action -in @('Preview','Restore')) {
                    Invoke-RecoveryRequest $plan $hist $request $recoveryState
                    continue
                }
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() }
                $recoveryState.Review=$null
                try {
                    switch ($request.Action) {
                        'Locate' {
                            $Bus.Responses.Enqueue(@{Code='Located';Folder=(Find-DriveFolder $request.Plan)})
                        }
                        'Detect' {
                            $Bus.Responses.Enqueue(@{Code='Found';Plan=(Get-Defaults)})
                        }
                        'Save' {
                            $first=!$plan.Enabled -or $request.Plan.Mask -ne $plan.Mask -or
                                $request.Plan['Secret'] -or $request.Plan.Keep -ne $plan.Keep -or $request.Plan.Online -ne $plan.Online -or $request.Plan.Cap -ne $plan.Cap -or $request.Plan.Folder -ne $plan.Folder -or $request.Plan.Roaming -ne $plan.Roaming -or
                                $request.Plan.Local -ne $plan.Local
                            $Bus.Recovery=$null
                            $record=Set-BackupPlan $plan $hist $request.Plan
                            $plan=$record.Plan
                            $hist=$record.History
                            $clock.Trigger=''
                            $clock.Suppressed=''
                            $clock.WaitDatabase=$clock.Active=$false
                            $clock.After=[datetime]::Now
                            $clock.Sleep=[PortSyncBackup.CopyJob]::SleepMillis()
                            if ($first -and $plan.Enabled) { $reason='Setup' }
                            Show-BackupState $plan $hist $hist.Code
                            $Bus.Responses.Enqueue(@{Code='Saved'})
                        }
                        'KeepOffline' {
                            if (![object]::ReferenceEquals($request.Plan,$Bus.Snapshot)) { throw 'Review' }
                            $hist=Keep-DeferredArchives $plan $hist
                            Show-BackupState $plan $hist $hist.Code
                            $Bus.Responses.Enqueue(@{Code='Kept'})
                        }
                        'Run' {
                            if ($plan.Enabled) { $reason='Manual' }
                            else { $Bus.Responses.Enqueue(@{Code='Off'}) }
                        }
                        'Repair' {
                            # A scheduled check can replace the reported conflict while
                            # the confirmation is still open or a request is queued.
                            if (!$plan.Enabled) { $Bus.Responses.Enqueue(@{Code='Off'}) }
                            elseif ($Bus.Differences -and $hist.Code -in @('Conflict','Drop') -and
                                [object]::ReferenceEquals($request.Plan,$Bus.Snapshot)) {
                                $reason='Manual'
                                $approval=$Bus.Differences.Id
                                $repair=$true
                            } else { $Bus.Responses.Enqueue(@{Code='Review'}) }
                        }
                    }
                } catch { $Bus.Responses.Enqueue(@{Code=(Get-Failure $_)}) }
            }
            if ($recoveryState.Review) {
                if (Test-RecoveryReview $recoveryState.Review $recoveryState.Review.Preview) {
                    if ([Threading.WaitHandle]::WaitAny(@($Stop,$Bus.Wake),15000) -eq 0) { break }
                    continue
                }
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() }
                $recoveryState.Review=$null
                $Bus.Recovery=@{Code='Review';Recovery=$true}
            }
            if (!$reason) { $reason=Get-Schedule $plan $hist $clock ([datetime]::Now) ([PortSyncBackup.CopyJob]::SleepMillis()) }
            if ($reason -and $plan.Enabled) {
                $Bus.Recovery=$null
                $Bus.Progress='Checking folders'
                Show-BackupState $plan $hist 'Running' $reason
                if ($reason -eq 'Manual') { $Bus.Responses.Enqueue(@{Code='Started'}) }
                $clock.Trigger=''
                $clock.WaitDatabase=$false
                $clock.After=[datetime]::Now
                $day=Get-DailyKey $plan ([datetime]::Now)
                try {
                    $hist=Invoke-ScheduledCopy $plan $hist $clock $day $repair $approval
                }
                catch {
                    $hist.Code=Get-Failure $_
                    if ($hist.Code -eq 'Database') {
                        $clock.WaitDatabase=$true
                        $clients=[Diagnostics.Process]::GetProcessesByName('qbittorrent')
                        $clock.Active=[bool]$clients.Length
                        foreach ($client in $clients) { $client.Dispose() }
                        $clock.After=[datetime]::Now.AddMinutes(15)
                    }
                    elseif ($hist.Code -in @('Cancelled','Conflict','Drop','Review','Damaged','Profile','Unsafe')) {
                        # Avoid looping after cancellation or while awaiting a decision.
                        # This suppression is in memory only, never a completed slot.
                        $clock.Suppressed=$day
                    }
                    elseif ($hist.Code -in @('Unavailable','Paths','Changing','Drive','Local','Roaming','Locked','Offline','Full','Budget') -and
                        ($plan.Login -or $plan.Resume -or $plan.Daily)) {
                        $clock.Trigger='Retry'
                        $clock.After=[datetime]::Now.AddMinutes(15)
                    }
                }
                if ($hist.Code -notin @('Healthy','Prune') -and $clock.After -le [datetime]::Now) {
                    $clock.After=[datetime]::Now.AddMinutes(15)
                }
                $hist.Reason=$reason
                $hist.Checked=[datetime]::UtcNow.Ticks
                try { Save-Plan $plan $hist }
                catch { $hist.Code='Profile' }
                Show-BackupState $plan $hist $hist.Code
                $Bus.Cancel=$false
            }
            # Off and manual-only configurations wake only on a request or exit.
            $waitMs=if ($plan.Enabled -and ($plan.Daily -or $plan.Resume -or $plan.OnExit -or $clock.Trigger -or $clock.WaitDatabase)) { 15000 } else { -1 }
            if ([Threading.WaitHandle]::WaitAny(@($Stop,$Bus.Wake),$waitMs) -eq 0) { break }
        }
      } catch {
        [PortSyncLocal.Diagnostics]::Record('Backup',$_.Exception)
        $Bus.Failed=$true
    }
    finally { if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() } }
}

function Start-BackupService {
    param($Bus,$Stop,$Root)
    $shell=$null
    try {
        if (!$Bus.ContainsKey('Commands')) {
            $Bus.Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new()
            $Bus.Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
        }
        Initialize-BackupEngine
        $shell=[PowerShell]::Create()
        $code=(Get-Command Invoke-BackupLoop -CommandType Function).ScriptBlock.ToString()
        $null=$shell.AddScript($code).AddArgument($Bus).AddArgument($Stop).AddArgument($Root)
        return @{Shell=$shell;Task=$shell.BeginInvoke()}
    } catch {
        if ('PortSyncLocal.Diagnostics' -as [type]) { [PortSyncLocal.Diagnostics]::Record('Startup',$_.Exception) }
        $Bus.Failed=$true
        if ($shell) { $shell.Dispose() }
    }
}

function Close-BackupService {
    param($service,$bus)
    if ($service) {
        try { $null=$service.Shell.EndInvoke($service.Task) } catch {}
        finally { $service.Shell.Dispose() }
    }
    if ($bus -and $bus.Wake) { $bus.Wake.Dispose() }
}

function Get-TrayLayout {
    # Fixed markup only. All runtime data is assigned to Text properties.
    # bundle: Tray.xaml
    return @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="qBitKeep" ShowInTaskbar="False" WindowStyle="None" ResizeMode="NoResize"
        SizeToContent="Height" Width="404" WindowStartupLocation="Manual"
        FontFamily="Segoe UI Variable Text, Segoe UI, Arial" FontSize="14" Background="#141126" Foreground="#FAF9FF"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display" TextOptions.TextRenderingMode="ClearType">
  <Window.Resources>
    <!-- Local 24-unit vector illustrations. Only the ink layer cuts through
         to the system background in High Contrast. No file or network URIs. -->
    <DrawingImage x:Key="VpnProton"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#997BFF" Geometry="M.8,5.1 Q-.4,2.6 3,2.6 H21 Q24.4,2.6 23,5.2 L13.5,21 Q12,23.5 10.5,21 Z"/>
      <GeometryDrawing Brush="#C5ABFF" Geometry="M.8,5.1 Q-.4,2.6 3,2.6 H21 Q24,2.6 23.4,4.2 L8.1,16.9Z"/>
      <GeometryDrawing Brush="#53E8C3" Geometry="M23.4,4.2 L13.5,21 Q12,23.5 10.5,21 L8.1,16.9Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M7.8,9.2 H16.2 L12,16Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnAir"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#1383E9" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M3,17 13.4,4 H15 L20,18 H16.2 L13.4,9 7,17Z"/>
      <GeometryDrawing Brush="#B7F4FF" Geometry="M2,12 Q12,16 22,9.5 Q16,17.8 2,12Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnPia"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#69D779" Geometry="M6,8.2 V7 A6,6 0 0 1 18,7 V8.2 H15 V7 A3,3 0 0 0 9,7 V8.2Z M3.2,10 Q3.2,8.2 5.2,8.2 H18.8 Q20.8,8.2 20.8,10 V19 H17.5 V22 Q17.5,23 16.5,23 H14 Q13,23 13,22 V19 H11 V22 Q11,23 10,23 H7.5 Q6.5,23 6.5,22 V19 H3.2Z M.2,11 H2.3 V18 H.2Z M21.7,11 H23.8 V18 H21.7Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5.4,10.6 H18.6 V15 Q18.6,16.5 17,16.5 H7 Q5.4,16.5 5.4,15Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M7.7,13.5 A1.3,1.3 0 1 1 10.3,13.5 A1.3,1.3 0 1 1 7.7,13.5Z M13.7,13.5 A1.3,1.3 0 1 1 16.3,13.5 A1.3,1.3 0 1 1 13.7,13.5Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnWindscribe"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#E3F7FF" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M3.3,8 H6.7 L9,14.2 11.1,8 H13.1 L15.2,14.2 17.5,8 H20.7 L16.7,17.5 H13.9 L12,12.7 10.1,17.5 H7.3Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnNord"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#487BFF" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M1.6,17.4 7,8.2 9,11.5 12.4,5.8 15.6,11.1 17.3,8.4 22.4,17.6 Q19,15 15,15.3 L12.4,11.3 8.9,17 7.1,14.1Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnMullvad"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#FFD269" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M2.6,13.6 Q5,9.6 10.9,8.4 L12.8,5.1 Q17,5 20.9,10.2 L21.4,16.1 Q17.9,20.7 13.7,20 L9.9,17.6 L5.6,17Z"/>
      <GeometryDrawing Brush="#FF9894" Geometry="M1.6999999999999997,14.2 A2.1,2.1 0 1 1 5.9,14.2 A2.1,2.1 0 1 1 1.6999999999999997,14.2Z"/>
      <GeometryDrawing Brush="#FFE6A6" Geometry="M10.1,11.8 A1.1,1.1 0 1 1 12.299999999999999,11.8 A1.1,1.1 0 1 1 10.1,11.8Z M13,15.6 Q17,12 18.1,15.7 L16.5,18 16.3,16.2 14.4,18.1 14.7,16.2 12.7,17Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnSurfshark"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#20C5C6" Geometry="M1,18.6 L6.6,3 Q7.7,.3 10.3,.3 H19.4 Q24.7,.3 23,5.4 L17.4,21 Q16.3,23.7 13.7,23.7 H4.6 Q-.7,23.7 1,18.6Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M17.4,5.2 L16.3,8 Q11,7.5 11.6,10 L14.4,13 Q17.9,18.8 6.6,18.8 L7.7,16 Q13,16.5 12.4,14 L9.6,11 Q6.1,5.2 17.4,5.2Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnExpress"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#EF4053" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M3,9 8,5.8 H17.6 C23,5.8 21,13 16.4,13 H9 L11,10.4 H16.7 Q18,10.4 18,9Z M8,10.4 H5.8 L3.2,14.1 Q1.1,18.6 6.5,18.6 H14 L16.3,15.5 H6.8 Q5.6,15.5 6.3,14.2 L9,10.4Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnGhost"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#FFD338" Geometry="M2,21 V11 A10,10 0 1 1 22,11 V21 Q22,24 19,22 L16,19 12,22.7 8,19 5,22 Q2,24 2,21Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5.6,11 A2.2,3 0 1 1 10,11 A2.2,3 0 1 1 5.6,11Z M14,11 A2.2,3 0 1 1 18.4,11 A2.2,3 0 1 1 14,11Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnIvpn"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#4483F6" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M5,6 H8 V18 H5Z M9.6,6 H12.7 L15.1,14.1 17.4,6 H20.3 L16.5,18 H13.5Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnTorGuard"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#57D2BB" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M4,6 H20 V9.3 H13.8 V19 H10.2 V9.3 H4Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnHideMe"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#37B9F2" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M4,10.1 L8.1,8.1 12,10 15.9,8.1 20,10.1 Q19.2,18.8 12,14.9 Q4.8,18.8 4,10.1Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M6.7,11.1 L10.7,12.4 Q8,15 6.7,11.1Z M17.3,11.1 L13.3,12.4 Q16,15 17.3,11.1Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnPrivate"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#39BAC9" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M6.4,5 H13.7 A5.3,5.3 0 0 1 13.7,15.6 H10 V19.5 H6.4Z M10,8.2 V12.4 H13.3 A2.1,2.1 0 0 0 13.3,8.2Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnPure"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#9866F5" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M12,4 L19,7 V12 Q19,17 12,20.5 Q5,17 5,12 V7Z M12,7.6 V16.8 Q16,14.6 16,11.9 V9.3Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnAzire"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#65D5FC" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M4,17 10.8,5 H13.2 L20,17 H16.2 L12,9.3 10.1,13 H12.8 L14.7,17Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnOvpn"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#2B79F3" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M4.7,12 A7.3,7.3 0 1 1 19.3,12 A7.3,7.3 0 1 1 4.7,12Z M8,12 A4,4 0 1 1 16,12 A4,4 0 1 1 8,12Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnWireGuard"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#C73D58" Geometry="M0,12 A12,12 0 1 1 24,12 A12,12 0 1 1 0,12Z"/>
      <GeometryDrawing Brush="#FFFFFF" Geometry="M4,7.5 Q6,3.8 10,5.7 L15,8 17.8,6.6 21,8.7 17.7,10.9 Q16.6,12 13.9,10.6 L9,8 Q6.4,7 7.3,10 L16.6,13.9 Q21,16 17.2,19 Q14.4,21.3 9.6,18.7 L3,15.7 10.7,16.5 Q16.1,18.1 15.5,16.3 L6.6,12.6 Q2.8,11 4,7.5Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnOpenVPN"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#FF8D32" Geometry="M6,21 A11.3,11.3 0 1 1 18,21 L16.2,16.6 A6.7,6.7 0 1 0 7.8,16.6Z"/>
      <GeometryDrawing Brush="#6FADFF" Geometry="M10.4,15 A3.9,3.9 0 1 1 13.6,15 L15.7,23 H8.3Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnFixed"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#BAABFF" Geometry="M12,0 A9,9 0 0 1 21,9 Q21,14 12,24 Q3,14 3,9 A9,9 0 0 1 12,0Z M8.5,9 A3.5,3.5 0 1 1 15.5,9 A3.5,3.5 0 1 1 8.5,9Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnFile"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#9BD6FF" Geometry="M3,1 H14 L21,8 V23 H3Z M6,11 H18 V13 H6Z M6,16 H15 V18 H6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M13,1 V9 H21Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnTunnel"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#B8B1D8" Geometry="M12,.4 L22.4,4.7 V11 Q22.4,18.4 12,23.7 Q1.6,18.4 1.6,11 V4.7Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M12,3 L20,6.3 V11 Q20,17 12,21 Q4,17 4,11 V6.3Z"/>
      <GeometryDrawing Brush="#B8B1D8" Geometry="M7,10 H17 V12.7 H7Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom0"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5,15 12,5 19,15 16.8,16.6 12,10 7.2,16.6Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom1"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5,9 12,5 19,9 12,13Z M5,12 12,16 19,12 V15 L12,19 5,15Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom2"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M13,4 5.5,13.3 H11 L10.2,20 18.7,10.4 H13Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom3"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M12,4 19.5,12 12,20 4.5,12Z M12,8.5 8.7,12 12,15.5 15.3,12Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom4"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5,9 H13 L10,6 H14 L20,12 H5Z M19,15 H11 L14,18 H10 L4,12 H19Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom5"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M12,3 14.5,9.5 21,12 14.5,14.5 12,21 9.5,14.5 3,12 9.5,9.5Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom6"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M5,12 A7,7 0 1 1 19,12 V16 H16 V12 A4,4 0 1 0 8,12 V16 H5Z M10.5,12 H13.5 V19 H10.5Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <DrawingImage x:Key="VpnCustom7"><DrawingImage.Drawing><DrawingGroup>
      <GeometryDrawing Brush="#8BD1FF" Geometry="M12,0 22.5,6 V18 L12,24 1.5,18 V6Z"/>
      <GeometryDrawing Brush="#10233A" Geometry="M4,10 H10 V4 H14 V10 H20 V14 H14 V20 H10 V14 H4Z"/>
    </DrawingGroup></DrawingImage.Drawing></DrawingImage>
    <!-- One outward ripple and a gentle lift, then a quiet pause. Render
         transforms leave layout, text, and the position of the popup alone. -->
    <Storyboard x:Key="VerifiedPulse" Duration="0:0:2.8" RepeatBehavior="Forever" Timeline.DesiredFrameRate="30">
      <DoubleAnimation Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)"
                       From="1" To="1.66" Duration="0:0:1.82" DecelerationRatio="0.8"/>
      <DoubleAnimation Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)"
                       From="1" To="1.66" Duration="0:0:1.82" DecelerationRatio="0.8"/>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="Opacity">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="0"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.28" Value="0.85" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.82" Value="0" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseBadge" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.35" Value="1.06" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.12" Value="1" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseBadge" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.35" Value="1.06" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.12" Value="1" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
      <!-- A single packet travels along the verified connection. -->
      <DoubleAnimation Storyboard.TargetName="Signal" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.X)"
                       From="0" To="90" BeginTime="0:0:0.35" Duration="0:0:1.6"/>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="Signal" Storyboard.TargetProperty="Opacity">
        <LinearDoubleKeyFrame KeyTime="0:0:0.35" Value="0"/>
        <LinearDoubleKeyFrame KeyTime="0:0:0.6" Value="1"/>
        <LinearDoubleKeyFrame KeyTime="0:0:0.84" Value="1"/>
        <LinearDoubleKeyFrame KeyTime="0:0:1" Value="0"/>
        <LinearDoubleKeyFrame KeyTime="0:0:1.3" Value="0"/>
        <LinearDoubleKeyFrame KeyTime="0:0:1.46" Value="1"/>
        <LinearDoubleKeyFrame KeyTime="0:0:1.7" Value="1"/>
        <LinearDoubleKeyFrame KeyTime="0:0:1.95" Value="0"/>
      </DoubleAnimationUsingKeyFrames>
    </Storyboard>
    <!-- Quiet double beat, followed by a long pause. The glyph always stays legible. -->
    <Storyboard x:Key="WarningPulse" Duration="0:0:3.6" RepeatBehavior="Forever" Timeline.DesiredFrameRate="30">
      <DoubleAnimation Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)"
                       From="1" To="1.56" Duration="0:0:1.65" DecelerationRatio="0.75"/>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseBadge" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.3" Value="1.07" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.6" Value="1" KeySpline="0.25,0 0.45,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.86" Value="1.04" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.22" Value="1" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
      <DoubleAnimation Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)"
                       From="1" To="1.56" Duration="0:0:1.65" DecelerationRatio="0.75"/>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseBadge" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.3" Value="1.07" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.6" Value="1" KeySpline="0.25,0 0.45,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.86" Value="1.04" KeySpline="0.22,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.22" Value="1" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="PulseWave" Storyboard.TargetProperty="Opacity">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="0"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.32" Value="0.7" KeySpline="0.2,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.65" Value="0" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
    </Storyboard>
    <SolidColorBrush x:Key="Lilac" Color="#BAABFF"/>
    <LinearGradientBrush x:Key="Primary" StartPoint="0,0" EndPoint="1,0.6">
      <GradientStop Color="#8362FF" Offset="0"/>
      <GradientStop Color="#6945F5" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="Surface" StartPoint="0,0" EndPoint=".7,1">
      <GradientStop Color="#292344" Offset="0"/>
      <GradientStop Color="#201C35" Offset="1"/>
    </LinearGradientBrush>
    <LinearGradientBrush x:Key="Rim" StartPoint="0,0" EndPoint=".25,1">
      <GradientStop Color="#574882" Offset="0"/>
      <GradientStop Color="#332C4E" Offset="1"/>
    </LinearGradientBrush>
    <Style TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontSize" Value="13.5"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Height" Value="38"/>
      <Setter Property="Padding" Value="14,0"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="Background" Value="{StaticResource Primary}"/>
      <Setter Property="BorderBrush" Value="#40988AFF"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid>
              <Border CornerRadius="8" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1"/>
              <Border x:Name="Wash" CornerRadius="8" Background="Transparent"/>
              <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Wash" Property="Background" Value="#1AFFFFFF"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Wash" Property="Background" Value="#320D0621"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Wash" Property="BorderBrush" Value="#E1D8FF"/><Setter TargetName="Wash" Property="BorderThickness" Value="2"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.44"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Storyboard x:Key="CopyPulse" Duration="0:0:1.6" Timeline.DesiredFrameRate="24" RepeatBehavior="Forever">
      <DoubleAnimationUsingKeyFrames Storyboard.TargetName="UploadArrow" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)">
        <LinearDoubleKeyFrame KeyTime="0:0:0" Value="0"/>
        <SplineDoubleKeyFrame KeyTime="0:0:0.62" Value="-6" KeySpline="0.2,0 0.4,1"/>
        <SplineDoubleKeyFrame KeyTime="0:0:1.26" Value="0" KeySpline="0.25,0 0.45,1"/>
      </DoubleAnimationUsingKeyFrames>
    </Storyboard>
    <Style TargetType="ScrollBar">
      <Setter Property="Width" Value="7"/>
      <Setter Property="MinWidth" Value="7"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Grid Background="Transparent" SnapsToDevicePixels="True">
              <Track x:Name="PART_Track" IsDirectionReversed="True">
                <Track.DecreaseRepeatButton>
                  <RepeatButton Command="{x:Static ScrollBar.PageUpCommand}" Focusable="False">
                    <RepeatButton.Template>
                      <ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate>
                    </RepeatButton.Template>
                  </RepeatButton>
                </Track.DecreaseRepeatButton>
                <Track.Thumb>
                  <Thumb Focusable="False" MinHeight="28">
                    <Thumb.Template>
                      <ControlTemplate TargetType="Thumb">
                        <Border x:Name="ThumbBar" CornerRadius="3.5" Background="#463C6B" Margin="1,2"/>
                        <ControlTemplate.Triggers>
                          <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="ThumbBar" Property="Background" Value="#6C5CA6"/></Trigger>
                          <Trigger Property="IsDragging" Value="True"><Setter TargetName="ThumbBar" Property="Background" Value="#8E75DE"/></Trigger>
                        </ControlTemplate.Triggers>
                      </ControlTemplate>
                    </Thumb.Template>
                  </Thumb>
                </Track.Thumb>
                <Track.IncreaseRepeatButton>
                  <RepeatButton Command="{x:Static ScrollBar.PageDownCommand}" Focusable="False">
                    <RepeatButton.Template>
                      <ControlTemplate TargetType="RepeatButton"><Border Background="Transparent"/></ControlTemplate>
                    </RepeatButton.Template>
                  </RepeatButton>
                </Track.IncreaseRepeatButton>
              </Track>
            </Grid>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="PortClick" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="Transparent"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="10,2"/>
      <Setter Property="HorizontalAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Pill" CornerRadius="8" Background="{TemplateBinding Background}"
                    BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}"
                    Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Pill" Property="Background" Value="#16FFFFFF"/>
                <Setter TargetName="Pill" Property="BorderBrush" Value="#36BAABFF"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="Pill" Property="Background" Value="#24FFFFFF"/>
              </Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True">
                <Setter TargetName="Pill" Property="BorderBrush" Value="#B9A3FF"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter Property="Cursor" Value="Arrow"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Option" TargetType="CheckBox">
      <Setter Property="Foreground" Value="#FAF9FF"/>
      <Setter Property="Padding" Value="6,3"/>
      <Setter Property="MinHeight" Value="30"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <StackPanel Orientation="Horizontal">
              <Border x:Name="Box" CornerRadius="4" BorderThickness="1.4" Width="17" Height="17"
                      VerticalAlignment="Center" Background="#17132A" BorderBrush="#8A7FAD">
                <Path x:Name="Tick" Data="M3,7 L6,10 L12,4" Stroke="White" StrokeThickness="1.8" Visibility="Hidden"/>
              </Border>
              <ContentPresenter Margin="8,0,0,0" VerticalAlignment="Center"/>
            </StackPanel>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="Box" Property="Background" Value="#7750EB"/>
                <Setter TargetName="Box" Property="BorderBrush" Value="#AB90FF"/>
                <Setter TargetName="Tick" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="White"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Box" Property="BorderBrush" Value="#66FFD1"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Quiet" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="BorderBrush" Value="Transparent"/><Setter Property="Background" Value="Transparent"/>
      <Setter Property="Foreground" Value="#CFC9E6"/><Setter Property="FontSize" Value="13"/>
      <Setter Property="FontWeight" Value="Normal"/><Setter Property="Padding" Value="10,0"/>
    </Style>
    <Style x:Key="Secondary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="#262040"/><Setter Property="BorderBrush" Value="#463C6B"/>
      <Setter Property="Foreground" Value="#EFEBF9"/><Setter Property="FontWeight" Value="Normal"/>
      <Setter Property="FontSize" Value="13"/>
    </Style>
    <Style x:Key="DangerGhost" TargetType="Button" BasedOn="{StaticResource Quiet}">
      <Setter Property="Foreground" Value="#CFC7E4"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid>
              <Border x:Name="Bg" CornerRadius="8" Background="Transparent" BorderBrush="Transparent" BorderThickness="1"/>
              <ContentPresenter Margin="{TemplateBinding Padding}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="Bg" Property="Background" Value="#341B2B"/>
                <Setter TargetName="Bg" Property="BorderBrush" Value="#6E344B"/>
                <Setter Property="Foreground" Value="#FFC2CF"/>
              </Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bg" Property="Background" Value="#452035"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Bg" Property="BorderBrush" Value="#FF9CB5"/><Setter TargetName="Bg" Property="BorderThickness" Value="2"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="SettingInput" TargetType="TextBox">
      <Setter Property="Background" Value="#141126"/><Setter Property="Foreground" Value="#FAF9FF"/>
      <Setter Property="CaretBrush" Value="#FAF9FF"/><Setter Property="SelectionBrush" Value="#8263E3"/>
      <Setter Property="BorderBrush" Value="#483F66"/><Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="8,0"/><Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Height" Value="36"/><Setter Property="Margin" Value="0,6,0,0"/>
      <Setter Property="IsUndoEnabled" Value="False"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border x:Name="InputFrame" CornerRadius="7" Background="{TemplateBinding Background}"
                    BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}">
              <ScrollViewer x:Name="PART_ContentHost" Margin="2,0" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="InputFrame" Property="BorderBrush" Value="#B9A3FF"/></Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="InputFrame" Property="BorderBrush" Value="#74659E"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.5"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Line" TargetType="Path">
      <Setter Property="Stroke" Value="{StaticResource Lilac}"/><Setter Property="StrokeThickness" Value="1.5"/>
      <Setter Property="StrokeStartLineCap" Value="Flat"/><Setter Property="StrokeEndLineCap" Value="Flat"/>
      <Setter Property="StrokeLineJoin" Value="Miter"/><Setter Property="Width" Value="24"/><Setter Property="Height" Value="24"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Field" TargetType="TextBlock">
      <Setter Property="Margin" Value="12,0,0,0"/><Setter Property="Foreground" Value="#C7C0DE"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Value" TargetType="TextBlock">
      <Setter Property="FontWeight" Value="Normal"/><Setter Property="VerticalAlignment" Value="Center"/>
      <Setter Property="HorizontalAlignment" Value="Right"/>
      <Setter Property="Typography.NumeralAlignment" Value="Tabular"/>
    </Style>
    <Style x:Key="Meta" TargetType="TextBlock">
      <Setter Property="FontSize" Value="12.5"/><Setter Property="Foreground" Value="#ADA6C9"/>
      <Setter Property="HorizontalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="Time" TargetType="TextBlock" BasedOn="{StaticResource Value}">
      <Setter Property="FontSize" Value="14"/><Setter Property="HorizontalAlignment" Value="Center"/>
      <Setter Property="Margin" Value="0,5,0,0"/><Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="TextAlignment" Value="Center"/>
    </Style>
    <!-- Original lining figures for the large port values. Each is 104
         design units tall, including overshoot above and below the caps. -->
    <PathGeometry x:Key="Figure0" FillRule="EvenOdd" Figures="M42,1 C65,1 78,19 78,52 C78,85 65,103 42,103 C19,103 6,85 6,52 C6,19 19,1 42,1 Z M42,14 C28,14 21,27 21,52 C21,77 28,90 42,90 C56,90 63,77 63,52 C63,27 56,14 42,14 Z"/>
    <PathGeometry x:Key="Figure1" FillRule="EvenOdd" Figures="M40,3 H53 V101 H38 V19 L15,34 V19 Z"/>
    <PathGeometry x:Key="Figure2" FillRule="EvenOdd" Figures="M8,101 V90 L45,53 C56,42 60,36 60,29 C60,20 53,14 42,14 C31,14 23,21 23,33 H8 C8,14 22,1 42,1 C62,1 75,12 75,29 C75,41 68,50 55,63 L30,88 H76 V101 Z"/>
    <PathGeometry x:Key="Figure3" FillRule="EvenOdd" Figures="M6,73 H21 C22,84 30,90 43,90 C55,90 63,84 63,74 C63,63 54,58 40,58 H31 V45 H40 C52,45 60,39 60,29 C60,20 53,14 42,14 C31,14 23,20 22,31 H7 C8,13 22,1 42,1 C62,1 75,12 75,28 C75,39 69,47 59,50 C71,53 78,61 78,74 C78,91 64,103 43,103 C21,103 7,91 6,73 Z"/>
    <PathGeometry x:Key="Figure4" FillRule="EvenOdd" Figures="M4,68 L47,3 H66 V66 H80 V79 H66 V101 H51 V79 H4 Z M21,66 H51 V20 Z"/>
    <PathGeometry x:Key="Figure5" FillRule="EvenOdd" Figures="M8,75 H23 C25,84 32,90 43,90 C55,90 63,81 63,68 C63,55 54,47 42,47 C33,47 26,51 22,57 L9,55 15,3 H72 V16 H27 L24,41 C29,37 36,34 45,34 C64,34 78,48 78,68 C78,88 63,103 43,103 C24,103 10,92 8,75 Z"/>
    <PathGeometry x:Key="Figure6" FillRule="EvenOdd" Figures="M76,28 H61 C59,19 53,14 43,14 C28,14 20,28 20,51 C25,42 35,37 46,37 C65,37 78,50 78,69 C78,89 63,103 43,103 C19,103 6,86 6,55 C6,19 20,1 43,1 C61,1 74,11 76,28 Z M43,50 C31,50 22,59 22,70 C22,81 31,90 43,90 C55,90 63,81 63,70 C63,58 55,50 43,50 Z"/>
    <PathGeometry x:Key="Figure7" FillRule="EvenOdd" Figures="M7,3 H77 V15 L35,101 H18 L61,16 H7 Z"/>
    <PathGeometry x:Key="Figure8" FillRule="EvenOdd" Figures="M42,1 C62,1 75,12 75,28 C75,38 69,46 60,50 C71,54 78,62 78,74 C78,92 63,103 42,103 C21,103 6,92 6,74 C6,62 13,54 24,50 C15,46 9,38 9,28 C9,12 22,1 42,1 Z M42,14 C31,14 24,20 24,29 C24,38 31,44 42,44 C53,44 60,38 60,29 C60,20 53,14 42,14 Z M42,57 C29,57 21,64 21,74 C21,84 29,90 42,90 C55,90 63,84 63,74 C63,64 55,57 42,57 Z"/>
    <PathGeometry x:Key="Figure9" FillRule="EvenOdd" Figures="M8,76 H23 C25,85 31,90 41,90 C56,90 64,76 64,53 C59,62 49,67 38,67 C19,67 6,54 6,35 C6,15 21,1 41,1 C65,1 78,18 78,49 C78,85 64,103 41,103 C23,103 10,93 8,76 Z M41,54 C53,54 62,45 62,34 C62,23 53,14 41,14 C29,14 21,23 21,34 C21,46 29,54 41,54 Z"/>
    <Style x:Key="Number" TargetType="TextBlock">
      <Setter Property="Foreground" Value="#FAF9FF"/>
      <Setter Property="FontFamily" Value="Bahnschrift, Arial, Segoe UI"/>
      <Setter Property="FontSize" Value="30"/><Setter Property="FontWeight" Value="Normal"/>
      <Setter Property="Typography.NumeralAlignment" Value="Tabular"/>
      <Setter Property="Typography.NumeralStyle" Value="Lining"/>
      <Setter Property="Margin" Value="0,4,0,2"/><Setter Property="HorizontalAlignment" Value="Center"/>
    </Style>
  </Window.Resources>
  <Window.Icon>
    <DrawingImage>
      <DrawingImage.Drawing>
        <DrawingGroup>
          <GeometryDrawing Geometry="M3,8 Q3,6 5,5.2 L17,1.4 Q18,1.1 19,1.4 L31,5.2 Q33,6 33,8 L33,14 18,28 5,23 Q3,19 3,14 Z"><GeometryDrawing.Brush><LinearGradientBrush StartPoint="0.17,0.1" EndPoint="0.75,0.9"><GradientStop Color="#BEA7FF" Offset="0"/><GradientStop Color="#946AFF" Offset="0.5"/><GradientStop Color="#613BFF" Offset="1"/></LinearGradientBrush></GeometryDrawing.Brush></GeometryDrawing>
          <GeometryDrawing Geometry="M3,8 Q3,6 5,5.2 L17,1.4 Q18,1.1 19,1.4 L31,5.2 Q33,6 33,8 L27,14 16,10 5,21 Q3,19 3,14 Z"><GeometryDrawing.Brush><LinearGradientBrush StartPoint="0.17,0.1" EndPoint="0.75,0.9"><GradientStop Color="#BEA7FF" Offset="0"/><GradientStop Color="#946AFF" Offset="0.5"/><GradientStop Color="#613BFF" Offset="1"/></LinearGradientBrush></GeometryDrawing.Brush></GeometryDrawing>
          <GeometryDrawing Geometry="M5,21 L16,10 27,14 18,24 11,26Z" Brush="#5833DB"/>
          <GeometryDrawing Geometry="M5,21 L10,16 17,22 33,7.6 33,14 Q33,25.5 19,34 Q18,34.6 17,34 Q8,28.5 5,21Z"><GeometryDrawing.Brush><LinearGradientBrush StartPoint="1,0.36" EndPoint="0,0.64"><GradientStop Color="#59FFD8" Offset="0"/><GradientStop Color="#43CBE9" Offset="0.66"/><GradientStop Color="#7165FF" Offset="1"/></LinearGradientBrush></GeometryDrawing.Brush></GeometryDrawing>
          <GeometryDrawing Geometry="M5,21 L10,16 17,22 18,34.3 Q8,28.5 5,21Z" Brush="#9169FF"/>
          <DrawingGroup Opacity="0.34"><GeometryDrawing Geometry="M17,22 33,7.6 31,18 18,34.3Z" Brush="#8BFDE3"/></DrawingGroup>
          <DrawingGroup Opacity="0.24"><GeometryDrawing Geometry="M3,8 Q3,6 5,5.2 L17,1.4 Q18,1.1 19,1.4 L31,5.2 L16,5.2 Z" Brush="#FFFFFF"/></DrawingGroup>
        </DrawingGroup>
      </DrawingImage.Drawing>
    </DrawingImage>
  </Window.Icon>
  <Border Background="#141126" BorderThickness="1" BorderBrush="#413763">
    <DockPanel>
      <Grid DockPanel.Dock="Top" Height="52" Margin="20,0,12,0">
        <Grid Name="DragArea" Background="Transparent" Margin="0,0,152,0">
          <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
            <Image Width="28" Height="28" Stretch="Uniform" IsHitTestVisible="False">
              <Image.Source><Binding Path="Icon" RelativeSource="{RelativeSource AncestorType={x:Type Window}}"/></Image.Source>
            </Image>
            <TextBlock Text="qBitKeep" FontWeight="SemiBold" FontSize="14.5" Margin="10,0,0,0" VerticalAlignment="Center"/>
          </StackPanel>
        </Grid>
        <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
          <Button Name="Privacy" Style="{StaticResource Quiet}" Height="32" MinWidth="98" Padding="10,0"
                  ToolTip="Show or hide port numbers in both windows (Ctrl+H)" AutomationProperties.Name="Toggle port visibility">
            <StackPanel Orientation="Horizontal">
              <Grid Width="18" Height="18" VerticalAlignment="Center">
                <Path Style="{StaticResource Line}" Width="18" Height="18" Stretch="Uniform" Stroke="#C6BCEA" Data="M1.5,11 Q5,4.8 11,4.8 T20.5,11 Q17,17.2 11,17.2 T1.5,11 Z M14,11 A3,3 0 1 1 8,11 A3,3 0 1 1 14,11"/>
                <Path Name="Slash" Visibility="Collapsed" Width="18" Height="18" Stretch="Uniform" Style="{StaticResource Line}" Data="M3,3 L19,19" Stroke="#F7F4FF" StrokeThickness="2"/>
              </Grid>
              <TextBlock Name="PrivacyText" Margin="6,0,0,0" Text="Hide ports" VerticalAlignment="Center"/>
            </StackPanel>
          </Button>
          <Button Name="Dismiss" Style="{StaticResource Quiet}" Width="32" Height="32" Padding="0" Margin="4,0,0,0" ToolTip="Back to tray (Esc)" AutomationProperties.Name="Hide window">
            <Path Data="M6.5,6.5 L17.5,17.5 M17.5,6.5 L6.5,17.5" Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Stroke="#C9C3DF"/>
          </Button>
        </StackPanel>
      </Grid>
      <Border Name="Tabs" DockPanel.Dock="Top" Margin="22,2,22,14" Background="#1C1830" Padding="4" CornerRadius="10" Visibility="Collapsed">
        <UniformGrid Rows="1">
          <Button Name="SyncTab" Style="{StaticResource Quiet}" Height="34" Background="#3B3061" BorderBrush="#57478B" ToolTip="Port sync status (Ctrl+1)" AutomationProperties.Name="Port sync">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Data="M3,8 H20 L15,3 M21,16 H4 L9,21" Stroke="#68EBC4"/>
              <TextBlock Name="SyncTabText" VerticalAlignment="Center" Text="Port sync" Margin="7,0,0,0" Foreground="White" FontWeight="SemiBold"/>
            </StackPanel>
          </Button>
          <Button Name="BackupTab" Style="{StaticResource Quiet}" Height="34" ToolTip="qBittorrent local backups (Ctrl+2)" AutomationProperties.Name="Backups">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Data="M7,18 H6 A4.5,4.5 0 0 1 5.5,9 A6.5,6.5 0 0 1 18,8.5 A4.8,4.8 0 0 1 18,18 H17 M12,21 V10 M8,14 L12,10 L16,14" Stroke="#C6ADFF"/>
              <TextBlock Name="BackupTabText" VerticalAlignment="Center" Text="Backups" Margin="7,0,0,0" Foreground="#C4BDDD"/>
              <TextBlock Name="BackupFlag" VerticalAlignment="Center" FontWeight="Bold" Foreground="#FF859F" Margin="5,0,0,0"/>
            </StackPanel>
          </Button>
          <Button Name="Settings" Style="{StaticResource Quiet}" Height="34" ToolTipService.ShowOnDisabled="True" ToolTip="Web UI, privacy and animations (Ctrl+3)" AutomationProperties.Name="Settings">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Data="M3,7 H7 M12,7 H21 M3,17 H13 M18,17 H21 M7,4 H12 V10 H7 Z M13,14 H18 V20 H13 Z" Stroke="#C6ADFF"/>
              <TextBlock Name="SettingsText" Text="Settings" VerticalAlignment="Center" Margin="7,0,0,0" Foreground="#C4BDDD"/>
            </StackPanel>
          </Button>
          <Button Name="HealthTab" Style="{StaticResource Quiet}" Height="34" ToolTip="Health and recent changes (Ctrl+4)" AutomationProperties.Name="Health">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="17" Height="16" Stretch="Uniform" Data="M1,12 H6 L10,3 L14,21 L18,12 H23" Stroke="#79ECCD"/>
              <TextBlock Name="HealthText" VerticalAlignment="Center" Text="Health" Margin="7,0,0,0" Foreground="#C4BDDD"/>
            </StackPanel>
          </Button>
        </UniformGrid>
      </Border>
      <Grid DockPanel.Dock="Bottom" Margin="22,16,22,18">
        <Border Name="ConfirmBar" Visibility="Collapsed" Background="#211A37" BorderBrush="#65519B" BorderThickness="1" CornerRadius="10" Padding="15,13">
          <StackPanel>
            <TextBlock Name="ConfirmTitle" FontSize="14.5" FontWeight="SemiBold" Foreground="#FAF9FF"/>
            <ScrollViewer Name="ReviewScroll" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" MaxHeight="158" Margin="0,5,0,12">
              <TextBlock Name="ConfirmMessage" TextWrapping="Wrap" FontSize="13" Foreground="#D7D0EC" LineHeight="19" Margin="0,0,9,0"/>
            </ScrollViewer>
            <ListBox Name="ChangeFiles" Visibility="Collapsed" Height="118" Margin="0,0,0,12"
                     Background="#141126" Foreground="#EBE6FF" BorderBrush="#4F476D" BorderThickness="1"
                     FontSize="13" AutomationProperties.Name="Relative file changes" ScrollViewer.HorizontalScrollBarVisibility="Auto"
                     VirtualizingStackPanel.IsVirtualizing="True" VirtualizingStackPanel.VirtualizationMode="Recycling"/>
            <Grid>
              <Button Name="ConfirmCancel" Style="{StaticResource Secondary}" MinWidth="104" HorizontalAlignment="Left" Content="Cancel"/>
              <Button Name="ConfirmAccept" MinWidth="136" HorizontalAlignment="Right" Content="Confirm"/>
            </Grid>
          </StackPanel>
        </Border>
        <Button Name="Open" Height="40" AutomationProperties.Name="Open connection details">
          <StackPanel Orientation="Horizontal">
            <TextBlock Text="Connection details" VerticalAlignment="Center"/>
            <Path Data="M4,12 H19 M13,6 L19,12 L13,18" Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#FFFFFF" Margin="8,0,0,0"/>
          </StackPanel>
        </Button>
        <Grid Name="RecoveryActions" Visibility="Collapsed">
          <Button Name="RecoveryBack" Style="{StaticResource Secondary}" HorizontalAlignment="Left" Content="Back to backups"/>
          <Button Name="ApplyRestore" HorizontalAlignment="Right" Content="Preview changes"/>
        </Grid>
        <Grid Name="BackupActions" Visibility="Collapsed">
          <Button Style="{StaticResource Secondary}" Name="Manage" ToolTipService.ShowOnDisabled="True" MinWidth="148" HorizontalAlignment="Left" Content="Backup settings"/>
          <Button Name="RunCopy" MinWidth="166" HorizontalAlignment="Right" Content="Set up backups"/>
        </Grid>
        <StackPanel Name="PlanActions" Visibility="Collapsed">
          <TextBlock Name="PlanNote" TextWrapping="Wrap" FontSize="13" Foreground="#C9BCFF" LineHeight="18" Margin="1,0,1,10"/>
          <Grid>
            <Button Name="CancelPlan" Style="{StaticResource Secondary}" MinWidth="106" HorizontalAlignment="Left" Content="Cancel"/>
            <Button Name="SavePlan" MinWidth="156" HorizontalAlignment="Right" Content="Save settings"/>
          </Grid>
        </StackPanel>
        <Grid Name="Actions">
          <Button Name="Quit" Style="{StaticResource DangerGhost}" HorizontalAlignment="Left" MinWidth="132" Padding="10,0" AutomationProperties.Name="Exit watcher">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Data="M12,3 V11 M7,5.7 A8,8 0 1 0 17,5.7" Stroke="#C6BFE0"/>
              <TextBlock Text="Exit watcher..." VerticalAlignment="Center" Margin="7,0,0,0"/>
            </StackPanel>
          </Button>
          <Button Name="Back" MinWidth="142" HorizontalAlignment="Right" ToolTip="Keep syncing in the background (Esc)">
            <StackPanel Orientation="Horizontal">
              <Path Style="{StaticResource Line}" Width="16" Height="16" Stretch="Uniform" Stroke="White" Data="M5,10 L12,17 L19,10"/>
              <TextBlock Text="Back to tray" VerticalAlignment="Center" Margin="6,0,0,0"/>
            </StackPanel>
          </Button>
        </Grid>
        <StackPanel Name="SettingsActions" Visibility="Collapsed">
          <TextBlock Name="Feedback" Foreground="#C5B7FF" TextWrapping="Wrap" FontSize="13" LineHeight="19" Margin="1,0,1,10"/>
          <Grid>
            <Button Name="CancelEdit" HorizontalAlignment="Left" MinWidth="104" Style="{StaticResource Secondary}" Content="Cancel"/>
            <Button Name="Apply" HorizontalAlignment="Right" MinWidth="154" Content="Save settings"/>
          </Grid>
        </StackPanel>
      </Grid>
      <ScrollViewer Name="Scroll" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" Focusable="False">
        <Grid>
          <StackPanel Name="Recovery" Visibility="Collapsed" Margin="22,0">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <Border Padding="18,16" CornerRadius="12" BorderBrush="#534582" BorderThickness="1">
              <Border.Background><LinearGradientBrush StartPoint="0,0" EndPoint="1,0.6"><GradientStop Color="#322457" Offset="0"/><GradientStop Color="#201C38" Offset="1"/></LinearGradientBrush></Border.Background>
              <StackPanel>
                <DockPanel>
                  <Path Style="{StaticResource Line}" Width="25" Height="25" Stretch="Uniform" Stroke="#79ECCD" Margin="0,0,12,0" Data="M4,10 A9,9 0 1 1 5,17 M3,4 V11 H10 M12,7 V13 L16,15"/>
                  <TextBlock FontWeight="SemiBold" FontSize="21" Text="Restore qBittorrent"/>
                </DockPanel>
                <TextBlock Name="RestoreDate" Margin="0,9,0,0" Foreground="#CDBAFF" FontSize="13"/>
                <TextBlock Name="RestorePaths" TextWrapping="Wrap" LineHeight="19" Margin="0,6,0,0" Foreground="#DCD8EC" FontSize="13"/>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" CornerRadius="12" Padding="17,15" Margin="0,12,0,0">
              <StackPanel>
                <DockPanel>
                  <Path Style="{StaticResource Line}" Data="M6,10 V7 A6,6 0 0 1 18,7 V10 M4,10 H20 V22 H4 Z M12,15 V17" Width="17" Height="17" Stretch="Uniform" Stroke="#79ECCD" Margin="0,0,10,0"/>
                  <TextBlock FontSize="15" FontWeight="SemiBold" Text="Restore point"/>
                </DockPanel>
                <StackPanel Name="HistoryPanel">
                  <ListBox Name="Snapshots" AutomationProperties.Name="Restore points" MaxHeight="118" Margin="0,10,0,0" Padding="4" Background="#151228" Foreground="#ECE6FF" BorderBrush="#493E6A" ScrollViewer.HorizontalScrollBarVisibility="Disabled">
                    <ListBox.ItemContainerStyle><Style TargetType="ListBoxItem"><Setter Property="Padding" Value="8,6"/><Setter Property="Template"><Setter.Value><ControlTemplate TargetType="ListBoxItem">
                      <Border Name="Item" Padding="{TemplateBinding Padding}" CornerRadius="5" Background="Transparent"><ContentPresenter/></Border>
                      <ControlTemplate.Triggers><Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Item" Property="Background" Value="#322A50"/></Trigger>
                      <Trigger Property="IsSelected" Value="True"><Setter TargetName="Item" Property="Background" Value="#6846C6"/></Trigger></ControlTemplate.Triggers>
                    </ControlTemplate></Setter.Value></Setter></Style></ListBox.ItemContainerStyle>
                  </ListBox>
                  <StackPanel Name="ExternalPanel">
                    <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="Enter a trusted .qbk file path and the original passphrase. Close qBittorrent first."/>
                    <DockPanel>
                      <Button Name="BrowseSnapshot" DockPanel.Dock="Right" Content="Browse" AutomationProperties.Name="Choose encrypted snapshot" Style="{StaticResource Secondary}" Padding="12,0" Margin="8,0,0,0" Height="34"/>
                      <TextBox Name="ImportFile" MaxLength="248" AutomationProperties.Name="Path to encrypted backup" Style="{StaticResource SettingInput}"/>
                    </DockPanel>
                    <PasswordBox Name="ImportKey" MaxLength="256" AutomationProperties.Name="Recovery passphrase" Background="#141226" Foreground="#F0EDFF" BorderBrush="#534582" BorderThickness="1" Padding="10,0" Height="36" VerticalContentAlignment="Center" Margin="0,5,0,3"/>
                  </StackPanel>
                </StackPanel>
                <TextBlock Name="HistoryHint" FontSize="12.5" Margin="0,6,0,0" Foreground="#C3BADA" TextWrapping="Wrap"/>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" CornerRadius="10" Margin="0,12,0,12" Padding="16,14">
              <StackPanel>
                <TextBlock FontSize="15" FontWeight="SemiBold" Text="Choose what to restore"/>
                <UniformGrid Name="RestoreGroups" Columns="2" Margin="0,8,0,0">
                  <CheckBox Name="RestoreSettings" Style="{StaticResource Option}" Content="Settings and categories"/>
                  <CheckBox Name="RestoreProgress" Style="{StaticResource Option}" Content="Torrents and progress"/>
                  <CheckBox Name="RestoreFeeds" Style="{StaticResource Option}" Content="RSS feeds and rules"/>
                  <CheckBox Name="RestorePlugins" Style="{StaticResource Option}" Content="Search plugins"/>
                  <CheckBox Name="RestoreGeo" Style="{StaticResource Option}" Content="GeoIP databases"/>
                </UniformGrid>
                <TextBlock Text="Exit qBittorrent first. Only restore trusted settings and plugins. They can run programs. Downloaded content stays where it is." TextWrapping="Wrap" FontSize="13" LineHeight="19" Margin="0,9,0,0" Foreground="#CCC5E3"/>
              </StackPanel>
            </Border>
            <Border Background="#19162A" BorderBrush="#393051" BorderThickness="1" CornerRadius="10" Padding="16,14">
              <StackPanel>
                <UniformGrid Rows="1">
                  <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Files checked"/><TextBlock Name="RestoreTotal" Style="{StaticResource Time}" FontSize="21" Text="--"/></StackPanel>
                  <StackPanel><TextBlock Style="{StaticResource Meta}" Text="To add"/><TextBlock Name="RestoreNew" Style="{StaticResource Time}" FontSize="21" Foreground="#62F1C0" Text="--"/></StackPanel>
                  <StackPanel><TextBlock Style="{StaticResource Meta}" Text="To replace"/><TextBlock Name="RestoreReplace" Style="{StaticResource Time}" FontSize="21" Foreground="#FFCB9F" Text="--"/></StackPanel>
                </UniformGrid>
                <TextBlock Name="RecoveryNote" TextWrapping="Wrap" Margin="0,11,0,0" LineHeight="20" FontSize="13.5" Foreground="#D5C9FF"/>
              </StackPanel>
            </Border>
            <TextBlock Foreground="#B8B0CF" TextWrapping="Wrap" Margin="3,12,3,0" LineHeight="18" FontSize="12.5" Text="Existing files outside the selection stay in place. Originals are saved locally before replacement. Backups stay off after a restore until you turn them on."/>
          </StackPanel>
          <StackPanel Name="Health" Visibility="Collapsed" Margin="22,0">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <Border Background="#221D3B" BorderBrush="#42376A" CornerRadius="12" BorderThickness="1" Padding="18,15">
              <StackPanel>
                <DockPanel>
                  <Button Name="SyncNow" DockPanel.Dock="Right" Content="Sync now" Height="34" MinWidth="106" FontSize="13.5"
                          ToolTipService.ShowOnDisabled="True" ToolTip="Recheck the VPN port, sync qBittorrent and read its connection status."/>
                  <Button Name="CopySummary" DockPanel.Dock="Right" Style="{StaticResource Quiet}" Height="34" MinWidth="122" FontSize="13" Margin="0,0,7,0"
                          Content="Copy summary" ToolTip="Copy status labels only. Excludes ports, IPs, names, paths, credentials and logs."/>
                  <Path Style="{StaticResource Line}" Width="26" Height="22" Stretch="Uniform" Margin="0,0,10,0" Stroke="#74EBD1" Data="M1,12 H6 L10,3 L14,21 L18,12 H23"/>
                  <TextBlock Text="Local health" VerticalAlignment="Center" FontSize="20" FontWeight="SemiBold"/>
                </DockPanel>
                <Border Background="#42376A" Height="1" Margin="0,14,0,0"/>
                <TextBlock Text="PORT SYNC" Foreground="#B8A3FF" FontWeight="SemiBold" FontSize="11.5" Margin="0,14,0,4"/>
                <TextBlock Name="HealthSync" TextWrapping="Wrap" LineHeight="20" FontSize="14"/>
                <DockPanel Margin="0,14,0,3">
                  <TextBlock Name="PeerTime" DockPanel.Dock="Right" Foreground="#B8B0CF" FontSize="12" Typography.NumeralAlignment="Tabular"/>
                  <TextBlock Text="QBITTORRENT CONNECTION" Foreground="#B8A3FF" FontWeight="SemiBold" FontSize="11.5"/>
                </DockPanel>
                <TextBlock Name="PeerLabel" FontWeight="SemiBold" FontSize="15" TextWrapping="Wrap"/>
                <TextBlock Name="PeerHint" Foreground="#C4BDDD" FontSize="13" LineHeight="18" TextWrapping="Wrap" Margin="0,3,0,0"/>
                <Button Name="ExternalGuide" HorizontalAlignment="Left" Margin="0,9,0,0" Style="{StaticResource Secondary}" Content="Check from another network" Height="32" Padding="12,0"/>
                <StackPanel Name="ExternalSteps" Visibility="Collapsed">
                  <TextBlock Name="ExternalPort" FontWeight="SemiBold" Foreground="#79ECCD" Margin="0,12,0,0"/>
                  <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="Use a second device outside your VPN. Test only your own VPN exit address and the TCP port above. A third-party checker can record both. See the guide for a Windows command. qBitKeep sends nothing to a test service."/>
                </StackPanel>
                <TextBlock Text="BACKUPS" Foreground="#B8A3FF" FontWeight="SemiBold" FontSize="11.5" Margin="0,14,0,4"/>
                <TextBlock Name="HealthBackup" TextWrapping="Wrap" LineHeight="20" FontSize="14"/>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" Padding="16,14" CornerRadius="10" Margin="0,12">
              <UniformGrid Rows="1">
                <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Last poll"/><TextBlock Name="PollCost" Style="{StaticResource Time}" FontSize="18"/></StackPanel>
                <StackPanel><TextBlock Style="{StaticResource Meta}" Text="CPU share"/><TextBlock Name="CpuShare" Style="{StaticResource Time}" FontSize="18"/></StackPanel>
                <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Working set"/><TextBlock Name="WorkingSet" Style="{StaticResource Time}" FontSize="18"/></StackPanel>
              </UniformGrid>
            </Border>
            <Border Background="#19162A" BorderBrush="#393051" BorderThickness="1" CornerRadius="10" Padding="16,12">
              <StackPanel>
                <DockPanel>
                  <Button Name="ClearEvents" DockPanel.Dock="Right" Style="{StaticResource Quiet}" Height="28" Content="Clear" FontSize="12.5"/>
                  <TextBlock FontWeight="SemiBold" VerticalAlignment="Center" FontSize="15" Text="Recent changes"/>
                </DockPanel>
                <TextBlock Name="RecentEvents" Margin="0,8,0,0" TextWrapping="Wrap" FontSize="13.5" LineHeight="23" Foreground="#D4CFE9" Typography.NumeralAlignment="Tabular"/>
              </StackPanel>
            </Border>
            <TextBlock Name="AlertState" Foreground="#B8B0CF" TextWrapping="Wrap" Margin="3,12,3,0" LineHeight="18" FontSize="12.5"/>
          </StackPanel>
          <StackPanel Name="Vault" TextElement.FontFamily="Segoe UI Variable Text, Segoe UI, Arial" Margin="22,0,22,0" Visibility="Collapsed">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <Border CornerRadius="12" BorderBrush="#493C70" BorderThickness="1" Padding="18,18">
              <Border.Background>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0.55">
                  <GradientStop Offset="0" Color="#442E78"/>
                  <GradientStop Offset="0.55" Color="#2C224E"/>
                  <GradientStop Offset="1" Color="#221B3B"/>
                </LinearGradientBrush>
              </Border.Background>
              <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="108"/><ColumnDefinition/></Grid.ColumnDefinitions>
                <Canvas Width="100" Height="96" IsHitTestVisible="False" HorizontalAlignment="Left">
                  <Ellipse Width="94" Height="94" Margin="2,1,0,0">
                    <Ellipse.Fill>
                      <RadialGradientBrush>
                        <GradientStop Offset="0" Color="#B26840DE"/>
                        <GradientStop Offset="1" Color="#006840DE"/>
                      </RadialGradientBrush>
                    </Ellipse.Fill>
                  </Ellipse>
                  <Path Data="M7,67 L48,49 91,67 49,86 Z" Stroke="#A990DF" Fill="#463381" Opacity="0.6"/>
                  <Path Data="M7,59 L48,41 91,59 49,78 Z" Stroke="#CDBEFF" Fill="#6946BC" Opacity="0.8"/>
                  <Path Data="M7,59 L49,78 91,59" Stroke="#87E3D6" StrokeThickness="1.5"/>
                  <Path Data="M28,58 C10,58 7,33 25,30 C32,5 65,5 72,30 C91,31 93,58 72,58 Z" Stroke="#FBF9FF" StrokeThickness="1.4">
                    <Path.Fill><LinearGradientBrush StartPoint="0,0" EndPoint="0.9,1">
                      <GradientStop Offset="0" Color="#FCFCFF"/><GradientStop Offset="1" Color="#B9A2FF"/>
                    </LinearGradientBrush></Path.Fill>
                  </Path>
                  <Path Name="UploadArrow" Data="M49,51 V29 M39,39 L49,29 L59,39" Stroke="#48318B" StrokeThickness="3.4">
                    <Path.RenderTransform><TranslateTransform/></Path.RenderTransform>
                  </Path>
                  <Path Data="M8,21 H16 M12,17 V25 M78,11 H84 M81,8 V14 M78,78 H84 M81,75 V81" Stroke="#A9F5DE" StrokeThickness="1.5"/>
                </Canvas>
                <StackPanel Grid.Column="1" Margin="6,0,1,0" VerticalAlignment="Center">
                  <TextBlock Text="QBITTORRENT    /    LOCAL BACKUP" FontSize="11" FontWeight="Bold" Foreground="#CBBDF7"/>
                  <TextBlock Name="BackupTitle" Text="Backups are off" Foreground="#F9F7FF" FontSize="22" FontWeight="SemiBold" Margin="0,6,0,6" TextWrapping="Wrap"/>
                  <TextBlock Name="BackupDetail" TextWrapping="Wrap" Foreground="#D6D0EB" LineHeight="19" FontSize="13"/>
                </StackPanel>
              </Grid>
            </Border>
            <Border Name="CleanupPanel" Visibility="Collapsed" Background="#1D1932" BorderBrush="#40355F" BorderThickness="1" CornerRadius="10" Padding="15,12" Margin="0,12,0,0">
              <StackPanel>
                <TextBlock Text="Snapshot cleanup" FontWeight="SemiBold" FontSize="14" Foreground="#FAF9FF"/>
                <TextBlock Name="CleanupNote" TextWrapping="Wrap" Margin="0,4,0,0" Foreground="#D6D0EB" LineHeight="19" FontSize="13"/>
                <Button Name="KeepOffline" Content="Keep online copies" HorizontalAlignment="Left" Style="{StaticResource Secondary}" Margin="0,10,0,0" Height="34"/>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" CornerRadius="10" Padding="12,15" Margin="0,12,0,0">
              <UniformGrid Rows="1">
                <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Files verified"/><TextBlock Name="TotalFiles" FontWeight="SemiBold" Style="{StaticResource Time}" FontSize="20"/></StackPanel>
                <Border BorderBrush="#2E2849" BorderThickness="1,0">
                  <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Files updated"/><TextBlock Name="TotalChanges" FontWeight="SemiBold" Style="{StaticResource Time}" FontSize="20"/></StackPanel>
                </Border>
                <StackPanel><TextBlock Style="{StaticResource Meta}" Text="Selected size"/><TextBlock Name="TotalSize" FontWeight="SemiBold" Style="{StaticResource Time}" FontSize="20"/></StackPanel>
              </UniformGrid>
            </Border>
            <Border Background="#1C1830" CornerRadius="10" Margin="0,12,0,0" Padding="16,10">
              <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition/></Grid.ColumnDefinitions>
                <Grid.RowDefinitions>
                  <RowDefinition MinHeight="34"/><RowDefinition MinHeight="34"/><RowDefinition MinHeight="34"/><RowDefinition MinHeight="34"/><RowDefinition MinHeight="34"/>
                </Grid.RowDefinitions>
                <Path Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#BFA8FA" HorizontalAlignment="Left" Data="M12,3 A9,9 0 1 1 4,8 M3,3 V9 H9 M12,7 V13 L16,15"/>
                <TextBlock Style="{StaticResource Field}" Margin="28,0,14,0" Text="Last check"/>
                <TextBlock Name="BackupChecked" Style="{StaticResource Value}" Grid.Column="1"/>
                <Path Grid.Row="1" Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#BFA8FA" HorizontalAlignment="Left" Data="M12,2 L21,6 V12 Q20,19 12,22 Q4,19 3,12 V6 Z M8,12 L11,15 L17,9"/>
                <TextBlock Style="{StaticResource Field}" Margin="28,0,14,0" Text="SHA-256 verified" Grid.Row="1"/>
                <TextBlock Name="BackupVerified" Style="{StaticResource Value}" Grid.Row="1" Grid.Column="1"/>
                <Path Grid.Row="2" Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#BFA8FA" HorizontalAlignment="Left" Data="M3,5 H21 V21 H3 Z M3,10 H21 M8,2 V8 M16,2 V8 M7,15 H12"/>
                <TextBlock Style="{StaticResource Field}" Margin="28,0,14,0" Text="Schedule" Grid.Row="2"/>
                <TextBlock Name="BackupDaily" Style="{StaticResource Value}" Grid.Row="2" Grid.Column="1"/>
                <Path Grid.Row="3" Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#BFA8FA" HorizontalAlignment="Left" Data="M14,2 L4,14 H11 L10,22 20,10 H13 Z"/>
                <TextBlock Style="{StaticResource Field}" Margin="28,0,14,0" Text="Extra checks" Grid.Row="3"/>
                <TextBlock Name="BackupEvents" Style="{StaticResource Value}" Grid.Row="3" Grid.Column="1"/>
                <Path Grid.Row="4" Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#BFA8FA" HorizontalAlignment="Left" Data="M2,6 H9 L11,8 H22 V20 H2 Z M2,11 H22"/>
                <TextBlock Style="{StaticResource Field}" Margin="28,0,14,0" Text="Backup folder" Grid.Row="4"/>
                <TextBlock Name="FolderHint" Style="{StaticResource Value}" Grid.Row="4" Grid.Column="1" Text="qBittorrent"/>
              </Grid>
            </Border>
            <Button Name="Recover" Style="{StaticResource Secondary}" Margin="0,12,0,0" Height="40" ToolTipService.ShowOnDisabled="True">
              <StackPanel Orientation="Horizontal">
                <Path Style="{StaticResource Line}" Width="17" Height="17" Stretch="Uniform" Stroke="#C6ADFF" Data="M4,10 A9,9 0 1 1 5,17 M3,4 V11 H10 M12,7 V13 L16,15"/>
                <TextBlock Text="Recover files" Margin="9,0,0,0"/>
              </StackPanel>
            </Button>
            <TextBlock Foreground="#A8A0C4" FontSize="12.5" LineHeight="18" Margin="4,12,4,0" TextWrapping="Wrap" Text="Checks cover selected files on this PC. Check your sync app for upload status and file versions."/>
          </StackPanel>
          <StackPanel Name="Plan" TextElement.FontFamily="Segoe UI Variable Text, Segoe UI, Arial" Margin="22,0,22,1" Visibility="Collapsed">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <DockPanel Margin="0,2,0,10">
              <CheckBox DockPanel.Dock="Right" Style="{StaticResource Option}" Name="EnableCopy" Content="Enable backups"/>
              <TextBlock FontSize="20" FontWeight="SemiBold" Text="Backup settings"/>
            </DockPanel>
            <Border Background="#1D1932" Padding="16,13,16,14" CornerRadius="10" Margin="0,2,0,12">
              <StackPanel>
                <DockPanel Margin="0,0,0,6">
                  <Button DockPanel.Dock="Right" Name="DetectFolders" Style="{StaticResource Secondary}" Content="Auto-detect" MinWidth="102" Height="30" FontSize="12.5"/>
                  <TextBlock FontWeight="SemiBold" VerticalAlignment="Center" Text="Folders on this PC"/>
                </DockPanel>
                <DockPanel Margin="0,6,0,0">
                  <TextBlock DockPanel.Dock="Left" Width="92" FontSize="13" Foreground="#CFC9E6" VerticalAlignment="Center" Text="Settings"/>
                  <Button DockPanel.Dock="Right" Name="PickRoaming" Style="{StaticResource Quiet}" MinWidth="66" Height="34" Margin="6,0,0,0" Content="Browse" AutomationProperties.Name="Choose Settings folder"/>
                  <TextBox Style="{StaticResource SettingInput}" Name="Roaming" MaxLength="248" Margin="0" FontSize="13" AutomationProperties.Name="Settings folder"/>
                </DockPanel>
                <DockPanel Margin="0,6,0,0">
                  <TextBlock DockPanel.Dock="Left" Width="92" FontSize="13" Foreground="#CFC9E6" VerticalAlignment="Center" Text="Data"/>
                  <Button DockPanel.Dock="Right" Name="PickLocal" Style="{StaticResource Quiet}" MinWidth="66" Height="34" Margin="6,0,0,0" Content="Browse" AutomationProperties.Name="Choose Data folder"/>
                  <TextBox Style="{StaticResource SettingInput}" Name="Local" MaxLength="248" Margin="0" FontSize="13" AutomationProperties.Name="Data folder"/>
                </DockPanel>
                <DockPanel Margin="0,6,0,0">
                  <TextBlock DockPanel.Dock="Left" Width="92" FontSize="13" Foreground="#CFC9E6" VerticalAlignment="Center" Text="Destination"/>
                  <Button DockPanel.Dock="Right" Name="PickFolder" Style="{StaticResource Quiet}" MinWidth="66" Height="34" Margin="6,0,0,0" Content="Browse" AutomationProperties.Name="Choose a local or synchronized destination"/>
                  <TextBox Style="{StaticResource SettingInput}" Name="Folder" MaxLength="248" Margin="0" FontSize="13" AutomationProperties.Name="Backup destination"/>
                </DockPanel>
                <UniformGrid Rows="1" Margin="92,6,0,0">
                  <Button Name="ChooseProtonDrive" Content="Proton Drive" Style="{StaticResource Quiet}" Height="30" FontSize="12.5"/>
                  <Button Name="ChooseOneDrive" Content="OneDrive" Style="{StaticResource Quiet}" Height="30" FontSize="12.5"/>
                  <Button Name="ChooseDropbox" Content="Dropbox" Style="{StaticResource Quiet}" Height="30" FontSize="12.5"/>
                </UniformGrid>
                <TextBlock Text="Use a shortcut above or browse to any private local or synced folder. qBitKeep adds qBittorrent inside it." FontSize="12.5" Margin="0,9,0,0" Foreground="#B7AFD1" TextWrapping="Wrap"/>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" Padding="16,13" CornerRadius="10">
              <StackPanel>
                <TextBlock Text="Check for changes" FontWeight="SemiBold" Margin="0,0,0,8"/>
                <DockPanel>
                  <CheckBox Name="Daily" DockPanel.Dock="Left" Style="{StaticResource Option}" Content="Start at"/>
                  <TextBox Name="At" DockPanel.Dock="Left" Width="74" MaxLength="16" Style="{StaticResource SettingInput}" Margin="9,0,14,0" AutomationProperties.Name="Daily time in 24-hour format"/>
                  <CheckBox Name="Login" DockPanel.Dock="Left" Style="{StaticResource Option}" Content="At sign-in" Margin="4,0,16,0"/>
                  <CheckBox Name="Resume" Style="{StaticResource Option}" Content="On wake"/>
                </DockPanel>
                <Border Height="1" Background="#2E2849" Margin="0,12,0,10"/>
                <DockPanel>
                  <CheckBox DockPanel.Dock="Right" Name="OnExit" Style="{StaticResource Option}" Content="On client exit" Margin="12,0,0,0"/>
                  <TextBlock DockPanel.Dock="Left" VerticalAlignment="Center" Text="Repeat every (hours)" Margin="0,0,10,0"/>
                  <TextBox Name="Hours" MaxLength="3" AutomationProperties.Name="Repeat interval in hours" Style="{StaticResource SettingInput}"/>
                </DockPanel>
                <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="Use 1 for hourly, 24 for daily or 168 for weekly from Monday. Clear Start at to disable timed checks."/>
                <CheckBox Name="Online" Style="{StaticResource Option}" Content="Allow online SQLite snapshots" Margin="0,4,0,0"/>
                <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="Optional for torrents.db. Captures committed changes only. A busy database waits for a clean exit."/>
                <Border Height="1" Background="#2E2849" Margin="0,8,0,10"/>
                <TextBlock Text="Include in backup" FontWeight="SemiBold" Margin="0,0,0,6"/>
                <UniformGrid Columns="2">
                  <CheckBox Name="ConfigFiles" Style="{StaticResource Option}" Content="Settings and categories"/>
                  <CheckBox Name="TorrentFiles" Style="{StaticResource Option}" Content="Torrents and progress"/>
                  <CheckBox Name="FeedFiles" Style="{StaticResource Option}" Content="RSS feeds and rules"/>
                  <CheckBox Name="PluginFiles" Style="{StaticResource Option}" Content="Search plugins"/>
                  <CheckBox Name="GeoFiles" Style="{StaticResource Option}" Content="GeoIP databases"/>
                </UniformGrid>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" CornerRadius="12" Padding="17,15" Margin="0,12,0,0">
              <StackPanel>
                <DockPanel>
                  <Path Style="{StaticResource Line}" Data="M6,10 V7 A6,6 0 0 1 18,7 V10 M4,10 H20 V22 H4 Z M12,15 V17" Width="17" Height="17" Stretch="Uniform" Stroke="#79ECCD" Margin="0,0,10,0"/>
                  <TextBlock FontSize="15" FontWeight="SemiBold" Text="Encrypted history"/>
                </DockPanel>
                <UniformGrid Columns="2" Margin="0,12,0,0">
                  <StackPanel Margin="0,0,7,0"><TextBlock Text="Versions to keep"/><TextBox Name="Keep" MaxLength="2" AutomationProperties.Name="Versions to keep" Style="{StaticResource SettingInput}"/></StackPanel>
                  <StackPanel Margin="7,0,0,0"><TextBlock Text="Limit (MiB)"/><TextBox Name="Cap" MaxLength="6" AutomationProperties.Name="Storage limit in MiB" Style="{StaticResource SettingInput}"/></StackPanel>
                </UniformGrid>
                <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="0 versions keeps the regular file copy. Choose 1 to 30 for encrypted snapshots instead. A limit of 0 means unlimited space."/>
                <TextBlock Text="New recovery passphrase" FontWeight="SemiBold" Margin="0,6,0,0"/>
                <PasswordBox Name="CreateKey" MaxLength="256" AutomationProperties.Name="New recovery passphrase" Background="#141226" Foreground="#F0EDFF" BorderBrush="#534582" BorderThickness="1" Padding="10,0" Height="36" VerticalContentAlignment="Center" Margin="0,5,0,3"/>
                <TextBlock Text="Confirm passphrase" FontSize="13" Margin="0,5,0,0"/>
                <PasswordBox Name="RepeatKey" MaxLength="256" AutomationProperties.Name="Confirm recovery passphrase" Background="#141226" Foreground="#F0EDFF" BorderBrush="#534582" BorderThickness="1" Padding="10,0" Height="36" VerticalContentAlignment="Center" Margin="0,5,0,3"/>
                <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="Use 12 or more characters. Save it outside this PC. Leave both fields empty to keep your key. Old files remain when changing modes or keys."/>
              </StackPanel>
            </Border>
            <TextBlock Margin="2,10,2,0" FontSize="12.5" LineHeight="18" TextWrapping="Wrap" Foreground="#FFDCBA" Text="Settings, RSS and torrent files can contain private URLs and credentials. Downloaded content and qBitKeep logins are excluded."/>
          </StackPanel>
          <StackPanel Name="Preferences" Visibility="Collapsed" Margin="22,0,22,4">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <TextBlock Name="WatcherTitle" Text="Watcher settings" FontSize="20" FontWeight="SemiBold" Margin="0,2,0,12"/>
            <Border Background="#211D35" CornerRadius="9" Padding="4" Margin="0,0,0,10">
              <UniformGrid Rows="1">
                <Button Name="GeneralTab" Style="{StaticResource Quiet}" Height="34" Content="General"/>
                <Button Name="ProviderTab" Style="{StaticResource Quiet}" Height="34" Content="VPN source"/>
                <Button Name="LookTab" Style="{StaticResource Quiet}" Height="34" Padding="4,0" Content="Appearance"/>
                <Button Name="SafetyTab" Style="{StaticResource Quiet}" Height="34" Content="Security"/>
              </UniformGrid>
            </Border>
            <StackPanel Name="LookPage" Visibility="Collapsed">
              <Border CornerRadius="10" BorderThickness="1" BorderBrush="{StaticResource Rim}" Background="{StaticResource Surface}">
                <Grid Height="62" ClipToBounds="True">
                  <Image Name="LookPhoto" Stretch="UniformToFill" IsHitTestVisible="False" Opacity=".18"/>
                  <DockPanel Margin="16,0">
                    <Grid Width="44" Height="40" Margin="0,0,12,0">
                      <Image Name="LookLogo" Width="34" Height="34"/>
                      <Border Name="SampleFrame" Visibility="Collapsed" BorderBrush="#77FFFFFF" BorderThickness="1" CornerRadius="4" Background="#141126">
                        <Image Name="PhotoSample" Stretch="UniformToFill" Margin="2" ClipToBounds="True"/>
                      </Border>
                    </Grid>
                    <Button Name="LookReset" Style="{StaticResource Secondary}" Height="32" DockPanel.Dock="Right" Content="Reset"/>
                    <StackPanel VerticalAlignment="Center">
                      <TextBlock Name="LookName" FontSize="17" FontWeight="SemiBold"/>
                      <TextBlock Foreground="#D7D0EC" FontSize="12.5" Text="Colors only. Your services stay the same." Margin="0,2,0,0"/>
                    </StackPanel>
                  </DockPanel>
                </Grid>
              </Border>
              <UniformGrid Name="Looks" Columns="3" Margin="-3,8,-3,0"/>
              <DockPanel Margin="1,9,0,4">
                <TextBlock Text="Custom colors" FontWeight="SemiBold" FontSize="15"/>
                <TextBlock HorizontalAlignment="Right" Foreground="#C4BDDD" FontSize="12.5" VerticalAlignment="Center" Text="Select a swatch to edit RGB or hex"/>
              </DockPanel>
              <UniformGrid Name="Swatches" Columns="3" Margin="-3,0,-3,0"/>
              <Border Name="Mixer" Margin="0,8,0,0" Background="#211D35" CornerRadius="10" Padding="14" Visibility="Collapsed">
                <StackPanel>
                  <DockPanel>
                    <Border Name="ColorSample" Width="31" Height="31" CornerRadius="7" Margin="0,0,11,0" BorderBrush="#70FFFFFF" BorderThickness="1"/>
                    <TextBlock Name="ColorLabel" FontWeight="SemiBold" VerticalAlignment="Center"/>
                    <Button DockPanel.Dock="Right" Name="SetColor" Content="Use color" Height="32" MinWidth="98"/>
                    <Button DockPanel.Dock="Right" Name="DiscardColor" Style="{StaticResource Quiet}" Content="Cancel" Height="32" Margin="0,0,6,0"/>
                    <TextBox Name="HexColor" Style="{StaticResource SettingInput}" Margin="0,0,10,0" HorizontalAlignment="Right" Height="32" Width="96" MaxLength="7"
                             AutomationProperties.Name="Hex color" CharacterCasing="Upper" FontFamily="Consolas"/>
                  </DockPanel>
                  <StackPanel Name="RgbRows" Margin="0,9,0,0"/>
                </StackPanel>
              </Border>
              <TextBlock Text="Shades adapt for readability. Status shapes stay distinct." TextWrapping="Wrap" FontSize="12.5" Foreground="#BDB7D6" Margin="1,5,0,0"/>
              <DockPanel Margin="0,11,0,0">
                <TextBlock Text="Sync background" FontSize="15" VerticalAlignment="Center" FontWeight="SemiBold"/>
                <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
                  <Button Name="LookAlpine" Style="{StaticResource Secondary}" Content="Alpine" Height="32" Padding="12,0"/>
                  <Button Name="LookPlain" Style="{StaticResource Secondary}" Content="Solid" Height="32" Padding="12,0" Margin="6,0"/>
                  <Button Name="ChoosePhoto" Style="{StaticResource Secondary}" Content="Choose folder..." Height="32" Padding="12,0"/>
                  <Button Name="NextPhoto" Style="{StaticResource Secondary}" Content="Next" Height="32" Padding="10,0" Margin="6,0,0,0" ToolTip="Show the next picture in this folder"/>
                </StackPanel>
              </DockPanel>
              <TextBlock Name="PhotoNote" Margin="1,6,1,0" FontSize="12.5" Foreground="#C7C0DE" TextWrapping="Wrap" LineHeight="18"/>
            </StackPanel>
            <StackPanel Name="ProviderPage" Visibility="Collapsed">
              <Border Background="#1D1932" CornerRadius="10" Padding="17,15">
                <StackPanel>
                  <DockPanel>
                    <Path Style="{StaticResource Line}" Width="20" Height="20" Stretch="Uniform" Stroke="#70EDC9" Data="M4,12 H20 M15,7 L20,12 L15,17 M9,4 L4,4 L4,20 L9,20" Margin="0,0,10,0"/>
                    <TextBlock Text="Forwarded port source" FontSize="15" FontWeight="SemiBold"/>
                  </DockPanel>
                  <UniformGrid Rows="1" Margin="0,13,0,10">
                    <Button Name="UseProton" Style="{StaticResource Secondary}" AutomationProperties.Name="Proton VPN" Margin="0,0,4,0" Height="34" Padding="4,0">
                      <StackPanel Orientation="Horizontal">
                        <Image Name="ProtonChoiceMark" Width="16" Height="16" VerticalAlignment="Center" IsHitTestVisible="False" Margin="0,0,6,0"/>
                        <TextBlock Text="Proton VPN" VerticalAlignment="Center"/>
                      </StackPanel>
                    </Button>
                    <Button Name="UseFixed" Style="{StaticResource Secondary}" AutomationProperties.Name="Fixed port" Margin="2,0" Height="34" Padding="4,0">
                      <StackPanel Orientation="Horizontal">
                        <Image Name="FixedChoiceMark" Width="16" Height="16" VerticalAlignment="Center" IsHitTestVisible="False" Margin="0,0,6,0"/>
                        <TextBlock Text="Fixed port" VerticalAlignment="Center"/>
                      </StackPanel>
                    </Button>
                    <Button Name="UseFile" Style="{StaticResource Secondary}" AutomationProperties.Name="Port file" Margin="4,0,0,0" Height="34" Padding="4,0">
                      <StackPanel Orientation="Horizontal">
                        <Image Name="FileChoiceMark" Width="16" Height="16" VerticalAlignment="Center" IsHitTestVisible="False" Margin="0,0,6,0"/>
                        <TextBlock Text="Port file" VerticalAlignment="Center"/>
                      </StackPanel>
                    </Button>
                  </UniformGrid>
                  <UniformGrid Rows="1" Margin="0,0,0,10">
                    <Button Name="UsePIA" Style="{StaticResource Secondary}" AutomationProperties.Name="PIA client" Margin="2,0" Height="34" Padding="4,0">
                      <StackPanel Orientation="Horizontal"><Image Name="PIAChoiceMark" Width="16" Height="16" Margin="0,0,7,0"/><TextBlock Text="PIA client" VerticalAlignment="Center"/></StackPanel>
                    </Button>
                    <Button Name="UsePMP" Style="{StaticResource Secondary}" AutomationProperties.Name="NAT-PMP" Margin="2,0" Height="34" Padding="4,0">
                      <StackPanel Orientation="Horizontal"><Image Name="PMPChoiceMark" Width="16" Height="16" Margin="0,0,7,0"/><TextBlock Text="NAT-PMP" VerticalAlignment="Center"/></StackPanel>
                    </Button>
                  </UniformGrid>
                  <TextBlock Name="ProviderHelp" TextWrapping="Wrap" Foreground="#CBC4E1" FontSize="13" LineHeight="19"/>
                  <StackPanel Name="CustomProvider" Visibility="Collapsed">
                    <TextBlock Text="Windows VPN adapter name" FontWeight="SemiBold" FontSize="13" Margin="0,14,0,0"/>
                    <DockPanel>
                      <Button DockPanel.Dock="Right" Name="ListAdapters" Content="List active" Style="{StaticResource Secondary}" Margin="8,0,0,0" Height="34"/>
                      <Image Name="PreviewMark" Width="20" Height="20" VerticalAlignment="Center" IsHitTestVisible="False" Margin="1,0,9,0"/>
                      <TextBox Name="AdapterInput" MaxLength="128" Style="{StaticResource SettingInput}" AutomationProperties.Name="Adapter name"/>
                    </DockPanel>
                    <WrapPanel Name="AdapterChoices" Orientation="Horizontal"/>
                    <TextBlock Name="AdapterList" Visibility="Collapsed" TextWrapping="Wrap" FontSize="12.5" Foreground="#C7B6FF" LineHeight="18" Margin="0,6,0,0"/>
                    <TextBlock Text="Choose your VPN tunnel. Avoid physical network adapters. The watcher checks its name and qBittorrent binding. It cannot verify who operates the adapter." TextWrapping="Wrap" FontSize="12.5" Foreground="#B7AFCF" LineHeight="18" Margin="0,4,0,12"/>
                    <StackPanel Name="GatewayPanel"><TextBlock Text="VPN gateway IPv4" FontWeight="SemiBold"/><TextBox Name="Gateway" MaxLength="15" AutomationProperties.Name="NAT-PMP VPN gateway" Style="{StaticResource SettingInput}"/></StackPanel>
                    <StackPanel Name="FixedPanel">
                      <TextBlock Text="Port (optional for NAT-PMP)" FontSize="13" FontWeight="SemiBold"/>
                      <TextBox Name="FixedInput" MaxLength="5" Style="{StaticResource SettingInput}" AutomationProperties.Name="Fixed forwarded port"/>
                    </StackPanel>
                    <StackPanel Name="FilePanel">
                      <TextBlock Text="Local port file" FontSize="13" FontWeight="SemiBold"/>
                      <TextBox Name="FileInput" MaxLength="248" Style="{StaticResource SettingInput}" AutomationProperties.Name="Full local path to the provider port file"/>
                      <DockPanel>
                        <TextBox DockPanel.Dock="Right" Name="AgeInput" MaxLength="4" Width="82" Style="{StaticResource SettingInput}" AutomationProperties.Name="Port file expiry in seconds"/>
                        <TextBlock Text="Expire after 15 to 3600 seconds" VerticalAlignment="Center" FontSize="13"/>
                      </DockPanel>
                    </StackPanel>
                  </StackPanel>
                </StackPanel>
              </Border>
<Border Background="#1D1932" CornerRadius="12" Padding="17,15" Margin="0,12,0,0">
              <StackPanel>
                <DockPanel>
                  <Path Style="{StaticResource Line}" Data="M3,12 A9,9 0 1 1 6,19 M3,5 V12 H10" Width="17" Height="17" Stretch="Uniform" Stroke="#79ECCD" Margin="0,0,10,0"/>
                  <TextBlock FontSize="15" FontWeight="SemiBold" Text="Connection recovery"/>
                </DockPanel>
                <CheckBox Name="Rebind" Style="{StaticResource Option}" Margin="0,9,0,3" Content="Repair a stale VPN address on the same adapter"/>
                <CheckBox Name="Restart" Style="{StaticResource Option}" Content="Restart a disconnected standard client once"/>
                <TextBlock FontSize="12.5" Foreground="#C3BADA" LineHeight="18" TextWrapping="Wrap" Margin="0,6,0,5" Text="After 3 minutes disconnected, request a clean exit. Never force quit or restart on a firewall warning."/>
              </StackPanel>
            </Border>
                          <CheckBox Name="PauseSync" Style="{StaticResource Option}" Content="Pause port sync and keep backup scheduling active" Margin="7,14,0,0"/>
            </StackPanel>
            <StackPanel Name="SafetyPage" Visibility="Collapsed">
              <DockPanel Margin="1,0,1,8">
                <Button Name="ResetChecks" DockPanel.Dock="Right" Style="{StaticResource Secondary}" Height="32" Content="Require all"/>
                <TextBlock Text="Required protections" FontWeight="SemiBold" FontSize="18" VerticalAlignment="Center"/>
              </DockPanel>
              <TextBlock Text="Choose what the watcher checks before syncing. Edit the actual Web UI settings in qBittorrent." TextWrapping="Wrap" Foreground="#CBC4E1" FontSize="13" LineHeight="19" Margin="1,0,1,12"/>
              <Border Background="#221D3B" BorderBrush="#42376A" BorderThickness="1" CornerRadius="10" Padding="16,13">
                <StackPanel>
                  <TextBlock Text="WEB UI ACCESS" Foreground="#B8A3FF" FontSize="11.5" FontWeight="SemiBold" Margin="0,0,0,5"/>
                  <CheckBox Name="GuardLogin" Style="{StaticResource Option}" Content="Require a login from this PC" Margin="0,5"/>
                  <CheckBox Name="GuardWhitelist" Style="{StaticResource Option}" Content="Web UI IP whitelist disabled" Margin="0,5"/>
                  <CheckBox Name="GuardScope" Style="{StaticResource Option}" Content="Limit whitelist to one private IPv4 address" Margin="30,5,0,5"/>
                  <TextBlock Text="Use the guest IP with /32 for one VM. A /24 can also exempt this PC. If it does, requiring a login from this PC stops sync." TextWrapping="Wrap" Foreground="#CBC4E1" FontSize="12.5" LineHeight="18" Margin="30,2,0,0"/>
                </StackPanel>
              </Border>
              <Border Background="#1D1932" CornerRadius="10" Padding="17,13" Margin="0,10,0,0">
                <StackPanel>
                  <TextBlock Text="BROWSER PROTECTIONS" Foreground="#B8A3FF" FontSize="11.5" FontWeight="SemiBold" Margin="0,0,0,5"/>
                  <CheckBox Name="GuardCSRF" Style="{StaticResource Option}" Content="CSRF protection enabled" Margin="0,5"/>
                  <CheckBox Name="GuardHost" Style="{StaticResource Option}" Content="Host header validation enabled" Margin="0,5"/>
                  <CheckBox Name="GuardFrame" Style="{StaticResource Option}" Content="Clickjacking protection enabled" Margin="0,5"/>
                  <Border Background="#42376A" Height="1" Margin="0,9,0,12"/>
                  <TextBlock Text="NETWORK EXPOSURE" Foreground="#B8A3FF" FontSize="11.5" FontWeight="SemiBold" Margin="0,0,0,5"/>
                  <CheckBox Name="GuardProxy" Style="{StaticResource Option}" Content="Web UI reverse proxy support disabled" Margin="0,5"/>
                  <CheckBox Name="GuardWeb" Style="{StaticResource Option}" Content="Web UI port UPnP / NAT-PMP disabled" Margin="0,5"/>
                  <CheckBox Name="GuardTorrent" Style="{StaticResource Option}" Content="Torrent port UPnP / NAT-PMP disabled" Margin="0,5"/>
                </StackPanel>
              </Border>
              <TextBlock Text="The watcher always checks local process ownership, the selected endpoint, VPN binding and backup integrity." FontSize="12.5" LineHeight="18" Margin="2,12,2,0" TextWrapping="Wrap" Foreground="#CBC4E1"/>
            </StackPanel>
            <StackPanel Name="GeneralPage">
              <TextBlock Name="GeneralHelp" TextWrapping="Wrap" LineHeight="19" FontSize="13" Foreground="#BDB7D6"/>
            <Border Name="ConnectionCard" Background="#1D1932" CornerRadius="10" Padding="17,15" Margin="0,14,0,12">
              <StackPanel>
                <TextBlock Text="qBittorrent Web UI" FontSize="14.5" FontWeight="SemiBold"/>
                <Grid Margin="0,12,0,10">
                  <Grid.ColumnDefinitions><ColumnDefinition Width="110"/><ColumnDefinition Width="10"/><ColumnDefinition/><ColumnDefinition Width="10"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                  <StackPanel>
                    <TextBlock Text="Port" Foreground="#C8C1DE" FontSize="12.5"/>
                    <TextBox Name="PortInput" Style="{StaticResource SettingInput}" MaxLength="64" AutomationProperties.Name="Web UI port"/>
                  </StackPanel>
                  <StackPanel Grid.Column="2">
                    <TextBlock Text="IP address" Foreground="#C8C1DE" FontSize="12.5"/>
                    <TextBox Name="AddressInput" Style="{StaticResource SettingInput}" MaxLength="64" AutomationProperties.Name="Web UI IP address"/>
                  </StackPanel>
                  <Button Grid.Column="4" Name="Detect" Style="{StaticResource Secondary}" Height="36" MinWidth="120" VerticalAlignment="Bottom" Content="Detect address" FontSize="13"/>
                </Grid>
                <TextBlock Text="Enter the Web UI port, then detect its address or type it above." TextWrapping="Wrap" Foreground="#B8B1D2" FontSize="12.5" LineHeight="18"/>
                <Border Name="AddressAdviceBorder" Background="#1A2F32" BorderBrush="#2A6158" BorderThickness="1" CornerRadius="8" Padding="12,9" Margin="0,11,0,0">
                  <TextBlock Name="AddressAdvice" Text="Loopback only (127.0.0.1) - safest setting. Only applications on this PC can reach the Web UI." TextWrapping="Wrap" FontSize="12.5" Foreground="#9CF5D8" LineHeight="18"/>
                </Border>
                <Expander Name="LoginEditor" Header="Update Web UI login" Foreground="#E4DFFF" Margin="0,14,0,0">
                  <StackPanel Margin="0,9,0,2">
                    <TextBlock TextWrapping="Wrap" Foreground="#CDC5E5" FontSize="13" Text="Connect your VPN and open qBittorrent. This checks your new login at the saved address before replacing it. Save other settings separately."/>
                    <Grid Margin="0,10,0,10">
                      <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="12"/><ColumnDefinition/></Grid.ColumnDefinitions>
                      <StackPanel>
                        <TextBlock Text="Web UI username"/>
                        <TextBox Name="LoginName" Style="{StaticResource SettingInput}" MaxLength="128" AutomationProperties.Name="Web UI username"/>
                      </StackPanel>
                      <StackPanel Grid.Column="2">
                        <TextBlock Text="Web UI password"/>
                        <PasswordBox Name="LoginPassword" MaxLength="1024" Margin="0,6,0,0" Height="36" VerticalContentAlignment="Center" Padding="8,0"
                          AutomationProperties.Name="Web UI password" Background="#141126" Foreground="#FAF9FF" BorderBrush="#655A83" CaretBrush="#FAF9FF"/>
                      </StackPanel>
                    </Grid>
                    <Button Name="UpdateLogin" HorizontalAlignment="Right" MinWidth="158" Content="Verify and update"/>
                  </StackPanel>
                </Expander>
              </StackPanel>
            </Border>
            <Border Background="#1D1932" CornerRadius="10" Padding="17,14">
              <StackPanel>
                <DockPanel>
                  <TextBox DockPanel.Dock="Right" Name="IntervalInput" Style="{StaticResource SettingInput}" Margin="12,0,0,0" Width="68" MaxLength="64" AutomationProperties.Name="Check interval in seconds"/>
                  <StackPanel VerticalAlignment="Center">
                    <TextBlock Text="Check interval" FontWeight="SemiBold"/>
                    <TextBlock Text="2 to 10 seconds, normally 5" FontSize="12.5" Foreground="#B0A9CA" Margin="0,3,0,0"/>
                  </StackPanel>
                </DockPanel>
                <Border Background="#2E2849" Height="1" Margin="0,14,0,12"/>
                <CheckBox Name="StartPrivate" Style="{StaticResource Option}" Content="Hide ports at sign-in and on restart"/>
                <CheckBox Name="Alerts" Style="{StaticResource Option}" Content="Notify me about persistent problems" Margin="0,6,0,0"/>
                <CheckBox Name="Motion" Style="{StaticResource Option}" Content="Animate status when Windows allows it" Margin="0,6,0,0"/>
              </StackPanel>
            </Border>
          </StackPanel>
        </StackPanel>
        <StackPanel Name="ContentArea">
          <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
          <Grid Height="156" Name="Panorama" ClipToBounds="True">
            <Viewbox Stretch="Fill" IsHitTestVisible="False" Name="Landscape">
              <Canvas Width="570" Height="168" ClipToBounds="True" IsHitTestVisible="False">
                <Path Data="M0,0 H570 V168 H0Z"><Path.Fill><LinearGradientBrush StartPoint="0,0" EndPoint="0,1"><GradientStop Color="#161329" Offset="0"/><GradientStop Color="#39256E" Offset="0.35"/><GradientStop Color="#8059EC" Offset="0.7"/><GradientStop Color="#97E9EA" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M259,142 C351,41 440,127 575,-8 L575,129 L316,166Z"><Path.Fill><LinearGradientBrush StartPoint="0.45,0.05" EndPoint="0.65,1"><GradientStop Color="#0062F7E0" Offset="0"/><GradientStop Color="#9B5DF8D9" Offset="0.62"/><GradientStop Color="#CFB8FFF6" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M288,146 C355,57 508,99 571,12 L571,-15 C489,50 388,30 288,146Z" Opacity="0.78"><Path.Fill><LinearGradientBrush StartPoint="0.9,0.25" EndPoint="0.49,1"><GradientStop Color="#0074ECFF" Offset="0"/><GradientStop Color="#859FF7FF" Offset="0.8"/><GradientStop Color="#AEDEFEFF" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M283,134 C382,7 446,126 574,-31 L574,-6 C486,95 357,50 283,134Z"><Path.Fill><LinearGradientBrush StartPoint="0.68,0" EndPoint="0.35,0.87"><GradientStop Color="#0000F4EB" Offset="0"/><GradientStop Color="#6A13FFCE" Offset="0.71"/><GradientStop Color="#9378F9F5" Offset="0.91"/><GradientStop Color="#00A1D4FF" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M272,135 C393,25 499,90 587,-10" StrokeThickness="0.85" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.32" Stroke="#91EDE2"/>
                <Path Data="M291,130 C382,51 494,105 582,1" StrokeThickness="1" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.35" Stroke="#98F8DC"/>
                <Path Data="M333,104 C406,65 505,102 581,10" StrokeThickness="0.75" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.41" Stroke="#B8FFEC"/>
                <Path Data="M300,121 C368,59 434,78 525,45" StrokeThickness="0.7" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.25" Stroke="#C6BCFF"/>
                <Path Data="M333,85 C403,24 466,62 541,13" StrokeThickness="0.85" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.2" Stroke="#BEA2FF"/>
                <Path Data="M238,51 h0.1 M328,51 h0.1 M369,36 h0.1 M431,40 h0.1 M488,44 h0.1 M524,33 h0.1" StrokeThickness="1.2" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.47" Stroke="#E5EAFF"/>
                <Path Data="M278,72 h0.1 M348,22 h0.1 M404,23 h0.1 M448,29 h0.1 M493,19 h0.1 M563,29 h0.1" StrokeThickness="1.45" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.61" Stroke="#E5EAFF"/>
                <Path Data="M320,35 h0.1 M373,54 h0.1 M418,49 h0.1 M464,24 h0.1 M550,52 h0.1 M295,20 h0.1" StrokeThickness="1.7" StrokeLineJoin="Round" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0.75" Stroke="#E5EAFF"/>
                <Path Data="M389,15 L390,19 393,20 390,21 389,25 388,21 385,20 388,19 Z M519,42 L520,45 523,46 520,47 519,50 518,47 515,46 518,45 Z" Opacity="0.92" Fill="#F4FFFD"/>
                <Path Data="M192,141 L256,114 285,121 347,83 364,90 387,75 422,94 450,83 471,95 508,66 524,73 557,44 573,52 V169 H192Z" Fill="#8C82EA"/>
                <Path Data="M332,120 L387,75 383,85 395,82 401,103 419,102 397,126Z M469,103 L508,66 503,78 511,74 512,80 525,91Z M534,81 L557,44 551,55 559,51 563,57 575,52 575,92Z" Fill="#655BC3"/>
                <Path Data="M376,82 L387,75 404,84 390,81 386,80 381,85Z M528,69 L557,44 569,50 557,49 543,60 544,57Z" Opacity="0.88" Fill="#C4CEFF"/>
                <Path Data="M259,155 L320,119 341,110 361,94 377,99 396,81 404,79 423,60 431,61 454,32 467,48 473,50 492,71 498,72 509,84 529,95 573,119 573,170 260,170Z"><Path.Fill><LinearGradientBrush StartPoint="0.43,0.01" EndPoint="0.65,1"><GradientStop Color="#DAD3FF" Offset="0"/><GradientStop Color="#B8A5FF" Offset="0.18"/><GradientStop Color="#8365E2" Offset="0.5"/><GradientStop Color="#392873" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M454,32 L467,48 473,50 492,71 498,72 509,84 529,95 573,119 573,170 386,170 419,135 433,112 456,96 445,73 456,68 451,55 455,49Z"><Path.Fill><LinearGradientBrush StartPoint="0,0" EndPoint="0.25,1"><GradientStop Color="#7445D4" Offset="0"/><GradientStop Color="#43268F" Offset="0.55"/><GradientStop Color="#221D56" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M454,32 L455,49 451,55 456,68 446,65 438,77 428,78 408,101 407,95 423,75 431,68 432,61Z" Fill="#E4DAFF"/>
                <Path Data="M454,32 L443,53 435,59 427,75 423,69 410,85 396,90 379,110 385,96 396,81 404,79 423,60 431,61Z" Fill="#C6B8FF"/>
                <Path Data="M454,32 L467,48 473,50 492,71 498,72 509,84 529,95 510,90 483,71 487,79 471,60 465,57 461,45Z" Fill="#9882F4"/>
                <Path Data="M454,32 L464,45 462,45 470,55 466,53Z M473,50 L490,69 479,61Z" Fill="#DED8FF"/>
                <Path Data="M450,48 L445,59 438,65 443,63 431,77 428,78 436,63Z M421,71 L415,87 401,98 407,88 395,93 405,81Z M425,83 L410,104 376,123 395,106Z" Fill="#7850CB"/>
                <Path Data="M459,62 L488,93 475,86 470,88 453,76 468,96 437,115 451,90 445,73Z M469,60 L494,83 497,90 487,85Z" Opacity="0.9" Fill="#382773"/>
                <Path Data="M445,73 L441,92 418,113 405,129 413,106 427,92Z M409,94 L397,113 366,130 377,116Z M361,94 L377,99 384,92 368,113 355,120Z" Fill="#5B43AC"/>
                <Path Data="M445,73 L441,92 433,99 438,90 431,93Z M361,94 L363,109 359,107 339,120Z M396,81 L392,95 379,110 385,96Z" Fill="#AB9BFF"/>
                <Path Data="M303,143 L356,121 375,116 399,97 388,114 412,101 423,98 400,129 424,121 468,96 482,105 521,80 537,87 573,60 573,169 300,169Z" Fill="#5236A2"/>
                <Path Data="M433,127 L470,99 482,105 521,80 537,87 573,60 573,78 544,94 532,91 514,97 493,116 470,113Z" Fill="#795CE4"/>
                <Path Data="M338,150 L406,124 440,123 470,105 499,105 525,88 548,91 572,75 V170 H335Z" Fill="#372471"/>
                <Path Data="M310,143 L368,132 385,121 403,124 442,142 489,120 524,109 541,111 572,98 V170 H295Z" Fill="#211950"/>
                <Path Data="M0,0 H570 V168 H0Z"><Path.Fill><LinearGradientBrush StartPoint="0,0" EndPoint="1,0"><GradientStop Color="#17142A" Offset="0"/><GradientStop Color="#1B1634" Offset="0.23"/><GradientStop Color="#F521183F" Offset="0.42"/><GradientStop Color="#49392369" Offset="0.66"/><GradientStop Color="#00442C69" Offset="0.81"/></LinearGradientBrush></Path.Fill></Path>
                <Path Data="M0,0 H570 V168 H0Z"><Path.Fill><LinearGradientBrush StartPoint="0,0" EndPoint="0,1"><GradientStop Color="#161329" Offset="0"/><GradientStop Color="#00161329" Offset="0.23"/><GradientStop Color="#00161329" Offset="0.68"/><GradientStop Color="#161329" Offset="1"/></LinearGradientBrush></Path.Fill></Path>
              </Canvas>
            </Viewbox>
            <Grid Name="PhotoLayer" Visibility="Collapsed" IsHitTestVisible="False">
              <Image Name="Wallpaper" Stretch="UniformToFill" RenderOptions.BitmapScalingMode="HighQuality"/>
              <Rectangle>
                <Rectangle.Fill>
                  <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                    <GradientStop Offset="0" Color="#F0080B13"/>
                    <GradientStop Offset=".59" Color="#DF080B13"/>
                    <GradientStop Offset="1" Color="#60080B13"/>
                  </LinearGradientBrush>
                </Rectangle.Fill>
              </Rectangle>
            </Grid>
            <Grid HorizontalAlignment="Left" VerticalAlignment="Center" Margin="12,0,0,35">
              <Grid.ColumnDefinitions><ColumnDefinition Width="62"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <Grid Width="62" Height="62" IsHitTestVisible="False">
                <Grid Name="PulseWave" Width="36" Height="36" RenderTransformOrigin="0.5,0.5" Opacity="0">
                  <Grid.RenderTransform><ScaleTransform/></Grid.RenderTransform>
                  <Path Name="Trace" Stroke="{DynamicResource Accent}" StrokeThickness="1.1" Opacity=".8"/>
                </Grid>
                <Grid Name="PulseBadge" Width="36" Height="36" RenderTransformOrigin="0.5,0.5">
                  <Grid.RenderTransform><ScaleTransform/></Grid.RenderTransform>
                  <Path Name="Frame" Stroke="{DynamicResource Accent}" StrokeThickness="2.2" Fill="#DB18142E"/>
                  <Path Name="Mark" Fill="{DynamicResource Accent}"/>
                </Grid>
              </Grid>
              <StackPanel Grid.Column="1" VerticalAlignment="Center" Margin="2,0,0,0">
                <TextBlock Name="Heading" FontFamily="Segoe UI Variable Display, Segoe UI, Arial" FontWeight="Normal" FontSize="25" Foreground="{DynamicResource Accent}"/>
                <DockPanel Margin="1,5,0,0" HorizontalAlignment="Left">
                  <Image Name="QuickMark" Width="16" Height="16" VerticalAlignment="Center" IsHitTestVisible="False" Margin="0,0,6,0" Visibility="Collapsed"/>
                  <TextBlock Name="Intro" MaxWidth="260" HorizontalAlignment="Left" Foreground="#EBE6FE" TextWrapping="Wrap" FontSize="13"/>
                </DockPanel>
              </StackPanel>
            </Grid>
          </Grid>
          <StackPanel Margin="22,-36,22,0">
            <Border Name="Matched" Background="{StaticResource Surface}" BorderBrush="{StaticResource Rim}" BorderThickness="1" CornerRadius="10" Padding="0,14">
              <Grid>
                <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="1"/><ColumnDefinition/></Grid.ColumnDefinitions>
                <StackPanel>
                  <TextBlock Name="Caption" Text="Matched port" Style="{StaticResource Meta}"/>
                  <Button Name="PortCopy" Style="{StaticResource PortClick}" Margin="0,2,0,0"
                          ToolTip="Click port to copy (Ctrl+C)" AutomationProperties.Name="Copy matched port">
                    <Grid>
                      <TextBlock Name="Port" Style="{StaticResource Number}" FontSize="21" Margin="0,2,0,0"/>
                      <Viewbox HorizontalAlignment="Center" Height="16" Margin="0,2,0,0" IsHitTestVisible="False">
                        <Path Name="PortInk" Width="1" Height="104" Fill="#FAF9FF"/>
                      </Viewbox>
                    </Grid>
                  </Button>
                </StackPanel>
                <Border Grid.Column="1" Height="34" Background="#3B3359"/>
                <StackPanel Grid.Column="2">
                  <TextBlock Text="Last check" Style="{StaticResource Meta}"/>
                  <TextBlock Name="QuickTime" Style="{StaticResource Number}" FontSize="21" Margin="0,5,0,0"/>
                </StackPanel>
              </Grid>
            </Border>
            <Border Name="Notice" Background="#301C31" BorderBrush="#F37288" BorderThickness="3,0,0,0" CornerRadius="3,8,8,3" Padding="15,12">
              <StackPanel>
                <TextBlock Name="Reason" TextWrapping="Wrap" Foreground="#FFE3E9" LineHeight="20" FontSize="13.5"/>
                <Button Name="ReviewAccess" Visibility="Collapsed" Content="Review security settings" HorizontalAlignment="Left"
                        Style="{StaticResource Secondary}" Height="32" Margin="0,10,0,0" Padding="12,0" FontSize="13"/>
              </StackPanel>
            </Border>
            <Button Name="CompactBackupAlert" Visibility="Collapsed" Style="{StaticResource Quiet}" Height="34" Margin="0,10,0,0" Padding="12,0"
                    HorizontalContentAlignment="Stretch" Background="#2D1B31" BorderBrush="#6E364F"
                    ToolTip="Open Backups tab" AutomationProperties.Name="Backup warning">
              <DockPanel>
                <TextBlock DockPanel.Dock="Right" Text="Review" Foreground="#FFB6C7" FontSize="12" FontWeight="SemiBold" VerticalAlignment="Center" Margin="8,0,0,0"/>
                <Ellipse Width="7" Height="7" Fill="#FF859F" VerticalAlignment="Center" Margin="0,0,8,0"/>
                <TextBlock Name="CompactBackupText" Foreground="#FFE2EA" FontSize="12.5" VerticalAlignment="Center" TextTrimming="CharacterEllipsis"/>
              </DockPanel>
            </Button>
            <StackPanel Name="More">
              <Border Name="Compare" Background="{StaticResource Surface}" BorderBrush="{StaticResource Rim}" BorderThickness="1" CornerRadius="10" Padding="0,18,0,16">
                <Grid>
                  <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="96"/><ColumnDefinition/></Grid.ColumnDefinitions>
                  <StackPanel>
                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
                      <Image Name="SourceMark" Width="21" Height="21" VerticalAlignment="Center" IsHitTestVisible="False"/>
                      <TextBlock Name="SourceLabel" MaxWidth="143" TextTrimming="CharacterEllipsis" Text="Proton VPN" FontWeight="SemiBold" Margin="7,0,0,0" VerticalAlignment="Center"/>
                    </StackPanel>
                    <Button Name="ForwardedCopy" Style="{StaticResource PortClick}" Margin="0,3,0,1"
                            ToolTip="Click port to copy" AutomationProperties.Name="Copy forwarded port">
                      <Grid>
                        <TextBlock Name="Forwarded" Style="{StaticResource Number}"/>
                        <Viewbox HorizontalAlignment="Center" Height="24" Margin="0,4,0,2" IsHitTestVisible="False">
                          <Path Name="ForwardedInk" Width="1" Height="104" Fill="#FAF9FF"/>
                        </Viewbox>
                      </Grid>
                    </Button>
                    <TextBlock Name="ForwardedCaption" Text="Forwarded port" Style="{StaticResource Meta}"/>
                  </StackPanel>
                  <Canvas Grid.Column="1" Width="96" Height="32" VerticalAlignment="Center" IsHitTestVisible="False">
                    <Path Data="M4,16 H32 M64,16 H92" Stroke="#7D7098" StrokeThickness="1" StrokeDashArray="3 3"/>
                    <Path Name="LinkMark" Stroke="{DynamicResource Accent}" StrokeThickness="1.7"/>
                    <Ellipse Width="6" Height="6" Canvas.Top="13" Fill="{DynamicResource Accent}"/>
                    <Ellipse Width="6" Height="6" Canvas.Top="13" Canvas.Left="90" Fill="{DynamicResource Accent}"/>
                    <Grid Name="Signal" Width="10" Height="10" Canvas.Top="11" Canvas.Left="-2" Opacity="0">
                      <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
                      <Ellipse Fill="{DynamicResource Accent}" Opacity=".22"/>
                      <Ellipse Width="4.5" Height="4.5" Fill="{DynamicResource Accent}"/>
                    </Grid>
                  </Canvas>
                  <StackPanel Grid.Column="2">
                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Center">
                      <Grid Width="21" Height="21">
                        <Ellipse Fill="#5095F6"/>
                        <Path Data="M10,11 A2.65,2.65 0 1 1 4.7,11 A2.65,2.65 0 1 1 10,11 M10,8.3 V16.3 M12,5.7 V13.7 M12,11 A2.65,2.65 0 1 1 17.3,11 A2.65,2.65 0 1 1 12,11" Stroke="#FFFFFF" StrokeThickness="1.3" StrokeStartLineCap="Round" StrokeEndLineCap="Round"/>
                      </Grid>
                      <TextBlock Text="qBittorrent" FontWeight="SemiBold" VerticalAlignment="Center" Margin="7,0,0,0"/>
                    </StackPanel>
                    <Button Name="ListeningCopy" Style="{StaticResource PortClick}" Margin="0,3,0,1"
                            ToolTip="Click port to copy (Ctrl+C)" AutomationProperties.Name="Copy listening port">
                      <Grid>
                        <TextBlock Name="Listening" Style="{StaticResource Number}"/>
                        <Viewbox HorizontalAlignment="Center" Height="24" Margin="0,4,0,2" IsHitTestVisible="False">
                          <Path Name="ListeningInk" Width="1" Height="104" Fill="#FAF9FF"/>
                        </Viewbox>
                      </Grid>
                    </Button>
                    <TextBlock Name="ListeningCaption" Text="Listening port" Style="{StaticResource Meta}"/>
                  </StackPanel>
                </Grid>
              </Border>
              <Border Margin="0,12,0,0" Background="#1C1830" CornerRadius="10" Padding="16,12">
                <StackPanel>
                  <DockPanel LastChildFill="True" Margin="0,0,0,8">
                    <TextBlock Text="Connection" FontSize="14" FontWeight="SemiBold"/>
                    <StackPanel Orientation="Horizontal" HorizontalAlignment="Right" ToolTip="Checks local settings only. Internet reachability is untested.">
                      <Path Style="{StaticResource Line}" Width="15" Height="15" Stretch="Uniform" Stroke="#A299BF" Data="M6,10 H18 V20 H6 Z M8,10 V7 A4,4 0 0 1 16,7 V10 M12,14 V16" StrokeThickness="1.5"/>
                      <TextBlock Text="Local checks only" FontSize="12" Foreground="#ABA3C9" VerticalAlignment="Center" Margin="5,0,0,0"/>
                    </StackPanel>
                  </DockPanel>
                  <DockPanel MinHeight="34">
                    <Image Name="AdapterMark" Width="18" Height="18" VerticalAlignment="Center" IsHitTestVisible="False"/>
                    <TextBlock Text="VPN adapter" Style="{StaticResource Field}"/><TextBlock Name="Adapter" TextTrimming="CharacterEllipsis" Style="{StaticResource Value}"/>
                  </DockPanel>
                  <DockPanel MinHeight="34">
                    <Path Style="{StaticResource Line}" Width="18" Height="18" Stretch="Uniform" Data="M3,4 H21 V17 H3 Z M8,21 H16 M12,17 V21 M12,7.5 V13 M9,10.5 L12,13.5 15,10.5"/>
                    <TextBlock Text="qBittorrent" Style="{StaticResource Field}"/><TextBlock Name="Client" Style="{StaticResource Value}"/>
                  </DockPanel>
                  <DockPanel MinHeight="34">
                    <Path Style="{StaticResource Line}" Width="18" Height="18" Stretch="Uniform" Data="M3,4 H21 V20 H3 Z M3,9 H21 M5.8,6.5 H7.3 M9,6.5 H10.5 M8,13 H16 M8,16 H12"/>
                    <TextBlock Text="Web UI" Style="{StaticResource Field}"/><TextBlock Name="Web" Style="{StaticResource Value}"/>
                  </DockPanel>
                </StackPanel>
              </Border>
              <Border Margin="0,12,0,0" Background="#1C1830" CornerRadius="10" Padding="0,13">
                <Grid>
                  <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="1"/><ColumnDefinition Width="1.18*"/><ColumnDefinition Width="1"/><ColumnDefinition/></Grid.ColumnDefinitions>
                  <StackPanel>
                    <TextBlock Text="Last check" Style="{StaticResource Meta}"/>
                    <TextBlock Name="LastCheck" Style="{StaticResource Time}"/>
                  </StackPanel>
                  <Border Grid.Column="1" Height="30" Background="#2F294A"/>
                  <StackPanel Grid.Column="2">
                    <TextBlock Text="Last match" Style="{StaticResource Meta}"/>
                    <TextBlock Name="LastVerified" Style="{StaticResource Time}"/>
                  </StackPanel>
                  <Border Grid.Column="3" Height="30" Background="#2F294A"/>
                  <StackPanel Grid.Column="4">
                    <TextBlock Text="Check interval" Style="{StaticResource Meta}"/>
                    <TextBlock Name="Poll" Style="{StaticResource Time}"/>
                  </StackPanel>
                </Grid>
              </Border>
            </StackPanel>
          </StackPanel>
        </StackPanel>
        </Grid>
      </ScrollViewer>
    </DockPanel>
  </Border>
</Window>
'@
}

function Get-TrayMenuLayout {
    # Fixed WPF context menu markup. Zero runtime data interpolated into XAML.
    # bundle: Menu.xaml
    return @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="qBitKeep Menu" ShowInTaskbar="False" WindowStyle="None" ResizeMode="NoResize"
        Topmost="True" SizeToContent="Height" Width="224" WindowStartupLocation="Manual"
        FontFamily="Segoe UI Variable Text, Segoe UI, Arial" FontSize="13"
        Background="#17132B" Foreground="#FAF9FF"
        UseLayoutRounding="True" TextOptions.TextFormattingMode="Display" TextOptions.TextRenderingMode="ClearType">
  <Window.Resources>
    <Style x:Key="MenuItemBtn" TargetType="Button">
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Height" Value="34"/>
      <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Foreground" Value="#EFEBF9"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="10,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bg" CornerRadius="6" Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
              <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bg" Property="Background" Value="#2B244B"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bg" Property="Background" Value="#382F62"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Bg" Property="Background" Value="#2B244B"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/><Setter Property="Cursor" Value="Arrow"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="MenuDangerBtn" TargetType="Button" BasedOn="{StaticResource MenuItemBtn}">
      <Setter Property="Foreground" Value="#FFB3C3"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Bg" CornerRadius="6" Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
              <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Bg" Property="Background" Value="#3A1C2D"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Bg" Property="Background" Value="#4B2339"/></Trigger>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="Bg" Property="Background" Value="#3A1C2D"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="MenuIcon" TargetType="Path">
      <Setter Property="Stroke" Value="#BFAFF8"/><Setter Property="StrokeThickness" Value="1.5"/>
      <Setter Property="Width" Value="15"/><Setter Property="Height" Value="15"/>
      <Setter Property="Stretch" Value="Uniform"/><Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
  </Window.Resources>
  <Border BorderThickness="1" BorderBrush="#413763" Padding="6">
    <StackPanel Name="MenuBody">
      <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
      <DockPanel Margin="10,6,10,6">
        <Ellipse Name="MenuDot" Width="8" Height="8" Fill="#FF859F" VerticalAlignment="Center" Margin="0,0,8,0"/>
        <TextBlock Name="MenuStatus" Text="Port unverified" FontWeight="SemiBold" FontSize="12.5" Foreground="#E4DFF7" VerticalAlignment="Center"/>
      </DockPanel>
      <Border Height="1" Background="#2C2646" Margin="6,2,6,5"/>
      <Button Name="MenuDetails" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Stroke="#68EBC4" Data="M3,8 H20 L15,3 M21,16 H4 L9,21" Margin="0,0,9,0"/>
          <TextBlock Text="Connection details" FontWeight="SemiBold" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Button Name="MenuSync" Style="{StaticResource MenuItemBtn}" ToolTip="Sync the port and open local connection health">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M20,10 A8,8 0 0 0 5,8 M20,4 V10 H14 M4,14 A8,8 0 0 0 19,16 M4,20 V14 H10" Margin="0,0,9,0"/>
          <TextBlock Text="Sync now" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Button Name="MenuCopy" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M9,9 H20 V20 H9 Z M5,15 H4 V4 H15 V5" Margin="0,0,9,0"/>
          <TextBlock Name="MenuCopyText" Text="Copy port" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Button Name="MenuPrivacy" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M1.5,11 Q5,4.8 11,4.8 T20.5,11 Q17,17.2 11,17.2 T1.5,11 Z M14,11 A3,3 0 1 1 8,11 A3,3 0 1 1 14,11" Margin="0,0,9,0"/>
          <TextBlock DockPanel.Dock="Right" Text="Ctrl+H" FontSize="11" Foreground="#8F86B2" VerticalAlignment="Center"/>
          <TextBlock Name="MenuPrivacyText" Text="Hide ports" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Border Height="1" Background="#2C2646" Margin="6,5"/>
      <Button Name="MenuBackups" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M7,18 H6 A4.5,4.5 0 0 1 5.5,9 A6.5,6.5 0 0 1 18,8.5 A4.8,4.8 0 0 1 18,18 H17 M12,21 V10 M8,14 L12,10 L16,14" Margin="0,0,9,0"/>
          <TextBlock DockPanel.Dock="Right" Name="MenuBackupFlag" FontWeight="Bold" Foreground="#FF859F" VerticalAlignment="Center"/>
          <TextBlock Text="Backups" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Button Name="MenuBackupNow" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M12,3 A9,9 0 1 1 4,8 M3,3 V9 H9 M12,7 V13 L16,15" Margin="0,0,9,0"/>
          <TextBlock Text="Back up now" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Button Name="MenuSettings" Style="{StaticResource MenuItemBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Data="M3,7 H7 M12,7 H21 M3,17 H13 M18,17 H21 M7,4 H12 V10 H7 Z M13,14 H18 V20 H13 Z" Margin="0,0,9,0"/>
          <TextBlock Text="Settings" VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
      <Border Height="1" Background="#2C2646" Margin="6,5"/>
      <Button Name="MenuExit" Style="{StaticResource MenuDangerBtn}">
        <DockPanel>
          <Path Style="{StaticResource MenuIcon}" Stroke="#FF859F" Data="M12,3 V11 M7,5.7 A8,8 0 1 0 17,5.7" Margin="0,0,9,0"/>
          <TextBlock Text="Exit watcher..." VerticalAlignment="Center"/>
        </DockPanel>
      </Button>
    </StackPanel>
  </Border>
</Window>
'@
}

function Get-TrayTip {
    param([string]$Message)
    $tip = 'qBitKeep - ' + ($Message -replace '^qBitKeep: ','')
    if ($tip.Length -gt 63) { return $tip.Substring(0,60) + '...' }
    return $tip
}

function Start-Tray {
    param($Stop,$Options,[Threading.AutoResetEvent]$Wake,[bool]$Blocked=$false,[string]$AppearanceRoot)
    if (!$Options) { $Options=New-WatcherOptions 8080 }
    # Saved credentials never enter the editor. New passwords travel once as SecureString.
    # Publish complete snapshots and replace options instead of mutating them.
    $ui = [hashtable]::Synchronized(@{
        AppearanceRoot=$AppearanceRoot
        Snapshot=(New-TraySnapshot (New-WatchState) 'Starting.' 0)
        Backup=[hashtable]::Synchronized(@{
            Wake=[Threading.AutoResetEvent]::new($false); Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new(); Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
            Snapshot=$null; Cancel=$false; Failed=$false; Progress=''
        })
        Ready=$false; Options=$Options.Clone(); Blocked=$Blocked; Checking=$false; Wake=$Wake; Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new(); Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
    })
    $loop = {
        param($Shared, $Signal, [string]$Layout, [string]$MenuLayout)
        $ErrorActionPreference = 'Stop'
        $oldDpi = [PortSyncDesktop.Native]::BeginDpi()
        $view = @{
            Previous=$null; Masked=$false; StalePort=$false; Expired=$false; Good=$null
            Closing=$false; Size=0; Art=$null; WarningStep=0; Busy=$false; Page='Sync'
            SavedUntil=[datetimeoffset]::MinValue; CopiedUntil=[datetimeoffset]::MinValue
            CopiedSlot=''; CopiedValue=''; Motion=$Shared.Options.Motion; Pending=''; CleanupError=''; BackupKey=''; LastBackup=$null
            SyncEvent=@{}; BackupEvent=@{}; Events=[Collections.Generic.List[string]]::new()
            ForwardedValue=''; ListeningValue=''; ConfirmAction=$null; Brushes=@{}
        }
        $restoreGroups=@('RestoreSettings','RestoreProgress','RestoreFeeds','RestorePlugins','RestoreGeo')
        $guardNames=@('GuardTorrent','GuardWeb','GuardProxy','GuardFrame','GuardWhitelist','GuardScope','GuardCSRF','GuardHost','GuardLogin')
        $fileGroups=@('ConfigFiles','TorrentFiles','FeedFiles','PluginFiles','GeoFiles')
        $popup = $details = $menu = $timer = $notify = $null
        # Appearance has its own optional user-protected profile. No settings
        # request, saved password or provider selection is involved.
        function Get-Presets {
            # Accent, base, emblem, two status glyphs, then four tray symbols.
            return [ordered]@{
                'Proton'    ='8362FF 141126 946AFF 55F2BF FF859F 41EAB8 FF566C AE98FF A1B8E8'
                'Tuta'      ='DC3451 201116 FF465E 76E7CD FF916E 60E6C2 FF635A F68EA7 BFC1D4'
                'Mullvad'   ='F4B543 10243A FFC95D 88E5CE FF967B 60E2B4 FF795E FEC356 92C8F8'
                'OneDrive'  ='258BEB 0E1928 39ABFF 50E4D8 FF8D99 48DDED FF637E 72A7FF B7D9F9'
                'Dropbox'   ='3269FF 0F1425 568DFF 7BF2C6 FF888A 73EDCA FF705A 728FFF B9C8EF'
                'NordVPN'   ='517DFF 0F1623 719BFF 89DEFF FF97B1 76CDFF FF6D8B 929EFF B2C4E2'
                'Surfshark' ='14C5BF 091E23 2CE0D2 62F3CE FF9A7D 3EE9DC FF896F 89BEED A5C8D6'
                'MEGA'      ='DD352C 1D1516 FE5349 92E7AD FF967A 7AEDA6 FF6655 E69C82 C9B9BE'
                'Google Drive'='28B77A 0E1D1A 53D493 90EDBA FFA585 53DF9F FF6656 FFCC56 85BBFF'
            }
        }
        function Read-Appearance {
            $state=@{Colors=$view.Presets['Proton'].Split(' '); Photo=''; Image=$null}
            try {
                if (!$Shared.AppearanceRoot) { return $state }
                $file=[IO.Path]::Combine($Shared.AppearanceRoot,'appearance.dpapi')
                if (![IO.File]::Exists($file)) { return $state }
                $info=[IO.FileInfo]::new($file)
                if ($info.Length -gt 4096 -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Profile' }
                $raw=[Security.Cryptography.ProtectedData]::Unprotect([PortSyncBackup.CopyJob]::ReadPrivate($file,4096),$null,'CurrentUser')
                $text=[Text.Encoding]::UTF8.GetString($raw)
                if ($text -cnotmatch '\APPS1 ((?:[A-F0-9]{6} ){8}[A-F0-9]{6})\n([^\r\n\x00]{0,248})\z') { throw 'Profile' }
                $state.Colors=$Matches[1].Split(' ')
                $state.Photo=$Matches[2]
            } catch { $view.LookError='Saved appearance could not be read. Save a new theme to replace it.' }
            return $state
        }
        function Write-Appearance($state) {
            if (!$Shared.AppearanceRoot) { throw 'No local profile' }
            $file=[IO.Path]::Combine($Shared.AppearanceRoot,'appearance.dpapi')
            $text='PPS1 '+($state.Colors -join ' ')+"`n"+$state.Photo
            $bytes=[Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($text),$null,'CurrentUser')
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($file,$bytes)
        }
        function Read-Backdrop([string]$path) {
            $bytes=[PortSyncDesktop.Pictures]::Read($path)
            $bounds=[PortSyncDesktop.Pictures]::Bounds($bytes)
            $stream=[IO.MemoryStream]::new($bytes,$false)
            try {
                $bitmap=[Windows.Media.Imaging.BitmapImage]::new()
                $bitmap.BeginInit()
                $bitmap.CreateOptions='IgnoreColorProfile'
                $bitmap.CacheOption='OnLoad'
                $bitmap.StreamSource=$stream
                if ($bounds[0] -ge $bounds[1]) { $bitmap.DecodePixelWidth=[math]::Min(1600,$bounds[0]) }
                else { $bitmap.DecodePixelHeight=[math]::Min(1600,$bounds[1]) }
                $bitmap.EndInit()
                $bitmap.Freeze()
                return $bitmap
            } finally { $stream.Dispose() }
        }
        function Update-Backdrop($state) {
            $photo=$null
            $private=$view.Masked -or $view.Contrast
            if (!$private -and $state.Photo -and $state.Photo -ne '-') {
                if (!$state.Image -and !$state.Failed) {
                    try { $state.Image=Read-Backdrop $state.Photo }
                    catch { $state.Failed=$true }
                }
                $photo=$state.Image
            }
            foreach ($panel in $popup,$details) {
                $panel.Landscape.Visibility=if ($view.Contrast -or $photo -or $state.Photo -eq '-') { 'Collapsed' } else { 'Visible' }
                $panel.Wallpaper.Source=$photo
                $panel.PhotoLayer.Visibility=if ($photo) { 'Visible' } else { 'Collapsed' }
            }
            $details.LookPhoto.Source=$photo
            $details.PhotoSample.Source=$photo
            $details.SampleFrame.Visibility=if ($photo) { 'Visible' } else { 'Collapsed' }
            $details.LookAlpine.BorderThickness=[Windows.Thickness]::new($(if (!$photo -and $state.Photo -ne '-') { 2.0 } else { 1.0 }))
            $details.LookPlain.BorderThickness=[Windows.Thickness]::new($(if ($state.Photo -eq '-') { 2.0 } else { 1.0 }))
            $details.ChoosePhoto.IsEnabled=!$private
            $details.NextPhoto.IsEnabled=[bool]($photo -and !$private)
            $details.PhotoNote.Text=if ($private) { 'Private photos are hidden. Use Show ports to choose a folder.' }
                elseif ($state.Failed) { 'Photo unavailable. Using Alpine. Choose another local folder or reset.' }
                elseif ($photo) { 'Local photo selected. Next cycles through this folder. Solid or Alpine clears the choice.' }
                elseif ($state.Photo -eq '-') { 'Solid background. Choose a private folder to use a PNG or JPEG.' }
                else { 'Alpine illustration. For photos, use a trusted folder of local PNG or JPEG files.' }
        }
        function Select-Backdrop([string]$folder) {
            if ($view.Masked -or $view.Contrast -or !$view.Draft) { return }
            try {
                $files=[PortSyncDesktop.Pictures]::List($folder)
                if (!$files.Length) { throw 'Empty' }
                $start=[array]::IndexOf($files,$view.Draft.Photo)
                for ($j=1;$j -le [math]::Min(8,$files.Length);$j++) {
                    $path=$files[($start+$j)%$files.Length]
                    if ($path -eq $view.Draft.Photo) { continue }
                    try { $image=Read-Backdrop $path } catch { continue }
                    $view.Draft.Photo=$path
                    $view.Draft.Image=$image
                    $view.Draft.Failed=$false
                    Update-Backdrop $view.Draft
                    return
                }
                throw 'No usable image'
            } catch { $details.PhotoNote.Text='No other usable image. Try a small local folder with standard PNG or JPEG files up to 8 MiB and 20 MP. Links and online files are skipped.' }
        }
        function Get-Paint([string]$hex) {
            $brush=[Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($hex))
            $brush.Freeze()
            return $brush
        }
        function Set-VpnMark($image,[string]$key) {
            # Reuse the immutable drawing while the same symbol is shown.
            if ($image.Tag -ceq $key) { return }
            $pieces=$key.Split('#')
            $drawing=$details.Window.Resources['Vpn'+$pieces[0]]
            if (!$drawing) { $drawing=$details.Window.Resources['VpnTunnel'] }
            if (!$view.Contrast -and $pieces.Length -eq 2) {
                $drawing=$drawing.Clone()
                $drawing.Drawing.Children[0].Brush=Get-Paint ('#'+$pieces[1])
            }
            if (!$drawing.IsFrozen) { $drawing.Freeze() }
            $image.Source=$drawing
            $image.Tag=$key
        }
        function Clear-AdapterChoices {
            $details.AdapterChoices.Children.Clear()
            $details.AdapterList.Text=''
            $details.AdapterList.Visibility='Collapsed'
        }
        function Show-AdapterChoices([string[]]$names) {
            Clear-AdapterChoices
            if ($view.Masked) { return }
            foreach ($name in $names) {
                if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 128) { continue }
                $button=[Windows.Controls.Button]::new()
                $button.Style=$details.Window.Resources['Secondary']
                $button.Height=32
                $button.Margin=[Windows.Thickness]::new(0,6,6,0)
                $button.Padding=[Windows.Thickness]::new(10,0,10,0)
                [Windows.Automation.AutomationProperties]::SetName($button,'Use adapter '+$name)
                $line=[Windows.Controls.StackPanel]::new()
                $line.Orientation='Horizontal'
                $icon=[Windows.Controls.Image]::new()
                $icon.Width=$icon.Height=16
                $icon.Margin=[Windows.Thickness]::new(0,0,7,0)
                Set-VpnMark $icon ([PortSyncDesktop.VpnMark]::ForAdapter($name))
                $label=[Windows.Controls.TextBlock]::new()
                $label.Text=$name
                $label.VerticalAlignment='Center'
                $label.MaxWidth=345
                $label.TextTrimming='CharacterEllipsis'
                $null=$line.Children.Add($icon)
                $null=$line.Children.Add($label)
                $button.Content=$line
                $button.Tag=$name
                $button.add_Click({
                    param($sender,$eventArgs)
                    if ($view.Masked -or $view.Busy) { return }
                    $details.AdapterInput.Text=$sender.Tag
                    Clear-AdapterChoices
                    $null=$details.AdapterInput.Focus()
                })
                $null=$details.AdapterChoices.Children.Add($button)
            }
            if (!$details.AdapterChoices.Children.Count) {
                $details.AdapterList.Text='No active adapters found.'
                $details.AdapterList.Visibility='Visible'
            }
        }
        function Set-DrawingColor($drawing,$palette) {
            if ($drawing -is [Windows.Media.DrawingGroup]) {
                foreach ($part in $drawing.Children) { Set-DrawingColor $part $palette }
            } elseif ($drawing.Brush -is [Windows.Media.LinearGradientBrush]) {
                foreach ($stop in $drawing.Brush.GradientStops) {
                    $stop.Color=[Windows.Media.ColorConverter]::ConvertFromString($palette.Ink($stop.Color.ToString(),$true))
                }
            } else { $drawing.Brush=Get-Paint $palette.Ink($drawing.Brush.Color.ToString(),$true) }
        }
        function Set-WindowColors($panel,$palette) {
            $window=$panel.Window
            $res=$window.Resources
            foreach ($name in $palette.Paints.Keys) {
                $value=$palette.Paints[$name]
                if ($name.StartsWith('Tone')) { $res[$name]=[Windows.Media.ColorConverter]::ConvertFromString($value) }
                else { $res[$name]=Get-Paint $value }
            }
            if (!$panel.OriginalIcon) { return }
            foreach ($key in 'Primary','Rim','Surface') {
                $gradient=$res[$key].Clone()
                foreach ($stop in $gradient.GradientStops) {
                    $stop.Color=[Windows.Media.ColorConverter]::ConvertFromString($palette.Ink($stop.Color.ToString(),$false))
                }
                $gradient.Freeze()
                $res['Live'+$key]=$gradient
            }
            $res['LiveLilac']=Get-Paint $palette.Ink('#BAABFF',$false)
            $icon=$panel.OriginalIcon.Clone()
            Set-DrawingColor $icon.Drawing $palette
            $icon.Freeze()
            $window.Icon=$icon
        }
        function Set-Appearance($state) {
            if ($view.Contrast) { return }
            Update-Backdrop $state
            $signature=$state.Colors[0..4] -join ' '
            if ($view.Applied -eq $signature) { return }
            $palette=[PortSyncDesktop.Palette]::new([string[]]$state.Colors)
            $palette.Define($view.BoundLayout)
            $palette.Define($view.BoundMenu)
            $view.Palette=$palette
            $view.Brushes.Clear()
            foreach ($panel in $popup,$details,$menu) { Set-WindowColors $panel $palette }
            $details.LookLogo.Source=$details.Window.Icon
            $view.Applied=$signature
            if ($Shared.Ready -or $view.Art) {
                $view.BackupKey=''
                $view.HealthDirty=$true
                Update-TabColors $view.Page
                Set-Palette $popup $view.Good
                Set-Palette $details $view.Good
                Refresh-Display -Force
            }
        }

        function New-ColorButton($grid,[string]$label,[int]$index,[bool]$preset) {
            $button=[Windows.Controls.Button]::new()
            $button.Style=$details.Window.Resources['Secondary']
            $button.Tag=$index
            $button.Margin=[Windows.Thickness]::new(3)
            $button.Padding=[Windows.Thickness]::new(10,0,8,0)
            $button.Height=if ($preset) { 36 } else { 47 }
            $button.HorizontalContentAlignment='Stretch'
            [Windows.Automation.AutomationProperties]::SetName($button,$label)
            $row=[Windows.Controls.DockPanel]::new()
            $chip=[Windows.Controls.Border]::new()
            $chip.Height=$chip.Width=if ($preset) { 18 } else { 22 }
            $chip.CornerRadius=[Windows.CornerRadius]::new(5)
            $chip.Margin=[Windows.Thickness]::new(0,0,10,0)
            $chip.BorderBrush=Get-Paint '#60FFFFFF'
            $chip.BorderThickness=[Windows.Thickness]::new(1)
            $null=$row.Children.Add($chip)
            $lines=[Windows.Controls.StackPanel]::new()
            $lines.VerticalAlignment='Center'
            $title=[Windows.Controls.TextBlock]::new()
            $title.Text=$label
            $title.FontSize=13
            $null=$lines.Children.Add($title)
            if ($preset) {
                $colors=$view.Presets[$label].Split(' ')
                $chip.Background=Get-Paint ('#'+$colors[0])
                $chip.BorderBrush=Get-Paint ('#'+$colors[2])
                $chip.BorderThickness=[Windows.Thickness]::new(0,0,5,0)
                $button.Tag=$label
                $button.add_Click({
                    param($sender,$eventArgs)
                    $view.Draft.Colors=$view.Presets[$sender.Tag].Split(' ')
                    Show-Look
                })
            } else {
                $hex=[Windows.Controls.TextBlock]::new()
                $hex.FontFamily=[Windows.Media.FontFamily]::new('Consolas')
                $hex.FontSize=12
                $hex.FontWeight='Normal'
                $hex.Margin=[Windows.Thickness]::new(0,2,0,0)
                $null=$lines.Children.Add($hex)
                $view.Chips[$index]=@{Chip=$chip;Hex=$hex;Label=$label}
                $button.add_Click({ param($sender,$eventArgs) Edit-Swatch $sender.Tag })
            }
            $null=$row.Children.Add($lines)
            $button.Content=$row
            $null=$grid.Children.Add($button)
        }
        function Show-Look {
            $details.Mixer.Visibility='Collapsed'
            $details.Apply.IsEnabled=$true
            Set-Appearance $view.Draft
            $colors=$view.Draft.Colors
            $details.LookName.Text='Custom palette'
            foreach ($button in $details.Looks.Children) {
                $match=$view.Presets[$button.Tag] -ceq ($colors -join ' ')
                if ($match) { $details.LookName.Text=$button.Tag }
                $button.Background=Get-Brush $(if ($match) { '#483778' } else { '#1D1932' })
                $button.BorderBrush=Get-Brush $(if ($match) { '#C8B9FF' } else { '#302947' })
                $button.ToolTip=if ($match) { 'Selected' } else { 'Preview '+$button.Tag }
            }
            for ($i=0;$i -lt $colors.Length;$i++) {
                $part=$view.Chips[$i]
                $part.Chip.Background=Get-Paint ('#'+$colors[$i])
                $part.Hex.Text='#'+$colors[$i]
                $part.Hex.Foreground=Get-Brush '#C4BDDD'
            }
            $details.Feedback.Foreground=Get-Brush '#C5B7FF'
            $details.Feedback.Text=if ($view.LookError) { $view.LookError } else { 'Preview mode. Save to update the tray and keep this look.' }
            Update-OptionTabs 'Look'
        }
        function Edit-Swatch([int]$id) {
            $view.Channel=$id
            $details.ColorLabel.Text=$view.Chips[$id].Label
            $details.Mixer.Visibility='Visible'
            $details.Apply.IsEnabled=$false
            $details.HexColor.Text=''
            $details.HexColor.Text='#'+$view.Draft.Colors[$id]
            $details.Mixer.UpdateLayout()
            $details.Mixer.BringIntoView()
            $null=$details.HexColor.Focus()
            $details.HexColor.SelectAll()
        }
        function Initialize-Look {
            $view.Chips=@{}
            $view.Sliders=@{}
            foreach ($name in $view.Presets.Keys) { New-ColorButton $details.Looks $name 0 $true }
            $roles=@('Accent','Background','App icon','Verified','Warning','Tray verified','Tray warning','Tray paused','Tray standby')
            for ($i=0;$i -lt $roles.Length;$i++) { New-ColorButton $details.Swatches $roles[$i] $i $false }
            foreach ($channel in 'R','G','B') {
                $row=[Windows.Controls.DockPanel]::new()
                $row.Margin=[Windows.Thickness]::new(0,3,0,3)
                $letter=[Windows.Controls.TextBlock]::new()
                $letter.Width=22
                $letter.Text=$channel
                $letter.VerticalAlignment='Center'
                $value=[Windows.Controls.TextBlock]::new()
                $value.Width=40
                $value.TextAlignment='Right'
                $value.VerticalAlignment='Center'
                [Windows.Controls.DockPanel]::SetDock($value,'Right')
                $slider=[Windows.Controls.Slider]::new()
                $slider.Maximum=255
                $slider.TickFrequency=1
                $slider.IsSnapToTickEnabled=$slider.IsMoveToPointEnabled=$true
                [Windows.Automation.AutomationProperties]::SetName($slider,@{R='Red';G='Green';B='Blue'}[$channel])
                $view.Sliders[$channel]=@{Control=$slider;Text=$value}
                $slider.add_ValueChanged({
                    if (!$view.Mixing) {
                        $v=$view.Sliders
                        $details.HexColor.Text='#{0:X2}{1:X2}{2:X2}' -f [int]$v.R.Control.Value,[int]$v.G.Control.Value,[int]$v.B.Control.Value
                    }
                })
                foreach ($element in $letter,$value,$slider) { $null=$row.Children.Add($element) }
                $null=$details.RgbRows.Children.Add($row)
            }
            $details.HexColor.add_TextChanged({
                $valid=$details.HexColor.Text -cmatch '\A#?([A-Fa-f0-9]{6})\z'
                $details.SetColor.IsEnabled=$valid
                if (!$valid) { return }
                $hex=$Matches[1]
                $view.Mixing=$true
                try {
                    $details.ColorSample.Background=Get-Paint ('#'+$hex)
                    $n=0
                    foreach ($channel in 'R','G','B') {
                        $value=[Convert]::ToInt32($hex.Substring($n,2),16)
                        $view.Sliders[$channel].Control.Value=$value
                        $view.Sliders[$channel].Text.Text=[string]$value
                        $n+=2
                    }
                } finally { $view.Mixing=$false }
            })
            $details.DiscardColor.add_Click({ $details.Mixer.Visibility='Collapsed'; $details.Apply.IsEnabled=$true })
            $details.SetColor.add_Click({
                if ($details.HexColor.Text -cmatch '\A#?([A-Fa-f0-9]{6})\z') {
                    $view.Draft.Colors[$view.Channel]=$Matches[1].ToUpperInvariant()
                    Show-Look
                }
            })
            $details.LookReset.add_Click({
                $view.Draft=@{Colors=$view.Presets['Proton'].Split(' ');Photo='';Image=$null}
                Show-Look
            })
            $details.LookPlain.add_Click({
                $view.Draft.Photo='-'; $view.Draft.Image=$null; $view.Draft.Failed=$false
                Update-Backdrop $view.Draft
            })
            $details.LookAlpine.add_Click({
                $view.Draft.Photo=''; $view.Draft.Image=$null; $view.Draft.Failed=$false
                Update-Backdrop $view.Draft
            })
            $details.ChoosePhoto.add_Click({
                if ($view.Masked -or $view.Contrast) { return }
                $dialog=[Windows.Forms.FolderBrowserDialog]::new()
                try {
                    $dialog.Description='Choose a trusted local folder with PNG or JPEG backgrounds'
                    $dialog.ShowNewFolderButton=$false
                    $owner=[Windows.Forms.NativeWindow]::new()
                    $owner.AssignHandle([Windows.Interop.WindowInteropHelper]::new($details.Window).Handle)
                    try {
                        if ($dialog.ShowDialog($owner) -eq 'OK') { Select-Backdrop $dialog.SelectedPath }
                    } finally { $owner.ReleaseHandle() }
                } catch { $details.PhotoNote.Text='Could not open the folder chooser. Check access and try again.' }
                finally { $dialog.Dispose() }
            })
            $details.NextPhoto.add_Click({ Select-Backdrop ([IO.Path]::GetDirectoryName($view.Draft.Photo)) })
        }
        function End-Look {
            if (!$view.Draft) { return }
            $view.Draft=$null
            $details.Mixer.Visibility='Collapsed'
            $details.Apply.IsEnabled=$true
            $details.Apply.Content='Save settings'
            $details.WatcherTitle.Visibility='Visible'
            $details.Feedback.Text=$view.BeforeLook
            Set-Appearance $view.SavedLook
        }
        function Save-Look {
            if (!$view.Draft -or $view.Contrast -or $details.Mixer.Visibility -eq 'Visible') { return }
            try { Write-Appearance $view.Draft }
            catch {
                $details.Feedback.Text='Could not save appearance. Check free space and access to your local app folder.'
                return
            }
            $trayChanged=($view.SavedLook.Colors[5..8] -join ' ') -ne ($view.Draft.Colors[5..8] -join ' ')
            $view.SavedLook=$view.Draft
            $view.LookError=''
            if ($trayChanged) { $view.Size=0 }
            $view.SavedUntil=[datetimeoffset]::UtcNow.AddSeconds(3)
            Set-Page 'Sync'
        }

        function Fit-Panel($panel,[double]$width,[double]$height,[double]$zoom) {
            if ($zoom -le 0) { $zoom=1.0 }
            $window=$panel.Window
            $design=if (!$panel.Compact) { 572 } elseif ($panel.MenuBody) { 224 } else { 404 }
            $floor=if (!$panel.Compact) { 492 } elseif ($panel.MenuBody) { 408 } else { 302 }
            $factor=[PortSyncDesktop.Palette]::Fit($width/$zoom,$height/$zoom,$design,$floor)
            $window.MaxHeight=[math]::Max(1.0,$height/$zoom-32)
            $window.MaxWidth=[math]::Max(1.0,$width/$zoom-32)
            if ($panel.Fit -ne $factor) {
                $panel.Fit=$factor
                $window.Content.LayoutTransform=[Windows.Media.ScaleTransform]::new($factor,$factor)
                $window.Width=[math]::Min($window.MaxWidth,[math]::Ceiling($design*$factor))
            }
        }
        function Check-Display($panel) {
            if (!$panel.Window.IsVisible) { return }
            $handle=[Windows.Interop.WindowInteropHelper]::new($panel.Window).Handle
            $source=[Windows.Interop.HwndSource]::FromHwnd($handle)
            if (!$source -or !$source.CompositionTarget) { return }
            $zoom=$source.CompositionTarget.TransformToDevice.M11
            $area=[Windows.Forms.Screen]::FromHandle($handle).WorkingArea
            $id="$area/$zoom"
            if ($panel.Display -eq $id) { return }
            $panel.Display=$id
            Fit-Panel $panel $area.Width $area.Height $zoom
            $panel.Window.UpdateLayout()
            [PortSyncDesktop.Native]::KeepVisible($handle,$area.Left,$area.Top,$area.Right,$area.Bottom)
        }

        function ConvertTo-ContrastLayout([string]$markup) {
            # Parse only our bundled markup. Match WPF properties by name, independent
            # of whitespace, quote style, namespace prefixes or attribute order.
            $fg=[Windows.SystemColors]::WindowTextColor.ToString()
            $bg=[Windows.SystemColors]::WindowColor.ToString()
            $focus=[Windows.SystemColors]::HighlightColor.ToString()
            $xml=[System.Xml.XmlDocument]::new()
            $xml.XmlResolver=$null
            $xml.PreserveWhitespace=$true
            $xml.LoadXml($markup)
            foreach ($node in $xml.SelectNodes('//*')) {
                $name=$node.GetAttribute('Name')
                if ($name -eq 'Landscape') { $node.SetAttribute('Visibility','Collapsed') }
                if ($node.LocalName -eq 'GeometryDrawing' -and $node.HasAttribute('Brush') -and
                    $node.ParentNode.ParentNode.ParentNode.LocalName -eq 'DrawingImage' -and
                    $node.ParentNode.ParentNode.ParentNode.GetAttribute('x:Key').StartsWith('Vpn')) {
                    $ink=if ($node.GetAttribute('Brush') -in '#10233A','#FFFFFF') { $bg } else { $fg }
                    $node.SetAttribute('Brush',$ink)
                }
                if ($node.LocalName -eq 'GradientStop') { $node.SetAttribute('Color',$bg) }
                if ($node.LocalName -eq 'SolidColorBrush') { $node.SetAttribute('Color',$fg) }
                foreach ($attr in $node.Attributes) {
                    $key=$attr.LocalName
                    if ($key -eq 'Value' -and $node.LocalName -eq 'Setter') { $key=$node.GetAttribute('Property') }
                    if ($key -notin 'Background','Foreground','BorderBrush','Fill','Stroke','CaretBrush') { continue }
                    if (!$attr.Value.StartsWith('#') -and $attr.Value -notin 'White','{StaticResource Primary}','{StaticResource Rim}') { continue }
                    $trigger=$node.ParentNode
                    if ($key -eq 'Fill' -and $name -eq 'Frame') { $attr.Value='Transparent' }
                    elseif ($trigger.LocalName -eq 'Trigger' -and $trigger.GetAttribute('Property') -eq 'IsKeyboardFocused' -and $trigger.GetAttribute('Value') -eq 'True') {
                        $attr.Value=$focus
                    } elseif ($key -eq 'Background') { $attr.Value=$bg }
                    else { $attr.Value=$fg }
                }
            }
            return $xml.OuterXml
        }

        function Get-Brush([string]$hex,[switch]$Surface) {
            if ($view.Contrast) {
                if ($Surface) { return [Windows.SystemColors]::WindowBrush }
                return [Windows.SystemColors]::WindowTextBrush
            }
            if ($view.Palette) { $hex=$view.Palette.Ink($hex,$false) }
            if ($view.Brushes.ContainsKey($hex)) { return $view.Brushes[$hex] }
            $brush = [Windows.Media.SolidColorBrush]::new([Windows.Media.ColorConverter]::ConvertFromString($hex))
            $brush.Freeze()
            $view.Brushes[$hex] = $brush
            return $brush
        }
        function New-TrayMenu {
            $window = [Windows.Markup.XamlReader]::Parse($view.BoundMenu)
            $controls = @{ Window=$window; Compact=$true; Anchor=$null }
            foreach ($key in @('MenuBody','MenuDot','MenuStatus','MenuDetails','MenuSync','MenuCopy','MenuCopyText',
                               'MenuPrivacy','MenuPrivacyText','MenuBackups','MenuBackupFlag',
                               'MenuBackupNow','MenuSettings','MenuExit')) {
                $controls[$key] = $window.FindName($key)
                if (!$controls[$key]) { throw 'Missing tray menu field.' }
            }
            $window.add_Deactivated({ if (!$view.Closing -and $menu.Window.IsVisible) { $menu.Window.Hide() } })
            $window.add_PreviewKeyDown({
                param($sender,$keyEvent)
                if ($keyEvent.Key -eq 'Escape') { $keyEvent.Handled=$true; $sender.Hide() }
                elseif ($keyEvent.Key -eq 'H' -and [Windows.Input.Keyboard]::Modifiers -eq 'Control') {
                    $keyEvent.Handled=$true
                    if (!$keyEvent.IsRepeat) { Switch-PortVisibility }
                }
            })
            $window.add_Closing({
                param($sender,$closingEvent)
                if (!$view.Closing) { $closingEvent.Cancel=$true; $sender.Hide() }
            })
            $controls.MenuDetails.add_Click({ $menu.Window.Hide(); Open-Details 'Sync' })
            $controls.MenuSync.add_Click({ $menu.Window.Hide(); Open-Details 'Health'; Request-QuickSync })
            $controls.MenuCopy.add_Click({ $menu.Window.Hide(); Copy-PortSlot 'Listening' })
            $controls.MenuPrivacy.add_Click({ $menu.Window.Hide(); Switch-PortVisibility })
            $controls.MenuBackups.add_Click({ $menu.Window.Hide(); Open-Details 'Vault' })
            $controls.MenuBackupNow.add_Click({
                $menu.Window.Hide()
                $s = $Shared.Backup.Snapshot
                if ($s -and $s.Plan.Enabled -and !$Shared.Backup.Failed -and !$view.Pending -and $s.Code -notin @('Running','Conflict','Drop')) {
                    Request-Backup 'Run'
                }
                Open-Details 'Vault'
            })
            $controls.MenuSettings.add_Click({
                $menu.Window.Hide()
                if (!($view.Busy)) { Open-Details 'Settings' }
            })
            $controls.MenuExit.add_Click({
                $menu.Window.Hide()
                Open-Details 'Sync'
                Show-Confirm 'Exit qBitKeep?' 'Stop syncing until the next sign-in? qBittorrent will keep running.' 'Exit watcher' $true { $null = $Signal.Set() }
            })
            return $controls
        }
        function New-Panel([bool]$compact) {
            $window = [Windows.Markup.XamlReader]::Parse($view.BoundLayout)
            $controls = @{
                Window=$window; OriginalIcon=$window.Icon; Compact=$compact; Playing=$null; Anchor=$null
                CopyPulse=$window.Resources['CopyPulse']
                VerifiedPulse=$window.Resources['VerifiedPulse']; WarningPulse=$window.Resources['WarningPulse']
            }
            $window.add_IsVisibleChanged({
                if (!$view.Closing) { Refresh-Display }
            })
            foreach ($key in @('DragArea','Dismiss','Open','Actions','Quit','Back','Heading','Mark','Trace','Frame','LinkMark',
                               'Privacy','Slash','PrivacyText','Caption','Notice','Compare','Panorama','QuickTime','ContentArea',
                               'Matched','Intro','Port','Reason','ReviewAccess','More','Forwarded','Listening',
                               'PortInk','ForwardedInk','ListeningInk',
                               'PortCopy','ForwardedCopy','ListeningCopy','ForwardedCaption','ListeningCaption',
                               'CompactBackupAlert','CompactBackupText',
                               'ConfirmBar','ConfirmTitle','ReviewScroll','ConfirmMessage','ConfirmCancel','ConfirmAccept','ChangeFiles',
                               'LoginEditor','LoginName','LoginPassword','UpdateLogin',
                               'Scroll','Settings','SettingsText','SettingsActions','Preferences','Apply','CancelEdit','Detect',
                               'AddressInput','PortInput','IntervalInput','StartPrivate','Motion','Feedback',
                               'AddressAdviceBorder','AddressAdvice',
                               'Vault','UploadArrow','BackupTitle','BackupDetail','TotalFiles','TotalChanges','TotalSize',
                               'BackupChecked','BackupVerified','BackupDaily','BackupEvents','FolderHint','Plan','EnableCopy',
                               'DetectFolders','PickRoaming','Roaming','PickLocal','Local','PickFolder','Folder',
                               'Online','Hours','OnExit','Keep','Cap','CreateKey','RepeatKey','Snapshots','HistoryPanel','ExternalPanel','BrowseSnapshot','ImportFile','ImportKey','HistoryHint',
                               'Daily','At','Login','Resume','ConfigFiles','TorrentFiles','FeedFiles',
                               'PluginFiles','GeoFiles','Tabs','SyncTab','SyncTabText','BackupTab','BackupTabText','BackupFlag','BackupActions',
                               'Recovery','Recover','RecoveryActions','RecoveryBack','ApplyRestore','RestoreGroups',
                               'RestoreTotal','RestoreNew','RestoreReplace','RestoreDate','RestorePaths','RecoveryNote',
                               'RestoreSettings','RestoreProgress','RestoreFeeds','RestorePlugins','RestoreGeo',
                               'ExternalGuide','ExternalSteps','ExternalPort','SyncNow','CopySummary','PeerLabel','PeerHint','PeerTime',
                               'HealthTab','HealthText','Health','HealthSync','HealthBackup','AlertState','Alerts','PollCost',
                               'CpuShare','WorkingSet','ClearEvents','RecentEvents',
                               'Manage','RunCopy','CleanupPanel','CleanupNote','KeepOffline','PlanActions','PlanNote','CancelPlan','SavePlan',
                               'WatcherTitle','SampleFrame','PhotoSample','LookTab','LookPage','LookPhoto','LookLogo','LookReset','LookName','Looks','Swatches','Mixer','RgbRows',
                               'ColorSample','ColorLabel','HexColor','SetColor','DiscardColor','LookPlain','LookAlpine','ChoosePhoto',
                               'NextPhoto','PhotoNote','Landscape','PhotoLayer','Wallpaper',
                               'GeneralTab','ProviderTab','SafetyTab','GeneralPage','ProviderPage','SafetyPage',
                               'GeneralHelp','ProviderHelp','ConnectionCard','UsePIA','UsePMP','GatewayPanel','Gateway','PIAChoiceMark','PMPChoiceMark','Restart','Rebind','UseProton','UseFixed','UseFile','CustomProvider',
                               'AdapterInput','FixedInput','FileInput','AgeInput','FixedPanel','FilePanel','ListAdapters','AdapterList','AdapterChoices',
                               'PauseSync','ResetChecks','GuardTorrent','GuardWeb','GuardProxy','GuardFrame','GuardWhitelist','GuardScope','GuardCSRF','GuardHost','GuardLogin','SourceLabel','SourceMark',
                               'AdapterMark','QuickMark','PreviewMark','ProtonChoiceMark','FixedChoiceMark','FileChoiceMark',
                               'ChooseProtonDrive','ChooseOneDrive','ChooseDropbox',
                               'Adapter','Client','Web','LastCheck','LastVerified','Poll')) {
                $controls[$key] = $window.FindName($key)
                if (!$controls[$key]) { throw "Missing display field: $key" }
            }
            $controls.Privacy.add_Click({ Switch-PortVisibility })
            $controls.ReviewAccess.add_Click({
                if ($view.Masked -or $view.ConfirmAction -or $view.Busy -or !$Shared.Snapshot.AccessIssue) { return }
                Open-Details 'Settings'
                if ($details.SafetyTab.IsEnabled) { Switch-Options 'Safety' }
            })
            $controls.PortCopy.add_Click({ Copy-PortSlot 'Port' })
            $controls.ForwardedCopy.add_Click({ Copy-PortSlot 'Forwarded' })
            $controls.ListeningCopy.add_Click({ Copy-PortSlot 'Listening' })
            if ($compact) {
                $window.Topmost = $true
                $controls.Heading.FontSize = 22
                $controls.Intro.MaxWidth = 188
                $controls.Panorama.Height = 138
                $window.add_SizeChanged({
                    if ($popup -and $popup.Window.IsVisible -and $popup.Anchor) {
                        Move-Panel $popup $popup.Anchor
                    }
                })
                $controls.More.Visibility = 'Collapsed'
                $controls.Actions.Visibility = 'Collapsed'
                $controls.Open.add_Click({ Open-Details 'Sync' })
                $controls.CompactBackupAlert.add_Click({ Open-Details 'Vault' })
                $controls.Dismiss.add_Click({ $popup.Window.Hide() })
                $window.add_Deactivated({
                    if (!$view.Closing -and $popup.Window.IsVisible) {
                        # Windows may deactivate the popup on mouse-down and
                        # deliver the same tray click only on mouse-up.
                        $view.Dismissed=[Diagnostics.Stopwatch]::StartNew()
                        $view.DismissAt=[Windows.Forms.Cursor]::Position
                        $popup.Window.Hide()
                    }
                })
            } else {
                $window.Width = 572
                $window.Title = 'qBitKeep - Connection details'
                $controls.Open.Visibility = 'Collapsed'
                $controls.Dismiss.add_Click({ $details.Window.Hide() })
                $controls.Back.add_Click({ $details.Window.Hide() })
                $controls.Tabs.Visibility='Visible'
                $controls.SyncTab.add_Click({ Set-Page 'Sync' })
                $controls.BackupTab.add_Click({ Set-Page 'Vault' })
                $controls.Settings.add_Click({
                    if ($view.Busy) { return }
                    Set-Page 'Settings'
                })
                $controls.HealthTab.add_Click({ Set-Page 'Health' })
                $controls.SyncNow.add_Click({ Request-QuickSync })
                $controls.ExternalGuide.add_Click({
                    if ($view.Masked -or !$view.Good) { return }
                    $details.ExternalSteps.Visibility=if ($details.ExternalSteps.Visibility -eq 'Visible') { 'Collapsed' } else { 'Visible' }
                })
                $controls.CopySummary.add_Click({
                    Refresh-Display
                    try {
                        Write-PortClipboard (Get-SupportSummary)
                        $details.CopySummary.Content='Copied'
                    } catch { $details.CopySummary.Content='Clipboard busy' }
                    $view.SummaryUntil=[datetimeoffset]::UtcNow.AddSeconds(2)
                })
                $controls.ClearEvents.add_Click({ $view.Events.Clear(); [PortSyncLocal.Diagnostics]::Clear(); $view.HealthDirty=$true; Update-Health })
                $controls.Snapshots.add_SelectionChanged({ Update-VersionChoice })
                $controls.ImportFile.add_TextChanged({ $view.Review=$null; $view.BackupKey='' })
                $controls.BrowseSnapshot.add_Click({
                    if ($view.Masked -or $view.Pending -or $view.Page -ne 'Recovery') { return }
                    try {
                        $dialog=[Microsoft.Win32.OpenFileDialog]::new()
                        $dialog.Title='Open a trusted local qBitKeep snapshot'
                        $dialog.Filter='Encrypted qBitKeep snapshot (*.qbk)|*.qbk'
                        $dialog.DereferenceLinks=$false
                        $dialog.CheckFileExists=$true
                        $dialog.Multiselect=$false
                        if ($dialog.PSObject.Properties['AddToRecent']) { $dialog.AddToRecent=$false }
                        if ($dialog.ShowDialog($details.Window)) {
                            $details.ImportKey.Clear()
                            $details.ImportFile.Text=$dialog.FileName
                        }
                    } catch { $details.RecoveryNote.Text='Enter the full local path of a trusted .qbk file.' }
                })
                $controls.Recover.add_Click({ Open-Recovery })
                $controls.RecoveryBack.add_Click({ Set-Page 'Vault' })
                $controls.ApplyRestore.add_Click({ Review-Recovery })
                foreach ($field in $restoreGroups) {
                    $controls[$field].add_Click({ $view.BackupKey=''; Refresh-Backup })
                }
                $controls.GeneralTab.add_Click({ Switch-Options 'General' })
                $controls.ProviderTab.add_Click({ Switch-Options 'Provider' })
                $controls.LookTab.add_Click({ Switch-Options 'Look' })
                $controls.SafetyTab.add_Click({ Switch-Options 'Safety' })
                $controls.AdapterInput.add_TextChanged({
                    $hint=if ($view.Masked) { 'Tunnel' } else { [PortSyncDesktop.VpnMark]::ForAdapter($details.AdapterInput.Text) }
                    Set-VpnMark $details.PreviewMark $hint
                })
                $controls.UsePIA.add_Click({ Set-SourceChoice 'PIA' })
                $controls.UsePMP.add_Click({ Set-SourceChoice 'PMP' })
                $controls.UseProton.add_Click({ Set-SourceChoice 'Proton' })
                $controls.UseFixed.add_Click({ Set-SourceChoice 'Fixed' })
                $controls.UseFile.add_Click({ Set-SourceChoice 'File' })
                $controls.GuardWhitelist.add_Checked({ $details.GuardScope.IsChecked=$true; $details.GuardScope.IsEnabled=$false })
                $controls.GuardWhitelist.add_Unchecked({ $details.GuardScope.IsEnabled=$true })
                $controls.ResetChecks.add_Click({ foreach ($id in $guardNames) { $details[$id].IsChecked=$true } })
                $controls.ListAdapters.add_Click({
                    if ($view.Masked) { return }
                    if ($details.AdapterChoices.Children.Count) { Clear-AdapterChoices; return }
                    try {
                        $names=foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
                            if ($nic.OperationalStatus -eq 'Up' -and $nic.NetworkInterfaceType -ne 'Loopback') { $nic.Name }
                        }
                        Show-AdapterChoices $names
                    } catch {
                        Clear-AdapterChoices
                        $details.AdapterList.Text='Open Windows Network Connections to check the adapter name.'
                        $details.AdapterList.Visibility='Visible'
                    }
                })
                $controls.ChooseProtonDrive.add_Click({ Request-Backup 'Locate' 'Proton' })
                $controls.ChooseOneDrive.add_Click({ Request-Backup 'Locate' 'OneDrive' })
                $controls.ChooseDropbox.add_Click({ Request-Backup 'Locate' 'Dropbox' })
                $controls.Manage.add_Click({ Edit-Backup })
                $controls.KeepOffline.add_Click({
                    $snapshot=$Shared.Backup.Snapshot
                    if (!$snapshot -or !$snapshot.Summary.Deferred -or $view.Masked -or $view.Pending) { return }
                    $note="Keep $($snapshot.Summary.Deferred) older online-only copies outside automatic cleanup? They will still use cloud storage. No files will be deleted or downloaded."
                    Show-Confirm 'Keep online copies?' $note 'Keep copies' $false ({
                        if (!$view.Masked -and [object]::ReferenceEquals($snapshot,$Shared.Backup.Snapshot)) {
                            Request-Backup 'KeepOffline' $snapshot
                        }
                    }.GetNewClosure())
                })
                $controls.RunCopy.add_Click({ Run-BackupAction })
                $controls.PickRoaming.add_Click({ Browse-BackupFolder 'Roaming' })
                $controls.PickLocal.add_Click({ Browse-BackupFolder 'Local' })
                $controls.PickFolder.add_Click({ Browse-BackupFolder 'Folder' })
                $controls.DetectFolders.add_Click({ Request-Backup 'Detect' })
                $controls.CancelPlan.add_Click({ Set-Page 'Vault' })
                $controls.SavePlan.add_Click({ Save-Backup })
                $controls.CancelEdit.add_Click({ Set-Page 'Sync' })
                $controls.Detect.add_Click({ Request-Settings 'Detect' })
                $controls.Apply.add_Click({
                    if ($view.Draft) { Save-Look } else { Request-Settings 'Save' }
                })
                $controls.UpdateLogin.add_Click({
                    if ($view.Masked -or $view.Busy -or $view.Page -ne 'Settings') { return }
                    $secret=$details.LoginPassword.SecurePassword
                    $details.LoginPassword.Clear()
                    if (!$secret.Length -or [string]::IsNullOrWhiteSpace($details.LoginName.Text)) {
                        $secret.Dispose()
                        $details.Feedback.Text='Enter your qBittorrent Web UI username and password.'
                        return
                    }
                    $request=@{Action='Login';User=$details.LoginName.Text;Secret=$secret
                        Port=$details.PortInput.Text.Trim();Address=$details.AddressInput.Text.Trim()}
                    $details.LoginName.Clear()
                    Submit-Settings $request
                })
                $controls.LoginEditor.add_Collapsed({
                    $details.LoginPassword.Clear()
                    $details.LoginName.Clear()
                })
                $controls.AddressInput.add_TextChanged({ Update-AddressAdvice })
                $controls.ConfirmCancel.add_Click({ Close-Confirm })
                $controls.ConfirmAccept.add_Click({
                    $action = $view.ConfirmAction
                    Close-Confirm
                    if ($action) { & $action }
                })
                $window.add_IsVisibleChanged({
                    if (!$view.Closing -and !$details.Window.IsVisible) {
                        if ($view.ConfirmAction) { Close-Confirm }
                        if ($view.Page -ne 'Sync') { Set-Page 'Sync' }
                    }
                })
                $window.add_SizeChanged({ if ($details) { $details.Display='' } })
                $controls.DragArea.add_MouseLeftButtonDown({
                    param($sender,$mouse)
                    if ($mouse.LeftButton -eq 'Pressed') { $details.Window.DragMove() }
                })
                $controls.Quit.add_Click({
                    Show-Confirm 'Exit qBitKeep?' 'Stop syncing until the next sign-in? qBittorrent will keep running.' 'Exit watcher' $true { $null = $Signal.Set() }
                })
            }
            $window.add_PreviewKeyDown({
                param($sender,$keyEvent)
                $mods = [Windows.Input.Keyboard]::Modifiers
                if ($keyEvent.Key -eq 'Escape') {
                    $keyEvent.Handled=$true
                    if ($sender -eq $details.Window -and $view.ConfirmAction) { Close-Confirm }
                    elseif ($sender -eq $details.Window -and $view.Page -eq 'Settings') { Set-Page 'Sync' }
                    elseif ($sender -eq $details.Window -and $view.Page -in @('Plan','Recovery')) { Set-Page 'Vault' }
                    else { $sender.Hide() }
                }
                elseif ($keyEvent.Key -eq 'H' -and $mods -eq 'Control') {
                    $keyEvent.Handled=$true
                    if (!$keyEvent.IsRepeat) { Switch-PortVisibility }
                }
                elseif ($keyEvent.Key -eq 'C' -and $mods -eq 'Control' -and !$keyEvent.IsRepeat) {
                    $focused = [Windows.Input.Keyboard]::FocusedElement
                    if ($focused -isnot [Windows.Controls.Primitives.TextBoxBase] -and
                        ($sender -eq $popup.Window -or ($sender -eq $details.Window -and $view.Page -eq 'Sync'))) {
                        if (!$view.Masked -and $view.Good) {
                            $keyEvent.Handled=$true
                            Copy-PortSlot $(if ($sender -eq $popup.Window) { 'Port' } else { 'Listening' })
                        }
                    }
                }
                elseif ($sender -eq $details.Window -and $mods -eq 'Control' -and !$keyEvent.IsRepeat -and !$view.ConfirmAction) {
                    if ($keyEvent.Key -eq 'D1') { $keyEvent.Handled=$true; Set-Page 'Sync' }
                    elseif ($keyEvent.Key -eq 'D2') { $keyEvent.Handled=$true; Set-Page 'Vault' }
                    elseif ($keyEvent.Key -eq 'D4') { Set-Page 'Health' }
                    elseif ($keyEvent.Key -eq 'D3' -and !($view.Busy)) {
                        $keyEvent.Handled=$true; Set-Page 'Settings'
                    }
                }
            })
            $window.add_Closing({
                param($sender,$closingEvent)
                if (!$view.Closing) { $closingEvent.Cancel=$true; $sender.Hide() }
            })
            return $controls
        }
        function Show-Confirm([string]$title,[string]$message,[string]$acceptText,[bool]$danger,[scriptblock]$onAccept) {
            $view.ConfirmAction = $onAccept
            $details.ConfirmTitle.Text = $title
            $details.ConfirmMessage.Text = $message
            $details.ReviewScroll.ScrollToTop()
            $details.ConfirmAccept.Content = $acceptText
            $details.ConfirmAccept.Background = Get-Brush $(if ($danger) { '#D94366' } else { '#7654F7' })
            $details.Actions.Visibility = 'Collapsed'
            $details.BackupActions.Visibility = 'Collapsed'
            $details.PlanActions.Visibility = 'Collapsed'
            $details.SettingsActions.Visibility = 'Collapsed'
            $details.RecoveryActions.Visibility = 'Collapsed'
            $details.ConfirmBar.Visibility = 'Visible'
            $details.Tabs.IsEnabled = $details.Scroll.IsEnabled = $false
            $details.Tabs.Opacity = $details.Scroll.Opacity = 0.55
            $null = $details.ConfirmCancel.Focus()
        }
        function Close-Confirm {
            $view.ConfirmAction = $null
            $details.ConfirmMessage.Text = ''
            if ($details.ContainsKey('ChangeFiles')) {
                $details.ChangeFiles.ItemsSource=$null
                $details.ChangeFiles.Visibility='Collapsed'
            }
            $details.ConfirmBar.Visibility = 'Collapsed'
            $details.Tabs.IsEnabled = $details.Scroll.IsEnabled = $true
            $details.Tabs.Opacity = $details.Scroll.Opacity = 1.0
            if ($details.ContainsKey('RecoveryActions')) { $details.RecoveryActions.Visibility = if ($view.Page -eq 'Recovery') { 'Visible' } else { 'Collapsed' } }
            $details.Actions.Visibility = if ($view.Page -in @('Sync','Health')) { 'Visible' } else { 'Collapsed' }
            $details.BackupActions.Visibility = if ($view.Page -eq 'Vault') { 'Visible' } else { 'Collapsed' }
            $details.PlanActions.Visibility = if ($view.Page -eq 'Plan') { 'Visible' } else { 'Collapsed' }
            $details.SettingsActions.Visibility = if ($view.Page -eq 'Settings') { 'Visible' } else { 'Collapsed' }
        }
        function Update-AddressAdvice {
            $addr = $details.AddressInput.Text.Trim()
            if ($addr -ceq '127.0.0.1') {
                $details.AddressAdviceBorder.Background = Get-Brush '#1A2F32'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#2A6158'
                $details.AddressAdvice.Foreground = Get-Brush '#9CF5D8'
                $details.AddressAdvice.Text = 'Loopback only (127.0.0.1) - safest setting. Only applications on this PC can reach the Web UI.'
            } elseif ($addr -cin @('*','0.0.0.0','::')) {
                $details.AddressAdviceBorder.Background = Get-Brush '#332034'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#8F4E44'
                $details.AddressAdvice.Foreground = Get-Brush '#FFDCBA'
                $details.AddressAdvice.Text = 'The watcher uses loopback. The * listener also accepts unencrypted HTTP on every adapter. Restrict Windows Firewall to the trusted VM and never forward this port.'
            } elseif ($addr -cmatch '\A(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[01])\.)[0-9.]+\z') {
                $details.AddressAdviceBorder.Background = Get-Brush '#221D3A'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#534582'
                $details.AddressAdvice.Foreground = Get-Brush '#DDD4FF'
                $details.AddressAdvice.Text = 'This adapter accepts unencrypted HTTP. A VM login and cookies can be read on the network. Use a private host-only adapter and allow only the VM in Windows Firewall.'
            } else {
                $details.AddressAdviceBorder.Background = Get-Brush '#221E36'
                $details.AddressAdviceBorder.BorderBrush = Get-Brush '#443C63'
                $details.AddressAdvice.Foreground = Get-Brush '#C4BEDD'
                $details.AddressAdvice.Text = 'Use 127.0.0.1, a private IPv4 assigned to this PC, or * for all interfaces.'
            }
        }
        function Write-PortClipboard([string]$value) {
            # Request exclusion from Windows clipboard history and cloud sync.
            $data = [Windows.DataObject]::new()
            $data.SetText($value)
            $flag = [IO.MemoryStream]::new([byte[]](0,0,0,0))
            $history=[IO.MemoryStream]::new([byte[]](0,0,0,0))
            $cloud=[IO.MemoryStream]::new([byte[]](0,0,0,0))
            try {
                $data.SetData('CanIncludeInClipboardHistory',$history)
                $data.SetData('CanUploadToCloudClipboard',$cloud)
                $data.SetData('ExcludeClipboardContentFromMonitorProcessing',$flag)
                [Windows.Clipboard]::SetDataObject($data,$true)
            } finally { $flag.Dispose(); $history.Dispose(); $cloud.Dispose() }
        }
        function Copy-PortSlot([string]$slot) {
            if ($view.Masked -or $view.ConfirmAction -or $slot -notin @('Port','Listening','Forwarded')) { return }
            # A click can arrive after lease expiry but before the next UI tick.
            # Never silently substitute a newly assigned port for the one clicked.
            $value = if ($slot -eq 'Forwarded') { $view.ForwardedValue } else { $view.ListeningValue }
            if ($value -cnotmatch '\A[0-9]{1,5}\z' -or [int]$value -lt 1 -or [int]$value -gt 65535) { return }
            Refresh-Display
            $current = if ($slot -eq 'Forwarded') { $view.ForwardedValue } else { $view.ListeningValue }
            if ($value -cne $current) { return }
            try {
                Write-PortClipboard $value
                $view.CopiedSlot = $slot
                $view.CopiedValue = $value
                $view.CopiedUntil = [datetimeoffset]::UtcNow.AddMilliseconds(1800)
                Refresh-Display -Force
            } catch { return }
        }
        function Request-Backup([string]$action,$plan=$null) {
            $bus=$Shared.Backup
            if ($bus.Failed -or $view.Pending) { return }
            $view.Pending=$action
            $bus.Commands.Enqueue(@{Action=$action;Plan=$plan})
            $null=$bus.Wake.Set()
            $details.Plan.IsEnabled=$details.SavePlan.IsEnabled=$false
            $details.PlanNote.Text='Checking local folders...'
            $view.BackupKey=''
        }
        function Update-TabColors([string]$page) {
            $sync=$page -eq 'Sync'
            $vault=$page -eq 'Vault'
            $plan=$page -eq 'Plan'
            $settings=$page -eq 'Settings'
            $details.ExternalSteps.Visibility='Collapsed'
            $details.ExternalPort.Text=''
            $health=$page -eq 'Health'
            $recover=$page -eq 'Recovery'
            $activeBg = Get-Brush -Surface '#3B3061'
            $activeRim = Get-Brush '#57478B'
            $idleBg = Get-Brush -Surface '#001C1830'
            $idleRim = Get-Brush -Surface '#001C1830'
            $activeFg = Get-Brush '#FFFFFF'
            $idleFg = Get-Brush '#C4BDDD'
            $details.SyncTab.Background = if ($sync) { $activeBg } else { $idleBg }
            $details.SyncTab.BorderBrush = if ($sync) { $activeRim } else { $idleRim }
            $details.SyncTabText.Foreground = if ($sync) { $activeFg } else { $idleFg }
            $details.SyncTabText.FontWeight = if ($sync) { 'SemiBold' } else { 'Normal' }
            $details.HealthTab.Background=if ($health) { $activeBg } else { $idleBg }
            $details.HealthTab.BorderBrush=if ($health) { $activeRim } else { $idleRim }
            $details.HealthText.Foreground=if ($health) { $activeFg } else { $idleFg }
            $details.HealthText.FontWeight=if ($health) { 'SemiBold' } else { 'Normal' }
            $backupActive = $vault -or $plan -or $recover
            $details.BackupTab.Background = if ($backupActive) { $activeBg } else { $idleBg }
            $details.BackupTab.BorderBrush = if ($backupActive) { $activeRim } else { $idleRim }
            $details.BackupTabText.Foreground = if ($backupActive) { $activeFg } else { $idleFg }
            $details.BackupTabText.FontWeight = if ($backupActive) { 'SemiBold' } else { 'Normal' }
            $details.Settings.Background = if ($settings) { $activeBg } else { $idleBg }
            $details.Settings.BorderBrush = if ($settings) { $activeRim } else { $idleRim }
            $details.SettingsText.Foreground = if ($settings) { $activeFg } else { $idleFg }
            $details.SettingsText.FontWeight = if ($settings) { 'SemiBold' } else { 'Normal' }
        }
        function Set-Page([string]$page) {
            if ($page -eq 'Settings' -and $view.Page -eq 'Settings') { return }
            if ($page -eq 'Settings' -and ($view.Busy)) { return }
            if ($view.ConfirmAction) { Close-Confirm }
            End-Look
            $previous = $view.Page
            $view.Page = $page
            $sync = $page -eq 'Sync'
            $vault = $page -eq 'Vault'
            $plan = $page -eq 'Plan'
            $settings = $page -eq 'Settings'
            $health=$page -eq 'Health'
            $recover=$page -eq 'Recovery'
            if (!$plan) { $details.CreateKey.Clear(); $details.RepeatKey.Clear() }
            if (!$recover) {
                $details.ImportFile.Clear()
                $details.ImportKey.Clear()
                if ($previous -eq 'Recovery' -and !$view.Pending) {
                    $Shared.Backup.Commands.Enqueue(@{Action='Discard'})
                    $null=$Shared.Backup.Wake.Set()
                }
            }
            if (!$recover) {
                $details.RestorePaths.Text=''
                $view.Review=$view.RecoveryResult=$null
            }
            $details.Recovery.Visibility=$details.RecoveryActions.Visibility=if ($recover) { 'Visible' } else { 'Collapsed' }
            $details.Health.Visibility=if ($health) { 'Visible' } else { 'Collapsed' }
            $details.Actions.Visibility=if ($sync -or $health) { 'Visible' } else { 'Collapsed' }
            $details.ContentArea.Visibility = if ($sync) { 'Visible' } else { 'Collapsed' }
            $details.Vault.Visibility = $details.BackupActions.Visibility = if ($vault) { 'Visible' } else { 'Collapsed' }
            $details.Plan.Visibility = $details.PlanActions.Visibility = if ($plan) { 'Visible' } else { 'Collapsed' }
            $details.Preferences.Visibility = $details.SettingsActions.Visibility = if ($settings) { 'Visible' } else { 'Collapsed' }
            Update-TabColors $page
            if (!$plan) {
                foreach ($key in @('Roaming','Local','Folder')) { $details[$key].Clear() }
                $details.PlanNote.Text = ''
            }
            if ($settings) {
                $options = $Shared.Options
                Fill-Preferences $options
                $details.PortInput.Text = if ($view.Masked) { '' } else { [string]$options.Port }
                $details.AddressInput.Text = if ($view.Masked) { '' } else { $options.Address }
                $details.LoginEditor.IsExpanded=$Shared.Blocked -and !$view.Masked
                $details.IntervalInput.Text = [string]$options.Interval
                $details.StartPrivate.IsChecked = $options.Hide
                $details.Alerts.IsChecked = $options.Alerts
                $details.Motion.IsChecked = $options.Motion
                Update-AddressAdvice
                $details.Feedback.Foreground = Get-Brush '#C5B7FF'
                $details.Feedback.Text = if ($view.Masked) { 'Private connection fields are hidden. Use Show ports to edit them.' }
                    elseif ($Shared.Blocked) { 'Update the Web UI login to resume automatic checks.' }
                    else { 'Changes apply to this Windows account when you save.' }
            } elseif ($previous -eq 'Settings') {
                $details.LoginPassword.Clear()
                $details.LoginName.Clear()
                $details.LoginEditor.IsExpanded=$false
                $details.PortInput.Clear()
                $details.AddressInput.Clear()
                Clear-AdapterChoices
                foreach ($id in 'AdapterInput','FixedInput','FileInput','AgeInput','Gateway') { $details[$id].Text='' }
                $details.IntervalInput.Clear()
                $details.Feedback.Text = ''
            }
            $details.Scroll.ScrollToTop()
            $view.BackupKey = ''
            Refresh-Backup
            Refresh-Display -Force
            $view.HealthDirty=$true
            $view.Sample=$null
            Update-Health
            if ($details.Window.IsVisible) {
                if ($health) { Show-PanelMotion $details.Health }
                elseif ($recover) { Show-PanelMotion $details.Recovery }
                elseif ($sync) { Show-PanelMotion $details.ContentArea }
                elseif ($plan) { Show-PanelMotion $details.Plan }
                elseif ($settings) { Show-PanelMotion $details.Preferences }
                else { Show-PanelMotion $details.Vault }
            }
        }
        function Fill-BackupPaths($p) {
            foreach ($key in @('Roaming','Local','Folder')) { $details[$key].Text=$p[$key] }
        }
        function Edit-Backup {
            $snapshot=$Shared.Backup.Snapshot
            if (!$snapshot -or $view.Pending -or $Shared.Backup.Failed -or $snapshot.Code -eq 'Running') { return }
            if ($view.Masked) { return }
            $p=$snapshot.Plan
            Set-Page 'Plan'
            Fill-BackupPaths $p
            $details.EnableCopy.IsChecked=$p.Enabled -or !$p.Folder
            $details.Keep.Text=[string]$p.Keep
            $details.Cap.Text=[string]$p.Cap
            $details.Hours.Text=if ($p.Hours) { [string]$p.Hours } else { '24' }
            $details.Online.IsChecked=$p.Online
            $details.OnExit.IsChecked=$p.OnExit
            $details.At.Text=$p.At
            foreach ($key in @('Daily','Login','Resume')) { $details[$key].IsChecked=$p[$key] }
            $bit=1
            foreach ($key in $fileGroups) {
                $details[$key].IsChecked=[bool]($p.Mask -band $bit)
                $bit*=2
            }
            $details.PlanNote.Foreground=Get-Brush '#C9BCFF'
            $details.PlanNote.Text='Use local time (HH:mm). Turning backups off leaves existing copies intact.'
            if (!$p.Folder) { Request-Backup 'Detect' }
        }
        function Browse-BackupFolder([string]$key) {
            $title = if ($key -eq 'Folder') { 'Choose a private local or synced folder' }
                else { 'Select the qBittorrent folder for ' + $key }
            $current = [PortSyncBackup.CopyJob]::PickerStart($details[$key].Text.Trim(),($key -eq 'Folder'))
            if ('Microsoft.Win32.OpenFolderDialog' -as [type]) {
                try {
                    $dialog = [Microsoft.Win32.OpenFolderDialog]::new()
                    $dialog.Title = $title
                    if ($current) { $dialog.InitialDirectory = $current }
                    if ($dialog.ShowDialog($details.Window)) { $details[$key].Text = $dialog.FolderName }
                    return
                } catch {}
            }
            $dialog=[Windows.Forms.FolderBrowserDialog]::new()
            try {
                $dialog.Description = $title
                $dialog.ShowNewFolderButton=$false
                if ($current) { $dialog.SelectedPath = $current }
                if ($dialog.ShowDialog() -eq 'OK') { $details[$key].Text=$dialog.SelectedPath }
            } catch { $details.PlanNote.Text='Type the full local path into the field.' }
            finally { $dialog.Dispose() }
        }
        function Save-Backup {
            if ($view.Page -ne 'Plan' -or $view.Pending -or $view.Masked) { return }
            $p=@{Enabled=[bool]$details.EnableCopy.IsChecked;At=$details.At.Text.Trim();Mask=0}
            foreach ($key in @('Roaming','Local','Folder')) { $p[$key]=$details[$key].Text.Trim() }
            foreach ($key in @('Daily','Login','Resume')) { $p[$key]=[bool]$details[$key].IsChecked }
            if ($p.Enabled) {
                if ($details.Hours.Text -notmatch '\A[1-9]\d{0,2}\z' -or [int]$details.Hours.Text -gt 720 -or
                    $details.Keep.Text -notmatch '\A[0-9]{1,2}\z' -or [int]$details.Keep.Text -gt 30 -or
                    $details.Cap.Text -notmatch '\A[0-9]{1,6}\z') {
                    $details.PlanNote.Text='Choose 1 to 720 hours, 0 to 30 versions and 0 to 999999 MiB.'
                    return
                }
                $p.Hours=if ([int]$details.Hours.Text -eq 24) { 0 } else { [int]$details.Hours.Text }
                $p.Online=[bool]$details.Online.IsChecked
                $p.OnExit=[bool]$details.OnExit.IsChecked
                $p.Keep=[int]$details.Keep.Text
                $p.Cap=[int]$details.Cap.Text
                if (!$p.Keep -and ($details.CreateKey.SecurePassword.Length -or $details.RepeatKey.SecurePassword.Length)) {
                    $details.PlanNote.Text='Set versions to at least 1 to enable encryption.'
                    return
                }
            }
            $bit=1
            foreach ($key in $fileGroups) {
                if ($details[$key].IsChecked) { $p.Mask+=$bit }
                $bit*=2
            }
            if ($p.Enabled) {
                $details.PlanNote.Foreground=Get-Brush '#FF9CB5'
                if (!$p.Mask) { $details.PlanNote.Text='Select at least one file group.'; return }
                if (!$p.Roaming -or !$p.Local -or !$p.Folder) { $details.PlanNote.Text='Choose all three folders before enabling backups.'; return }
                if ($p.At -cnotmatch '\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z') { $details.PlanNote.Text='Enter a 24-hour time such as 03:00.'; return }
                $destination=$p.Folder.TrimEnd('\')+'\qBittorrent'
                $question="Save this backup destination?`n$destination`n`nOnly choose a private, trusted folder. Torrent and settings files can contain credentials. Enabling backups or changing the selection starts a check now."
                if ($p.Keep) {
                    $question="Save encrypted snapshots to $destination\Versions? Keep the passphrase safe. Older tracked versions beyond the count or storage limit will be removed after a verified backup. Existing plain files are not encrypted."
                } elseif ($Shared.Backup.Snapshot.Plan.Keep) {
                    $question="Stop encryption and copy files in plaintext to $destination? Anyone with folder access may read private tracker keys and profile settings. Existing snapshots remain."
                }
                if ($p.Online -and !$Shared.Backup.Snapshot.Plan.Online) {
                    $question+=' Online SQLite captures committed changes only and temporarily stores an unencrypted local database.'
                }
                $pendingPlan = $p
                Show-Confirm 'Confirm backup destination' $question 'Save settings' $true ({
                    if ($pendingPlan.Keep -and ($details.CreateKey.SecurePassword.Length -or $details.RepeatKey.SecurePassword.Length)) {
                        $pendingPlan.Secret=$details.CreateKey.SecurePassword
                        $pendingPlan.Confirm=$details.RepeatKey.SecurePassword
                        $details.CreateKey.Clear(); $details.RepeatKey.Clear()
                    }
                    Request-Backup 'Save' $pendingPlan
                }.GetNewClosure())
                return
            }
            Request-Backup 'Save' $p
        }
        function Get-BackupTime([long]$ticks) {
            if (!$ticks) { return 'Not yet' }
            return [datetime]::new($ticks,[DateTimeKind]::Utc).ToLocalTime().ToString('MMM d, HH:mm')
        }
        function Update-VersionChoice {
            if ($view.Page -ne 'Recovery' -or $details.Snapshots.SelectedIndex -lt 0) { return }
            $view.Review=$view.RecoveryResult=$null
            $view.BackupKey=''
            $index=$details.Snapshots.SelectedIndex
            $import=$index -eq $view.ImportIndex
            $details.ExternalPanel.Visibility=if ($import) { 'Visible' } else { 'Collapsed' }
            $s=$Shared.Backup.Snapshot
            $available=if ($import) { 31 } elseif ($s.Plan.Keep) { $view.Points[$index].Mask }
                elseif ($s.Summary.Groups) { $s.Summary.Groups } else { $s.Plan.Mask }
            $details.HistoryHint.Text=if ($import) { 'Only select groups present in the snapshot. Executable plugins require extra care.' }
                else { 'Preview compares this point with your current profile.' }
            for ($i=0;$i -lt 5;$i++) {
                $control=$details[$restoreGroups[$i]]
                $control.IsEnabled=[bool]($available -band (1 -shl $i))
                $control.IsChecked=$control.IsEnabled -and $i -lt 2
            }
        }
        function Open-Recovery {
            $s=$Shared.Backup.Snapshot
            if (!$s -or $s.Code -eq 'Running' -or $view.Pending) { return }
            $details.RestoreDate.Text=if ($s.Summary.Mixed) { 'Partial update   /   Files may be from different checks' } elseif (!$s.Summary.Verified) { 'Recovery from another installation' } else { 'Last verified   /   '+(Get-BackupTime $s.Summary.Verified) }
            $details.RestorePaths.Text=if ($view.Masked) { 'Folders hidden. Preview shows counts only.' }
                elseif (!$s.Plan.Roaming) { 'To   Default qBittorrent folders in this Windows account' }
                else { "To   $($s.Plan.Roaming)`n       $($s.Plan.Local)" }
            $view.Review=$view.RecoveryResult=$null
            $view.Points=@($s.Summary.Versions)
            $details.Snapshots.Items.Clear()
            if ($s.Plan.Keep) {
                foreach ($item in $view.Points) {
                    $label=(Get-BackupTime $item.At)+'    /    '+$item.Count+' files    /    '+('{0:N1} MiB' -f ($item.Size/1MB))
                    $null=$details.Snapshots.Items.Add($label)
                }
            } elseif ($s.Summary.Verified) { $null=$details.Snapshots.Items.Add('Latest verified files') }
            $view.ImportIndex=$details.Snapshots.Items.Count
            if (!$view.Masked) { $null=$details.Snapshots.Items.Add('Open an encrypted snapshot from disk') }
            $details.HistoryPanel.Visibility=if ($view.Masked) { 'Collapsed' } else { 'Visible' }
            Set-Page 'Recovery'
            $details.Snapshots.SelectedIndex=0
            Update-VersionChoice
            Refresh-Backup
        }
        function Get-RecoveryMask {
            $value=0
            for ($i=0;$i -lt 5;$i++) {
                if ($details[$restoreGroups[$i]].IsChecked) { $value=$value -bor (1 -shl $i) }
            }
            return $value
        }
        function Review-Recovery {
            if ($view.Pending -or $view.Page -ne 'Recovery' -or $Shared.Backup.Failed) { return }
            $mask=Get-RecoveryMask
            $review=$view.Review
            if (!$review -or ![object]::ReferenceEquals($view.RecoveryResult,$Shared.Backup.Recovery) -or $review.Mask -ne $mask -or $review.Until -le [datetimeoffset]::UtcNow) {
                $view.Review=$null
                $index=$details.Snapshots.SelectedIndex
                if ($index -lt 0) { return }
                if ($index -eq $view.ImportIndex) {
                    if ($view.Masked -or !$details.ImportFile.Text.Trim()) { $details.RecoveryNote.Text='Enter the full path to a .qbk file.'; return }
                    $choice=@{Mask=$mask;File=$details.ImportFile.Text.Trim();Secret=$details.ImportKey.SecurePassword}
                    $details.ImportKey.Clear()
                    Request-Backup 'Preview' $choice
                } elseif ($Shared.Backup.Snapshot.Plan.Keep) {
                    Request-Backup 'Preview' @{Mask=$mask;Index=$index;Id=$view.Points[$index].Id}
                } else { Request-Backup 'Preview' $mask }
                return
            }
            if ($view.Masked -or (!$review.Replace -and !$review.Create)) { return }
            $question="Add $($review.Create) and replace $($review.Replace) files? Keep qBittorrent closed. The watcher will pause backups and save replaced files locally."
            if ($Shared.Backup.Snapshot.Summary.Mixed) { $question+=' This selection may contain files from different backup runs.' }
            if ($mask -band 8) { $question+=" Search plugins contain executable code." }
            Show-Confirm 'Restore selected files?' $question 'Restore files' $true ({
                if (!$view.Masked -and $view.Page -eq 'Recovery' -and [object]::ReferenceEquals($view.Review,$review)) {
                    Request-Backup 'Restore' $review
                    $view.Review=$null
                }
            }.GetNewClosure())
            if ($view.RecoveryResult.Files) {
                $details.ChangeFiles.ItemsSource=$view.RecoveryResult.Files
                $details.ChangeFiles.Visibility='Visible'
            }
        }
        function Refresh-Recovery($bus,$s,$running) {
            if ($view.Page -ne 'Recovery') { return }
            $review=$view.Review
            $mask=Get-RecoveryMask
            $result=$view.RecoveryResult
            $busy=[bool]($running -or $view.Pending)
            $details.HistoryPanel.IsEnabled=!$busy
            $details.RestoreGroups.IsEnabled=!$busy
            $details.ApplyRestore.IsEnabled=!$busy -and !$bus.Failed -and $mask -gt 0
            $details.ApplyRestore.Content='Preview changes'
            $details.RestoreTotal.Text=$details.RestoreNew.Text=$details.RestoreReplace.Text='--'
            $details.RecoveryNote.Foreground=Get-Brush '#D5C9FF'
            if ($bus.Failed) { $details.RecoveryNote.Text=Get-BackupMessage 'Profile'; return }
            if ($busy) {
                $details.RecoveryNote.Text=if ($running) { $bus.Progress } else { 'Waiting for the backup worker...' }
            } elseif ($review -and $mask -eq $review.Mask -and $review.Until -gt [datetimeoffset]::UtcNow -and
                [object]::ReferenceEquals($result,$bus.Recovery)) {
                $details.RestoreTotal.Text=[string]$review.Count
                $details.RestoreNew.Text=[string]$review.Create
                $details.RestoreReplace.Text=[string]$review.Replace
                $details.RecoveryNote.Foreground=Get-Brush '#74EBD1'
                if ($review.Create -or $review.Replace) {
                    if ($view.Masked) {
                        $details.ApplyRestore.Content='Review restore'
                        $details.ApplyRestore.IsEnabled=$false
                        $details.RecoveryNote.Text='Verified. Use Show ports and reopen recovery to review private file names before restoring.'
                        return
                    }
                    $details.ApplyRestore.Content='Review restore'
                    $details.RecoveryNote.Text='SHA-256 checks passed. Review by '+$review.Until.ToLocalTime().ToString('HH:mm:ss')+'.'
                } else {
                    $details.ApplyRestore.IsEnabled=$false
                    $details.RecoveryNote.Text='All selected files match. No restore needed.'
                }
            } elseif ($result -and $result.Code -eq 'Restored') {
                $details.RecoveryNote.Foreground=Get-Brush '#74EBD1'
                $details.RecoveryNote.Text="Restored and verified $($result.Count) files. Check the VPN binding and data paths before resuming transfers. Backups are off."
                if ($s.Summary.RecoveryId -and $result.Replace) {
                    $details.RecoveryNote.Text+="`nOriginals in the installation folder under Recovery\$($s.Summary.RecoveryId)"
                }
            } elseif ($result -and $result.Code -ne 'Preview') {
                $details.RecoveryNote.Foreground=Get-Brush '#FF9CB5'
                $details.RecoveryNote.Text=Get-BackupMessage $result.Code
                if (!$s.Plan.Enabled) { $details.RecoveryNote.Text+=' Backups are off.' }
            } elseif (!$mask) { $details.RecoveryNote.Text='Choose at least one group from your last verified backup.' }
            else { $details.RecoveryNote.Text='Preview to check the selected files against the protected SHA-256 record. This step makes no changes.' }
        }
        function Register-HealthEvent($entry,[string]$label,[bool]$fault,[bool]$urgent,[datetimeoffset]$now) {
            if ($entry.Label -cne $label) {
                $entry.Label=$label
                if ($view.Events.Count -ge 8) { $view.Events.RemoveAt(7) }
                $view.Events.Insert(0,($now.ToLocalTime().ToString('HH:mm:ss')+'     '+$label))
            }
            if (!$fault) { $entry.Since=$null; $entry.Sent=$false; return $false }
            if (!$entry.Since -or $now -lt $entry.Since) { $entry.Since=$now }
            if ($entry.Sent -or (!$urgent -and ($now-$entry.Since).TotalSeconds -lt 120)) { return $false }
            if ($entry.Last -and $now -ge $entry.Last -and ($now-$entry.Last).TotalMinutes -lt 30) { return $false }
            return $true
        }
        function Request-QuickSync {
            if ($Shared.Checking -or !$Shared.Snapshot.CanSync -or $view.Busy -or $view.ConfirmAction) { return }
            $Shared.Checking=$true
            $null=$Shared.Wake.Set()
            $view.HealthDirty=$true
            Update-Health
        }
        function Get-ConnectionLabel($data,[datetimeoffset]$now) {
            if ($Shared.Checking) { return 'Checking' }
            if (!$view.Good -or !$data.Peer -or $now -lt $data.Checked -or $now -ge $data.Expires -or
                $now -lt $data.Peer.At -or ($now-$data.Peer.At).TotalSeconds -ge 60) { return 'No sample' }
            foreach ($label in 'Connected','Firewalled','Disconnected','Unavailable') {
                if ($data.Peer.Label -ceq $label) { return $label }
            }
            return 'Unavailable'
        }
        function Get-SupportSummary {
            # Construct from fixed terms. Never format a status message, option
            # value, raw API result, timestamp, address or path into the clipboard.
            $now=[datetimeoffset]::UtcNow
            $data=$view.Previous
            $sync=if ($Shared.Options.Paused) { 'Paused' } elseif ($Shared.Blocked) { 'Login needed' }
                elseif ($now -lt $data.Checked -or ($now-$data.Checked).TotalSeconds -gt 100) { 'Delayed' }
                elseif ($view.Good -and $now -lt $data.Expires) { 'Ports match' }
                elseif ($data.Idle) { 'Standby' } else { 'Unconfirmed' }
            $backup=switch ($view.BackupCode) {
                'Healthy' { 'Verified locally' }
                'Running' { 'Running' }
                'Off' { 'Off' }
                'New' { 'Not set up' }
                'Paused' { 'Paused' }
                'Restored' { 'Restored' }
                default { 'Check backup status' }
            }
            $source=switch ($Shared.Options.Source) {
                'PIA' { 'PIA client' }
                'PMP' { 'NAT-PMP' }
                'Proton' { 'VPN log' }
                'Fixed' { 'Fixed port' }
                'File' { 'Port file' }
                default { 'Off' }
            }
            $peer=Get-ConnectionLabel $data $now
            return "qBitKeep 1.4.3  /  Local checks`r`nSource: $source`r`nSync: $sync`r`nqBittorrent: $peer`r`nBackups: $backup"
        }
        function Update-ConnectionCard($data,$now) {
            $details.SyncNow.IsEnabled=$data.CanSync -and !$Shared.Checking -and !$view.Busy
            $details.SyncNow.Content=if ($Shared.Checking) { 'Syncing...' } else { 'Sync now' }
            if (!$view.SummaryUntil -or $now -ge $view.SummaryUntil) { $details.CopySummary.Content='Copy summary' }
            $label=Get-ConnectionLabel $data $now
            $details.PeerTime.Text=''
            $color='#E3DEF8'
            $hint=switch ($label) {
                'Connected' {
                    $color='#74EBD1'
                    'qBittorrent reports a connection. Incoming reachability from the internet is untested.'
                }
                'Firewalled' {
                    $color='#FF9CB5'
                    'No incoming connection seen. Check the VPN forwarding setting and firewall, then try again with an active torrent.'
                }
                'Disconnected' {
                    $color='#FF9CB5'
                    'Check for active torrents and confirm the VPN adapter is online and selected in qBittorrent.'
                }
                'Unavailable' { 'qBittorrent did not return a recognized status. Port sync is checked separately.' }
                'Checking' { 'Rechecking the port and requesting status from the local Web UI.' }
                default {
                    $label='No recent check'
                    if ($Shared.Options.Paused) { 'Port sync is paused. Backups run independently.' }
                    elseif (!$data.CanSync) { 'Connection checks wait for the login or automatic retry above.' }
                    elseif (!$view.Good) { 'A matching VPN port and an active qBittorrent session are required.' }
                    else { 'Select Sync now to check qBittorrent locally. Results stay here for one minute.' }
                }
            }
            if ($label -in @('Connected','Firewalled','Disconnected','Unavailable')) {
                $details.PeerTime.Text=$data.Peer.At.ToLocalTime().ToString('HH:mm:ss')
            }
            $details.PeerLabel.Text=$label
            $details.PeerLabel.Foreground=Get-Brush $color
            if ($label -in 'Connected','Firewalled','Disconnected','Unavailable' -and $data.Peer -is [hashtable] -and $data.Peer['Inbound']) {
                $hint+=' '+$data.Peer.Inbound
            }
            $details.PeerHint.Text=$hint
        }
        function Get-WarningText([bool]$backup,[string]$code,[string]$sync,$data) {
            # Notifications can be visible on a lock screen. Use only app-defined
            # reasons. Never echo Web UI replies, file names, paths or endpoints.
            if ($backup) {
                switch ($code) {
                    'Partial' { return 'Backup recovery could not undo every change. Keep qBittorrent closed and open Health.' }
                    'Interrupted' { return 'Restore was interrupted. Keep qBittorrent closed and review Recovery.' }
                    'Profile' { return 'Backup settings could not be opened. Check the Windows account and available space.' }
                    'Overdue' { return 'A scheduled backup is overdue. Open Backups and run a check.' }
                    'Conflict' { return 'A backup file changed outside the watcher. Review changes before replacing it.' }
                    'Drop' { return 'Torrent or resume file counts dropped by over 25%. Review your backup sources.' }
                    'Verify' { return 'A backup failed SHA-256 verification. Check the drive and the local copy.' }
                    'Full' { return 'Backup stopped because the drive is full. Free space and retry.' }
                    'Offline' { return 'The backup destination is offline. Start the sync app and check availability.' }
                    'Locked' { return 'A file is locked. Close qBittorrent and wait for cloud sync before retrying the backup.' }
                    'Database' { return 'The backup is waiting for the database. Close qBittorrent cleanly and retry.' }
                    'Drive' { return 'The backup destination is missing. Check your drive in Backup settings.' }
                    'Access' { return 'Windows denied backup access. Check folder permissions and Controlled Folder Access.' }
                    default { return 'Backup verification did not finish. Open Health for the file check results.' }
                }
            }
            switch ($sync) {
                'Watcher delayed' { return 'The watcher stopped reporting. Check the system clock or restart the watcher.' }
                'Verification expired' { return 'The last port confirmation expired. Check the VPN connection and Web UI.' }
                'Login required' { return 'qBittorrent rejected the saved login. Update it in Settings > General.' }
                'Waiting for login limit' { return 'qBittorrent limited login attempts. Open Health for the next retry time.' }
                'Waiting for Proton VPN' { return 'Waiting for Proton VPN. Connect to a P2P server with forwarding enabled.' }
                'Waiting for VPN adapter' { return 'The selected VPN adapter is unavailable. Check the connection and VPN source.' }
                'Waiting for a port' { return 'Proton VPN has not refreshed the forwarded port. Check forwarding on the P2P server.' }
                'Waiting for a current port' { return 'The provider port is missing or stale. Check the port file and provider helper.' }
            }
            if ($data.AccessIssue) { return $data.AccessIssue.Alert }
            switch -Wildcard ($data.Status) {
                '*authentication bypass for localhost*' { return 'Localhost bypass is on. Turn it off in qBittorrent or review "Require a login from this PC" in Settings > Security.' }
                '*CSRF protection*' { return 'Web UI CSRF protection is required. Check qBittorrent Web UI and Settings > Security.' }
                '*Host header validation*' { return 'Host header validation is required. Check qBittorrent Web UI and Settings > Security.' }
                '*clickjacking protection*' { return 'Clickjacking protection is required. Check qBittorrent Web UI and Settings > Security.' }
                '*UPnP*' { return 'Router port mapping conflicts with the saved protections. Open Health for the affected setting.' }
                '*reverse proxy support*' { return 'Reverse proxy support conflicts with the saved protections. Review Settings > Security.' }
                '*bind qBittorrent*' { return 'VPN binding failed. Check the network interface under qBittorrent > Advanced.' }
                '*bind IP is stale*' { return 'The qBittorrent bind IP is stale. Review the optional IP in Advanced.' }
                '*No Web UI listener*' { return 'No Web UI listener was found. Check the Web UI port and whether it is enabled.' }
                '*Web UI*' { return 'The local qBittorrent Web UI check failed. Open Health for the exact error.' }
                '*VPN*' { return 'VPN verification failed. Check the adapter and port source in Health.' }
                default { return 'Port sync failed. Open Health for the failed check and next step.' }
            }
        }
        function Update-Health {
            $now=[datetimeoffset]::UtcNow
            $visible=$details.Window.IsVisible -and $view.Page -eq 'Health'
            $data=$view.Previous
            if (!$data) { return }
            if ($view.HealthAt -and $now -ge $view.HealthAt -and ($now-$view.HealthAt).TotalSeconds -lt 1 -and !$view.HealthDirty) { return }
            $view.HealthAt=$now
            $view.HealthDirty=$false
            $lag=($now-$data.Checked).TotalSeconds
            $stalled=$lag -gt 100 -or $lag -lt -2
            $sync=if ($stalled) { 'Watcher delayed' } elseif ($view.Expired) { 'Verification expired' }
                elseif ($view.Good) { 'Ports match' } else { $data.Summary }
            $fault=!$Shared.Options.Paused -and ($stalled -or (!$view.Good -and !$data.Idle))
            $warn=Register-HealthEvent $view.SyncEvent $sync $fault ($Shared.Blocked -or [bool]$data.AccessIssue) $now
            $code=$view.BackupCode
            $backupIssue=$code -and $code -notin @('New','Off','Running','Healthy','Restored','Cancelled','Paused')
            $backupLabel=if ($code) { 'Backup   /   '+$details.BackupTitle.Text } else { 'Reading backup settings' }
            $backupWarn=Register-HealthEvent $view.BackupEvent $backupLabel $backupIssue ($code -in @('Partial','Interrupted','Conflict','Drop','Profile','Verify')) $now
            if ($Shared.Options.Alerts -and ($warn -or $backupWarn)) {
                $entry=if ($backupWarn) { $view.BackupEvent } else { $view.SyncEvent }
                $entry.Last=$now
                $entry.Sent=$true
                $text=Get-WarningText $backupWarn $code $sync $data
                try { $notify.ShowBalloonTip(7500,'qBitKeep',$text,[Windows.Forms.ToolTipIcon]::Warning) } catch {}
            }
            if (!$visible) { $view.Sample=$null; return }
            $details.ExternalGuide.IsEnabled=[bool]($view.Good -and !$view.Masked -and !$view.Expired)
            if (!$details.ExternalGuide.IsEnabled) { $details.ExternalSteps.Visibility='Collapsed'; $details.ExternalPort.Text='' }
            elseif ($details.ExternalSteps.Visibility -eq 'Visible') { $details.ExternalPort.Text='Current TCP port   /   '+$data.Listening }
            Update-ConnectionCard $data $now
            $details.HealthSync.Text=if ($stalled) { 'The watcher has stopped reporting. Check the system clock or restart the watcher.' }
                elseif ($view.Expired) { 'The last check expired. Waiting for a fresh VPN lease and Web UI readback.' }
                else { $data.Status }
            $details.HealthSync.Foreground=Get-Brush $(if ($view.Good) { '#74EBD1' } elseif ($fault) { '#FF9CB5' } else { '#E3DEF8' })
            $details.HealthBackup.Text=$details.BackupTitle.Text+'  /  '+$details.BackupDetail.Text
            if ($Shared.Backup.Snapshot -and $Shared.Backup.Snapshot.Summary.Verified) {
                $details.HealthBackup.Text+='  /  Restore preview available'
            }
            $details.HealthBackup.Foreground=Get-Brush $(if ($backupIssue) { '#FF9CB5' } else { '#E3DEF8' })
            $details.PollCost.Text=if ($null -ne $data.PollMs) { "$($data.PollMs) ms" } else { '--' }
            $details.RecentEvents.Text=if ($view.Events.Count) { $view.Events -join "`n" } else { 'No changes since clearing.' }
            if ('PortSyncLocal.Diagnostics' -as [type]) {
                $log=[PortSyncLocal.Diagnostics]::Snapshot()
                if ($log.Length) { $details.RecentEvents.Text+="`n`nLocal diagnostics (UTC)`n"+($log -join "`n") }
            }
            $details.AlertState.Text=$(if ($Shared.Options.Alerts) { 'Windows alerts on.' } else { 'Windows alerts off.' })+' Last 8 changes and 32 error codes stay in memory. CPU and memory cover the watcher process.'
            try {
                $proc=[Diagnostics.Process]::GetCurrentProcess()
                try {
                    $cpu=$proc.TotalProcessorTime.TotalMilliseconds
                    $details.WorkingSet.Text='{0:N1} MB' -f ($proc.WorkingSet64/1MB)
                } finally { $proc.Dispose() }
                $stamp=[Diagnostics.Stopwatch]::GetTimestamp()
                $sample=$view.Sample
                if (!$sample) { $details.CpuShare.Text='Sampling' }
                $ms=if ($sample) { ($stamp-$sample.Stamp)*1000.0/[Diagnostics.Stopwatch]::Frequency } else { 0 }
                if ($sample -and $ms -ge 3000) {
                    $pc=100.0*($cpu-$sample.Cpu)/($ms*[Environment]::ProcessorCount)
                    $details.CpuShare.Text='{0:N2}%' -f [math]::Min(100.0,[math]::Max(0.0,$pc))
                }
                if (!$sample -or $ms -ge 3000) { $view.Sample=@{Cpu=$cpu;Stamp=$stamp} }
            } catch { $details.CpuShare.Text=$details.WorkingSet.Text='--' }
        }
        function Get-BackupMessage([string]$code) {
            switch ($code) {
                'Roaming' { return 'The Roaming profile is missing. Choose the folder containing qBittorrent.ini.' }
                'Local' { return 'The Local profile is missing. Choose the folder that contains BT_backup or torrents.db.' }
                'Drive' { return 'The selected backup folder is missing. Start your sync app and check the parent folder in Backup settings.' }
                'Access' { return 'Windows denied file access. Check folder permissions and Controlled Folder Access for this account.' }
                'LongPath' { return 'A full path exceeds the 248-character safety limit. Choose a shorter parent path.' }
                'Full' { return 'The drive is out of space. Make room for both the new files and safety copies.' }
                'Offline' { return 'The cloud file provider is offline. Start your sync app and make the backup available offline.' }
                'Locked' { return 'Another program has locked a file. Exit qBittorrent and wait for Drive to finish syncing.' }
                'Missing' { return 'A file from the last verification is missing. Check Drive sync and version history before backing up again.' }
                'ClientOpen' { return 'qBittorrent is running. Choose File > Exit and wait for it to close in every Windows session.' }
                'Storage' { return 'The live profile uses a torrent database absent from this backup. Check the qBittorrent storage mode.' }
                'Budget' { return 'One full snapshot exceeds your storage limit. Increase it or select fewer groups.' }
                'Unlock' { return 'Passphrase or authentication failed. Check the file and passphrase before trying again.' }
                'Password' { return 'Enter matching passphrases of 12 to 256 characters. Avoid repeating a single character. Keep a copy outside this PC.' }
                'Prune' { return 'Snapshot saved. An older version is locked or changed. Cleanup will retry after the next backup. Check the Versions folder.' }
                'NoRecord' { return 'No verified file list is available for this profile. Use the manual recovery guide in README.md.' }
                'NoFiles' { return 'At least one selected group had no verified files. Uncheck empty groups and preview again.' }
                'Review' { return 'The selection, backup or local files changed, or the preview expired. Review the files and try again.' }
                'Damaged' { return 'A backup file no longer matches its saved SHA-256. Restore the correct version in Drive, then preview again.' }
                'Reverted' { return 'Restore failed. The watcher reversed the completed changes. Check file locks and space. Backups are off.' }
                'Partial' { return "Rollback was incomplete. Keep qBittorrent closed. Check the Recovery folder in the installation directory before resuming." }
                'Interrupted' { return 'Restore ended without a final check. Keep qBittorrent closed and review the local Recovery folder. Backups are off.' }
                'Paused' { return 'Restore stopped before publishing files. Backups are paused. Review the selection before retrying.' }
                'Restored' { return 'Restored files passed SHA-256 verification. Check the VPN binding and data paths before resuming. Backups are off.' }
                'Paths' { return 'Check for qBittorrent.ini in the Roaming folder and verify local access to the selected folders.' }
                'Parent' { return 'Select the parent folder one level above qBittorrent. The app creates or reuses the qBittorrent folder inside it.' }
                'Incomplete' { return 'A previous copy was interrupted. Preview recovery or run another check to reconcile verified files.' }
                'Unsafe' { return 'Choose separate, local folders. Network paths, links and overlapping folders are blocked.' }
                'Empty' { return 'Selected data is missing or empty. Check your folders and file groups.' }
                'Changing' { return 'Files changed during the check. Try again when qBittorrent is idle.' }
                'Database' { return 'SQLite is in use or has a journal. Exit qBittorrent cleanly. The watcher will retry automatically.' }
                'Limit' { return 'The selection exceeds a safety limit. Check the selected folders and file sizes.' }
                'Conflict' { return 'A destination file differs from the previous backup. Check both locations before replacing it.' }
                'Drop' { return 'Selected files, torrents or resume counts fell by more than 25%. Review the source before continuing.' }
                'Verify' { return 'A SHA-256 check failed. Check the disk and the local Drive folder before retrying.' }
                'Profile' { return 'Cannot access encrypted backup settings. Check your Windows account and available space.' }
                'Cancelled' { return 'Stopped safely. Completed files stay in place. Preview recovery or check again to verify the full selection.' }
                'New' { return 'Run a check to verify the current selection.' }
                'Off' { return 'Choose the files to copy and when to check for changes. Your current files stay in place.' }
                'Time' { return 'Enter a 24-hour time such as 03:00.' }
                'Selection' { return 'Choose at least one group present in this backup. For an imported snapshot, uncheck any groups it did not contain.' }
                default { return 'Check folder access, free space and sync app availability. Close any locked files.' }
            }
        }
        function Refresh-Backup {
            $bus=$Shared.Backup
            $reply=$null
            if ($bus.Responses.TryDequeue([ref]$reply)) {
                if ($view.Pending -eq 'KeepOffline') {
                    $view.CleanupError=if ($reply.Code -ne 'Kept') { Get-BackupMessage $reply.Code } else { '' }
                }
                $view.Pending=''
                $view.BackupKey=''
                $details.Plan.IsEnabled=$details.SavePlan.IsEnabled=$true
                if ($reply.Recovery -and $view.Page -eq 'Recovery') {
                    $view.RecoveryResult=$reply
                    $view.Review=$reply.Info
                }
                if ($view.Page -eq 'Plan') {
                    $details.PlanNote.Foreground=Get-Brush '#C9BCFF'
                    if ($reply.Code -eq 'Saved') { Set-Page 'Vault'; return }
                    if ($reply.Code -eq 'Located') {
                        if ($reply.Folder) {
                            $details.Folder.Text=$reply.Folder
                            $details.PlanNote.Text='Review the suggested destination and confirm it is private before saving.'
                        } else { $details.PlanNote.Text='No local folder found. Use Browse to choose a private synced folder.' }
                    } elseif ($reply.Code -eq 'Found') {
                        # Detect the qBittorrent profile without silently changing a custom destination.
                        if ($details.Folder.Text.Trim()) { $reply.Plan.Folder=$details.Folder.Text }
                        Fill-BackupPaths $reply.Plan
                        $details.PlanNote.Text=if ($reply.Plan.Folder) { 'Review the suggested folders before saving. Time uses the 24-hour clock.' }
                            else { 'Choose your backup destination manually. Check both qBittorrent paths.' }
                    } else {
                        $details.PlanNote.Foreground=Get-Brush '#FF9CB5'
                        $details.PlanNote.Text=Get-BackupMessage $reply.Code
                    }
                }
            }
            $s=$bus.Snapshot
            if ($bus.Failed -and $view.Pending) {
                $view.Pending=''
                $details.Plan.IsEnabled=$true
                $details.PlanNote.Text=Get-BackupMessage 'Profile'
            }
            if (!$s -and !$bus.Failed) {
                $details.Recover.IsEnabled=$false
                $details.RunCopy.IsEnabled=$details.Manage.IsEnabled=$false
                $details.BackupDetail.Text='Reading backup preferences...'
                return
            }
            $code=if ($bus.Failed) { 'Profile' } else { $s.Code }
            if ($code -eq 'Healthy' -and $s.Plan.Daily -and
                ([datetime]::UtcNow.Ticks-$s.Summary.Verified) -gt [timespan]::FromHours($(if ($s.Plan.Hours) { $s.Plan.Hours+2 } else { 26 })).Ticks) { $code='Overdue' }
            $key="$code/$($view.Page)/$($view.Pending)/$($view.Masked)/$([object]::ReferenceEquals($bus.Cancel,$s))"
            if ($code -eq 'Running') { $key+=$bus.Progress }
            if ($view.Page -eq 'Recovery' -and $view.Review) {
                $key+=[string]($view.Review.Until -gt [datetimeoffset]::UtcNow -and [object]::ReferenceEquals($view.RecoveryResult,$bus.Recovery))
            }
            if ($key -eq $view.BackupKey -and [object]::ReferenceEquals($s,$view.LastBackup)) { return }
            $view.LastBackup=$s
            $view.BackupKey=$key
            $running=$code -eq 'Running'
            $view.BackupCode=$code
            $view.HealthDirty=$true
            Refresh-Recovery $bus $s $running
            $details.Recover.IsEnabled=[bool]($s -and (!$view.Masked -or $s.Summary.Verified) -and !$bus.Failed -and !$view.Pending -and !$running)
            $details.Recover.ToolTip=if ($view.Masked) { 'Preview file counts with private paths hidden.' } elseif (!$s -or !$s.Summary.Verified) { 'Open an encrypted snapshot from another PC.' } else { 'Preview and restore files from the last verified backup.' }
            $failed=$code -notin @('Off','New','Healthy','Running','Restored','Paused')
            $details.BackupFlag.Text=if ($failed) { '!' } else { '' }
            if ($menu.Window.IsVisible) { Refresh-TrayMenu }
            $popup.CompactBackupAlert.Visibility = if ($failed) { 'Visible' } else { 'Collapsed' }
            if ($failed) {
                $popup.CompactBackupText.Text = switch ($code) {
                    'Overdue' { 'Backup overdue - check needed' }
                    'Conflict' { 'Backup conflict - review changes' }
                    'Drop' { 'Backup file count dropped' }
                    'Database' { 'Backup waiting for database' }
                    default { 'Backup needs attention' }
                }
            }
            $details.BackupTitle.Foreground=Get-Brush $(if ($failed) { '#FF9CB5' } elseif ($code -eq 'Healthy') { '#62F1C0' } else { '#FAF9FF' })
            $details.BackupTitle.Text=switch ($code) {
                'Partial' { 'Review recovery files' }
                'Restored' { 'Restore verified' }
                'Reverted' { 'Restore reversed' }
                'Interrupted' { 'Restore interrupted' }
                'Paused' { 'Backups paused' }
                'Off' { 'Backups are off' }
                'Running' { if ([object]::ReferenceEquals($bus.Cancel,$s)) { 'Stopping safely' } else { 'Checking files' } }
                'Healthy' { 'Local copy verified' }
                'Overdue' { 'Scheduled check overdue' }
                'New' { 'Ready to back up' }
                'Cancelled' { 'Check stopped' }
                'Prune' { 'Cleanup needs attention' }
                'Drop' { 'Review file count' }
                'Conflict' { 'Review changes' }
                'Database' { 'Waiting for database' }
                'Profile' { 'Backups unavailable' }
                default { 'Check incomplete' }
            }
            $details.BackupDetail.Text=switch ($code) {
                'Running' { $bus.Progress }
                'Healthy' { if ($s.Summary.Changed) { 'Updated files passed SHA-256 verification. The original files are untouched.' } else { 'No changes found. All selected files matched their local copies.' } }
                'Overdue' { 'A scheduled verification is overdue. Run a check now.' }
                default { Get-BackupMessage $code }
            }
            $deferred=if ($s) { [int]$s.Summary.Deferred } else { 0 }
            $released=if ($s) { [int]$s.Summary.Released } else { 0 }
            $details.CleanupPanel.Visibility=if ($deferred -or $released) { 'Visible' } else { 'Collapsed' }
            $details.CleanupNote.Text=@(
                if ($deferred) { "Online-only snapshots awaiting cleanup ($deferred). Make them available locally to verify and remove them on the next check." }
                if ($released) { "Older copies outside automatic cleanup ($released). Review the Versions folder manually." }
                if ($view.CleanupError) { $view.CleanupError }
            ) -join "`n"
            $details.KeepOffline.Visibility=if ($deferred) { 'Visible' } else { 'Collapsed' }
            $details.KeepOffline.IsEnabled=!($bus.Failed -or $view.Pending -or $running -or $view.Masked)
            $details.Manage.IsEnabled=!($bus.Failed -or $view.Pending -or $running -or $view.Masked)
            $details.RunCopy.IsEnabled=!($bus.Failed -or $view.Pending -or [object]::ReferenceEquals($bus.Cancel,$s) -or ($view.Masked -and $code -in @('Drop','Conflict','Off')))
            if ($s -and !$s.Plan.Enabled -and !$running -and $view.Masked) { $details.RunCopy.IsEnabled=$false }
            $details.RunCopy.Content=if ($running) { 'Stop check' } elseif ($s -and !$s.Plan.Enabled -and $s.Plan.Folder) { 'Enable backups' }
                elseif ($s -and !$s.Plan.Enabled) { 'Set up backups' }
                elseif ($code -in @('Drop','Conflict')) { if ($s.Differences) { 'Review changes' } else { 'Check again' } } else { 'Back up now' }
            $details.Manage.Content=if ($view.Masked) { 'Show ports to edit' } else { 'Backup settings' }
            $details.Manage.ToolTip=if ($view.Masked) { 'Select Show ports to reveal folder paths.' } else { 'Folders, schedule and file groups' }
            if (!$s) { return }
            $h=$s.Summary
            $p=$s.Plan
            $details.BackupChecked.Text=if ($h.Checked) { $h.Reason+'  /  '+(Get-BackupTime $h.Checked) } else { 'Not yet' }
            $details.BackupVerified.Text=Get-BackupTime $h.Verified
            $details.TotalFiles.Text=if ($h.Verified) { '{0:N0}' -f $h.Count } else { '--' }
            $details.TotalChanges.Text=if ($h.Verified) { '{0:N0}' -f $h.Changed } else { '--' }
            $details.TotalSize.Text=if (!$h.Verified) { '--' } elseif ($h.Bytes -ge 1GB) { '{0:N1} GB' -f ($h.Bytes/1GB) }
                elseif ($h.Bytes -ge 1MB) { '{0:N1} MB' -f ($h.Bytes/1MB) } else { '{0:N1} KB' -f ($h.Bytes/1KB) }
            $details.BackupDaily.Text=if ($p.Enabled -and $p.Daily) { if ($p.Hours) { 'Every '+$p.Hours+' h' } else { $p.At+' daily' } } else { 'Off' }
            $details.FolderHint.Text=if ($p.Keep) { 'Encrypted  /  '+@($h.Versions).Count+' saved' } elseif ($h.Verified -and !$h.Icon) { 'qBittorrent  (default icon)' } else { 'qBittorrent' }
            $details.BackupEvents.Text=if (!$p.Enabled) { 'Off' } elseif ($p.Login -and $p.Resume) { 'Sign-in and wake' }
                elseif ($p.Login) { 'Sign-in' } elseif ($p.Resume) { 'Wake' } else { 'Off' }
            if ($p.Enabled -and $p.OnExit) { $details.BackupEvents.Text=if ($p.Login -or $p.Resume) { 'Exit + startup events' } else { 'On client exit' } }
        }
        function Run-BackupAction {
            $s=$Shared.Backup.Snapshot
            if (!$s -or $view.Pending) { return }

            if ($s.Code -eq 'Running') {
                # Scope cancellation to this job even if a new one begins during the click.
                $Shared.Backup.Cancel=$s
                return
            }
            if (!$s.Plan.Enabled) {
                Edit-Backup
                if ($view.Page -eq 'Plan') { $details.EnableCopy.IsChecked=$true }
                return
            }
            if ($s.Code -in @('Conflict','Drop')) {
                if ($view.Masked) { return }
                $changes=$s.Differences
                if (!$changes) { Request-Backup 'Run'; return }
                $note=Get-BackupMessage $s.Code
                $msg="$note`nUse current files to replace backup copies? Cancel if your profile may be damaged. Files missing from the source stay in the backup."
                Show-Confirm 'Overwrite conflicting backup?' $msg 'Accept & repair' $true ({
                    if (!$view.Masked -and [object]::ReferenceEquals($s,$Shared.Backup.Snapshot) -and
                        [object]::ReferenceEquals($changes,$s.Differences)) {
                        Request-Backup 'Repair' $s
                    }
                }.GetNewClosure())
                $details.ChangeFiles.ItemsSource=$changes.Files
                $details.ChangeFiles.Visibility='Visible'
            } else { Request-Backup 'Run' }
        }
        function Switch-Options([string]$section) {
            if ($section -eq 'Look') {
                if ($view.Draft -or $view.Contrast) { return }
                $view.BeforeLook=$details.Feedback.Text
                $view.Draft=$view.SavedLook.Clone()
                $view.Draft.Colors=$view.SavedLook.Colors.Clone()
                $details.Apply.Content='Save appearance'
                $details.WatcherTitle.Visibility='Collapsed'
                Show-Look
            } else {
                End-Look
                Update-OptionTabs $section
            }
            $details.Scroll.ScrollToTop()
        }
        function Update-OptionTabs([string]$section) {
            foreach ($tab in 'General','Provider','Look','Safety') {
                $active=$tab -eq $section
                $details[$tab+'Page'].Visibility=if ($active) { 'Visible' } else { 'Collapsed' }
                if ($view.Contrast) { $details[$tab+'Tab'].BorderBrush=Get-Brush '#FFFFFF' -Surface:(!$active) }
                $details[$tab+'Tab'].Background=Get-Brush $(if ($active) { '#483778' } else { '#001D1932' })
            }
        }
        function Set-SourceChoice([string]$choice) {
            Clear-AdapterChoices
            $view.Choice=$choice
            foreach ($type in 'Proton','Fixed','File','PIA','PMP') {
                if ($view.Contrast) { $details['Use'+$type].BorderBrush=Get-Brush '#FFFFFF' -Surface:($choice -ne $type) }
                $details['Use'+$type].Background=Get-Brush $(if ($choice -eq $type) { '#6846C6' } else { '#312950' })
            }
            $details.CustomProvider.Visibility=if ($choice -in @('Fixed','File','PIA','PMP')) { 'Visible' } else { 'Collapsed' }
            $details.FixedPanel.Visibility=if ($choice -in 'Fixed','PMP') { 'Visible' } else { 'Collapsed' }
            $details.FilePanel.Visibility=if ($choice -eq 'File') { 'Visible' } else { 'Collapsed' }
            $details.GatewayPanel.Visibility=if ($choice -eq 'PMP') { 'Visible' } else { 'Collapsed' }
            $details.ProviderHelp.Text=switch ($choice) {
                'PIA' { 'Read the forwarded port from the installed PIA Windows client. Enable port forwarding in PIA and select its active adapter below.' }
                'PMP' { 'Use only a private VPN gateway on a virtual tunnel. Leave the port blank for dynamic assignment. Never use your home router.' }
                'Fixed' { 'For a static port reserved by your provider. Change this value whenever your assignment changes.' }
                'File' { 'Your client or helper must write just the port number after connection and refresh the file before expiry. No scripts are run.' }
                default { 'Read fresh forwarding leases from the Proton VPN Windows client. Connect to a P2P server with forwarding enabled.' }
            }
        }
        function Fill-Preferences($options) {
            $backups=$options.Source -eq 'Backups'
            $details.GeneralHelp.Text=if ($backups) { 'Backups only. Run -Install with Web UI credentials to enable port sync.' }
                else { 'Use the qBittorrent Web UI on this PC. Choose the port source separately under VPN source.' }
            $details.ConnectionCard.Visibility=if ($backups -or $view.Masked) { 'Collapsed' } else { 'Visible' }
            $details.IntervalInput.IsEnabled=!$backups
            $details.ProviderTab.IsEnabled=$details.SafetyTab.IsEnabled=!($backups -or $view.Masked)
            $details.PauseSync.IsChecked=$options.Paused
            $details.AdapterInput.Text=$options.Adapter
            $details.FixedInput.Text=if ($options.FixedPort) { [string]$options.FixedPort } else { '' }
            $details.FileInput.Text=if ($options.Source -eq 'File') { $options.PortFile } else { '' }
            $details.Gateway.Text=if ($options.Source -eq 'PMP') { $options.Gateway } else { '' }
            $details.Rebind.IsChecked=$options.Rebind
            $details.Restart.IsChecked=$options.Restart
            $details.Restart.IsEnabled=!$options.ClientPath
            $details.AgeInput.Text=[string]$options.MaxAge
            for ($i=0;$i -lt $guardNames.Count;$i++) { $details[$guardNames[$i]].IsChecked=!($options.Skip -band (1 -shl $i)) }
            $details.GuardScope.IsEnabled=!$details.GuardWhitelist.IsChecked
            if ($view.Masked) {
                Clear-AdapterChoices
                foreach ($id in 'AdapterInput','FixedInput','FileInput','AgeInput','Gateway') { $details[$id].Text='' }
            }
            Set-SourceChoice $options.Source
            Switch-Options 'General'
        }
        function Submit-Settings($request) {
            if ($view.Busy -or $view.Page -ne 'Settings') { return }
            $view.Busy=$true
            $details.Preferences.IsEnabled=$details.SettingsActions.IsEnabled=$details.Settings.IsEnabled=$false
            $details.Feedback.Foreground=Get-Brush '#C5B7FF'
            $details.Feedback.Text='Checking on this PC...'
            $Shared.Commands.Enqueue($request)
            $null=$Shared.Wake.Set()
        }
        function Request-Settings([string]$action) {
            if ($view.Busy -or $view.Page -ne 'Settings') { return }
            if ($view.Masked) {
                if ($action -eq 'Save') {
                    Submit-Settings @{Action='Save';Interval=$details.IntervalInput.Text.Trim()
                        Hide=[bool]$details.StartPrivate.IsChecked;Motion=[bool]$details.Motion.IsChecked;Alerts=[bool]$details.Alerts.IsChecked}
                }
                return
            }
            if ($action -eq 'Save' -and $details.LoginEditor.IsExpanded) {
                $details.Feedback.Text='Choose Verify and update for login changes, or collapse the login editor to save other settings.'
                return
            }
            $skip=0
            for ($i=0;$i -lt $guardNames.Count;$i++) { if (!$details[$guardNames[$i]].IsChecked) { $skip=$skip -bor (1 -shl $i) } }
            $request=@{
                Action=$action; Address=$details.AddressInput.Text.Trim(); Port=$details.PortInput.Text.Trim()
                Interval=$details.IntervalInput.Text.Trim(); Hide=[bool]$details.StartPrivate.IsChecked
                Motion=[bool]$details.Motion.IsChecked; Alerts=[bool]$details.Alerts.IsChecked
                Source=$view.Choice; Adapter=$details.AdapterInput.Text.Trim(); FixedPort=$details.FixedInput.Text.Trim()
                Restart=[bool]$details.Restart.IsChecked;Rebind=[bool]$details.Rebind.IsChecked
                Gateway=$details.Gateway.Text.Trim(); PortFile=$details.FileInput.Text.Trim(); MaxAge=$details.AgeInput.Text.Trim()
                Skip=$skip; Paused=[bool]$details.PauseSync.IsChecked
            }
            Submit-Settings $request
        }
        function Receive-Settings {
            $reply=$null
            if (!$Shared.Responses.TryDequeue([ref]$reply)) { return }
            $view.Busy=$false
            $details.Preferences.IsEnabled=$details.SettingsActions.IsEnabled=$details.Settings.IsEnabled=$true
            if ($reply.Kind -eq 'Confirm') {
                if ($view.Page -eq 'Settings' -and !$view.Masked) {
                    $details.Feedback.Text='Review the selected checks before saving.'
                    $approved=$reply.Request
                    $title=if ($reply.Recovery) { 'Enable these automatic actions?' } else { 'Stop requiring these protections?' }
                    $actionText=if ($reply.Recovery) { 'Enable and save' } else { 'Disable and save' }
                    Show-Confirm $title $reply.Note $actionText $true ({
                        Submit-Settings $approved
                    }.GetNewClosure())
                }
                return
            }
            if ($reply.Kind -eq 'Saved') {
                $view.SavedUntil=[datetimeoffset]::UtcNow.AddSeconds(2)
                $view.Motion=$Shared.Options.Motion
                if ($view.Page -eq 'Settings') { Set-Page 'Sync' }
                if ($Shared.Options.Hide -and !$view.Masked) { Switch-PortVisibility }
                Refresh-Display -Force
            } elseif ($view.Page -eq 'Settings') {
                if ($reply.Kind -eq 'Detected') {
                    $details.AddressInput.Text=$reply.Address
                    Update-AddressAdvice
                    $details.Feedback.Foreground=Get-Brush '#55F2BF'
                } else { $details.Feedback.Foreground=Get-Brush '#FF859F' }
                $details.Feedback.Text=$reply.Note
            }
        }
        function Switch-PortVisibility {
            if ($view.ConfirmAction) { Close-Confirm }
            if ($view.Page -eq 'Settings') { Set-Page 'Sync' }
            elseif ($view.Page -in @('Plan','Recovery')) { Set-Page 'Vault' }
            $view.Masked = !$view.Masked
            Update-Backdrop $view.SavedLook
            $view.CopiedUntil = [datetimeoffset]::MinValue
            $view.CopiedSlot = $view.CopiedValue = ''
            foreach ($item in @($popup,$details)) {
                $item.PrivacyText.Text = if ($view.Masked) { 'Show ports' } else { 'Hide ports' }
                $item.Slash.Visibility = if ($view.Masked) { 'Visible' } else { 'Collapsed' }
            }
            Refresh-Display -Force
        }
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
        function Refresh-Display {
            param([switch]$Force,[switch]$Tick)
            $data = $Shared.Snapshot
            $now = [datetimeoffset]::UtcNow
            $same = [object]::ReferenceEquals($data,$view.Previous)
            $stalePort = ($same -and $view.StalePort) -or $now -ge $data.Expires -or $now -lt $data.Checked
            $expired = $data.Verified -and ($stalePort -or ($now - $data.Checked).TotalSeconds -gt 15 -or
                ($same -and $view.Expired))
            $good = $data.Verified -and !$expired
            $idleChanged=$view.Idle -ne [bool]$data.Idle
            $view.Idle=[bool]$data.Idle
            if ($popup.Window.IsVisible -or $popup.Playing) { Set-PanelPulse $popup $good }
            if ($details.Window.IsVisible -or $details.Playing) { Set-PanelPulse $details $good }
            $size = [PortSyncDesktop.Native]::IconSize()
            $changed = $idleChanged -or $null -eq $view.Good -or $good -ne $view.Good -or $view.Source -ne $Shared.Options.Source -or $view.Paused -ne $Shared.Options.Paused
            $view.Source=$Shared.Options.Source
            $view.Paused=$Shared.Options.Paused
            # One brightness ramp when a warning appears. Use the existing UI
            # ticks, never restart on another poll or private display change.
            $previousStep=$view.WarningStep
            if ($changed) {
                $view.WarningStep=if (!$good -and !$view.Idle -and !$view.Paused -and !$view.Contrast -and $view.Motion -and [Windows.SystemParameters]::ClientAreaAnimation) { 4 } else { 0 }
            } elseif ($Tick -and $view.WarningStep) {
                if ($view.Motion -and [Windows.SystemParameters]::ClientAreaAnimation) { $view.WarningStep-- }
                else { $view.WarningStep=0 }
            }
            $resize=$size -ne $view.Size
            if ($changed -or $resize -or $previousStep -ne $view.WarningStep) {
                $key=if ($view.Paused) { 'Paused' } elseif ($view.Idle) { 'Idle' } elseif ($good) { 'Green' } else { @('Red','Rise','Peak','Rise','Red')[$view.WarningStep] }
                if ($resize) {
                    $art=@{}
                    try {
                        $glow=@{Green=0; Red=0; Rise=1; Peak=2; Paused=3; Idle=4}
                        foreach ($name in $glow.Keys) {
                            $channel=@{Green=5;Red=6;Rise=6;Peak=6;Paused=7;Idle=8}[$name]
                            $rgb=-1
                            if (!$view.Contrast -and $view.SavedLook.Colors[$channel] -ne $view.Presets['Proton'].Split(' ')[$channel]) {
                                $rgb=[Convert]::ToInt32($view.SavedLook.Colors[$channel],16)
                            }
                            $bytes=[PortSyncDesktop.Native]::Artwork(($name -eq 'Green'),$size,$glow[$name],$rgb)
                            $stream=[IO.MemoryStream]::new($bytes)
                            $art[$name+'Source']=$stream
                            $art[$name]=[Drawing.Icon]::new($stream,$size,$size)
                        }
                        $notify.Icon=$art[$key]
                    } catch { Dispose-Art $art; throw }
                    Dispose-Art $view.Art
                    $view.Art=$art
                    $view.Size=$size
                } else { $notify.Icon=$view.Art[$key] }
            }
            if ($view.SavedUntil -ne [datetimeoffset]::MinValue -and $now -ge $view.SavedUntil) {
                $view.SavedUntil=[datetimeoffset]::MinValue
                $Force=$true
            }
            if ($view.CopiedUntil -ne [datetimeoffset]::MinValue -and $now -ge $view.CopiedUntil) {
                $view.CopiedUntil=[datetimeoffset]::MinValue
                $view.CopiedSlot=$view.CopiedValue=''
                $Force=$true
            }
            if (!$Force -and !$changed -and $same -and $expired -eq $view.Expired -and
                $view.StalePort -eq $stalePort) { return }
            $view.StalePort = $stalePort
            $view.Previous = $data
            $view.Expired = $expired
            if ($changed) {
                $view.Good = $good
                Set-Palette $popup $good
                Set-Palette $details $good
            }
            $details.Settings.IsEnabled=!($view.Busy)
            $details.SettingsText.Text=if ($now -lt $view.SavedUntil) { 'Saved' }
                else { 'Settings' }
            $details.Settings.ToolTip=if ($Shared.Blocked) { 'Open General to update your Web UI login.' }
                elseif ($view.Masked) { 'Private connection fields are hidden.' } else { 'Web UI, privacy and animations (Ctrl+3)' }
            # A provider symbol is decorative. Never infer connection status,
            # forwarding support or adapter ownership from the adapter name.
            $isProton=$view.Source -eq 'Proton'
            $knownTunnel=!$view.Masked -and $view.Source -in 'Fixed','File','PIA','PMP' -and $data.Adapter -and $data.Adapter -eq $Shared.Options.Adapter
            $showTunnel=$good -and $knownTunnel
            $adapterKey=if ($knownTunnel) { [PortSyncDesktop.VpnMark]::ForAdapter($data.Adapter) }
                elseif (!$view.Masked -and $isProton -and $good) { 'Proton' } else { 'Tunnel' }
            $sourceKey=if ($showTunnel) { $adapterKey }
                elseif ($view.Source -in 'Fixed','File','PIA','PMP') { $view.Source }
                elseif ($isProton -and !$view.Masked) { 'Proton' } else { 'Tunnel' }
            Set-VpnMark $details.SourceMark $sourceKey
            Set-VpnMark $details.AdapterMark $adapterKey
            $quick=$good -and !$view.Masked -and ($isProton -or $showTunnel)
            Set-VpnMark $popup.QuickMark $(if ($quick) { $sourceKey } else { 'Tunnel' })
            $popup.QuickMark.Visibility=if ($quick) { 'Visible' } else { 'Collapsed' }
            $details.SourceLabel.Text=if ($showTunnel) { $data.Adapter } else { switch ($sourceKey) { 'Fixed' { 'Fixed port' } 'File' { 'Port file' } 'PIA' { 'PIA' } 'PMP' { 'NAT-PMP' } 'Proton' { 'Proton VPN' } default { 'Port sync' } } }
            $summary=$data.Summary
            $reason=$data.Status
            $tip=$data.Tip
            if ($expired) {
                $tip='qBitKeep - Waiting for fresh verification'
                $summary='Verification expired'
                $reason='Waiting for a fresh check of the VPN and qBittorrent.'
            }
            if ($notify.Text -ne $tip) { $notify.Text=$tip }
            $mask = ([string][char]0x2022) * 5
            $forwarded = if ($expired -or $stalePort) { '--' } else { $data.Forwarded }
            $listening = if ($good) { $data.Listening } else { '--' }
            $view.ForwardedValue = if ($forwarded -cmatch '\A[0-9]{1,5}\z') { $forwarded } else { '' }
            $view.ListeningValue = if ($good -and $listening -cmatch '\A[0-9]{1,5}\z') { $listening } else { '' }
            if ($view.Masked) {
                if ($forwarded -ne '--') { $forwarded=$mask }
                if ($listening -ne '--') { $listening=$mask }
            }
            Set-PortNumber $details 'Forwarded' $forwarded
            Set-PortNumber $details 'Listening' $listening
            $details.Web.Text=if ($view.Masked) { 'Hidden' } else { $data.Web }
            $popup.QuickTime.Text=$data.LastCheck
            Set-PortNumber $popup 'Port' $listening
            $canCopyFwd = !$view.Masked -and $view.ForwardedValue -cmatch '\A[0-9]{1,5}\z'
            $canCopyLst = $good -and !$view.Masked -and $view.ListeningValue -cmatch '\A[0-9]{1,5}\z'
            $copiedNow = !$view.Masked -and $now -lt $view.CopiedUntil
            $metaBrush = Get-Brush '#ADA6C9'
            $mintBrush = Get-Brush '#55F2BF'
            $popup.PortCopy.IsEnabled = $canCopyLst
            $popup.PortCopy.ToolTip = if ($canCopyLst) { 'Click port to copy (Ctrl+C)' } else { $null }
            $portCopied = $copiedNow -and $canCopyLst -and $view.CopiedSlot -eq 'Port' -and $view.CopiedValue -ceq $view.ListeningValue
            $popup.Caption.Text = if ($view.Masked) { 'Port hidden' } elseif ($portCopied) { 'Copied!' } else { 'Matched port' }
            $popup.Caption.Foreground = if ($portCopied) { $mintBrush } else { $metaBrush }
            $details.ForwardedCopy.IsEnabled = $canCopyFwd
            $details.ForwardedCopy.ToolTip = if ($canCopyFwd) { 'Click port to copy' } else { $null }
            $fwdCopied = $copiedNow -and $canCopyFwd -and $view.CopiedSlot -eq 'Forwarded' -and $view.CopiedValue -ceq $view.ForwardedValue
            $details.ForwardedCaption.Text = if ($fwdCopied) { 'Copied!' } elseif ($showTunnel) { switch ($view.Source) { 'File' { 'Port file' } 'PMP' { 'NAT-PMP' } 'PIA' { 'PIA client' } default { 'Fixed port' } } } elseif ($view.Source -in @('Fixed','File','PIA','PMP')) { 'Target port' } else { 'Forwarded port' }
            $details.ForwardedCaption.Foreground = if ($fwdCopied) { $mintBrush } else { $metaBrush }
            $details.ListeningCopy.IsEnabled = $canCopyLst
            $details.ListeningCopy.ToolTip = if ($canCopyLst) { 'Click port to copy (Ctrl+C)' } else { $null }
            $lstCopied = $copiedNow -and $canCopyLst -and $view.CopiedSlot -eq 'Listening' -and $view.CopiedValue -ceq $view.ListeningValue
            $details.ListeningCaption.Text = if ($lstCopied) { 'Copied!' } else { 'Listening port' }
            $details.ListeningCaption.Foreground = if ($lstCopied) { $mintBrush } else { $metaBrush }
            foreach ($item in @($popup,$details)) {
                $item.Intro.Text=if (!$good) { $summary } elseif ($view.Source -ne 'Proton') { 'Target matches qBittorrent.' } elseif ($item.Compact -and !$view.Masked) {
                    'Proton VPN and qBittorrent'
                } else { 'Both apps use the same port.' }
                $item.Reason.Text=$reason
                $item.ReviewAccess.Visibility=if ($data.AccessIssue -and !$view.Masked) { 'Visible' } else { 'Collapsed' }
            }
            foreach ($key in @('Adapter','Client','LastCheck','LastVerified','Poll')) {
                $details[$key].Text=$data[$key]
            }
            if ($view.Masked) { $details.Adapter.Text='Hidden' }
            # Show the date for historical matches. While current, the clock
            # alone aligns with the last check and fits narrow displays.
            if ($good) { $details.LastVerified.Text=($data.LastVerified -split ', ')[-1] }
            if ($menu.Window.IsVisible) { Refresh-TrayMenu }
        }
        try {
            [AppContext]::SetSwitch('Switch.System.Windows.DoNotScaleForDpiChanges',$false)
            Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Windows.Forms,System.Drawing
            $view.Contrast=[Windows.SystemParameters]::HighContrast
            if ($view.Contrast) {
                $view.BoundLayout=ConvertTo-ContrastLayout $Layout
                $view.BoundMenu=ConvertTo-ContrastLayout $MenuLayout
            } else {
                $view.BoundLayout=[PortSyncDesktop.Palette]::Bind($Layout)
                $view.BoundMenu=[PortSyncDesktop.Palette]::Bind($MenuLayout)
            }
            $view.Presets=Get-Presets
            $view.SavedLook=Read-Appearance
            $notify = [Windows.Forms.NotifyIcon]::new()
            $timer = [Windows.Threading.DispatcherTimer]::new()
            $popup = New-Panel $true
            $details = New-Panel $false
            $menu = New-TrayMenu
            foreach ($source in 'Proton','Fixed','File','PIA','PMP') {
                Set-VpnMark $details[$source+'ChoiceMark'] $(if ($source -eq 'PIA') { 'Pia' } elseif ($source -eq 'PMP') { 'Tunnel' } else { $source })
            }
            Set-VpnMark $details.PreviewMark 'Tunnel'
            if ($view.Contrast) {
                $details.LookTab.IsEnabled=$false
                $details.LookTab.ToolTip='Windows High Contrast controls app colors. Restart after changing the Windows theme.'
                [Windows.Controls.ToolTipService]::SetShowOnDisabled($details.LookTab,$true)
            } else {
                $view.Masked=$Shared.Options.Hide
                Set-Appearance $view.SavedLook
                Initialize-Look
                $view.Masked=$false
            }
            if ($Shared.Options.Hide) { Switch-PortVisibility }
            $notify.add_MouseClick({
                param($sender,$mouseEvent)
                if ($mouseEvent.Button -eq 'Right') { Open-TrayMenu }
                elseif ($mouseEvent.Button -eq 'Left') { Open-Popup }
            })
            $notify.add_MouseDoubleClick({
                param($sender,$mouseEvent)
                if ($mouseEvent.Button -eq 'Left') { Open-Details 'Sync' }
            })
            if ($notify.PSObject.Methods['add_BalloonTipClicked']) {
                $notify.add_BalloonTipClicked({ Open-Details 'Health' })
            }
            $timer.Interval = [timespan]::FromMilliseconds(350)
            $timer.add_Tick({
                if ($Signal.WaitOne(0)) {
                    $view.Closing = $true
                    Set-PanelPulse $popup $false
                    Set-PanelPulse $details $false
                    [Windows.Threading.Dispatcher]::CurrentDispatcher.InvokeShutdown()
                    return
                }
                if ($view.Busy) { Receive-Settings }
                foreach ($panel in $details,$popup,$menu) {
                    if ($panel.Window.IsVisible) { Check-Display $panel }
                }
                # The hidden idle state does not need to rebuild controls or
                # resample process counters. Revisit on new data or shutdown.
                if ($Shared.Ready -and !$view.Good -and !$view.WarningStep -and !$view.Pending -and
                    !$details.Window.IsVisible -and !$popup.Window.IsVisible -and !$menu.Window.IsVisible -and
                    !$Shared.Backup.Failed -and $Shared.Backup.Responses.IsEmpty -and
                    [object]::ReferenceEquals($Shared.Snapshot,$view.Previous) -and
                    [object]::ReferenceEquals($Shared.Backup.Snapshot,$view.LastBackup) -and
                    $view.BackupCode -in @('Off','New','Healthy') -and
                    $view.Previous.Summary -in @('Waiting for qBittorrent','Port sync paused')) { return }
                Refresh-Backup
                Refresh-Display -Tick
                Update-Health
                $idle=!($popup.Window.IsVisible -or $details.Window.IsVisible -or $menu.Window.IsVisible -or $view.WarningStep -or $view.Pending)
                $interval=if ($idle -and !$view.Good -and $view.Previous.Summary -in @('Waiting for qBittorrent','Port sync paused')) { 1500 }
                    elseif ($idle) { 1000 } else { 350 }
                if ($timer.Interval.TotalMilliseconds -ne $interval) { $timer.Interval=[timespan]::FromMilliseconds($interval) }
                $Shared.Ready = $true
            })
            Refresh-Display
            $notify.Visible = $true
            $timer.Start()
            [Windows.Threading.Dispatcher]::Run()
        } finally {
            $view.Closing = $true
            $null = $Signal.Set()
            if ($timer) { $timer.Stop() }
            if ($notify) { $notify.Visible=$false; $notify.Dispose() }
            Dispose-Art $view.Art
            foreach ($panel in @($menu,$popup,$details)) {
                if ($panel -and !$panel.Window.Dispatcher.HasShutdownStarted) { $panel.Window.Close() }
            }
            [PortSyncDesktop.Native]::RestoreDpi($oldDpi)
        }
    }
    Initialize-TrayGraphics
    $space = [RunspaceFactory]::CreateRunspace()
    $space.ApartmentState = 'STA'
    $space.ThreadOptions = 'ReuseThread'
    $shell = [PowerShell]::Create()
    try {
        $space.Open()
        $shell.Runspace = $space
        # Fixed local UI code only. Runtime values are separate typed arguments.
        $null = $shell.AddScript($loop.ToString()).AddArgument($ui).AddArgument($Stop).AddArgument((Get-TrayLayout)).AddArgument((Get-TrayMenuLayout))
        $task = $shell.BeginInvoke()
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (!$ui.Ready) {
            if ($task.IsCompleted -or $timer.Elapsed.TotalSeconds -gt 12) {
                Stop-Sync 'The Windows notification icon could not start.'
            }
            Start-Sleep -Milliseconds 100
        }
        return @{ Shell=$shell; Space=$space; Task=$task; UI=$ui }
    } catch {
        $null = $Stop.Set()
        $shell.Dispose()
        $space.Dispose()
        throw
    }
}

function Close-Tray {
    param($Tray, $Stop)
    $null = $Stop.Set()
    if ($Tray) {
        try { $null = $Tray.Shell.EndInvoke($Tray.Task) }
        catch { Write-Warning 'Tray window closed unexpectedly.' }
        finally { $Tray.Shell.Dispose(); $Tray.Space.Dispose() }
    }
}

function Test-OptionChange {
    param($Current,$Next)
    if ($Current.Address -ceq $Next.Address -and $Current.Port -eq $Next.Port) { return }
    # Verify the listener and the selected local access policy before saving.
    # Do not send the saved login, change qBittorrent or require a VPN lease here.
    $candidate=New-LocalSession $Next.Port $Next.Address
    $candidate.Pin=$Next
    $candidate.Skip=$Next.Skip
    try { Invoke-LocalApi $candidate 'app/preferences' -Probe }
    finally { Close-LocalSession $candidate }
}

function Invoke-SettingsRequest {
    param($Paths,$Worker,$Request)
    try {
        if ($Request.Action -eq 'Login') {
            try {
                $options=$Worker.Options
                if ($options.Source -eq 'Backups') { Stop-Sync 'Backup-only mode has no Web UI login.' }
                if ($Request.Secret -isnot [Security.SecureString]) { Stop-Sync 'Enter the new Web UI password.' }
                if ($Worker.RetryLoginAfter -gt [datetimeoffset]::UtcNow) { Stop-Sync 'Wait for the login cooldown before updating credentials.' }
                if ($Request.Address -cne $options.Address -or [string]$Request.Port -cne [string]$options.Port) {
                    Stop-Sync 'Use the saved Web UI address and port to update your login. For a new endpoint and login together, run -Install.'
                }
                $credential=[Management.Automation.PSCredential]::new($Request.User,$Request.Secret)
                $protected=Get-SetupLogin $options.Port $options $credential
                $current=(Read-Login $Paths -HeaderOnly).Options
                if ((Get-ProfileHeader $current) -cne (Get-ProfileHeader $options)) { Stop-Sync 'Settings have changed. Restart the watcher.' }
                Write-ProtectedProfile $Paths $protected
                Reset-WatchSession $Worker
                $Worker.Blocked=$false
                $Worker.LoginReason=''
                $Worker.Failures=0
                $Worker.VerifiedAt=$null
                $Worker.Expires=[datetimeoffset]::MinValue
                return @{Kind='Saved'; Changed=$true; Note='Web UI login updated.'}
            } finally {
                if ($Request.Secret -is [Security.SecureString]) { $Request.Secret.Dispose() }
                $Request.Remove('Secret')
                $Request.Remove('User')
            }
        }
        if ($Worker.Blocked) { Stop-Sync 'Update the Web UI login in General before saving other settings.' }
        if ($Request.Action -eq 'Detect') {
            $port=(New-WatcherOptions $Request.Port).Port
            $found=Get-WebListener $port $Worker.Options
            return @{Kind='Detected'; Address=$found.Address; Note='Found qBittorrent. Review the address and save to apply it.'}
        }
        if ($Request.Action -ne 'Save') { Stop-Sync 'Unknown settings action.' }
        $current=$Worker.Options
        $values=$current.Clone()
        foreach ($field in @($values.Keys)) {
            if ($Request.ContainsKey($field)) { $values[$field]=$Request[$field] }
        }
        if (($current.Source -eq 'Backups') -ne ($values.Source -eq 'Backups')) {
            Stop-Sync 'Use -Install to change between credential-free and Web UI installations.'
        }
        $next=New-WatcherOptions @values
        $newlySkipped=$next.Skip -band (-bnot $current.Skip)
        if ($newlySkipped -and $Request['Approved'] -ne $newlySkipped) {
            $proposed=$Request.Clone()
            $proposed.Approved=$newlySkipped
            return @{Kind='Confirm';Note=(Get-ProtectionNotice $newlySkipped);Request=$proposed}
        }
        $consent=@()
        if ($next.Source -eq 'PMP' -and ($current.Source -ne 'PMP' -or $current.Gateway -ne $next.Gateway -or $current.Adapter -ne $next.Adapter -or $current.FixedPort -ne $next.FixedPort)) {
            $consent+='This requests inbound TCP and UDP forwarding. Only use your VPN tunnel and its private gateway. Mappings can persist until the gateway expires them.'
        }
        if ($next.Restart -and !$current.Restart) { $consent+='After a sustained disconnect the watcher may close and reopen qBittorrent. Transfers will be interrupted.' }
        if ($next.Rebind -and !$current.Rebind) { $consent+='When a bound IPv4 address becomes stale, the watcher can replace it with the selected VPN address. It will never switch interfaces.' }
        if ($consent.Count -and !$Request['RecoveryApproved']) {
            $proposed=$Request.Clone(); $proposed.RecoveryApproved=$true
            return @{Kind='Confirm';Recovery=$true;Note=($consent -join ' ');Request=$proposed}
        }
        $changed=$false
        foreach ($key in 'Port','Address','Source','Adapter','FixedPort','PortFile','Gateway','MaxAge','Skip','Paused','Rebind','Restart') {
            if ($current[$key] -cne $next[$key]) { $changed=$true; break }
        }
        Test-OptionChange $current $next
        Set-ProfileOptions $Paths $current $next
        $Worker.Options=$next
        if ($changed) {
            Reset-WatchSession $Worker
            $Worker.Tunnel=@{Options=$next;Key='';Name='';After=[datetimeoffset]::MinValue}
            $Worker.Owner=''
            $Worker.Expires=[datetimeoffset]::MinValue
            $Worker.Failures=0
            $Worker.Forwarded=0
            $Worker.VerifiedAt=$null
        }
        return @{Kind='Saved'; Changed=$changed; Note='Settings saved.'}
    } catch {
        $note='Could not check or save settings. Verify the Web UI and your Windows account.'
        if ($_.Exception.Data['PortSync']) { $note=$_.Exception.Message -replace '^qBitKeep: ','' }
        return @{Kind='Error'; Note=$note}
    }
}

function Invoke-TrayWatcher {
    param($Paths, $Worker, $Stop, [int]$Port)
    $tray = $null
    $service=$channel=$network=$null
    $wake=[Threading.AutoResetEvent]::new($false)
    try {
        $tray = Start-Tray $Stop $Worker.Options $wake $Worker.Blocked $Paths.Root
        $handles=[Threading.WaitHandle[]]@($Stop,$wake)
        # Failure to subscribe only disables the shortcut. Polling remains active.
        if ($tray.UI.ContainsKey('Checking')) {
            try {
                $network=New-NetworkPulse
                $handles=[Threading.WaitHandle[]]@($Stop,$wake,$network.Signal)
            } catch {}
        }
        if ($tray.UI.ContainsKey('Backup')) {
            $channel=$tray.UI.Backup
            $service=Start-BackupService $channel $Stop $Paths.Root
        }
        if (!$Worker.Blocked) { Set-WatchState $Worker $Paths 'Tray ready. Waiting for applications.' }
        $manual=$false
        while (!$Stop.WaitOne(0) -and !$tray.Task.IsCompleted) {
            $duration=[Diagnostics.Stopwatch]::StartNew()
            $message = Invoke-WatchCycle $Worker $Paths $Port $Stop
            if ($message -cne 'Port verified.') {
                $Worker.Peer=$null
                if ($Worker['RestartPolicy']) { $Worker.RestartPolicy.Interrupt() }
            }
            elseif ($manual) {
                $Worker.Peer=Get-PeerSample $Worker.Session $Worker.Listening
                $Worker.Peer.Inbound=Get-InboundEvidence $Worker
            }
            elseif ($Worker.Peer -and $Worker.Peer.Port -ne $Worker.Listening) { $Worker.Peer=$null }
            $tray.UI.Blocked=$Worker.Blocked
            $duration.Stop()
            $snapshot=New-TraySnapshot $Worker $message $Port
            $snapshot.PollMs=$duration.ElapsedMilliseconds
            $tray.UI.Snapshot=$snapshot
            if ($manual) { $tray.UI.Checking=$false; $manual=$false }
            Set-WatchState $Worker $Paths $message
            if ($Worker.Blocked) { $Worker.Delay = 30 }
            # Settings wake this worker even during backoff. Detection and failed
            # saves do not cause extra sign-ins or restart the retry deadline.
            $elapsed=[Diagnostics.Stopwatch]::StartNew()
            while ($true) {
                $wait=[int][math]::Max([long]0,($Worker.Delay*1000L - $elapsed.ElapsedMilliseconds))
                $trigger=[Threading.WaitHandle]::WaitAny($handles,$wait)
                if ($trigger -eq 0 -or $trigger -eq [Threading.WaitHandle]::WaitTimeout) { break }
                $request=$null
                if ($trigger -eq 1 -and $tray.UI.ContainsKey('Commands')) {
                    $null=$tray.UI.Commands.TryDequeue([ref]$request)
                }
                if (!$request) {
                    $check=$trigger -eq 1 -and $tray.UI['Checking']
                    if ($trigger -eq 2) {
                        $Worker.Tunnel.Native=$null
                        if ($Worker['RestartPolicy']) { $Worker.RestartPolicy.Interrupt() }
                    }
                    if ($check -or $trigger -eq 2) {
                        if (Test-QuickSync $Worker) {
                            # Skip only the match cache. The same worker still checks
                            # owner, endpoint, binding and lease before it writes.
                            $Worker.Last=''
                            $Worker.Peer=$null
                            $manual=$check
                            break
                        }
                        if ($check) { $tray.UI.Checking=$false }
                    }
                    continue
                }
                # The UI can enqueue a settings edit and a check in one wake.
                if ($tray.UI['Checking'] -or !$tray.UI.Commands.IsEmpty) { $null=$wake.Set() }
                $reply=Invoke-SettingsRequest $Paths $Worker $request
                if ($reply.Kind -eq 'Saved') {
                    $tray.UI.Options=$Worker.Options.Clone()
                    $tray.UI.Blocked=$Worker.Blocked
                    $Port=$Worker.Options.Port
                    if (!$Worker.Failures) { $Worker.Delay=$Worker.Options.Interval }
                    if ($reply.Changed) {
                        $message=if ($Worker.Options.Paused) { 'Port sync paused.' } else { 'Checking new settings...' }
                        Set-WatchState $Worker $Paths $message
                        $tray.UI.Snapshot=New-TraySnapshot $Worker $message $Port
                    }
                }
                $tray.UI.Responses.Enqueue($reply)
                if ($reply.Kind -eq 'Saved' -and $reply.Changed) { break }
            }
        }
    } catch {
        if ('PortSyncLocal.Diagnostics' -as [type]) { [PortSyncLocal.Diagnostics]::Record('Tray',$_.Exception) }
        if (!$Worker.Blocked) { Set-WatchState $Worker $Paths 'Tray or watcher error. Check the installation.' }
        throw
    } finally {
        if ($network) { $network.Dispose() }
        Close-Tray $tray $Stop
        Close-BackupService $service $channel
        $wake.Dispose()
    }
}

function Start-Watcher {
    param($Paths)
    Assert-InstallPaths $Paths
    $created = $false
    $stop = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, $Paths.Signal, [ref]$created)
    $worker = New-WatchState
    try {
        if (!$created) { Write-Host 'The watcher is already running.'; return }
        $blocked=(Get-WatchState $Paths) -like 'Login rejected.*'
        # Recover only the saved settings for the login editor. No rejected
        # credential is resubmitted, including after restarting Windows.
        try {
            $saved=(Read-Login $Paths -HeaderOnly).Options
            $worker=New-WatchState $saved
            $worker.Blocked=$blocked
            $port=$saved.Port
        }
        catch {
            Set-WatchState $worker $Paths 'Cannot open the saved login. Run -Install again.'
            return
        }
        Invoke-TrayWatcher $Paths $worker $stop $port
    } finally {
        Reset-WatchSession $worker
        $stop.Dispose()
    }
}

function Show-Watcher {
    param($Paths)
    $installed = [IO.File]::Exists($Paths.Shortcut)
    $running = Test-Watcher $Paths
    Write-Host "Startup shortcut present: $installed"
    Write-Host "Watcher running in this session: $running"
    if ($installed -or $running) {
        $last = Get-WatchState $Paths
        if (!$running -and $last -in @('Port verified.','Ports match. Provider forwarding unconfirmed.')) { $last = 'Watcher stopped. No current verification.' }
        Write-Host ('Last state: ' + $last)
    }
}

function Build-DesktopHost {
    param([string]$Source,[string]$InstallRoot)
    # Use only the built-in .NET Framework compiler and Windows PowerShell.
    $win=[Environment]::GetFolderPath('Windows')
    $compiler=Join-Path $win 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $engine=Join-Path $win 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
    if (![IO.File]::Exists($compiler) -or ![IO.File]::Exists($engine)) {
        Stop-Sync 'Desktop host requires Windows PowerShell 5.1 and .NET Framework 4.8. Use -WatcherHost PowerShell to keep the standard host.'
    }
    $dir=Join-Path ([IO.Path]::GetDirectoryName($Source)) 'desktop'
    $cs=Join-Path $dir 'qBitKeep.cs'
    $ico=Join-Path $dir 'qBitKeep.ico'
    Initialize-BackupEngine
    $root=[PortSyncBackup.CopyJob]::PrepareBuildRoot($InstallRoot)
    $guard=[PortSyncBackup.CopyJob]::PinFolder($root,$false)
    $build=Join-Path $root ('build-'+[guid]::NewGuid().ToString('N'))
    $out=Join-Path $build 'qBitKeep.exe'
    $file=Join-Path $build 'Host.cs'
    $icon=Join-Path $build 'App.ico'
    $check=Join-Path $build 'qBitKeep.ps1'
    $folder=$scriptLock=$sourceLock=$iconLock=$hostLock=$null
    try {
        if (![IO.File]::Exists($cs) -or ![IO.File]::Exists($ico)) { Stop-Sync 'Extract the complete release including the desktop folder.' }
        if ([IO.Directory]::Exists($build)) { Stop-Sync 'Build folder already exists. Retry setup.' }
        $null=[IO.Directory]::CreateDirectory($build)
        $folder=[PortSyncBackup.CopyJob]::PinFolder($build,$false)
        $text=[IO.File]::ReadAllText($cs).Replace([string][char]13,'')
        $utf8=[Text.UTF8Encoding]::new($false)
        $memory=[IO.MemoryStream]::new($utf8.GetBytes($text),$false)
        try { $csHash=(Get-FileHash -InputStream $memory -Algorithm SHA256).Hash }
        finally { $memory.Dispose() }
        [IO.File]::Copy($ico,$icon)
        $iconLock=[PortSyncBackup.CopyJob]::OpenPrivate($icon,$false)
        if ($csHash -cne '1979FD7567D6D42CDFB5C9967D80F11A0B082747EDA4179A78BA2BD406B67ECE' -or
            (Get-FileHash -InputStream $iconLock -Algorithm SHA256).Hash -cne 'BB78A3AA49DF47A042F31DDF6FE7E2AA1DA9C5CCDE1A01EAF7BFBCD2BB7DC8CA') {
            Stop-Sync 'The desktop host source or icon does not match this release. Download the complete ZIP again.'
        }
        [IO.File]::Copy($Source,$check)
        $scriptLock=[PortSyncBackup.CopyJob]::OpenPrivate($check,$false)
        $hash=(Get-FileHash -InputStream $scriptLock -Algorithm SHA256).Hash
        if ($hash -cne (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash) { Stop-Sync 'The script changed during staging.' }
        $text=$text.Replace('__SCRIPT_HASH__',$hash).Replace('__UPSTREAM__',(Get-UpstreamName))
        $bytes=$utf8.GetBytes($text)
        $writer=[PortSyncBackup.CopyJob]::OpenPrivate($file,$true)
        try { $writer.Write($bytes,0,$bytes.Length) } finally { $writer.Dispose() }
        $sourceLock=[PortSyncBackup.CopyJob]::OpenPrivate($file,$false)
        $memory=[IO.MemoryStream]::new($bytes,$false)
        try {
            if ((Get-FileHash -InputStream $sourceLock).Hash -cne (Get-FileHash -InputStream $memory).Hash) {
                Stop-Sync 'Desktop host source changed before compilation.'
            }
        } finally { $memory.Dispose() }
        if ([IO.File]::Exists($out)) { Stop-Sync 'Unexpected file in the desktop host build folder.' }

        $null = & $compiler /nologo /noconfig /target:winexe /platform:x64 /optimize+ "/out:$out" "/win32icon:$icon" /reference:System.dll /reference:System.Core.dll /reference:System.Xml.dll "/reference:$engine" $file
        if ($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($out)) {
            Stop-Sync 'The .NET Framework compiler could not build the optional host. Retry with -WatcherHost PowerShell.'
        }
        # Keep the candidate read-locked through preflight and installation capture.
        $hostLock=[PortSyncBackup.CopyJob]::OpenPrivate($out,$false)
        if ($hostLock.Length -gt 1MB) { Stop-Sync 'Unexpected desktop host size.' }
        $test=Start-Process -FilePath $out -WorkingDirectory $build -ArgumentList '-CheckHost' -PassThru
        try {
            if (!$test.WaitForExit(30000)) { Stop-Sync 'Desktop host preflight took over 30 seconds. Check application control policies.' }
            if ($test.ExitCode -eq 4) { Stop-Sync 'Desktop host refused elevated preflight (code 4). Use a regular Windows account.' }
            if ($test.ExitCode -eq 10) { Stop-Sync 'Desktop host could not find its script (code 10). Extract all files and check antivirus quarantine.' }
            if ($test.ExitCode -eq 8) { Stop-Sync 'Desktop preflight found an unsafe script path. Check file links and folder length.' }
            if ($test.ExitCode -eq 9) { Stop-Sync 'PowerShell language policy prevents running qBitKeep. Contact your administrator.' }
            if ($test.ExitCode -eq 7) {
                Stop-Sync 'The host could not load PowerShell, WPF or Windows networking commands. Check script policy and Windows components, or use -WatcherHost PowerShell.'
            }
            if ($test.ExitCode -ne 0) {
                Stop-Sync "Desktop preflight failed (code $($test.ExitCode)). See docs/guide.md or use -WatcherHost PowerShell."
            }
        } finally { $test.Dispose() }
        $memory=[IO.MemoryStream]::new()
        try {
            $hostLock.CopyTo($memory)
            return @{Bytes=$memory.ToArray();Hash=$hash}
        } finally { $memory.Dispose() }
    } finally {
        foreach ($lock in $hostLock,$scriptLock,$sourceLock,$iconLock) { if ($lock) { $lock.Dispose() } }
        try {
            if ($folder) {
                try { foreach ($part in $file,$icon,$check,$out) { if ([IO.File]::Exists($part)) { [PortSyncBackup.CopyJob]::Cleanup($part) } } }
                finally { $folder.Dispose() }
                try { [IO.Directory]::Delete($build) }
                catch { [PortSyncLocal.Diagnostics]::Record('Cleanup',$_.Exception) }
            }
        } finally { if ($guard) { $guard.Dispose() } }
    }
}


function Test-StartupLink {
    param($Paths, $Link)
    # An unrelated shortcut must never be replaced or removed. Support both
    # system PowerShell hosts, and the user's current nonstandard installation.
    if ($Paths.ContainsKey('Desktop') -and $Link.TargetPath -eq $Paths.Desktop) {
        return ($Link.WorkingDirectory -eq $Paths.Root -and $Link.Arguments -ceq '-Auto')
    }
    $hosts = @(
        [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        [IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell','v1.0','powershell.exe')
        [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'),'PowerShell','7','pwsh.exe')
    )
    return ($Link.TargetPath -in $hosts -and $Link.WorkingDirectory -eq $Paths.Root -and
        (Test-LaunchArguments $Paths $Link.Arguments))
}

function Assert-InstallPaths {
    param($Paths)
    Initialize-BackupEngine
    $installFiles=@($Paths.Root,$Paths.Script,$Paths.Profile,$Paths.State,$Paths.Shortcut)
    if ($Paths.ContainsKey('Desktop')) { $installFiles+=$Paths.Desktop }
    foreach ($file in $installFiles) {
        if ($file -ne $Paths.Root -and [IO.Directory]::Exists([IO.Path]::GetDirectoryName($file))) {
            [PortSyncBackup.CopyJob]::CheckPrivateFile($file)
            if ([IO.File]::Exists($file)) { [PortSyncBackup.CopyJob]::OpenShared($file).Dispose() }
        }
        if ((Test-Path -LiteralPath $file) -and
            ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)) {
            Stop-Sync 'Unexpected link in the install folder. Check the paths manually.'
        }
    }
    if ([IO.File]::Exists($Paths.Shortcut)) {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        if (!(Test-StartupLink $Paths $link)) {
            Stop-Sync 'A different shortcut uses this name. Inspect shell:startup before continuing.'
        }
    }
}

function Test-LaunchArguments {
    param($Paths, [string]$Arguments)
    # Allow in-place upgrades from the earlier minimized automatic watcher.
    $legacy = '-NoLogo -NoProfile -NonInteractive -WindowStyle Minimized -File "' + $Paths.Script + '" -Auto'
    return ($Arguments -eq $legacy -or $Arguments -eq (Get-LaunchArguments $Paths))
}

function Get-LaunchArguments {
    param($Paths)
    return '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "' + $Paths.Script + '" -Auto'
}

function Write-StartupLink {
    param($Paths, [string]$ShellPath)
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
    $shortcut.TargetPath = $ShellPath
    $shortcut.Arguments = if ($Paths.ContainsKey('Desktop') -and $ShellPath -eq $Paths.Desktop) { '-Auto' } else { Get-LaunchArguments $Paths }
    $shortcut.WorkingDirectory = $Paths.Root
    $shortcut.Description = 'qBitKeep tray icon and automatic port sync for qBittorrent.'
    $shortcut.WindowStyle = 7
    $shortcut.Save()
    if (![IO.File]::Exists($Paths.Shortcut)) { Stop-Sync 'Could not create the Startup shortcut.' }
    $saved = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
    if (!(Test-StartupLink $Paths $saved) -or $saved.TargetPath -ne $ShellPath) {
        Stop-Sync 'Windows did not save the expected Startup shortcut.'
    }
}

function Get-SetupHost {
    $shellPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ([IO.Path]::GetFileName($shellPath) -notin @('powershell.exe','pwsh.exe')) {
        Stop-Sync 'Run setup in the standard PowerShell console.'
    }
    if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Sync 'Use a normal, non-administrator PowerShell window.'
    }
    return $shellPath
}

function Assert-TrayLayout {
    # Load the actual Windows controls on a fresh STA before changing any files.
    # Only the built-in layouts are passed to the loader. No login or API calls.
    $space=[RunspaceFactory]::CreateRunspace()
    $shell=[PowerShell]::Create()
    try {
        $space.ApartmentState='STA'
        $space.ThreadOptions='ReuseThread'
        $space.Open()
        $shell.Runspace=$space
        $probe={
            param([string]$Layout,[string]$MenuLayout)
            $ErrorActionPreference='Stop'
            Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
            $window=[Windows.Markup.XamlReader]::Parse($Layout)
            try {
                $window.Width=572
                foreach ($name in 'ContentArea','Preferences','Vault','Plan','Recovery','Health') {
                    $panel=$window.FindName($name)
                    $panel.Visibility='Visible'
                    $window.Measure([Windows.Size]::new(572,800))
                    $panel.Visibility='Collapsed'
                }
            } finally { $window.Close() }
            $menuWindow=[Windows.Markup.XamlReader]::Parse($MenuLayout)
            try {
                $menuWindow.Measure([Windows.Size]::new(224,500))
                return $true
            } finally { $menuWindow.Close() }
        }
        $null=$shell.AddScript($probe.ToString()).AddArgument((Get-TrayLayout)).AddArgument((Get-TrayMenuLayout))
        $result=$shell.Invoke()
        if ($shell.HadErrors -or $result.Count -ne 1 -or !$result[0]) { throw 'Layout check failed' }
    } catch {
        $reason=$_.Exception
        $where=''
        while ($reason) {
            if ($reason.PSObject.Properties['LineNumber'] -and $reason.LineNumber -gt 0) {
                $where=" at layout line $($reason.LineNumber)"
            }
            $reason=$reason.InnerException
        }
        Stop-Sync "Windows could not load the tray layout$where. No installation files changed."
    } finally { $shell.Dispose(); $space.Dispose() }
}

function Wait-TrayReady {
    param($Paths)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -le 25) {
        try { $last = Get-WatchState $Paths }
        catch [IO.IOException] { Start-Sleep -Milliseconds 250; continue }
        if ($last -match '^(Login rejected\. )?Host exit [0-9]+\.') { Stop-Sync $last }
        if ($last -like 'Tray or watcher error.*' -or $last -like 'Cannot open the saved login.*') { return $false }
        if ($last -and $last -notin @('Starting.','Login rejected. Starting.') -and (Test-Watcher $Paths)) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Install-Watcher {
    param($Paths, [int]$Port, [string]$Source, [switch]$KeepLogin, [hashtable]$Changes=@{}, [string]$HostChoice)
    Assert-InstallPaths $Paths
    if ([IO.File]::Exists($Paths.Legacy)) {
        Stop-Sync 'Inspect the original VBS launcher in shell:startup and remove it before installing.'
    }
    $shellPath = Get-SetupHost
    Assert-TrayLayout
    $wasDesktop=$false
    if ($Paths.ContainsKey('Desktop') -and [IO.File]::Exists($Paths.Shortcut)) {
        $oldLink=(New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        $wasDesktop=$oldLink.TargetPath -eq $Paths.Desktop
    }
    $useDesktop=($HostChoice -eq 'Desktop' -or (!$HostChoice -and $wasDesktop))
    if ($useDesktop -and !$wasDesktop -and [IO.File]::Exists($Paths.Desktop)) {
        Stop-Sync 'An unexpected desktop host is already present. Check the local installation folder.'
    }
    $compiled=if ($useDesktop) { Build-DesktopHost $Source $Paths.Root }
    if ($KeepLogin) {
        if (![IO.File]::Exists($Paths.Script) -or ![IO.File]::Exists($Paths.Profile) -or
            ![IO.File]::Exists($Paths.Shortcut)) {
            Stop-Sync 'No complete automatic installation found. Use -Install with your Web UI port.'
        }
        if ($Changes.Count -and (Get-WatchState $Paths) -like 'Login rejected.*') {
            Stop-Sync 'Upgrade without endpoint changes, then update the rejected login in Settings.'
        }
        try { $current = (Read-Login $Paths -HeaderOnly).Options }
        catch { Stop-Sync 'Cannot read the existing login. Use -Install with your Web UI port.' }
        Write-Host 'Upgrading the tray watcher. Keeping settings and any encrypted login.'
        if ($Changes.Count) {
            $values=$current.Clone()
            foreach ($key in $Changes.Keys) { $values[$key]=$Changes[$key] }
            $next=New-WatcherOptions @values
            Test-OptionChange $current $next
        }
    } else {
        if ($Changes['Source'] -eq 'Backups' -and [IO.File]::Exists($Paths.Profile)) {
            Stop-Sync 'To keep your existing login, use Pause port sync in Settings. Backup-only installation is for new profiles.'
        }
        Write-Host 'Setting up a tray watcher for this Windows account at sign-in.'
        if ($Changes['Source'] -eq 'Backups') { Write-Host 'Backups only. No Web UI login will be requested or saved.' }
        else { Write-Host 'Windows encrypts your settings and any Web UI login locally. Use -Remove to uninstall.' }
        $options=New-WatcherOptions -Port $Port @Changes
        if ($options.Address -ne '127.0.0.1' -and $options.Source -ne 'Backups') {
            Write-Warning 'Shared Web UI access uses unencrypted HTTP. Restrict Windows Firewall to the trusted VM on an isolated network. Never forward the Web UI port.'
        }
        $blob = Get-SetupLogin $Port $options
    }
    # Keep an in-memory rollback copy of only the files we will replace.
    # An upgrade with no changes leaves the encrypted profile untouched.
    $files = @($Paths.Shortcut,$Paths.Script,$Paths.State)
    if ($wasDesktop -or $useDesktop) { $files += $Paths.Desktop }
    if (!$KeepLogin -or $Changes.Count) { $files += $Paths.Profile }
    $backup = @{}
    foreach ($file in $files) {
        if ([IO.File]::Exists($file)) {
            if ([IO.FileInfo]::new($file).Length -gt 1048576) {
                Stop-Sync 'Unexpected file size in the installation. Check the existing files.'
            }
            $backup[$file] = [PortSyncBackup.CopyJob]::ReadPrivate($file,1MB)
        }
    }
    Stop-Watcher $Paths
    if ($wasDesktop) { Wait-DesktopExit $Paths }
    # Carry an existing rejection into the new watcher. It can now edit
    # credentials without first resubmitting a rejected password.
    $keepBlocked=$KeepLogin -and (Get-WatchState $Paths) -like 'Login rejected.*'
    try {
        $stage='copying the script'
        $null = [IO.Directory]::CreateDirectory($Paths.Root)
        if ([IO.Path]::GetFullPath($Source) -ine [IO.Path]::GetFullPath($Paths.Script)) {
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Script,[PortSyncBackup.CopyJob]::ReadPrivate($Source,1MB))
        }
        $launchArgs=Get-LaunchArguments $Paths
        if ($useDesktop) {
            $stage='installing the desktop host'
            if ((Get-FileHash -LiteralPath $Paths.Script).Hash -cne $compiled.Hash) { Stop-Sync 'Script changed during setup.' }
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Desktop,$compiled.Bytes)
            $shellPath=$Paths.Desktop
            $launchArgs='-Auto'
        } elseif ($wasDesktop -and [IO.File]::Exists($Paths.Desktop)) { [IO.File]::Delete($Paths.Desktop) }
        $stage='saving the profile'
        if (!$KeepLogin) { [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Profile, $blob) }
        elseif ($Changes.Count) { Set-ProfileOptions $Paths $current $next }
        $stage='writing startup state'
        $initial=if ($keepBlocked) { 'Login rejected. Starting.' } else { 'Starting.' }
        [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.State,[Text.Encoding]::UTF8.GetBytes($initial))
        $stage='updating the shortcut'
        Write-StartupLink $Paths $shellPath
        $stage=if ($useDesktop) { 'starting the desktop host' } else { 'starting PowerShell' }
        Start-Process -FilePath $shellPath -ArgumentList $launchArgs -WorkingDirectory $Paths.Root -WindowStyle Hidden
        $stage='waiting for the tray'
        if (!(Wait-TrayReady $Paths)) { Stop-Sync 'Launch unconfirmed.' }
    } catch {
        $kind=$_.Exception.GetBaseException().GetType().Name
        if ($_.Exception.Data['PortSync'] -and $_.Exception.Message -match '(Host exit [0-9]+)\.') { $kind=$Matches[1] }
        Stop-Watcher $Paths
        if ($useDesktop) { Wait-DesktopExit $Paths }
        # A rejection found during an upgrade must still block the same login
        # after rollback. Do not silently turn retries back on.
        $rejected = $KeepLogin -and ((Get-WatchState $Paths) -like 'Login rejected.*')
        foreach ($file in $files) {
            if ($file -eq $Paths.State -and $rejected) { continue }
            if ($backup.ContainsKey($file)) { [PortSyncBackup.CopyJob]::WritePrivateAtomic($file,$backup[$file]) }
            elseif ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
        }
        if ($backup.Count) {
            Stop-Sync "Setup failed while $stage ($kind). Previous files restored. Start the old shortcut from shell:startup or sign in again."
        }
        Stop-Sync "Setup could not write files or confirm startup while $stage ($kind). Check PowerShell policy and folder permissions."
    }
    Write-Host 'qBitKeep is running in the notification area. Click for status, double-click for details or right-click for the menu.'
}

function Remove-Watcher {
    param($Paths)
    Assert-InstallPaths $Paths
    Stop-Watcher $Paths
    $backupFile=Join-Path $Paths.Root 'backup.dpapi'
    $removeFiles=@($Paths.Shortcut,$Paths.Profile,$Paths.State,$Paths.Script,$backupFile,([IO.Path]::Combine($Paths.Root,'appearance.dpapi')))
    if ($Paths.ContainsKey('Desktop') -and [IO.File]::Exists($Paths.Shortcut)) {
        $link=(New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        if ($link.TargetPath -eq $Paths.Desktop) { Wait-DesktopExit $Paths; $removeFiles+=$Paths.Desktop }
    }
    foreach ($file in $removeFiles) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    if ([IO.Directory]::Exists($Paths.Root) -and [IO.Directory]::GetFileSystemEntries($Paths.Root).Length -eq 0) {
        [IO.Directory]::Delete($Paths.Root)
    }
    Write-Host 'Startup and saved login removed. qBittorrent and VPN settings were left alone.'
}


function Start-SetupMenu($Source) {
    Write-Host 'qBitKeep for Windows' -ForegroundColor Cyan
    Write-Host '1   Install with Proton VPN and a local qBittorrent Web UI'
    Write-Host '2   Install for backups only'
    Write-Host '3   Upgrade and keep the current login and settings'
    Write-Host '4   Install with a fixed port from your VPN provider'
    Write-Host '5   Install with a local port file from your VPN client or helper'
    Write-Host '6   Install with Private Internet Access (piactl)'
    Write-Host '7   Install with NAT-PMP through a virtual VPN adapter'
    Write-Host 'Q   Quit'
    Write-Host 'For a VM or a different Web UI address, see docs/guide.md.'
    $choice=Read-Host 'Choose an option'
    if ($choice -notin @('1','2','3','4','5','6','7')) { return }
    $locations=Get-StartupPaths
    if ($choice -eq '3') {
        Install-Watcher $locations 0 $Source -KeepLogin
        return
    }
    Write-Host 'This installs the tray watcher for your Windows account at sign-in.'
    if ($choice -eq '2') {
        Install-Watcher $locations 8080 $Source -Changes @{Source='Backups'}
        return
    }
    $changes=@{}
    if ($choice -eq '1') {
        Write-Host 'Connect Proton VPN and bind qBittorrent to it. Enable authenticated Web UI access on 127.0.0.1.'
    } else {
        Write-Host 'Connect the VPN and bind qBittorrent to the same VPN adapter. Enable the Web UI on 127.0.0.1.'
        $name=Read-Host 'Exact Windows VPN adapter name'
        if ($choice -eq '6') { $changes=@{Source='PIA';Adapter=$name} }
        elseif ($choice -eq '7') {
            Write-Warning 'Requests incoming TCP and UDP mappings on the selected VPN gateway. Never select your LAN or home router.'
            $changes=@{Source='PMP';Adapter=$name;Gateway=(Read-Host 'Private VPN gateway IPv4');FixedPort=(Read-Host 'Requested port (Enter for dynamic assignment)')}
        } elseif ($choice -eq '4') {
            $changes=@{Source='Fixed';Adapter=$name;FixedPort=(Read-Host 'Forwarded port reserved with the VPN provider')}
        } else {
            Write-Host 'The helper must refresh the file after connection and at least once every 120 seconds.'
            $changes=@{Source='File';Adapter=$name;PortFile=(Read-Host 'Full path to the local file containing only the assigned port')}
        }
    }
    $value=Read-Host 'Web UI port [8080]'
    if (!$value) { $value='8080' }
    $options=New-WatcherOptions -Port $value @changes
    Install-Watcher $locations $options.Port $Source -Changes $changes
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($Setup) {
            Assert-Platform
            Start-SetupMenu $PSCommandPath
            return
        }
        if ($CheckHost) {
            Assert-Platform
            Assert-TrayLayout
            Initialize-BackupEngine
            Initialize-TrayGraphics
            $null=Get-Command Get-NetTCPConnection,Get-NetAdapter,Get-CimInstance -ErrorAction Stop
            return 'Host ready'
        }
        if ($PSCmdlet.ParameterSetName -in @('Install','Upgrade','Status','Remove','Auto')) {
            Assert-Platform
            $locations = Get-StartupPaths
            $changes=@{}
            if ($PSBoundParameters.ContainsKey('WebUiAddress')) { $changes.Address=$WebUiAddress }
            if ($PSBoundParameters.ContainsKey('PollSeconds')) { $changes.Interval=$PollSeconds }
            if ($Install) {
                if ($BackupOnly -and ($ClientPath -or $NativeSource -or $VpnGateway -or $VpnAdapter -or $ForwardedPort -or $PortFile -or $SkipCheck)) { Stop-Sync 'Backups only needs no VPN or security exceptions.' }
                if ($BackupOnly) { $changes.Source='Backups' }
                elseif ($NativeSource) {
                    if ($PortFile -or ($NativeSource -eq 'PIA' -and ($VpnGateway -or $ForwardedPort))) { Stop-Sync 'Conflicting provider options.' }
                    $changes+=@{Source=$NativeSource;Adapter=$VpnAdapter;FixedPort=$ForwardedPort;Gateway=$VpnGateway}
                } elseif ($VpnGateway) { Stop-Sync 'Use -NativeSource PMP with the private VPN gateway.' }
                else { $changes+=(Get-PortSourceOptions $VpnAdapter $ForwardedPort $PortFile $PortFileMaxAge) }
                if ($ClientPath) {
                    $changes.ClientPath=$ClientPath
                    $changes.ClientHash=Get-ClientPin $ClientPath
                    Write-Warning "Verify this executable before trusting it with Web UI credentials. SHA-256 $($changes.ClientHash)"
                    if ((Read-Host 'Type TRUST to pin this local client') -cne 'TRUST') { Stop-Sync 'Portable installation cancelled.' }
                }
                if ($SkipCheck) {
                    $mask=0
                    $bits=@{TorrentUPnP=1;WebUPnP=2;ReverseProxy=4;Clickjacking=8;WebUIWhitelist=16;WhitelistScope=32;CSRF=64;HostHeader=128;LocalLogin=256}
                    foreach ($choice in $SkipCheck) { $mask=$mask -bor $bits[$choice] }
                    Write-Host (Get-ProtectionNotice $mask) -ForegroundColor Yellow
                    if ((Read-Host 'Type DISABLE to stop enforcing these checks') -cne 'DISABLE') { Stop-Sync 'Setup cancelled. No checks disabled.' }
                    $changes.Skip=$mask
                }
                Install-Watcher $locations $WebUiPort $PSCommandPath -Changes $changes -HostChoice $WatcherHost }
            elseif ($Upgrade) {
                if ($PSBoundParameters.ContainsKey('WebUiPort')) { $changes.Port=$WebUiPort }
                Install-Watcher $locations 0 $PSCommandPath -KeepLogin -Changes $changes -HostChoice $WatcherHost
            }
            elseif ($Remove) { Remove-Watcher $locations }
            elseif ($Status) { Show-Watcher $locations }
            elseif ($Auto) { Start-Watcher $locations }
            else { Stop-Sync 'Select an operation.' }
        } else {
            $sourceArgs=Get-PortSourceOptions $VpnAdapter $ForwardedPort $PortFile $PortFileMaxAge
            $manual=New-WatcherOptions $WebUiPort $WebUiAddress @sourceArgs -PortOnlyMode:$PortOnly
            Start-PortSync ([bool]$PortOnly) ([bool]$DryRun) ([bool]$Watch) $WebUiPort $TimeoutSeconds $WebUiAddress $manual
        }
    } catch {
        $message = 'Check the local Web UI listener, qBittorrent version, adapter, and log access. See README.md.'
        if ($_.Exception.Data['PortSync']) {
            $message = $_.Exception.Message
        }
        [Console]::Error.WriteLine($message)
        exit 1
    }
}
