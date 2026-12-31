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
