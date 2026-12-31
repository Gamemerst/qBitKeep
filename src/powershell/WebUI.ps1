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

