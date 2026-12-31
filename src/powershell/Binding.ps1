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
