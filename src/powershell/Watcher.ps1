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

