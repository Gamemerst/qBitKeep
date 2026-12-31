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
