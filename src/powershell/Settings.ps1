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

