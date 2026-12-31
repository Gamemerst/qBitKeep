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

