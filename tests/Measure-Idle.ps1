#Requires -Version 5.1
# Windows process sample. No production credentials, startup entry, remote
# requests, user backup paths, or external reporting.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Assert-Platform
# Leave local process discovery enabled. Never inspect the VPN or open a Web UI.
function Get-VerifiedMapping { return }
function New-LocalSession { throw 'Network access is disabled in this test.' }
$root=Join-Path ([IO.Path]::GetTempPath()) ('Idle-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($root)
$paths=@{Root=$root;State=(Join-Path $root 'state.txt')}
$stop=[Threading.ManualResetEvent]::new($false)
$wake=[Threading.AutoResetEvent]::new($false)
$worker=New-WatchState
$worker.Options.Alerts=$false
$tray=$service=$bus=$null
$proc=[Diagnostics.Process]::GetCurrentProcess()
try {
    $tray=Start-Tray $stop $worker.Options $wake
    $bus=$tray.UI.Backup
    $service=Start-BackupService $bus $stop $root
    $samples=@()
    foreach ($round in 0..3) {
        $proc.Refresh()
        $baseline=$proc.TotalProcessorTime.TotalMilliseconds
        $timer=[Diagnostics.Stopwatch]::StartNew()
        foreach ($index in 1..2) {
            $message=Invoke-WatchCycle $worker $paths 8080
            if ($message -notin @('Waiting for qBittorrent.','Waiting for Proton VPN.')) { throw 'Unexpected sample state' }
            $tray.UI.Snapshot=New-TraySnapshot $worker $message 8080
            Set-WatchState $worker $paths $message
            Start-Sleep -Seconds 5
            if ($tray.Task.IsCompleted -or $bus.Failed -or !$bus.Snapshot -or $bus.Snapshot.Code -ne 'Off') {
                throw 'Watcher or backup service did not stay healthy'
            }
        }
        $proc.Refresh()
        $diff=$proc.TotalProcessorTime.TotalMilliseconds-$baseline
        $usage=100.0*$diff/($timer.Elapsed.TotalMilliseconds*[Environment]::ProcessorCount)
        if ($round) { $samples+=$usage }
        Write-Host ('Window {0} CPU {1:N3}% ({2:N0} ms) memory {3:N1} MiB on {4} logical processors' -f $round,$usage,$diff,($proc.WorkingSet64/1MB),[Environment]::ProcessorCount)
    }
    Write-Host ('Hidden idle mean after warm-up {0:N3}%' -f ($samples | Measure-Object -Average).Average)
} finally {
    $null=$stop.Set()
    Close-Tray $tray $stop
    Close-BackupService $service $bus
    $wake.Dispose()
    $stop.Dispose()
    $proc.Dispose()
    [IO.Directory]::Delete($root,$true)
}
