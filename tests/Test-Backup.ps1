#Requires -Version 5.1
# Offline, synthetic files only. No user folders, network or live credentials.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Initialize-BackupEngine
$script:passed=0
function Check([bool]$ok,[string]$label) {
    if (!$ok) { throw "FAILED: $label" }
    $script:passed++
}
function Expect([string]$code,[scriptblock]$action) {
    $result='Succeeded'
    try { $null=& $action } catch { $result=Get-Failure $_ }
    Check ($result -ceq $code) "Expected $code, received $result"
}
function Put([string]$path,[string]$value) {
    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
    [IO.File]::WriteAllText($path,$value)
}
$base=Join-Path ([IO.Path]::GetTempPath()) ('Port backup '+[guid]::NewGuid().ToString('N'))
$state=Join-Path $base 'Private'
$drive=Join-Path $base 'Proton Drive/sample/My files'
$roam=Join-Path $base 'Roaming/qBittorrent'
$localPath=Join-Path $base 'Local/qBittorrent'
$out=Join-Path $drive 'qBittorrent/AppData'
$bus=[hashtable]::Synchronized(@{Cancel=$false;Failed=$false;Wake=[Threading.AutoResetEvent]::new($false)})
$stop=[Threading.ManualResetEvent]::new($false)
try {
    foreach ($folder in @($state,$drive,$roam,$localPath)) { $null=[IO.Directory]::CreateDirectory($folder) }
    . Invoke-BackupLoop $bus $stop $state -LibraryOnly
    # Exercise DPAPI separately on Windows. Only synthetic data is serialized here.
    function Protect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    function Unprotect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    $p=New-Plan
    $h=New-History
    Check (!$p.Enabled -and $p.Mask -eq 3 -and $p.At -eq '03:00') 'private defaults'
    Check ([PortSyncBackup.CopyJob]::DetectDrive($base) -eq $drive) 'one Drive account'
    $null=[IO.Directory]::CreateDirectory("$base/Proton Drive/second/My files")
    Check (![PortSyncBackup.CopyJob]::DetectDrive($base)) 'do not guess across accounts'
    $p.Folder=$drive
    $p.Roaming=$roam
    $p.Local=$localPath
    $p.Enabled=$true
    Expect Paths { Check-Plan $p }
    Put "$roam/qBittorrent.ini" 'sample'
    Put "$roam/categories.json" '{}'
    Put "$roam/rss/feeds.json" 'private-feed'
    Put "$localPath/nova3/engines/example.py" 'test plugin never executed'
    Put "$localPath/GeoDB/example.mmdb" 'geo'
    foreach ($leaf in 'logs/log.txt','other.mp4','login.dpapi','BT_backup/abc.parts','nova3/malicious.exe','rss/app.dll') {
        Put "$localPath/$leaf" 'exclude'
    }
    foreach ($n in 1..4) {
        Put "$localPath/BT_backup/$n.torrent" "sample-$n"
        Put "$localPath/BT_backup/$n.fastresume" "state-$n"
    }
    Check-Plan $p
    foreach ($bad in @('','3:00','24:00','12:60','00:9','03:00:00')) {
        $badPlan=$p.Clone();$badPlan.At=$bad
        Expect Time { Check-Plan $badPlan }
    }
    foreach ($bad in @(0,32,-1)) {
        $badPlan=$p.Clone();$badPlan.Mask=$bad
        Expect Selection { Check-Plan $badPlan }
    }
    foreach ($bad in @($state,$base,$roam,"$localPath/sub",$localPath)) {
        $badPlan=$p.Clone();$badPlan.Folder=$bad
        Expect Unsafe { Check-Plan $badPlan }
    }
    $badPlan=$p.Clone();$badPlan.Folder=Join-Path $drive 'qBittorrent'
    Expect Parent { Check-Plan $badPlan }
    $when=[datetime]::new(2026,3,1,3,0,0)
    # Exercise a known DST zone even on a machine set to UTC.
    $zoneName=if ([Environment]::OSVersion.Platform -eq 'Win32NT') { 'Eastern Standard Time' } else { 'America/New_York' }
    $zone=[TimeZoneInfo]::FindSystemTimeZoneById($zoneName)
    $early=[datetimeoffset]::Parse('2026-11-01T05:30Z')
    $late=$early.AddHours(1)
    foreach ($hours in 1,24,168) {
        $one=[PortSyncLocal.BackupSchedule]::Slot($early,$zone,'01:00',$hours)
        $two=[PortSyncLocal.BackupSchedule]::Slot($late,$zone,'01:00',$hours)
        Check (($one -ne $two) -eq ($hours -eq 1)) "fall repeat $hours"
    }
    $gap=[datetimeoffset]::Parse('2026-03-08T07:00Z')
    Check ([PortSyncLocal.BackupSchedule]::Slot($gap,$zone,'02:30',24) -eq '20260308') 'missed spring slot'
    $clock=@{After=$when;Sleep=0L;Trigger='Sign-in'}
    Check ((Get-Schedule $p $h $clock $when.AddSeconds(-1) 0) -eq '') 'login grace'
    Check ((Get-Schedule $p $h $clock $when 0) -eq 'Sign-in') 'sign in'
    $clock.Trigger=''
    Check ((Get-DailyKey $p $when.AddSeconds(-1)) -ceq '20260228') 'late missed day rollover'
    Check ((Get-Schedule $p $h $clock $when 0) -eq 'Daily') 'daily due'
    & {
        $due=Get-DailyKey $p $when
        $pending=$h.Clone()
        $pending.Day='20260228'
        function Invoke-CopyPlan { throw 'Budget' }
        Expect Budget { Invoke-ScheduledCopy $p $pending $clock $due $false $null }
        Save-Plan $p $pending
        $next=(Read-Plan).History
        Check ($next.Day -eq '20260228' -and (Get-Schedule $p $next $clock $when 0) -eq 'Daily') 'failed slot survives reload'
        function Invoke-CopyPlan { return $pending.Clone() }
        $done=Invoke-ScheduledCopy $p $next $clock $due $false $null
        Check ($done.Day -eq $due -and !(Get-Schedule $p $done $clock $when 0)) 'success completes due slot'
    }
    $h.Day=Get-DailyKey $p $when
    Check (!(Get-Schedule $p $h $clock $when.AddHours(2) 0)) 'daily once'
    Check (!(Get-Schedule $p $h $clock $when 20000)) 'wake delay'
    Check ((Get-Schedule $p $h $clock $when.AddSeconds(46) 20000) -eq 'Wake') 'resume'
    $clock.Trigger=''
    $manual=$p.Clone();$manual.Daily=$manual.Resume=$manual.Login=$false
    Check (!(Get-Schedule $manual $h $clock $when.AddDays(3) 60000)) 'manual only'
    $manual.Enabled=$false
    $clock.Trigger='Retry'
    Check (!(Get-Schedule $manual $h $clock $when.AddDays(3) 60000)) 'off means off'
    $record=Set-BackupPlan (New-Plan) $h $p
    Check ((Read-Plan).Plan.Folder -eq $drive) 'settings round trip'
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Count -eq 10 -and $h.Changed -eq 10 -and $h.Resume -eq 4 -and $h.Torrents -eq 4) 'first backup'
    Check ([IO.Directory]::GetFiles($out,'*','AllDirectories').Length -eq 10) 'only intended files'
    $dest="$out/Roaming/qBittorrent/qBittorrent.ini"
    Check ([IO.File]::ReadAllText($dest) -ceq 'sample') 'structure and bytes'
    Check ([IO.File]::Exists("$out/Local/qBittorrent/BT_backup/1.fastresume")) 'progress preserved'
    $stamp=[IO.File]::GetLastWriteTimeUtc($dest)
    Save-Plan $p $h
    $h=(Read-Plan).History
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Changed -eq 0 -and [IO.File]::GetLastWriteTimeUtc($dest) -eq $stamp) 'skip identical content'
    Put "$roam/qBittorrent.ini" 'change'
    [IO.File]::SetLastWriteTimeUtc("$roam/qBittorrent.ini",$stamp)
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Changed -eq 1 -and [IO.File]::ReadAllText($dest) -ceq 'change') 'same size and timestamp still hashed'
    Put $dest 'broken'
    Expect Conflict { Invoke-CopyPlan $p $h $false }
    Check ([IO.File]::ReadAllText($dest) -ceq 'broken' -and [IO.File]::ReadAllText("$roam/qBittorrent.ini") -ceq 'change') 'conflict never auto-overwritten'
    $h=Invoke-CopyPlan $p $h $true $bus.Differences.Id
    Check ([IO.File]::ReadAllText($dest) -ceq 'change') 'manual repair'
    [IO.File]::Delete($dest)
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Changed -eq 1 -and [IO.File]::Exists($dest)) 'missing backup repaired'
    $all=$p.Clone();$all.Mask=31
    $h=Invoke-CopyPlan $all $h $false
    Check ($h.Count -eq 13 -and $h.Changed -eq 3) 'optional file groups'
    Check ([IO.Directory]::GetFiles($out,'*','AllDirectories').Length -eq 13) 'exclude logs, binaries, content and secrets'
    Show-BackupState $all $h $h.Code
    Check (!$bus.Snapshot.Summary.ContainsKey('Manifest') -and (ConvertTo-Json $bus.Snapshot -Depth 4) -notmatch 'private-feed|example.py|fastresume') 'no file details sent to window'
    $old=[IO.File]::ReadAllText($dest)
    Put "$roam/qBittorrent.ini" 'pending'
    foreach ($n in 1,2) { [IO.File]::Delete("$localPath/BT_backup/$n.torrent") }
    Expect Drop { Invoke-CopyPlan $p $h $false }
    Check ([IO.File]::ReadAllText($dest) -ceq $old) 'health gate before any write'
    $h=Invoke-CopyPlan $p $h $true $bus.Differences.Id
    Check ([IO.File]::Exists("$out/Local/qBittorrent/BT_backup/1.torrent")) 'no delete propagation'
    $bus.Cancel=$true
    Expect Cancelled { Invoke-CopyPlan $p $h $false }
    $bus.Cancel=$false
    Put "$roam/qBittorrent.ini" ''
    Expect Empty { Invoke-CopyPlan $p $h $true }
    Put "$roam/qBittorrent.ini" 'pending'
    Put "$localPath/torrents.db" 'sample'
    Put "$localPath/torrents.db-wal" 'journal'
    Expect Database { Invoke-CopyPlan $p $h $false }
    $configOnly=$p.Clone(); $configOnly.Mask=1
    $partial=Invoke-CopyPlan $configOnly $h $false
    Check ($partial.Count -eq 2) 'independent categories'
    if ([IO.Path]::DirectorySeparatorChar -eq '/') {
        $link="$roam/rss/linked.json"
        $null=[IO.File]::CreateSymbolicLink($link,$dest)
        $feeds=$p.Clone();$feeds.Mask=4
        Expect Unsafe { Invoke-CopyPlan $feeds $h $true }
        $null=[IO.Directory]::CreateSymbolicLink("$drive/other",$roam)
        $feeds.Folder="$drive/other"
        Expect Unsafe { Check-Plan $feeds }
        [IO.File]::Delete($link)
    }
    $off=New-Plan
    $record=Set-BackupPlan $p $h $off
    Check (!$record.Plan.Enabled -and $record.Plan.Folder -eq $drive -and [IO.File]::Exists($dest)) 'disable leaves copies'
    Check ([IO.Directory]::GetFiles($drive,'*.tmp','AllDirectories').Length -eq 0) 'staging cleaned'
    Check ([IO.File]::ReadAllText($profileFile) -notmatch 'private-feed|example.py|1.fastresume') 'hash ledger contains no filenames'
    [xml]$xml=Get-TrayLayout
    foreach ($field in 'BackupTab','RunCopy','UploadArrow','EnableCopy','Daily','At','Resume','SyncTab','DetectFolders','Manage') {
        Check ($null -ne $xml.SelectSingleNode("//*[@Name='$field']")) "control $field"
    }
} finally {
    $stop.Dispose()
    $bus.Wake.Dispose()
    if ([IO.Directory]::Exists($base)) { [IO.Directory]::Delete($base,$true) }
}
Write-Host "PASS: $script:passed backup checks."
