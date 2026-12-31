#Requires -Version 5.1
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Initialize-BackupEngine
function Check($ok,$why) { if (!$ok) { throw "FAILED $why" } }
function Reject($expected,[scriptblock]$work) {
    try { $null=& $work;throw 'allowed' } catch { if ((Get-Failure $_) -ne $expected) { throw } }
}
function Secret([string]$s='test only sample phrase') { ConvertTo-SecureString $s -AsPlainText -Force }
$base=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$root=Join-Path $base private
$bus=@{Cancel=$false}
$stop=[Threading.ManualResetEvent]::new($false)
try {
    . Invoke-BackupLoop $bus $stop $root -LibraryOnly
    function Protect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    function Unprotect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    # Older plain plans have no vault or interval fields.
    $null=[IO.Directory]::CreateDirectory($root)
    $legacy=New-Plan
    foreach ($key in 'Hours','OnExit','Online','Keep','Cap','VaultKey') { $legacy.Remove($key) }
    $history=New-History
    $history.Remove('Versions')
    $history.Remove('Fingerprint')
    $doc=ConvertTo-Json @{Version=1;Plan=$legacy;History=$history} -Depth 4 -Compress
    [IO.File]::WriteAllText((Join-Path $root 'backup.dpapi'),$doc)
    $migrated=Read-Plan
    Check (!$migrated.Plan.Keep -and !$migrated.Plan.Online -and !$migrated.Plan.OnExit -and !@($migrated.History.Versions).Count) 'safe legacy defaults'
    $p=New-Plan
    $p.Roaming=Join-Path $base config
    $p.Local=Join-Path $base data
    $p.Folder=Join-Path $base sync
    foreach ($dir in $p.Roaming,$p.Local,$p.Folder,$root) { $null=[IO.Directory]::CreateDirectory($dir) }
    $live=Join-Path $p.Roaming qBittorrent.ini
    [IO.File]::WriteAllText($live,'first profile')
    $bad=$p.Clone()
    $bad.Local=$p.Roaming
    Reject Unsafe { [PortSyncBackup.CopyJob]::Validate($bad.Roaming,$bad.Local,$bad.Folder,$root) }
    $p.Keep=2
    $p.Enabled=$true
    $p.Mask=1
    Reject Password { [PortSyncBackup.CopyJob]::CreateKey((Secret 'aaaaaaaaaaaa'),(Secret 'aaaaaaaaaaaa')) }
    # Fixed synthetic 1.4.1 archive from the old writer, not a round trip with current code.
    $legacyArchive=Join-Path $base 'sample.qbk'
    [IO.File]::WriteAllBytes($legacyArchive,[Convert]::FromBase64String('UUJLMTQwMDH6EEWMCkHb0uyjpTiqegBh6X5soSK/z+S5pnOL1hUE6ky5TvS8oRrWA6xVizIErLNWrx/LigvJGXsieollTle0/Hx9ITwHMqAK6mntPCCR2A1bPOiqQgN2vResMTEPNzkO85QjPxh6wKNLr+xQqKKAJLRgkNcegSvqrC7S+Oqaqj+0L0LCz5vYtK4dWm1IxvA='))
    $preview=New-VersionReview $p (New-History) @{File=$legacyArchive;Secret=(Secret);Mask=1}
    Check ($preview.Preview.Count -eq 1) '1.4.1 portable snapshot'
    $preview.Job.ClearStage()
    $legacy=$p.Clone()
    $legacy.VaultKey='+hBFjApB29Lso6U4qnoAYQ==.yjg/Qf0nWV4QZn15x/h6e2p1GSJ9hNwiqbOXrwtqf/Y='
    $doc=ConvertTo-Json @{Version=2;Plan=$legacy;History=(New-History)} -Depth 5 -Compress
    [IO.File]::WriteAllText((Join-Path $root 'backup.dpapi'),$doc)
    $migrated=Read-Plan
    Check ($migrated.Plan.VaultKey -cne $legacy.VaultKey -and (Read-Plan).Plan.VaultKey -ceq $migrated.Plan.VaultKey) 'migrate vault material once'
    $p.Secret=Secret
    $p.Confirm=Secret
    $record=Set-BackupPlan (New-Plan) (New-History) $p
    $p=$record.Plan
    $h=Invoke-CopyPlan $p $record.History $false
    Show-BackupState $p $h 'Healthy'
    Check (!$bus.Snapshot.Plan.ContainsKey('VaultKey')) 'secret filtered'
    $old=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$h.Versions[0].Id)
    $first=[IO.File]::ReadAllBytes($old)
    Check ([Text.Encoding]::ASCII.GetString($first,0,8) -ceq 'QBK14002' -and $first[8] -eq 2) 'UTF-8 format'
    Check (![Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($old)).Contains('first profile')) 'no plaintext'
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Versions.Count -eq 1 -and !$h.Changed) 'unchanged'
    $record=Read-Plan
    Check ($record.History.Versions[0].Id -eq $h.Versions[0].Id) 'saved history'
    [IO.File]::WriteAllText($live,'second')
    $h=Invoke-CopyPlan $p $h $false
    [IO.File]::WriteAllText($live,'third')
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Versions.Count -eq 2 -and ![IO.File]::Exists($old)) 'bounded history'
    $file=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$h.Versions[1].Id)
    $p.Cap=1
    [IO.File]::WriteAllBytes($live,[byte[]]::new(1MB))
    Reject Budget { Invoke-CopyPlan $p $h $false }
    Check ((Read-Plan).History.Versions.Count -eq 2 -and [IO.File]::Exists($file)) 'no prune on budget failure'
    Check (!(Get-ChildItem ([IO.Path]::GetDirectoryName($file)) -Filter '*.part')) 'failed staging cleanup'
    $p.Cap=0
    [IO.File]::WriteAllText($live,'third')
    $bus.Cancel=$true
    Reject Cancelled { Invoke-CopyPlan $p $h $false }
    $bus.Cancel=$false
    Reject Review { New-VersionReview $p $h @{Index=1;Id=$h.Versions[0].Id;Mask=1} }
    $v=New-VersionReview $p $h @{Index=1;Mask=1}
    Check ($v.Preview.Replace -eq 1) 'preview'
    $v.Job.ClearStage()
    Reject Unlock { New-VersionReview $p $h @{File=$file;Secret=(Secret 'incorrect sample secret');Mask=1} }
    $import=$p.Clone()
    $import.VaultKey=''
    $v=New-VersionReview $import (New-History) @{File=$file;Secret=(Secret);Mask=1}
    Invoke-Recovery $import (New-History) $v $v.Preview
    $v.Job.ClearStage()
    Check (!$import.Enabled -and [IO.File]::ReadAllText($live) -ceq 'second') 'portable recovery'
    Check (!(Get-ChildItem $root -Filter 'Preview-*')) 'preview cleanup'
    $fresh=New-Plan
    $fresh.Roaming=Join-Path $base freshConfig
    $fresh.Local=Join-Path $base freshData
    $v=New-VersionReview $fresh (New-History) @{File=$file;Secret=(Secret);Mask=1}
    Check ($v.Preview.Create -eq 1 -and ![IO.Directory]::Exists($fresh.Roaming)) 'new destination untouched by preview'
    Invoke-Recovery $fresh (New-History) $v $v.Preview
    $v.Job.ClearStage()
    Check ([IO.File]::ReadAllText((Join-Path $fresh.Roaming 'qBittorrent.ini')) -ceq 'second') 'empty destination recovery'
    $original=[IO.File]::ReadAllBytes($file)
    Check ([Convert]::ToBase64String($first,25,32) -cne [Convert]::ToBase64String($original,25,32)) 'unique archive nonce'
    [IO.File]::AppendAllText($file,'modified')
    Reject Unlock { New-VersionReview $p $h @{File=$file;Secret=(Secret);Mask=1} }
    Reject Damaged { New-VersionReview $p $h @{Index=1;Mask=1} }
    $stray=Join-Path ([IO.Path]::GetDirectoryName($file)) 'unrelated.qbk'
    [IO.File]::WriteAllText($stray,'untouched')
    $p.Keep=1
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Code -eq 'Prune' -and [IO.File]::Exists($file) -and [IO.File]::ReadAllText($stray) -ceq 'untouched') 'preserve altered and untracked files'
    $h=(Read-Plan).History
    Check ($h.Retire.Count -eq 1) 'pending retirement persisted'
    [IO.File]::WriteAllBytes($file,$original)
    $h=Invoke-CopyPlan $p $h $false
    Check ($h.Code -eq 'Healthy' -and !$h.Retire.Count -and ![IO.File]::Exists($file)) 'retry retirement on next backup'
    $p.Hours=1
    Check ((Get-DailyKey $p ([datetime]::new(2026,1,1,12,3,0,[DateTimeKind]::Utc))) -eq '202601011200') 'hourly'
    $firstHour=[datetime]::new(2026,11,1,5,3,0,[DateTimeKind]::Utc)
    Check ((Get-DailyKey $p $firstHour.ToLocalTime()) -lt (Get-DailyKey $p $firstHour.AddHours(1).ToLocalTime())) 'repeated local hour remains distinct'
    $p.Hours=168
    Check ((Get-DailyKey $p ([datetime]'2026-01-01 12:03')) -eq '202512290300') 'weekly'
    $p.OnExit=$true
    $clock=@{Active=$true;Sleep=0L;After=[datetime]::MinValue;Trigger=''}
    $now=[datetime]::Now
    $null=Get-Schedule $p $h $clock $now 0
    Check ($clock.Trigger -eq 'Client exit') 'schedule on exit'
    'PASS encrypted history, portable recovery, tamper rejection and schedules'
} finally {
    $stop.Dispose()
    if ([IO.Directory]::Exists($base)) { [IO.Directory]::Delete($base,$true) }
}
