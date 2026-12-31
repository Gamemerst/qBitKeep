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
    if (@(Get-Process -Name qbittorrent -ErrorAction SilentlyContinue).Count) {
        throw 'Exit qBittorrent before testing the recovery engine.'
    }
    $p=New-Plan
    $p.Enabled=$true
    $p.Mask=31
    $p.Roaming=$roam
    $p.Local=$localPath
    $p.Folder=$drive
    $ini="$roam/qBittorrent.ini"
    $resume="$localPath/BT_backup/item.fastresume"
    $saved="$out/Roaming/qBittorrent/qBittorrent.ini"
    $rss="$roam/rss/folder/feed.json"
    $plugin="$localPath/nova3/engines/sample.py"
    Put $ini 'safe'
    Put $rss 'feed secret'
    Put $plugin 'never run'
    Put "$localPath/GeoDB/test.mmdb" 'geo'
    Put "$localPath/BT_backup/item.torrent" 'registered'
    Put $resume 'progress'
    $h=Invoke-CopyPlan $p (New-History) $false
    Check ($h.Count -eq 6) 'baseline'
    Save-Plan $p $h
    Expect NoRecord { New-RecoveryReview $p (New-History) 1 }
    foreach ($mask in 0,32,-1) { Expect Selection { New-RecoveryReview $p $h $mask } }
    $noPlugin=$p.Clone()
    $noPlugin.Mask=3
    Expect Selection { New-RecoveryReview $noPlugin $h 8 }
    $corrupt=$h.Clone()
    $corrupt.Manifest='x'
    Expect Profile { New-RecoveryReview $p $corrupt 1 }
    Put "$out/Local/qBittorrent/BT_backup/old.fastresume" 'stale'
    Put "$out/Local/qBittorrent/nova3/engines/extra.py" 'not trusted'
    Put $ini 'different'
    Put $rss 'updated feed'
    [IO.File]::Delete($resume)
    Put $saved 'fake'
    Expect Damaged { New-RecoveryReview $p $h 1 }
    [IO.File]::Delete($saved)
    Expect Missing { New-RecoveryReview $p $h 1 }
    Put $saved 'safe'
    Put "$localPath/torrents.db" 'db'
    Expect Storage { New-RecoveryReview $p $h 2 }
    [IO.File]::Delete("$localPath/torrents.db")
    Put "$localPath/torrents.db-wal" 'pending'
    Expect Database { New-RecoveryReview $p $h 2 }
    [IO.File]::Delete("$localPath/torrents.db-wal")
    $bus.Cancel=$true
    Expect Cancelled { New-RecoveryReview $p $h 1 }
    $bus.Cancel=$false
    $r=New-RecoveryReview $p $h 31
    Check ($r.Preview.Count -eq 6 -and $r.Preview.Create -eq 1 -and $r.Preview.Replace -eq 2) 'exact preview'
    Check ([IO.File]::ReadAllText($ini) -ceq 'different' -and ![IO.File]::Exists($resume)) 'preview reads only'
    Check ((ConvertTo-Json $r.Preview) -notmatch 'feed|qBittorrent|item|sample|fastresume') 'no names in preview'
    Expect Review { Invoke-Recovery $p $h $r $r.Preview.Clone() }
    $r.Preview.Until=[datetimeoffset]::UtcNow.AddMinutes(-1)
    Expect Review { Invoke-Recovery $p $h $r $r.Preview }
    Check $p.Enabled 'expired review leaves schedule alone'
    $r=New-RecoveryReview $p $h 3
    Put $ini 'newer'
    Expect Review { Invoke-Recovery $p $h $r $r.Preview }
    Check (![IO.File]::Exists($resume) -and [IO.File]::ReadAllText($ini) -ceq 'newer') 'changed live target refused'
    Check (!(Read-Plan).Plan.Enabled) 'schedule paused before mutation'
    $r=New-RecoveryReview $p $h 3
    Put $saved 'fake'
    Expect Review { Invoke-Recovery $p $h $r $r.Preview }
    Put $saved 'safe'
    $control=@{Review=$null}
    Invoke-RecoveryRequest $p $h @{Action='Preview';Plan=3} $control
    Check ($bus.Reply.Code -eq 'Preview' -and $bus.Reply.Info.Count -eq 3) 'preview while off'
    $approval=$bus.Reply.Info
    Invoke-RecoveryRequest $p $h @{Action='Restore';Plan=$approval} $control
    Check ($bus.Reply.Code -eq 'Restored' -and $bus.Reply.Count -eq 2) 'apply accepted'
    Check ((Read-Plan).History.Code -eq 'Restored') 'restore result persists'
    Check ([IO.File]::ReadAllText($ini) -ceq 'safe') 'settings restored'
    Check ([IO.File]::ReadAllText($resume) -ceq 'progress') 'progress restored'
    Check ([IO.File]::ReadAllText($rss) -ceq 'updated feed') 'unselected group stays intact'
    Check (![IO.File]::Exists("$localPath/BT_backup/old.fastresume")) 'no resurrection of deleted torrent'
    Check (![IO.File]::Exists("$localPath/nova3/engines/extra.py")) 'no untracked plugin'
    $safePath="$state/Recovery/$($h.RecoveryId)/AppData/Roaming/qBittorrent/qBittorrent.ini"
    Check ([IO.File]::ReadAllText($safePath) -ceq 'newer') 'preserve original locally'
    Invoke-RecoveryRequest $p $h @{Action='Restore';Plan=$approval} $control
    Check ($bus.Reply.Code -eq 'Review') 'approval single use'
    $r=New-RecoveryReview $p $h 3
    Check (!$r.Preview.Replace -and !$r.Preview.Create) 'idempotent'
    [IO.File]::Delete($plugin)
    $r=New-RecoveryReview $p $h 28
    Invoke-Recovery $p $h $r $r.Preview
    Check ([IO.File]::ReadAllText($plugin) -ceq 'never run' -and [IO.File]::ReadAllText($rss) -ceq 'feed secret') 'explicit extras'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        [IO.File]::Delete($saved)
        $null=[IO.File]::CreateSymbolicLink($saved,$ini)
        Expect Unsafe { New-RecoveryReview $p $h 1 }
        [IO.File]::Delete($saved)
        Put $saved 'safe'
    }
    # Fault injection in a separate in-memory test type only.
    $type=(Get-Command Initialize-BackupEngine).ScriptBlock.Ast.Find({
        param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('namespace PortSyncBackup')
    },$true).Value
    $compilerOptions=@{}
    if ($PSVersionTable.PSEdition -eq 'Desktop') { $compilerOptions.ReferencedAssemblies=@('System.dll','System.Core.dll','System.Xml.dll','System.Runtime.Serialization.dll') }
    Add-Type @compilerOptions -TypeDefinition ($type.Replace('PortSyncLocal','LocalFault').Replace('PortSyncBackup','RecoveryFault').Replace('namespace PortSyncDesktop','namespace PicturesFault').Replace('if (!undo) applied.Add(f);',
        'if (!undo) { applied.Add(f); if(applied.Count==2) { if (bus.ContainsKey("SimulateEdit")) File.WriteAllText(f.Dest,"external"); throw new IOException(); } }'))
    foreach ($external in $false,$true) {
        Put $ini 'before'
        [IO.File]::Delete($resume)
        $job=[RecoveryFault.CopyJob]::new($stop,$bus)
        $job.Preview($roam,$localPath,$drive,$state,31,3,$h.Manifest)
        if ($external) { $bus.SimulateEdit=$true }
        $code=''
        try { $job.Restore() } catch { $code=$_.Exception.GetBaseException().Code }
        Check ([IO.File]::ReadAllText($ini) -ceq 'before') 'rollback originals'
        if ($external) {
            Check ($code -eq 'Partial' -and [IO.File]::ReadAllText($resume) -ceq 'external') 'rollback never overwrites third-party edits'
        } else { Check ($code -eq 'Reverted' -and ![IO.File]::Exists($resume)) 'rollback new file' }
    }
    Check (![IO.Directory]::GetFiles($base,'*.tmp','AllDirectories').Length) 'temporary files cleaned'
} finally {
    $stop.Dispose()
    $bus.Wake.Dispose()
    [IO.Directory]::Delete($base,$true)
}
Write-Host "PASS: $script:passed recovery checks."
