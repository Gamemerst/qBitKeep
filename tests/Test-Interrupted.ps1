#Requires -Version 5.1
# Use a private copy of the engine with deterministic failure points. No OS credentials.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$engine=(Get-Command Initialize-BackupEngine).ScriptBlock.ToString()
$engine=$engine.Replace('Changed++;', 'Changed++; if (!recovery && Changed==9 && bus.ContainsKey("Fault")) {
    if ((string)bus["Fault"]=="Cancel") bus["Cancel"]=true;
    else File.WriteAllText(items[0].Source,"changed during copy");
}')
& ([scriptblock]::Create($engine))
$passed=0
function Check($ok,$label) { if (!$ok) {throw "FAILED $label"}; $script:passed++ }
function Expect($code,$action) {
    $found='Succeeded'
    try { $null=& $action } catch { $found=Get-Failure $_; if ($found -ne $code) { throw } }
    Check ($found -ceq $code) $code
}
$base=Join-Path ([IO.Path]::GetTempPath()) ('PortSync-Fault-'+[guid]::NewGuid().ToString('N'))
$state=Join-Path $base 'private'
$stop=[Threading.ManualResetEvent]::new($false)
$bus=[hashtable]::Synchronized(@{Cancel=$false})
try {
    . Invoke-BackupLoop $bus $stop $state -LibraryOnly
    function Protect-Plan([byte[]]$bytes) {return ,$bytes.Clone()}
    function Unprotect-Plan([byte[]]$bytes) {return ,$bytes.Clone()}
    $p=New-Plan
    $p.Roaming=Join-Path $base 'cfg'
    $p.Local=Join-Path $base 'data'
    $p.Folder=Join-Path $base 'drive'
    $p.Enabled=$true
    $p.Mask=7
    $bt=Join-Path $p.Local 'BT_backup'
    $rss=Join-Path $p.Roaming 'rss'
    $ini=Join-Path $p.Roaming 'qBittorrent.ini'
    $saved=Join-Path $p.Folder 'qBittorrent/AppData/Roaming/qBittorrent/qBittorrent.ini'
    foreach ($dir in $state,$bt,$rss,$p.Folder){ $null=[IO.Directory]::CreateDirectory($dir) }
    function Write-Sample($text) {
        [IO.File]::WriteAllText($ini,$text)
        [IO.File]::WriteAllText((Join-Path $rss 'feeds.json'),$text)
        foreach ($index in 1..15){ [IO.File]::WriteAllText((Join-Path $bt "$index.fastresume"),$text) }
    }
    [IO.File]::WriteAllText($ini,'settings')
    $h=Invoke-CopyPlan $p (New-History) $false
    Check ($h.Count -eq 1 -and $h.Groups -eq 1) 'fresh install with no torrents'
    Check ((New-RecoveryReview $p $h 1).Preview.Count -eq 1) 'settings recover without torrents'
    Write-Sample 'baseline'
    $h=Invoke-CopyPlan $p $h $false
    Save-Plan $p $h
    Check ((New-RecoveryReview $p $h 7).Preview.Count -eq 17) 'baseline recovery'
    foreach ($fault in 'Cancel','Change') {
        $bus.Fault=$fault
        Write-Sample "new $fault"
        $code=if ($fault -eq 'Cancel') {'Cancelled'} else {'Changing'}
        Expect $code { Invoke-CopyPlan $p $h $false }
        $bus.Cancel=$false
        $bus.Remove('Fault')
        $h=(Read-Plan).History
        Check ([IO.File]::ReadAllText($saved) -eq "new $fault") 'real writes before stop'
        $review=New-RecoveryReview $p $h 7
        Check ($review.Preview.Count -eq 17) 'verified recovery after partial run'
        Write-Sample "after $fault"
        $h=Invoke-CopyPlan $p $h $false
        Save-Plan $p $h
        Check ($h.Changed -eq 17) 'subsequent copy does not require repair'
    }
    $without=$p.Clone()
    $without.Mask=3
    $h=Invoke-CopyPlan $without (Set-BackupPlan $p $h $without).History $false
    Save-Plan $without $h
    Check ((New-RecoveryReview $without $h 3).Preview.Count -eq 16) 'excluded group absent from restore'
    [IO.File]::WriteAllText((Join-Path $rss 'feeds.json'),'edited while excluded')
    $h=Invoke-CopyPlan $p (Set-BackupPlan $without (Read-Plan).History $p).History $false
    Check ($h.Changed -eq 1) 'excluded group still owned'
    Save-Plan $p $h
    Write-Sample 'interrupted'
    $bus.Fault='Cancel'
    Expect Cancelled { Invoke-CopyPlan $p $h $false }
    $bus.Cancel=$false
    $bus.Remove('Fault')
    [IO.File]::WriteAllText($saved,'external')
    $h=(Read-Plan).History
    Expect Damaged {New-RecoveryReview $p $h 1}
    Expect Conflict {Invoke-CopyPlan $p $h $false}
    $oldId=$bus.Differences.Id
    Check ($bus.Differences.Files[0] -like 'Conflict *qBittorrent.ini') 'relative conflict name'
    [IO.File]::WriteAllText($ini,'changed after review')
    Expect Conflict {Invoke-CopyPlan $p $h $true $oldId}
    Check ([IO.File]::ReadAllText($saved) -eq 'external') 'third party bytes untouched'
} finally {
    $stop.Dispose()
    if ([IO.Directory]::Exists($base)) { [IO.Directory]::Delete($base,$true) }
}
Write-Host "PASS: $passed interruption checks."
