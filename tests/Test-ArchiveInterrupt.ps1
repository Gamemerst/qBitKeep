#Requires -Version 5.1
# Inject faults into an isolated in-memory engine, never the installed one.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$engine=(Get-Command Initialize-BackupEngine).ScriptBlock.ToString()
$engine=$engine.Replace('writer.Write(Groups); writer.Write(Count);','writer.Write(Groups); writer.Write(Count);
    if (Object.Equals(bus["Fault"],"Stop")) throw new Problem("Cancelled");')
$engine=$engine.Replace('if(!Check(path,true,false,prune)) return;', 'if (prune && bus["Fault"]!=null) throw new Problem((string)bus["Fault"]);
    if(!Check(path,true,false,prune)) return;')
& ([scriptblock]::Create($engine))
function Check($ok,$label) { if (!$ok) { throw "FAILED $label" } }
$base=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
$state=Join-Path $base private
$bus=@{Cancel=$false}
$stop=[Threading.ManualResetEvent]::new($false)
try {
    . Invoke-BackupLoop $bus $stop $state -LibraryOnly
    function Protect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    function Unprotect-Plan([byte[]]$bytes) { return ,$bytes.Clone() }
    $p=New-Plan
    $p.Roaming=Join-Path $base config
    $p.Local=Join-Path $base data
    $p.Folder=Join-Path $base sync
    foreach ($dir in $p.Roaming,$p.Local,$p.Folder,$state) { $null=[IO.Directory]::CreateDirectory($dir) }
    $live=Join-Path $p.Roaming qBittorrent.ini
    [IO.File]::WriteAllText($live,'first profile')
    $p.Keep=1
    $p.Enabled=$true
    $p.Mask=1
    $p.Secret=ConvertTo-SecureString 'test only sample phrase' -AsPlainText -Force
    $p.Confirm=$p.Secret.Copy()
    $record=Set-BackupPlan (New-Plan) (New-History) $p
    $p=$record.Plan
    $h=Invoke-CopyPlan $p $record.History $false
    $id=$h.Versions[0].Id
    $old=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$id)
    $folder=[IO.Path]::GetDirectoryName($old)
    [IO.File]::WriteAllText($live,'second profile')
    $bus.Fault='Stop'
    try { $null=Invoke-CopyPlan $p $h $false; throw 'Allowed stopped save' }
    catch { if ((Get-Failure $_) -ne 'Cancelled') { throw } }
    Check ((Read-Plan).History.Versions[0].Id -eq $id -and [IO.File]::Exists($old)) 'preserve previous version'
    Check (!@(Get-ChildItem -LiteralPath $folder -Filter '*.part').Count) 'stop clears stage'
    $bus.Fault=$null
    & {
        $save=(Get-Command Save-Plan).ScriptBlock
        function Save-Plan($p,$h) {
            & $save $p $h
            if ($h.Retire.Count) { throw 'Injected interruption' }
        }
        try { $null=Invoke-CopyPlan $p $h $false; throw 'Missed checkpoint' }
        catch { if ($_.Exception.Message -ne 'Injected interruption') { throw } }
    }
    $h=(Read-Plan).History
    $latest=$h.Versions[0].Id
    Check ($latest -ne $id -and $h.Retire[0].Id -eq $id -and [IO.File]::Exists($old)) 'write-ahead intent'
    foreach ($fault in 'Cancelled','Damaged','Offline','Offline') {
        $bus.Fault=$fault
        $h=Invoke-CopyPlan $p $h $false
        $h=(Read-Plan).History
        Show-BackupState $p $h $h.Code
        Check ($h.Retire.Count -eq 1 -and [IO.File]::Exists($old) -and $h.Versions[0].Id -eq $latest) 'replay without duplication'
        if ($fault -eq 'Offline') {
            Check ($h.Code -eq 'Healthy' -and $bus.Snapshot.Summary.Deferred -eq 1 -and !$bus.Snapshot.Summary.ContainsKey('Retire')) 'deferred without false warning or file details'
        } else { Check ($h.Code -eq 'Prune') 'real failure still visible' }
    }
    $bus.Fault=$null
    $h=Invoke-CopyPlan $p $h $false
    Check (!$h.Retire.Count -and ![IO.File]::Exists($old)) 'replay when available'
    [IO.File]::WriteAllText($live,'third profile')
    $bus.Fault='Offline'
    $h=Invoke-CopyPlan $p $h $false
    $kept=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$latest)
    $h=Keep-DeferredArchives $p $h
    $bus.Fault=$null
    $h=Invoke-CopyPlan $p (Read-Plan).History $false
    Check (!$h.Retire.Count -and [IO.File]::Exists($kept)) 'dismiss never deletes'
    'PASS encrypted write interruption, durable cleanup retry, cloud deferral and opt-out'
} finally {
    $stop.Dispose()
    if ([IO.Directory]::Exists($base)) { [IO.Directory]::Delete($base,$true) }
}
