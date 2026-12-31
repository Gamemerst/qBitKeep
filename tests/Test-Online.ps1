#Requires -Version 5.1
# Disposable SQLite WAL database. No existing profile or qBittorrent process.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Assert-Platform
Initialize-BackupEngine
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WalTest {
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    public static extern int sqlite3_open_v2(byte[] path,out IntPtr handle,int flags,IntPtr vfs);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    public static extern int sqlite3_exec(IntPtr handle,string sql,IntPtr cb,IntPtr arg,IntPtr error);
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)]
    public static extern int sqlite3_close(IntPtr handle);
}
'@
$base=Join-Path ([IO.Path]::GetTempPath()) ('SQLite-'+[guid]::NewGuid().ToString('N'))
$stop=[Threading.ManualResetEvent]::new($false)
$db=[IntPtr]::Zero
$zero=[IntPtr]::Zero
try {
    foreach ($dir in 'cfg','data','sync','private') { $null=[IO.Directory]::CreateDirectory((Join-Path $base $dir)) }
    $root=Join-Path $base private
    . Invoke-BackupLoop @{} $stop $root -LibraryOnly
    $p=New-Plan
    $p.Enabled=$true
    $p.Roaming=Join-Path $base cfg
    $p.Local=Join-Path $base data
    $p.Folder=Join-Path $base sync
    [IO.File]::WriteAllText("$base\cfg\qBittorrent.ini",'sample')
    $name=[Text.Encoding]::UTF8.GetBytes("$base\data\torrents.db"+[char]0)
    if ([WalTest]::sqlite3_open_v2($name,[ref]$db,6,$zero)) { throw 'Open failed' }
    $sql="PRAGMA journal_mode=WAL; CREATE TABLE progress (n TEXT); INSERT INTO progress VALUES ('confirmed-marker'); BEGIN; INSERT INTO progress VALUES ('pending-marker');"
    if ([WalTest]::sqlite3_exec($db,$sql,$zero,$zero,$zero)) { throw 'Fixture failed' }
    if (![IO.File]::Exists("$base\data\torrents.db-wal")) { throw 'No WAL' }
    try { $null=Invoke-CopyPlan $p (New-History) $false; throw 'Unexpected default live backup' }
    catch { if ((Get-Failure $_) -ne 'Database') { throw } }
    $p.Online=$true
    # Preserve the real WAL and main file but omit the volatile index, as after a crash.
    $crash=Join-Path $base crash
    $null=[IO.Directory]::CreateDirectory($crash)
    foreach ($suffix in '','-wal') {
        [IO.File]::Copy("$base\data\torrents.db$suffix","$crash\torrents.db$suffix")
    }
    $probe=[PortSyncBackup.CopyJob]::new($stop,@{})
    try { $null=$probe.BeginOnline($crash,$root); throw 'Unrecovered WAL was accepted' }
    catch { if ((Get-Failure $_) -ne 'Database') { throw } }
    finally { $probe.EndOnline() }
    if ([IO.File]::Exists("$crash\torrents.db-shm")) { throw 'Index created on original' }
    $h=Invoke-CopyPlan $p (New-History) $false
    $bytes=[IO.File]::ReadAllBytes("$base\sync\qBittorrent\AppData\Local\qBittorrent\torrents.db")
    $text=[Text.Encoding]::ASCII.GetString($bytes)
    if (!$text.Contains('confirmed-marker') -or $text.Contains('pending-marker')) { throw 'Inconsistent backup' }
    if (Get-ChildItem $root -Filter 'sqlite-*') { throw 'Temporary database retained' }
    'PASS live WAL snapshot includes committed rows only'
} finally {
    if ($db -ne $zero) { $null=[WalTest]::sqlite3_close($db) }
    $stop.Dispose()
    if (Test-Path -LiteralPath $base) { [IO.Directory]::Delete($base,$true) }
}
