#Requires -Version 5.1
# Cross-host DPAPI fixture. Only the CI job's unique temporary directory is used.
param([Parameter(Mandatory=$true)][ValidateSet('Write','Read')][string]$Mode,
      [Parameter(Mandatory=$true)][guid]$CaseId)
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Assert-Platform
Initialize-BackupEngine
$root=Join-Path ([IO.Path]::GetTempPath()) ('qBitKeep-Bridge-'+$CaseId.ToString('N'))
$file=Join-Path $root 'fixture.dpapi'
$paths=@{Profile=$file}
$example=New-WatcherOptions 18181 -Source File -Adapter "VPN <A&B> O'Brien" -PortFile "C:\Example\O'Brien & Co\port.txt" -ClientPath "C:\Example\O'Brien & Co\qbittorrent.exe" -ClientHash ('7'*64)
$form=[Text.Encoding]::ASCII.GetBytes('username=example&password=synthetic')
if ($Mode -eq 'Write') {
    if (Test-Path -LiteralPath $root) { throw 'Expected an unused temporary path' }
    $null=[IO.Directory]::CreateDirectory($root)
    [PortSyncBackup.CopyJob]::WritePrivateAtomic($file,(Protect-Login $form 18181 $example))
} else {
    try {
        $record=Read-Login $paths
        foreach ($field in $example.Keys) {
            if (![object]::Equals($record.Options[$field],$example[$field])) { throw "Bridge mismatch in $field" }
        }
        if ([Convert]::ToBase64String($form) -cne [Convert]::ToBase64String($record.Form)) { throw 'Form changed across hosts' }
        "PASS protected settings read on $($PSVersionTable.PSEdition)"
    } finally {
        [IO.File]::Delete($file)
        [IO.Directory]::Delete($root)
    }
}
