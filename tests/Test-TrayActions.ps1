#Requires -Version 5.1
# Exercise the tray callbacks without reading or changing the system clipboard.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$script:passed=0
function Check([bool]$ok,[string]$label) {
    if (!$ok) { throw "FAILED: $label" }
    $script:passed++
}

$tray=(Get-Command Start-Tray).ScriptBlock.Ast
foreach ($name in 'Copy-PortSlot','Run-BackupAction','Get-BackupMessage','Close-Confirm') {
    $node=$tray.Find({
        param($n)
        $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name
    },$true)
    . ([scriptblock]::Create($node.Extent.Text))
}
$view=@{Masked=$false;ConfirmAction=$null;Pending='';Page='Vault';ForwardedValue='54321';ListeningValue='54321'}
$script:copied=''
$script:next='54321'
function Write-PortClipboard([string]$value) { $script:copied=$value }
function Refresh-Display([switch]$Force) { $view.ListeningValue=$script:next }
foreach ($slot in 'Listening','Forwarded','Port') {
    $script:copied=''
    Copy-PortSlot $slot
    Check ($script:copied -eq '54321' -and $view.CopiedSlot -eq $slot) "copy $slot"
    $view.Masked=$true
    $script:copied=''
    Copy-PortSlot $slot
    Check (!$script:copied) "mask $slot"
    $view.Masked=$false
}
foreach ($bad in '','--','0','65536','11111x','12345/',' 12345') {
    $view.ForwardedValue=$bad
    Copy-PortSlot 'Forwarded'
    Check (!$script:copied) "reject invalid or missing values $bad. Copied $script:copied"
}
foreach ($replacement in '','45454') {
    $view.ListeningValue='54321'
    $script:next=$replacement
    Copy-PortSlot 'Listening'
    Check (!$script:copied) 'expiry or reassignment between display and click'
}

$shared=@{Backup=@{Snapshot=@{Differences=@{Id='sample';Files=@('Conflict   example.ini')};Plan=@{Enabled=$true;Folder='sample'};Code='Conflict'}}}
$details=@{}
foreach ($name in 'ChangeFiles','ConfirmMessage','ConfirmBar','Tabs','Scroll','Actions','BackupActions','PlanActions','SettingsActions') {
    $details[$name]=@{}
}
function Show-Confirm($title,$message,$acceptText,$danger,$onAccept) {
    $view.ConfirmAction=$onAccept
    $details.ConfirmMessage.Text=$message
}
$requests=@{Action='';Review=$null}
function Request-Backup($action,$review) { $requests.Action=$action; $requests.Review=$review }
Run-BackupAction
Check ($view.ConfirmAction -and !$requests.Action) 'ask before replacing conflicts'
Check ($details.ChangeFiles.ItemsSource[0] -eq 'Conflict   example.ini') 'review names relative destination'
Close-Confirm
Check (!$details.ChangeFiles.ItemsSource) 'clear review names on cancel'
Check (!$view.ConfirmAction -and !$details.ConfirmMessage.Text -and !$requests.Action) 'cancel clears destination'
$view.Masked=$true
Run-BackupAction
Check (!$view.ConfirmAction) 'masked repair does not reveal paths'
$view.Masked=$false
Run-BackupAction
$shared.Backup.Snapshot=$shared.Backup.Snapshot.Clone()
& $view.ConfirmAction
Check (!$requests.Action) 'new snapshot invalidates approval'
Close-Confirm
Run-BackupAction
$accept=$view.ConfirmAction
Close-Confirm
& $accept
Check ($requests.Action -eq 'Repair' -and [object]::ReferenceEquals($requests.Review,$shared.Backup.Snapshot)) 'approval belongs to the reviewed snapshot'

Initialize-BackupEngine
foreach ($n in 1..40) { [PortSyncLocal.Diagnostics]::Record('Poll',[IO.IOException]::new('private sample 127.0.0.1')) }
$log=[PortSyncLocal.Diagnostics]::Snapshot()
Check ($log.Length -eq 32 -and !($log -match 'private|127\.0') -and $log[0] -match 'Poll  IOException  0x') 'bounded redaction'
[PortSyncLocal.Diagnostics]::Clear()
$folder=Join-Path ([IO.Path]::GetTempPath()) ('PortSync-'+[guid]::NewGuid().ToString('N'))
$null=[IO.Directory]::CreateDirectory($folder)
$service=$null
$stop=[Threading.ManualResetEvent]::new($false)
$bus=[hashtable]::Synchronized(@{Wake=[Threading.AutoResetEvent]::new($false);Request=$null;Reply=$null;Snapshot=$null;Cancel=$false;Failed=$false})
try {
    Check ([PortSyncBackup.CopyJob]::PickerStart($folder,$true) -eq $folder) 'local picker start'
    Check (![PortSyncBackup.CopyJob]::PickerStart('relative',$false)) 'relative path ignored'
    Check (![PortSyncBackup.CopyJob]::PickerStart((Join-Path $folder 'missing'),$true)) 'missing path ignored'
    $service=Start-BackupService $bus $stop $folder
    foreach ($action in 'Run','Discard','Repair','Run') {
        $bus.Commands.Enqueue(@{Action=$action})
    }
    $null=$bus.Wake.Set()
    foreach ($action in 'Run','Repair','Run') {
        $timer=[Diagnostics.Stopwatch]::StartNew()
        while ($bus.Responses.IsEmpty -and !$bus.Failed -and $timer.Elapsed.TotalSeconds -lt 8) { Start-Sleep -Milliseconds 25 }
        $reply=$null
        Check ($bus.Responses.TryDequeue([ref]$reply) -and $reply.Code -eq 'Off') "disabled worker acknowledges $action"
    }
    Check ([IO.Directory]::GetFileSystemEntries($folder).Length -eq 0) 'no profile or backup created while off'
} finally {
    $null=$stop.Set()
    Close-BackupService $service $bus
    $stop.Dispose()
    [IO.Directory]::Delete($folder,$true)
}
Write-Host "PASS: $script:passed tray action checks."
