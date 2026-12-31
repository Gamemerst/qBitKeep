#Requires -Version 5.1
# Exercises Windows APIs in a temporary directory with dummy data.
# No Startup folder writes, API logins or real credentials. Builds and checks the optional host.
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
Assert-Platform
Assert-TrayLayout
$stage=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) ('qBitKeep-Test-'+[guid]::NewGuid())
try {
    $elevated=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    $savedModules=$env:PSModulePath
    $build=$null
    try {
        # The child must rebuild the 5.1 path without relying on an inherited path.
        $null=Get-Command Get-FileHash,Start-Process -ErrorAction Stop
        $env:PSModulePath=$stage
        $build=Build-DesktopHost (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1') $stage
        if ($elevated) { throw 'Elevated desktop host accepted a script' }
    } catch {
        if (!$elevated -or $_.Exception.Message -notlike '*refused elevated preflight (code 4)*') { throw }
        'PASS elevated host refused preflight. Non-elevated preflight needs a standard desktop.'
    } finally { $env:PSModulePath=$savedModules }
    if ([IO.Directory]::GetFileSystemEntries($stage).Length) { throw 'Staged files left after compilation' }
} finally { if ([IO.Directory]::Exists($stage)) { [IO.Directory]::Delete($stage) } }
if (!$elevated -and $build.Bytes.Length -lt 1024) { throw 'Optional desktop host build failed' }
$root = Join-Path ([IO.Path]::GetTempPath()) ('PortSync test ' + [guid]::NewGuid())
$paths = @{
    Root=$root
    Script=Join-Path $root 'Example.ps1'
    Profile=Join-Path $root 'test.dpapi'
    State=Join-Path $root 'state.txt'
    Shortcut=Join-Path $root 'Test shortcut.lnk'
    Signal='Local\PortSyncTest-' + [guid]::NewGuid()
}
$stop = $null
try {
    $null = [IO.Directory]::CreateDirectory($root)
    $sample = 'username=test%2Buser&password=test+%26%2B%3D%21%25'
    $encrypted = Protect-Login ([Text.Encoding]::ASCII.GetBytes($sample)) 8181
    [IO.File]::WriteAllBytes($paths.Profile, $encrypted)
    $header=Read-Login $paths -HeaderOnly
    if ($header.Port -ne 8181 -or $header.ContainsKey('Form')) { throw 'Header-only login lookup failed' }
    $login = Read-Login $paths
    if ($login.Port -ne 8181 -or [Text.Encoding]::ASCII.GetString($login.Form) -cne $sample) { throw 'DPAPI round trip failed' }
    $next=New-WatcherOptions 18081 '*' 8 $true $false
    Set-ProfileOptions $paths $header.Options $next
    $saved=Read-Login $paths
    if ([Text.Encoding]::ASCII.GetString($saved.Form) -cne $sample -or (Get-ProfileHeader $saved.Options) -cne (Get-ProfileHeader $next)) {
        throw 'Changing encrypted settings lost credentials or preferences'
    }
    $encrypted[$encrypted.Length - 1] = $encrypted[$encrypted.Length - 1] -bxor 1
    [IO.File]::WriteAllBytes($paths.Profile, $encrypted)
    $failed = $false
    try { $null = Read-Login $paths } catch { $failed = $true }
    if (!$failed) { throw 'Damaged data accepted' }
    # Verify the real protected backup record under this Windows account.
    Initialize-BackupEngine
    # Test the effective object after opening, even if the input name differs.
    $guard=[PortSyncBackup.CopyJob].GetMethod('Verify',[Reflection.BindingFlags]'Static,NonPublic')
    $portPath=Join-Path $root 'assigned.txt'
    [IO.File]::WriteAllText($portPath,'45678')
    $lease=[PortSyncBackup.CopyJob]::ReadPort($portPath,0,120)
    if ($lease[0] -ne 45678) { throw 'Port file handle validation failed' }
    $inputFile=[IO.File]::OpenRead($portPath)
    try {
        $null=$guard.Invoke($null,@($inputFile.SafeFileHandle,$portPath.PSObject.BaseObject,$false,$false))
        $rejected=$false
        try { $null=$guard.Invoke($null,@($inputFile.SafeFileHandle,$paths.State.PSObject.BaseObject,$false,$false)) }
        catch { $rejected=$_.Exception.GetBaseException().Code -eq 'Unsafe' }
        if (!$rejected) { throw 'Mismatched final path was accepted' }
    } finally { $inputFile.Dispose() }
    $alias=Join-Path $root 'second.txt'
    $null=New-Item -ItemType HardLink -Path $alias -Target $portPath
    try {
        $rejected=$false
        try { $null=[PortSyncBackup.CopyJob]::ReadPort($alias,0,120) }
        catch { $rejected=$_.Exception.GetBaseException().Code -eq 'Unsafe' }
        if (!$rejected) { throw 'Hard-linked port file was accepted' }
    } finally { [IO.File]::Delete($alias); [IO.File]::Delete($portPath) }
    # Check the optimized Windows path against a disposable loopback listener.
    $listener=[Net.Sockets.TcpListener]::new([ipaddress]::Loopback,0)
    try {
        $listener.Start()
        $tempPort=$listener.LocalEndpoint.Port
        $rows=[PortSyncLocal.Listener]::ForPort($tempPort)
        if ($rows.Length -ne 1 -or $rows[0].OwningProcess -ne $PID -or $rows[0].LocalAddress -ne '127.0.0.1') {
            throw 'Native listener identity does not match'
        }
        $null=Get-NetTCPConnection -State Listen -LocalPort $tempPort
        $before=Measure-Command { foreach ($i in 1..10) { $null=Get-NetTCPConnection -State Listen -LocalPort $tempPort } }
        $after=Measure-Command { foreach ($i in 1..10) { $null=[PortSyncLocal.Listener]::ForPort($tempPort) } }
        Write-Host ('Listener lookup per call, CIM {0:N2} ms and native {1:N2} ms.' -f ($before.TotalMilliseconds/10),($after.TotalMilliseconds/10))
    } finally { $listener.Stop() }
    if ([PortSyncLocal.Listener]::ForPort($tempPort).Length) { throw 'Stale listener' }
    $none=New-WatcherOptions 18181 -Source Backups
    $sealed=Get-SetupLogin 18181 $none
    $decoded=[Security.Cryptography.ProtectedData]::Unprotect($sealed,$null,'CurrentUser')
    if (!(Read-LoginBytes $decoded).Options.Paused -or (Read-LoginBytes $decoded).Form) { throw 'Backups-only profile contains credentials' }
    Initialize-BackupEngine
    & {
        param($location)
        . Invoke-BackupLoop @{} $null $location -LibraryOnly
        $p=New-Plan
        $p.Folder='Private test folder'
        $h=New-History
        Save-Plan $p $h
        $p.At='07:15'
        Save-Plan $p $h
        $loaded=Read-Plan
        if ($loaded.Plan.Folder -cne $p.Folder -or $loaded.Plan.At -ne '07:15' -or $loaded.Plan.Enabled) {
            throw 'DPAPI backup settings round trip failed'
        }
        if ([Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes($profileFile)).Contains($p.Folder)) {
            throw 'Unencrypted backup path'
        }
    } $root
    $shell = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    Write-StartupLink $paths $shell
    Assert-InstallPaths $paths
    $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($paths.Shortcut)
    if ($lnk.TargetPath -ne $shell -or $lnk.WindowStyle -ne 7 -or $lnk.Arguments -ne (Get-LaunchArguments $paths)) {
        throw 'Shortcut verification failed'
    }
    if (Test-Watcher $paths) { throw 'Signal name not unique' }
    $created=$false
    $stop=[Threading.EventWaitHandle]::new($false,[Threading.EventResetMode]::ManualReset,$paths.Signal,[ref]$created)
    if (!$created -or !(Test-Watcher $paths)) { throw 'Watcher detection failed' }
    $other = Open-WatchSignal $paths
    try { $null = $other.Set() } finally { $other.Dispose() }
    if (!$stop.WaitOne(1000)) { throw 'Stop signal failed' }
    $stop.Dispose()
    $stop=$null
    if (Test-Watcher $paths) { throw 'Stale signal' }
    # Exercise WPF's actual namescope, property paths and timing without
    # showing a fake success window or waiting for a specific frame.
    Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
    $menuPreview=[Windows.Markup.XamlReader]::Parse((Get-TrayMenuLayout))
    try {
        $menuPreview.Measure([Windows.Size]::new(224,500))
        if (!$menuPreview.FindName('MenuDetails') -or !$menuPreview.FindName('MenuCopy')) { throw 'Tray menu controls missing' }
    } finally { $menuPreview.Close() }
    $preview=[Windows.Markup.XamlReader]::Parse((Get-TrayLayout))
    $pulse=$preview.Resources['VerifiedPulse']
    $warning=$preview.Resources['WarningPulse']
    $wave=$preview.FindName('PulseWave')
    $badge=$preview.FindName('PulseBadge')
    try {
        if (!$preview.Icon -or $preview.Icon.Width -le 0) { throw 'No application emblem' }
        # Run the same drawing function used by the tray on real WPF controls.
        $renderer=(Get-Command Start-Tray).ScriptBlock.Ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-PortNumber'
        },$true).Body.GetScriptBlock()
        foreach ($key in @('Port','Forwarded','Listening')) {
            $panel=@{ Window=$preview }
            $label=$panel[$key]=$preview.FindName($key)
            $ink=$panel[$key+'Ink']=$preview.FindName($key+'Ink')
            foreach ($value in @('1','80','443','8080','12345','60879','65535')) {
                & $renderer $panel $key $value
                if ($label.Text -ne $value -or $label.Opacity -ne 0 -or !$ink.Data.IsFrozen -or
                    $ink.Data.Children.Count -ne $value.Length -or $ink.Data.Bounds.IsEmpty -or
                    $ink.Data.Bounds.Right -gt $ink.Width) { throw "Port figures failed for $key" }
                $previous=$ink.Data
                & $renderer $panel $key $value
                if (![object]::ReferenceEquals($previous,$ink.Data)) { throw 'Unchanged port redrawn' }
            }
            foreach ($placeholder in @('--',(([string][char]0x2022)*5))) {
                & $renderer $panel $key '44832'
                & $renderer $panel $key $placeholder
                if ($label.Text -ne $placeholder -or $label.Opacity -ne 1 -or $ink.Data -or
                    $ink.Width -ne 1) { throw "Old port drawing retained for $key" }
            }
        }
        $preview.Measure([Windows.Size]::new(572,800))
        $preview.Arrange([Windows.Rect]::new(0,0,572,800))
        $preview.UpdateLayout()
        $pulse.Begin($preview,$true)
        $pulse.SeekAlignedToLastTick($preview,[timespan]::FromMilliseconds(350),'BeginTime')
        if ($wave.Opacity -le 0 -or $wave.RenderTransform.ScaleX -le 1 -or
            $badge.RenderTransform.ScaleY -le 1) { throw 'Verified pulse did not expand' }
        $pulse.SeekAlignedToLastTick($preview,[timespan]::FromMilliseconds(720),'BeginTime')
        $flow=$preview.FindName('Signal')
        if ($flow.Opacity -le 0 -or $flow.RenderTransform.X -le 0) { throw 'Connector did not animate' }
        $pulse.SeekAlignedToLastTick($preview,[timespan]::FromSeconds(2),'BeginTime')
        if ($wave.Opacity -ne 0 -or $badge.RenderTransform.ScaleY -ne 1) { throw 'Pulse did not settle' }
        $pulse.Remove($preview)
        $upload=$preview.Resources['CopyPulse']
        $upload.Begin($preview,$true)
        $upload.SeekAlignedToLastTick($preview,[timespan]::FromMilliseconds(620),'BeginTime')
        if ($preview.FindName('UploadArrow').RenderTransform.Y -ge -4) { throw 'Backup animation did not move' }
        $upload.Remove($preview)
        $warning.Begin($preview,$true)
        foreach ($ms in @(300,860)) {
            $warning.SeekAlignedToLastTick($preview,[timespan]::FromMilliseconds($ms),'BeginTime')
            if ($wave.Opacity -le 0 -or $badge.RenderTransform.ScaleX -le 1 -or
                $flow.Opacity -ne 0) { throw 'Warning pulse or connector incorrect' }
        }
        $warning.SeekAlignedToLastTick($preview,[timespan]::FromSeconds(2),'BeginTime')
        if ($wave.Opacity -ne 0 -or $badge.RenderTransform.ScaleY -ne 1) { throw 'Warning did not settle' }
    } finally {
        $warning.Remove($preview)
        $pulse.Remove($preview)
        $preview.Close()
    }
    $localStop=[Threading.ManualResetEvent]::new($false)
    $tray=$null
    try {
        $tray=Start-Tray $localStop
        $sample=New-WatchState
        $sample.Tunnel.Key='test'
        $sample.Tunnel.Name='ProtonVPN'
        $sample.Owner=$sample.Last='test'
        $sample.Forwarded=$sample.Listening=61000
        $sample.VerifiedAt=[datetimeoffset]::UtcNow
        $sample.Expires=$sample.VerifiedAt.AddSeconds(40)
        $tray.UI.Snapshot=New-TraySnapshot $sample 'Port verified.' 18181
        Start-Sleep -Milliseconds 1000
        $tray.UI.Snapshot=New-TraySnapshot $sample 'Test mode' 18181
        Start-Sleep -Milliseconds 1500
        $process=[Diagnostics.Process]::GetCurrentProcess()
        try {
            $baseline=$process.TotalProcessorTime.TotalMilliseconds
            $idle=[Diagnostics.Stopwatch]::StartNew()
            Start-Sleep -Seconds 6
            $process.Refresh()
            $share=100.0*($process.TotalProcessorTime.TotalMilliseconds-$baseline)/($idle.Elapsed.TotalMilliseconds*[Environment]::ProcessorCount)
            Write-Host ('Hidden tray sample with synthetic state, CPU {0:N3}% and process working set {1:N1} MB.' -f $share,($process.WorkingSet64/1MB))
        } finally { $process.Dispose() }
        if (!$tray.UI.Ready -or $tray.Task.IsCompleted) { throw 'Tray loop not running' }
    } finally {
        Close-Tray $tray $localStop
        $localStop.Dispose()
    }
    Write-Host 'PASS: current-user DPAPI, temporary shortcut, watcher signal, port drawing and masking, both WPF pulses and tray startup.'
} finally {
    if ($stop) { $stop.Dispose() }
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
}
