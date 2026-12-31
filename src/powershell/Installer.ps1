function Build-DesktopHost {
    param([string]$Source,[string]$InstallRoot)
    # Use only the built-in .NET Framework compiler and Windows PowerShell.
    $win=[Environment]::GetFolderPath('Windows')
    $compiler=Join-Path $win 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    $engine=Join-Path $win 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
    if (![IO.File]::Exists($compiler) -or ![IO.File]::Exists($engine)) {
        Stop-Sync 'Desktop host requires Windows PowerShell 5.1 and .NET Framework 4.8. Use -WatcherHost PowerShell to keep the standard host.'
    }
    $dir=Join-Path ([IO.Path]::GetDirectoryName($Source)) 'desktop'
    $cs=Join-Path $dir 'qBitKeep.cs'
    $ico=Join-Path $dir 'qBitKeep.ico'
    Initialize-BackupEngine
    $root=[PortSyncBackup.CopyJob]::PrepareBuildRoot($InstallRoot)
    $guard=[PortSyncBackup.CopyJob]::PinFolder($root,$false)
    $build=Join-Path $root ('build-'+[guid]::NewGuid().ToString('N'))
    $out=Join-Path $build 'qBitKeep.exe'
    $file=Join-Path $build 'Host.cs'
    $icon=Join-Path $build 'App.ico'
    $check=Join-Path $build 'qBitKeep.ps1'
    $folder=$scriptLock=$sourceLock=$iconLock=$hostLock=$null
    try {
        if (![IO.File]::Exists($cs) -or ![IO.File]::Exists($ico)) { Stop-Sync 'Extract the complete release including the desktop folder.' }
        if ([IO.Directory]::Exists($build)) { Stop-Sync 'Build folder already exists. Retry setup.' }
        $null=[IO.Directory]::CreateDirectory($build)
        $folder=[PortSyncBackup.CopyJob]::PinFolder($build,$false)
        $text=[IO.File]::ReadAllText($cs).Replace([string][char]13,'')
        $utf8=[Text.UTF8Encoding]::new($false)
        $memory=[IO.MemoryStream]::new($utf8.GetBytes($text),$false)
        try { $csHash=(Get-FileHash -InputStream $memory -Algorithm SHA256).Hash }
        finally { $memory.Dispose() }
        [IO.File]::Copy($ico,$icon)
        $iconLock=[PortSyncBackup.CopyJob]::OpenPrivate($icon,$false)
        if ($csHash -cne '1979FD7567D6D42CDFB5C9967D80F11A0B082747EDA4179A78BA2BD406B67ECE' -or
            (Get-FileHash -InputStream $iconLock -Algorithm SHA256).Hash -cne 'BB78A3AA49DF47A042F31DDF6FE7E2AA1DA9C5CCDE1A01EAF7BFBCD2BB7DC8CA') {
            Stop-Sync 'The desktop host source or icon does not match this release. Download the complete ZIP again.'
        }
        [IO.File]::Copy($Source,$check)
        $scriptLock=[PortSyncBackup.CopyJob]::OpenPrivate($check,$false)
        $hash=(Get-FileHash -InputStream $scriptLock -Algorithm SHA256).Hash
        if ($hash -cne (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash) { Stop-Sync 'The script changed during staging.' }
        $text=$text.Replace('__SCRIPT_HASH__',$hash).Replace('__UPSTREAM__',(Get-UpstreamName))
        $bytes=$utf8.GetBytes($text)
        $writer=[PortSyncBackup.CopyJob]::OpenPrivate($file,$true)
        try { $writer.Write($bytes,0,$bytes.Length) } finally { $writer.Dispose() }
        $sourceLock=[PortSyncBackup.CopyJob]::OpenPrivate($file,$false)
        $memory=[IO.MemoryStream]::new($bytes,$false)
        try {
            if ((Get-FileHash -InputStream $sourceLock).Hash -cne (Get-FileHash -InputStream $memory).Hash) {
                Stop-Sync 'Desktop host source changed before compilation.'
            }
        } finally { $memory.Dispose() }
        if ([IO.File]::Exists($out)) { Stop-Sync 'Unexpected file in the desktop host build folder.' }

        $null = & $compiler /nologo /noconfig /target:winexe /platform:x64 /optimize+ "/out:$out" "/win32icon:$icon" /reference:System.dll /reference:System.Core.dll /reference:System.Xml.dll "/reference:$engine" $file
        if ($LASTEXITCODE -ne 0 -or ![IO.File]::Exists($out)) {
            Stop-Sync 'The .NET Framework compiler could not build the optional host. Retry with -WatcherHost PowerShell.'
        }
        # Keep the candidate read-locked through preflight and installation capture.
        $hostLock=[PortSyncBackup.CopyJob]::OpenPrivate($out,$false)
        if ($hostLock.Length -gt 1MB) { Stop-Sync 'Unexpected desktop host size.' }
        $test=Start-Process -FilePath $out -WorkingDirectory $build -ArgumentList '-CheckHost' -PassThru
        try {
            if (!$test.WaitForExit(30000)) { Stop-Sync 'Desktop host preflight took over 30 seconds. Check application control policies.' }
            if ($test.ExitCode -eq 4) { Stop-Sync 'Desktop host refused elevated preflight (code 4). Use a regular Windows account.' }
            if ($test.ExitCode -eq 10) { Stop-Sync 'Desktop host could not find its script (code 10). Extract all files and check antivirus quarantine.' }
            if ($test.ExitCode -eq 8) { Stop-Sync 'Desktop preflight found an unsafe script path. Check file links and folder length.' }
            if ($test.ExitCode -eq 9) { Stop-Sync 'PowerShell language policy prevents running qBitKeep. Contact your administrator.' }
            if ($test.ExitCode -eq 7) {
                Stop-Sync 'The host could not load PowerShell, WPF or Windows networking commands. Check script policy and Windows components, or use -WatcherHost PowerShell.'
            }
            if ($test.ExitCode -ne 0) {
                Stop-Sync "Desktop preflight failed (code $($test.ExitCode)). See docs/guide.md or use -WatcherHost PowerShell."
            }
        } finally { $test.Dispose() }
        $memory=[IO.MemoryStream]::new()
        try {
            $hostLock.CopyTo($memory)
            return @{Bytes=$memory.ToArray();Hash=$hash}
        } finally { $memory.Dispose() }
    } finally {
        foreach ($lock in $hostLock,$scriptLock,$sourceLock,$iconLock) { if ($lock) { $lock.Dispose() } }
        try {
            if ($folder) {
                try { foreach ($part in $file,$icon,$check,$out) { if ([IO.File]::Exists($part)) { [PortSyncBackup.CopyJob]::Cleanup($part) } } }
                finally { $folder.Dispose() }
                try { [IO.Directory]::Delete($build) }
                catch { [PortSyncLocal.Diagnostics]::Record('Cleanup',$_.Exception) }
            }
        } finally { if ($guard) { $guard.Dispose() } }
    }
}


function Test-StartupLink {
    param($Paths, $Link)
    # An unrelated shortcut must never be replaced or removed. Support both
    # system PowerShell hosts, and the user's current nonstandard installation.
    if ($Paths.ContainsKey('Desktop') -and $Link.TargetPath -eq $Paths.Desktop) {
        return ($Link.WorkingDirectory -eq $Paths.Root -and $Link.Arguments -ceq '-Auto')
    }
    $hosts = @(
        [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
        [IO.Path]::Combine([Environment]::GetFolderPath('System'),'WindowsPowerShell','v1.0','powershell.exe')
        [IO.Path]::Combine([Environment]::GetFolderPath('ProgramFiles'),'PowerShell','7','pwsh.exe')
    )
    return ($Link.TargetPath -in $hosts -and $Link.WorkingDirectory -eq $Paths.Root -and
        (Test-LaunchArguments $Paths $Link.Arguments))
}

function Assert-InstallPaths {
    param($Paths)
    Initialize-BackupEngine
    $installFiles=@($Paths.Root,$Paths.Script,$Paths.Profile,$Paths.State,$Paths.Shortcut)
    if ($Paths.ContainsKey('Desktop')) { $installFiles+=$Paths.Desktop }
    foreach ($file in $installFiles) {
        if ($file -ne $Paths.Root -and [IO.Directory]::Exists([IO.Path]::GetDirectoryName($file))) {
            [PortSyncBackup.CopyJob]::CheckPrivateFile($file)
            if ([IO.File]::Exists($file)) { [PortSyncBackup.CopyJob]::OpenShared($file).Dispose() }
        }
        if ((Test-Path -LiteralPath $file) -and
            ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint)) {
            Stop-Sync 'Unexpected link in the install folder. Check the paths manually.'
        }
    }
    if ([IO.File]::Exists($Paths.Shortcut)) {
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        if (!(Test-StartupLink $Paths $link)) {
            Stop-Sync 'A different shortcut uses this name. Inspect shell:startup before continuing.'
        }
    }
}

function Test-LaunchArguments {
    param($Paths, [string]$Arguments)
    # Allow in-place upgrades from the earlier minimized automatic watcher.
    $legacy = '-NoLogo -NoProfile -NonInteractive -WindowStyle Minimized -File "' + $Paths.Script + '" -Auto'
    return ($Arguments -eq $legacy -or $Arguments -eq (Get-LaunchArguments $Paths))
}

function Get-LaunchArguments {
    param($Paths)
    return '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -File "' + $Paths.Script + '" -Auto'
}

function Write-StartupLink {
    param($Paths, [string]$ShellPath)
    $shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
    $shortcut.TargetPath = $ShellPath
    $shortcut.Arguments = if ($Paths.ContainsKey('Desktop') -and $ShellPath -eq $Paths.Desktop) { '-Auto' } else { Get-LaunchArguments $Paths }
    $shortcut.WorkingDirectory = $Paths.Root
    $shortcut.Description = 'qBitKeep tray icon and automatic port sync for qBittorrent.'
    $shortcut.WindowStyle = 7
    $shortcut.Save()
    if (![IO.File]::Exists($Paths.Shortcut)) { Stop-Sync 'Could not create the Startup shortcut.' }
    $saved = (New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
    if (!(Test-StartupLink $Paths $saved) -or $saved.TargetPath -ne $ShellPath) {
        Stop-Sync 'Windows did not save the expected Startup shortcut.'
    }
}

function Get-SetupHost {
    $shellPath = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    if ([IO.Path]::GetFileName($shellPath) -notin @('powershell.exe','pwsh.exe')) {
        Stop-Sync 'Run setup in the standard PowerShell console.'
    }
    if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Sync 'Use a normal, non-administrator PowerShell window.'
    }
    return $shellPath
}

function Assert-TrayLayout {
    # Load the actual Windows controls on a fresh STA before changing any files.
    # Only the built-in layouts are passed to the loader. No login or API calls.
    $space=[RunspaceFactory]::CreateRunspace()
    $shell=[PowerShell]::Create()
    try {
        $space.ApartmentState='STA'
        $space.ThreadOptions='ReuseThread'
        $space.Open()
        $shell.Runspace=$space
        $probe={
            param([string]$Layout,[string]$MenuLayout)
            $ErrorActionPreference='Stop'
            Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
            $window=[Windows.Markup.XamlReader]::Parse($Layout)
            try {
                $window.Width=572
                foreach ($name in 'ContentArea','Preferences','Vault','Plan','Recovery','Health') {
                    $panel=$window.FindName($name)
                    $panel.Visibility='Visible'
                    $window.Measure([Windows.Size]::new(572,800))
                    $panel.Visibility='Collapsed'
                }
            } finally { $window.Close() }
            $menuWindow=[Windows.Markup.XamlReader]::Parse($MenuLayout)
            try {
                $menuWindow.Measure([Windows.Size]::new(224,500))
                return $true
            } finally { $menuWindow.Close() }
        }
        $null=$shell.AddScript($probe.ToString()).AddArgument((Get-TrayLayout)).AddArgument((Get-TrayMenuLayout))
        $result=$shell.Invoke()
        if ($shell.HadErrors -or $result.Count -ne 1 -or !$result[0]) { throw 'Layout check failed' }
    } catch {
        $reason=$_.Exception
        $where=''
        while ($reason) {
            if ($reason.PSObject.Properties['LineNumber'] -and $reason.LineNumber -gt 0) {
                $where=" at layout line $($reason.LineNumber)"
            }
            $reason=$reason.InnerException
        }
        Stop-Sync "Windows could not load the tray layout$where. No installation files changed."
    } finally { $shell.Dispose(); $space.Dispose() }
}

function Wait-TrayReady {
    param($Paths)
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -le 25) {
        try { $last = Get-WatchState $Paths }
        catch [IO.IOException] { Start-Sleep -Milliseconds 250; continue }
        if ($last -match '^(Login rejected\. )?Host exit [0-9]+\.') { Stop-Sync $last }
        if ($last -like 'Tray or watcher error.*' -or $last -like 'Cannot open the saved login.*') { return $false }
        if ($last -and $last -notin @('Starting.','Login rejected. Starting.') -and (Test-Watcher $Paths)) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

function Install-Watcher {
    param($Paths, [int]$Port, [string]$Source, [switch]$KeepLogin, [hashtable]$Changes=@{}, [string]$HostChoice)
    Assert-InstallPaths $Paths
    if ([IO.File]::Exists($Paths.Legacy)) {
        Stop-Sync 'Inspect the original VBS launcher in shell:startup and remove it before installing.'
    }
    $shellPath = Get-SetupHost
    Assert-TrayLayout
    $wasDesktop=$false
    if ($Paths.ContainsKey('Desktop') -and [IO.File]::Exists($Paths.Shortcut)) {
        $oldLink=(New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        $wasDesktop=$oldLink.TargetPath -eq $Paths.Desktop
    }
    $useDesktop=($HostChoice -eq 'Desktop' -or (!$HostChoice -and $wasDesktop))
    if ($useDesktop -and !$wasDesktop -and [IO.File]::Exists($Paths.Desktop)) {
        Stop-Sync 'An unexpected desktop host is already present. Check the local installation folder.'
    }
    $compiled=if ($useDesktop) { Build-DesktopHost $Source $Paths.Root }
    if ($KeepLogin) {
        if (![IO.File]::Exists($Paths.Script) -or ![IO.File]::Exists($Paths.Profile) -or
            ![IO.File]::Exists($Paths.Shortcut)) {
            Stop-Sync 'No complete automatic installation found. Use -Install with your Web UI port.'
        }
        if ($Changes.Count -and (Get-WatchState $Paths) -like 'Login rejected.*') {
            Stop-Sync 'Upgrade without endpoint changes, then update the rejected login in Settings.'
        }
        try { $current = (Read-Login $Paths -HeaderOnly).Options }
        catch { Stop-Sync 'Cannot read the existing login. Use -Install with your Web UI port.' }
        Write-Host 'Upgrading the tray watcher. Keeping settings and any encrypted login.'
        if ($Changes.Count) {
            $values=$current.Clone()
            foreach ($key in $Changes.Keys) { $values[$key]=$Changes[$key] }
            $next=New-WatcherOptions @values
            Test-OptionChange $current $next
        }
    } else {
        if ($Changes['Source'] -eq 'Backups' -and [IO.File]::Exists($Paths.Profile)) {
            Stop-Sync 'To keep your existing login, use Pause port sync in Settings. Backup-only installation is for new profiles.'
        }
        Write-Host 'Setting up a tray watcher for this Windows account at sign-in.'
        if ($Changes['Source'] -eq 'Backups') { Write-Host 'Backups only. No Web UI login will be requested or saved.' }
        else { Write-Host 'Windows encrypts your settings and any Web UI login locally. Use -Remove to uninstall.' }
        $options=New-WatcherOptions -Port $Port @Changes
        if ($options.Address -ne '127.0.0.1' -and $options.Source -ne 'Backups') {
            Write-Warning 'Shared Web UI access uses unencrypted HTTP. Restrict Windows Firewall to the trusted VM on an isolated network. Never forward the Web UI port.'
        }
        $blob = Get-SetupLogin $Port $options
    }
    # Keep an in-memory rollback copy of only the files we will replace.
    # An upgrade with no changes leaves the encrypted profile untouched.
    $files = @($Paths.Shortcut,$Paths.Script,$Paths.State)
    if ($wasDesktop -or $useDesktop) { $files += $Paths.Desktop }
    if (!$KeepLogin -or $Changes.Count) { $files += $Paths.Profile }
    $backup = @{}
    foreach ($file in $files) {
        if ([IO.File]::Exists($file)) {
            if ([IO.FileInfo]::new($file).Length -gt 1048576) {
                Stop-Sync 'Unexpected file size in the installation. Check the existing files.'
            }
            $backup[$file] = [PortSyncBackup.CopyJob]::ReadPrivate($file,1MB)
        }
    }
    Stop-Watcher $Paths
    if ($wasDesktop) { Wait-DesktopExit $Paths }
    # Carry an existing rejection into the new watcher. It can now edit
    # credentials without first resubmitting a rejected password.
    $keepBlocked=$KeepLogin -and (Get-WatchState $Paths) -like 'Login rejected.*'
    try {
        $stage='copying the script'
        $null = [IO.Directory]::CreateDirectory($Paths.Root)
        if ([IO.Path]::GetFullPath($Source) -ine [IO.Path]::GetFullPath($Paths.Script)) {
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Script,[PortSyncBackup.CopyJob]::ReadPrivate($Source,1MB))
        }
        $launchArgs=Get-LaunchArguments $Paths
        if ($useDesktop) {
            $stage='installing the desktop host'
            if ((Get-FileHash -LiteralPath $Paths.Script).Hash -cne $compiled.Hash) { Stop-Sync 'Script changed during setup.' }
            [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Desktop,$compiled.Bytes)
            $shellPath=$Paths.Desktop
            $launchArgs='-Auto'
        } elseif ($wasDesktop -and [IO.File]::Exists($Paths.Desktop)) { [IO.File]::Delete($Paths.Desktop) }
        $stage='saving the profile'
        if (!$KeepLogin) { [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Profile, $blob) }
        elseif ($Changes.Count) { Set-ProfileOptions $Paths $current $next }
        $stage='writing startup state'
        $initial=if ($keepBlocked) { 'Login rejected. Starting.' } else { 'Starting.' }
        [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.State,[Text.Encoding]::UTF8.GetBytes($initial))
        $stage='updating the shortcut'
        Write-StartupLink $Paths $shellPath
        $stage=if ($useDesktop) { 'starting the desktop host' } else { 'starting PowerShell' }
        Start-Process -FilePath $shellPath -ArgumentList $launchArgs -WorkingDirectory $Paths.Root -WindowStyle Hidden
        $stage='waiting for the tray'
        if (!(Wait-TrayReady $Paths)) { Stop-Sync 'Launch unconfirmed.' }
    } catch {
        $kind=$_.Exception.GetBaseException().GetType().Name
        if ($_.Exception.Data['PortSync'] -and $_.Exception.Message -match '(Host exit [0-9]+)\.') { $kind=$Matches[1] }
        Stop-Watcher $Paths
        if ($useDesktop) { Wait-DesktopExit $Paths }
        # A rejection found during an upgrade must still block the same login
        # after rollback. Do not silently turn retries back on.
        $rejected = $KeepLogin -and ((Get-WatchState $Paths) -like 'Login rejected.*')
        foreach ($file in $files) {
            if ($file -eq $Paths.State -and $rejected) { continue }
            if ($backup.ContainsKey($file)) { [PortSyncBackup.CopyJob]::WritePrivateAtomic($file,$backup[$file]) }
            elseif ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
        }
        if ($backup.Count) {
            Stop-Sync "Setup failed while $stage ($kind). Previous files restored. Start the old shortcut from shell:startup or sign in again."
        }
        Stop-Sync "Setup could not write files or confirm startup while $stage ($kind). Check PowerShell policy and folder permissions."
    }
    Write-Host 'qBitKeep is running in the notification area. Click for status, double-click for details or right-click for the menu.'
}

function Remove-Watcher {
    param($Paths)
    Assert-InstallPaths $Paths
    Stop-Watcher $Paths
    $backupFile=Join-Path $Paths.Root 'backup.dpapi'
    $removeFiles=@($Paths.Shortcut,$Paths.Profile,$Paths.State,$Paths.Script,$backupFile,([IO.Path]::Combine($Paths.Root,'appearance.dpapi')))
    if ($Paths.ContainsKey('Desktop') -and [IO.File]::Exists($Paths.Shortcut)) {
        $link=(New-Object -ComObject WScript.Shell).CreateShortcut($Paths.Shortcut)
        if ($link.TargetPath -eq $Paths.Desktop) { Wait-DesktopExit $Paths; $removeFiles+=$Paths.Desktop }
    }
    foreach ($file in $removeFiles) {
        if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
    }
    if ([IO.Directory]::Exists($Paths.Root) -and [IO.Directory]::GetFileSystemEntries($Paths.Root).Length -eq 0) {
        [IO.Directory]::Delete($Paths.Root)
    }
    Write-Host 'Startup and saved login removed. qBittorrent and VPN settings were left alone.'
}


