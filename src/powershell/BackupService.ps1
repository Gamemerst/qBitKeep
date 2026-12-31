function Start-BackupService {
    param($Bus,$Stop,$Root)
    $shell=$null
    try {
        if (!$Bus.ContainsKey('Commands')) {
            $Bus.Commands=[Collections.Concurrent.ConcurrentQueue[object]]::new()
            $Bus.Responses=[Collections.Concurrent.ConcurrentQueue[object]]::new()
        }
        Initialize-BackupEngine
        $shell=[PowerShell]::Create()
        $code=(Get-Command Invoke-BackupLoop -CommandType Function).ScriptBlock.ToString()
        $null=$shell.AddScript($code).AddArgument($Bus).AddArgument($Stop).AddArgument($Root)
        return @{Shell=$shell;Task=$shell.BeginInvoke()}
    } catch {
        if ('PortSyncLocal.Diagnostics' -as [type]) { [PortSyncLocal.Diagnostics]::Record('Startup',$_.Exception) }
        $Bus.Failed=$true
        if ($shell) { $shell.Dispose() }
    }
}

function Close-BackupService {
    param($service,$bus)
    if ($service) {
        try { $null=$service.Shell.EndInvoke($service.Task) } catch {}
        finally { $service.Shell.Dispose() }
    }
    if ($bus -and $bus.Wake) { $bus.Wake.Dispose() }
}

