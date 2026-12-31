@echo off
setlocal DisableDelayedExpansion
rem Use the built-in Windows modules even when launched from PowerShell 7.
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
set "PPS_SCRIPT=%~dp0qBitKeep.ps1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command ^
 "$ErrorActionPreference='Stop';" ^
 "if($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage'){ throw 'qBitKeep requires FullLanguage mode. Contact your administrator.' };" ^
 "$scriptFile=$env:PPS_SCRIPT;" ^
 "$expected='DC2EDC3FDC55A2A8C46FF01AB54D487854614F2AE55B8C0199F5F257F0879F3D';" ^
 "if((Get-FileHash -LiteralPath $scriptFile -Algorithm SHA256).Hash -ne $expected){ throw 'Script hash mismatch. Stop and verify your download.' };" ^
 "$policy=Get-ExecutionPolicy;" ^
 "if($policy -in 'AllSigned','Restricted'){ throw 'Windows policy blocks this unsigned release. See docs/guide.md.' };" ^
 "if($policy -eq 'RemoteSigned' -and (Get-Item -LiteralPath $scriptFile -Stream Zone.Identifier -ErrorAction SilentlyContinue)){" ^
 "  Write-Host 'Windows marked the verified script as downloaded. Review the source and ZIP checksum first.';" ^
 "  if((Read-Host 'Type UNBLOCK to unblock only qBitKeep.ps1, or press Enter to quit') -cne 'UNBLOCK'){ exit 0 };" ^
 "  Unblock-File -LiteralPath $scriptFile -ErrorAction Stop;" ^
 "};" ^
 "if((Get-FileHash -LiteralPath $scriptFile -Algorithm SHA256).Hash -ne $expected){ throw 'The script changed. Setup stopped.' };" ^
 "& $scriptFile -Setup"
set "result=%errorlevel%"
echo.
pause
exit /b %result%
