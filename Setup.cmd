@echo off
setlocal DisableDelayedExpansion
rem Use the built-in Windows modules even when launched from PowerShell 7.
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
set "PPS_SCRIPT=%~dp0qBitKeep.ps1"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command ^
 "$ErrorActionPreference='Stop';" ^
 "$scriptFile=$env:PPS_SCRIPT;" ^
 "$expected='1D3D3F41492B278B6A95F824BDC887EE37895F077E21FFFD142A66F07ED1EED2';" ^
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
