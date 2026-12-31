#Requires -Version 5.1
<#
.SYNOPSIS
Sync a forwarded VPN port to a VPN-bound qBittorrent or run local backups only.
.DESCRIPTION
See README.md for one-time setup. -Install opts in to per-user startup,
encrypted local credentials and a notification area icon. Use -Status or -Remove.
Use -Upgrade to replace an existing automatic installation and keep the login.
Right-click the tray icon for Settings. -WebUiAddress and -WebUiPort match
the listener on this PC. -PollSeconds sets the automatic check interval.
Run -PortOnly without the Web UI. -DryRun performs authenticated checks.
Watch mode uses one login and exits on API or binding errors.
#>
[CmdletBinding(DefaultParameterSetName='Sync')]
param(
    [Parameter(ParameterSetName='Setup', Mandatory=$true)][switch]$Setup,
    [Parameter(ParameterSetName='Install')][switch]$BackupOnly,
    [Parameter(ParameterSetName='Install')][string]$ClientPath,
    [Parameter(ParameterSetName='Install')][ValidateSet('PIA','PMP')][string]$NativeSource,
    [Parameter(ParameterSetName='Install')][string]$VpnGateway,
    [Parameter(ParameterSetName='Install')][ValidateSet('TorrentUPnP','WebUPnP','ReverseProxy','Clickjacking','WebUIWhitelist','WhitelistScope','CSRF','HostHeader','LocalLogin')][string[]]$SkipCheck,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$VpnAdapter,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$ForwardedPort,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][string]$PortFile,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')][ValidateRange(15,3600)][int]$PortFileMaxAge=120,
    [Parameter(ParameterSetName='Read', Mandatory=$true)][switch]$PortOnly,
    [Parameter(ParameterSetName='Sync')][switch]$DryRun,
    [Parameter(ParameterSetName='Sync')][switch]$Watch,
    [Parameter(ParameterSetName='Install', Mandatory=$true)][switch]$Install,
    [Parameter(ParameterSetName='Upgrade', Mandatory=$true)][switch]$Upgrade,
    [Parameter(ParameterSetName='Status', Mandatory=$true)][switch]$Status,
    [Parameter(ParameterSetName='Remove', Mandatory=$true)][switch]$Remove,
    [Parameter(ParameterSetName='CheckHost', Mandatory=$true)][switch]$CheckHost,
    [Parameter(ParameterSetName='Auto', Mandatory=$true)][switch]$Auto,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Install')]
    [Parameter(ParameterSetName='Upgrade')]
    [ValidateRange(1024,65535)][int]$WebUiPort = 8080,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [Alias('WebUiIP')][string]$WebUiAddress = '127.0.0.1',
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [ValidateRange(2,10)][int]$PollSeconds = 5,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Upgrade')]
    [ValidateSet('Desktop','PowerShell')][string]$WatcherHost,
    [Parameter(ParameterSetName='Sync')][Parameter(ParameterSetName='Read')]
    [ValidateRange(1,3600)][int]$TimeoutSeconds = 120
)

if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
    throw 'qBitKeep requires FullLanguage mode. Check application control policy with your administrator.'
}
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-Sync {
    param([string]$Reason,[hashtable]$AccessIssue)
    # Only local messages with known route names and numeric statuses reach the top-level handler.
    $errorInfo = [InvalidOperationException]::new("qBitKeep: $Reason")
    $errorInfo.Data['PortSync'] = $true
    if ($AccessIssue) { $errorInfo.Data['AccessIssue']=$AccessIssue }
    throw $errorInfo
}

