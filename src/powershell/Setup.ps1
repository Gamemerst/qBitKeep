function Start-SetupMenu($Source) {
    Write-Host 'qBitKeep for Windows' -ForegroundColor Cyan
    Write-Host '1   Install with Proton VPN and a local qBittorrent Web UI'
    Write-Host '2   Install for backups only'
    Write-Host '3   Upgrade and keep the current login and settings'
    Write-Host '4   Install with a fixed port from your VPN provider'
    Write-Host '5   Install with a local port file from your VPN client or helper'
    Write-Host '6   Install with Private Internet Access (piactl)'
    Write-Host '7   Install with NAT-PMP through a virtual VPN adapter'
    Write-Host 'Q   Quit'
    Write-Host 'For a VM or a different Web UI address, see docs/guide.md.'
    $choice=Read-Host 'Choose an option'
    if ($choice -notin @('1','2','3','4','5','6','7')) { return }
    $locations=Get-StartupPaths
    if ($choice -eq '3') {
        Install-Watcher $locations 0 $Source -KeepLogin
        return
    }
    Write-Host 'This installs the tray watcher for your Windows account at sign-in.'
    if ($choice -eq '2') {
        Install-Watcher $locations 8080 $Source -Changes @{Source='Backups'}
        return
    }
    $changes=@{}
    if ($choice -eq '1') {
        Write-Host 'Connect Proton VPN and bind qBittorrent to it. Enable authenticated Web UI access on 127.0.0.1.'
    } else {
        Write-Host 'Connect the VPN and bind qBittorrent to the same VPN adapter. Enable the Web UI on 127.0.0.1.'
        $name=Read-Host 'Exact Windows VPN adapter name'
        if ($choice -eq '6') { $changes=@{Source='PIA';Adapter=$name} }
        elseif ($choice -eq '7') {
            Write-Warning 'Requests incoming TCP and UDP mappings on the selected VPN gateway. Never select your LAN or home router.'
            $changes=@{Source='PMP';Adapter=$name;Gateway=(Read-Host 'Private VPN gateway IPv4');FixedPort=(Read-Host 'Requested port (Enter for dynamic assignment)')}
        } elseif ($choice -eq '4') {
            $changes=@{Source='Fixed';Adapter=$name;FixedPort=(Read-Host 'Forwarded port reserved with the VPN provider')}
        } else {
            Write-Host 'The helper must refresh the file after connection and at least once every 120 seconds.'
            $changes=@{Source='File';Adapter=$name;PortFile=(Read-Host 'Full path to the local file containing only the assigned port')}
        }
    }
    $value=Read-Host 'Web UI port [8080]'
    if (!$value) { $value='8080' }
    $options=New-WatcherOptions -Port $value @changes
    Install-Watcher $locations $options.Port $Source -Changes $changes
}

if ($MyInvocation.InvocationName -ne '.') {
    try {
        if ($Setup) {
            Assert-Platform
            Start-SetupMenu $PSCommandPath
            return
        }
        if ($CheckHost) {
            Assert-Platform
            Assert-TrayLayout
            Initialize-BackupEngine
            Initialize-TrayGraphics
            $null=Get-Command Get-NetTCPConnection,Get-NetAdapter,Get-CimInstance -ErrorAction Stop
            return 'Host ready'
        }
        if ($PSCmdlet.ParameterSetName -in @('Install','Upgrade','Status','Remove','Auto')) {
            Assert-Platform
            $locations = Get-StartupPaths
            $changes=@{}
            if ($PSBoundParameters.ContainsKey('WebUiAddress')) { $changes.Address=$WebUiAddress }
            if ($PSBoundParameters.ContainsKey('PollSeconds')) { $changes.Interval=$PollSeconds }
            if ($Install) {
                if ($BackupOnly -and ($ClientPath -or $NativeSource -or $VpnGateway -or $VpnAdapter -or $ForwardedPort -or $PortFile -or $SkipCheck)) { Stop-Sync 'Backups only needs no VPN or security exceptions.' }
                if ($BackupOnly) { $changes.Source='Backups' }
                elseif ($NativeSource) {
                    if ($PortFile -or ($NativeSource -eq 'PIA' -and ($VpnGateway -or $ForwardedPort))) { Stop-Sync 'Conflicting provider options.' }
                    $changes+=@{Source=$NativeSource;Adapter=$VpnAdapter;FixedPort=$ForwardedPort;Gateway=$VpnGateway}
                } elseif ($VpnGateway) { Stop-Sync 'Use -NativeSource PMP with the private VPN gateway.' }
                else { $changes+=(Get-PortSourceOptions $VpnAdapter $ForwardedPort $PortFile $PortFileMaxAge) }
                if ($ClientPath) {
                    $changes.ClientPath=$ClientPath
                    $changes.ClientHash=Get-ClientPin $ClientPath
                    Write-Warning "Verify this executable before trusting it with Web UI credentials. SHA-256 $($changes.ClientHash)"
                    if ((Read-Host 'Type TRUST to pin this local client') -cne 'TRUST') { Stop-Sync 'Portable installation cancelled.' }
                }
                if ($SkipCheck) {
                    $mask=0
                    $bits=@{TorrentUPnP=1;WebUPnP=2;ReverseProxy=4;Clickjacking=8;WebUIWhitelist=16;WhitelistScope=32;CSRF=64;HostHeader=128;LocalLogin=256}
                    foreach ($choice in $SkipCheck) { $mask=$mask -bor $bits[$choice] }
                    Write-Host (Get-ProtectionNotice $mask) -ForegroundColor Yellow
                    if ((Read-Host 'Type DISABLE to stop enforcing these checks') -cne 'DISABLE') { Stop-Sync 'Setup cancelled. No checks disabled.' }
                    $changes.Skip=$mask
                }
                Install-Watcher $locations $WebUiPort $PSCommandPath -Changes $changes -HostChoice $WatcherHost }
            elseif ($Upgrade) {
                if ($PSBoundParameters.ContainsKey('WebUiPort')) { $changes.Port=$WebUiPort }
                Install-Watcher $locations 0 $PSCommandPath -KeepLogin -Changes $changes -HostChoice $WatcherHost
            }
            elseif ($Remove) { Remove-Watcher $locations }
            elseif ($Status) { Show-Watcher $locations }
            elseif ($Auto) { Start-Watcher $locations }
            else { Stop-Sync 'Select an operation.' }
        } else {
            $sourceArgs=Get-PortSourceOptions $VpnAdapter $ForwardedPort $PortFile $PortFileMaxAge
            $manual=New-WatcherOptions $WebUiPort $WebUiAddress @sourceArgs -PortOnlyMode:$PortOnly
            Start-PortSync ([bool]$PortOnly) ([bool]$DryRun) ([bool]$Watch) $WebUiPort $TimeoutSeconds $WebUiAddress $manual
        }
    } catch {
        $message = 'Check the local Web UI listener, qBittorrent version, adapter, and log access. See README.md.'
        if ($_.Exception.Data['PortSync']) {
            $message = $_.Exception.Message
        }
        [Console]::Error.WriteLine($message)
        exit 1
    }
}
