function Get-StartupPaths {
    $base = [Environment]::GetFolderPath('LocalApplicationData')
    $startup = [Environment]::GetFolderPath('Startup')
    if (!$base -or !$startup -or ![IO.Directory]::Exists($startup)) {
        Stop-Sync 'Windows user folders are unavailable.'
    }
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Resolve-WatcherPaths $base $startup $sid
}

# Match the upstream launcher to prevent two watchers from running at sign-in.
function Get-UpstreamName { return 'ProtonPortSync' }

function Resolve-WatcherPaths([string]$base,[string]$startup,[string]$sid) {
    # Upgrade in place. Keep one startup entry, one profile and the existing rollback path.
    $upstream=Get-UpstreamName
    $old=Join-Path $base "$upstream-Hardened"
    $oldLink=Join-Path $startup "$upstream Hardened.lnk"
    $root=Join-Path $base 'qBitKeep'
    $shortcut=Join-Path $startup 'qBitKeep.lnk'
    $name='qBitKeep'
    if ([IO.File]::Exists($oldLink) -or [IO.File]::Exists((Join-Path $old 'login.dpapi'))) {
        if ([IO.File]::Exists($shortcut) -or [IO.File]::Exists((Join-Path $root 'login.dpapi'))) {
            Stop-Sync 'Both qBitKeep and an older installation exist. Check Startup and preserve both profiles before continuing.'
        }
        $root=$old
        $shortcut=$oldLink
        $name=$upstream
    }
    return @{
        Root = $root
        Script = Join-Path $root "$name.ps1"
        Desktop = Join-Path $root "$name.exe"
        Profile = Join-Path $root 'login.dpapi'
        State = Join-Path $root 'state.txt'
        Shortcut = $shortcut
        Legacy = Join-Path $startup "$upstream.vbs"
        Signal = "Local\$upstream-Hardened-$sid"
    }
}

function New-WatcherOptions {
    param([string]$Port,[string]$Address='127.0.0.1',[string]$Interval='5',[bool]$Hide=$false,[bool]$Motion=$true,[bool]$Alerts=$true,
        [string]$Source='Proton',[string]$Adapter='',[string]$FixedPort='0',[string]$PortFile='',
        [string]$MaxAge='120',[ValidateRange(0,511)][int]$Skip=0,[bool]$Paused=$false,[switch]$PortOnlyMode,
        [string]$ClientPath='', [string]$ClientHash='', [bool]$Restart=$false, [bool]$Rebind=$false, [string]$Gateway='')
    if ($Port -cnotmatch '\A[1-9][0-9]{3,4}\z' -or [int]$Port -lt 1024 -or [int]$Port -gt 65535) {
        Stop-Sync 'Enter the Web UI port as a number from 1024 to 65535.'
    }
    if ($Interval -cnotmatch '\A(?:[2-9]|10)\z') { Stop-Sync 'Enter a check interval from 2 to 10 seconds.' }
    if ($Source -cnotin @('Proton','Fixed','File','Backups','PIA','PMP')) { Stop-Sync 'Choose a supported port source.' }
    if ($Source -in @('Fixed','File','PIA','PMP')) {
        if (!$Adapter -or $Adapter.Length -gt 128 -or $Adapter.Trim() -cne $Adapter -or $Adapter -match '[\p{Cc}\p{Cf}]') {
            Stop-Sync 'Enter the exact Windows name of your VPN network adapter.'
        }
    } else { $Adapter='' }
    if ($Source -eq 'PMP' -and (!$FixedPort -or $FixedPort -ceq '0')) {
        $FixedPort=0
    } elseif ($Source -in 'Fixed','PMP') {
        if ($FixedPort -cnotmatch '\A[1-9][0-9]{3,4}\z' -or [int]$FixedPort -lt 1024 -or [int]$FixedPort -gt 65535) {
            Stop-Sync 'Enter the fixed port assigned by your VPN, from 1024 to 65535.'
        }
        if (!$PortOnlyMode -and [int]$Port -eq [int]$FixedPort) { Stop-Sync 'Choose different ports for the Web UI and the VPN forward.' }
    } else { $FixedPort=0 }
    if ($Source -ne 'PMP') { $Gateway='' }
    if ($Source -eq 'File') {
        Validate-PortPath $PortFile
        if ($MaxAge -cnotmatch '\A[1-9][0-9]{1,3}\z' -or [int]$MaxAge -lt 15 -or [int]$MaxAge -gt 3600) {
            Stop-Sync 'The provider file expiry must be 15 to 3600 seconds.'
        }
    } elseif ($Source -eq 'PMP') {
        $PortFile=''
        if (!(Test-PmpGateway $Gateway)) { Stop-Sync 'Enter the private IPv4 address of the NAT-PMP gateway inside your VPN tunnel.' }
        $MaxAge=120
    } else { $PortFile=''; $MaxAge=120 }
    if ($ClientPath -or $ClientHash) {
        if ($ClientPath -notmatch '\A[A-Za-z]:\\.+\\qbittorrent\.exe\z' -or $ClientPath.Length -gt 248 -or $ClientHash -cnotmatch '\A[A-F0-9]{64}\z') {
            Stop-Sync 'Invalid portable client pin. Reinstall with the trusted local executable.'
        }
        if ($Restart) { Stop-Sync 'Automatic restart is only supported for the standard installation.' }
    }
    Initialize-BackupEngine
    if (($Skip -band [int][PortSyncLocal.WebExceptionFlags]::WhitelistScope) -and !($Skip -band [int][PortSyncLocal.WebExceptionFlags]::WebUIWhitelist)) { Stop-Sync 'WhitelistScope also requires WebUIWhitelist.' }
    if ($Source -eq 'Backups') { $Paused=$true; $Skip=0 }
    return @{Port=[int]$Port; Address=(ConvertTo-WebBinding $Address); Interval=[int]$Interval; Hide=$Hide; Motion=$Motion; Alerts=$Alerts
        Source=$Source;Adapter=$Adapter;FixedPort=[int]$FixedPort;PortFile=$PortFile;MaxAge=[int]$MaxAge;Skip=$Skip;Paused=$Paused
        Gateway=$Gateway;ClientPath=$ClientPath;ClientHash=$ClientHash;Restart=$Restart;Rebind=$Rebind}
}

function Get-ProfileHeader($Options) {
    # One bounded, versioned JSON object followed by a newline and the login form.
    # Canonical ASCII envelope keeps credential delimiters unambiguous.
    $fields=[ordered]@{}
    foreach ($key in 'Port','Address','Interval','Hide','Motion','Alerts','Source','Adapter','FixedPort',
        'PortFile','Gateway','MaxAge','Skip','Paused','ClientPath','ClientHash','Restart','Rebind') {
        $fields[$key]=$Options[$key]
    }
    $json=ConvertTo-Json $fields -Compress -Depth 2
    return 'v6|'+[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
}

# Read-only migration checks for the old pipe-delimited formats.
function Get-LegacyHeader {
    param($Options)
    if ($Options['ClientPath'] -or $Options['Restart'] -or $Options['Rebind']) {
        $basic=$Options.Clone()
        $basic.Restart=$basic.Rebind=$false
        $basic.ClientHash=$basic.ClientPath=''
        $pathText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Options.ClientPath))
        return (@('v5',$pathText,$Options.ClientHash,[int]$Options.Restart,[int]$Options.Rebind,(Get-LegacyHeader $basic)) -join '|')
    }
    if ($Options['Source'] -and ($Options.Source -ne 'Proton' -or $Options.Paused -or $Options.Skip)) {
        $adapterText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Options.Adapter))
        $pathText=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($(if ($Options.Source -eq 'PMP') { $Options.Gateway } else { $Options.PortFile })))
        return (@('v4',$Options.Port,$Options.Address,$Options.Interval,[int]$Options.Hide,[int]$Options.Motion,
            [int]$Options.Alerts,$Options.Source,$adapterText,$Options.FixedPort,$pathText,$Options.MaxAge,
            $Options.Skip,[int]$Options.Paused) -join '|')
    }
    $header='v2|{0}|{1}|{2}|{3}|{4}' -f $Options.Port,$Options.Address,$Options.Interval,[int]$Options.Hide,[int]$Options.Motion
    if ($Options.ContainsKey('Alerts') -and !$Options.Alerts) { return 'v3'+$header.Substring(2)+'|0' }
    return $header
}

function Protect-ProfileBytes {
    param([byte[]]$Bytes)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    return ,([Security.Cryptography.ProtectedData]::Protect($Bytes, $null, 'CurrentUser'))
}

function Protect-Login {
    param([byte[]]$Form, [int]$Port, $Options)
    if (!$Options) { $Options=New-WatcherOptions $Port }
    $prefix=[Text.Encoding]::UTF8.GetBytes((Get-ProfileHeader $Options) + "`n")
    $bytes=[byte[]]::new($prefix.Length+$Form.Length)
    $prefix.CopyTo($bytes,0)
    $Form.CopyTo($bytes,$prefix.Length)
    try { return ,(Protect-ProfileBytes $bytes) }
    finally { [Array]::Clear($bytes, 0, $bytes.Length) }
}

function Read-LoginBytes {
    param([byte[]]$Plain, [switch]$HeaderOnly)
    # Check field boundaries without materializing the form during startup or edits.
    $split = [Array]::IndexOf($Plain,[byte]10)
    $amp = [Array]::IndexOf($Plain,[byte]38)
    $none=($split -gt 0 -and $Plain.Length -eq $split+1)
    if ($split -lt 4 -or $split -gt 8192 -or (!$none -and ($amp -lt ($split + 11) -or $Plain.Length -lt ($amp + 11) -or
        [Array]::LastIndexOf($Plain,[byte]38) -ne $amp -or
        [Array]::LastIndexOf($Plain,[byte]10) -ne $split -or $Plain -contains [byte]13 -or
        [Text.Encoding]::ASCII.GetString($Plain, $split+1, 9) -cne 'username=' -or
        [Text.Encoding]::ASCII.GetString($Plain, $amp, 10) -cne '&password='))) {
        Stop-Sync 'Invalid saved login. Run -Install again.'
    }
    $header=[Text.Encoding]::ASCII.GetString($Plain,0,$split)
    try {
        if ($header.StartsWith('v6|')) {
            Initialize-BackupEngine
            $values=[PortSyncLocal.ProfileHeader]::Decode($header)
            $options=New-WatcherOptions @values
            # Reject ignored fields or coerced values. JSON order and escaping
            # depend on the host, so compare the decoded scalars.
            foreach ($field in $values.Keys) {
                if (![object]::Equals($values[$field],$options[$field])) { throw 'Bad profile' }
            }
        } else {
            $originalHeader=$header
            $extras=@{}
            if ($header.StartsWith('v5|')) {
                $prefix=$header -csplit '\|',6
                if ($prefix.Length -ne 6) { throw 'Bad profile' }
                $extras=@{ClientPath=[Text.UTF8Encoding]::new($false,$true).GetString([Convert]::FromBase64String($prefix[1]))
                    ClientHash=$prefix[2];Restart=$prefix[3] -ceq '1';Rebind=$prefix[4] -ceq '1'}
                $header=$prefix[5]
            }
            if ($header.StartsWith('v4|')) {
                $fields=$header.Split([char]124)
                if ($fields.Length -ne 14) { throw 'Bad profile' }
                $utf=[Text.UTF8Encoding]::new($false,$true)
                $nic=$utf.GetString([Convert]::FromBase64String($fields[8]))
                $path=$utf.GetString([Convert]::FromBase64String($fields[10]))
                $gateway=if ($fields[7] -eq 'PMP') { $path } else { '' }
                $options=New-WatcherOptions $fields[1] $fields[2] $fields[3] ($fields[4] -eq '1') ($fields[5] -eq '1') ($fields[6] -eq '1') $fields[7] $nic $fields[9] $path $fields[11] $fields[12] ($fields[13] -eq '1') -Gateway $gateway
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } elseif ($header -cmatch '\A[0-9]{4,5}\z') {
                # Original port-only header. Preserve the loopback-only default.
                $options=New-WatcherOptions $header
            } elseif ($header -cmatch '\Av3\|([0-9]+)\|([0-9.*]+)\|([0-9]+)\|([01])\|([01])\|0\z') {
                $options=New-WatcherOptions $Matches[1] $Matches[2] $Matches[3] ($Matches[4] -eq '1') ($Matches[5] -eq '1') $false
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } elseif ($header -cmatch '\Av2\|([0-9]+)\|([0-9.*]+)\|([0-9]+)\|([01])\|([01])\z') {
                $options=New-WatcherOptions $Matches[1] $Matches[2] $Matches[3] ($Matches[4] -eq '1') ($Matches[5] -eq '1')
                if ((Get-LegacyHeader $options) -cne $header) { throw 'Bad profile' }
            } else { throw 'Bad profile' }
            if ($extras.Count) {
                foreach ($field in $extras.Keys) { $options[$field]=$extras[$field] }
                $options=New-WatcherOptions @options
                if ((Get-LegacyHeader $options) -cne $originalHeader) { throw 'Bad profile' }
            }
        }
    } catch { Stop-Sync 'Invalid saved Web UI settings. Run -Install again.' }
    if ((!$none -and $options.Source -eq 'Backups') -or
        ($none -and $options.Source -ne 'Backups' -and !($options.Skip -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin))) { Stop-Sync 'Invalid saved login. Run -Install again.' }
    $login = @{ Port=$options.Port; Options=$options }
    if (!$HeaderOnly) {
        $login.Form=[byte[]]::new($Plain.Length-$split-1)
        [Array]::Copy($Plain,$split+1,$login.Form,0,$login.Form.Length)
    }
    return $login
}

function Read-ProfileBytes {
    param($Paths)
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    if ([IO.FileInfo]::new($Paths.Profile).Length -gt 65536) {
        Stop-Sync 'Unexpected saved login size. Run -Install again.'
    }
    Initialize-BackupEngine
    $cipher = [PortSyncBackup.CopyJob]::ReadPrivate($Paths.Profile,65536)
    return ,([Security.Cryptography.ProtectedData]::Unprotect($cipher, $null, 'CurrentUser'))
}

function Read-Login {
    param($Paths, [switch]$HeaderOnly)
    $plain=Read-ProfileBytes $Paths
    try { return Read-LoginBytes $plain -HeaderOnly:$HeaderOnly }
    finally { [Array]::Clear($plain, 0, $plain.Length) }
}

function Set-ProfileOptions {
    param($Paths,$Current,$Next)
    Assert-InstallPaths $Paths
    $plain=Read-ProfileBytes $Paths
    $updated=$null
    try {
        $prior=(Read-LoginBytes $plain -HeaderOnly).Options
        if ((Get-ProfileHeader $prior) -cne (Get-ProfileHeader $Current)) {
            Stop-Sync 'Another session changed these settings. Restart the watcher.'
        }
        $start=[Array]::IndexOf($plain,[byte]10)
        if ($start -eq $plain.Length-1 -and $Next.Source -ne 'Backups' -and !($Next.Skip -band [int][PortSyncLocal.WebExceptionFlags]::LocalLogin)) {
            Stop-Sync 'Enable login in qBittorrent and use General > Update Web UI login before requiring a saved login.'
        }
        $header=[Text.Encoding]::ASCII.GetBytes((Get-ProfileHeader $Next))
        $updated=[byte[]]::new($header.Length+$plain.Length-$start)
        [Array]::Copy($header,$updated,$header.Length)
        [Array]::Copy($plain,$start,$updated,$header.Length,$plain.Length-$start)
        $blob=Protect-ProfileBytes $updated
    } finally {
        [Array]::Clear($plain,0,$plain.Length)
        if ($updated) { [Array]::Clear($updated,0,$updated.Length) }
    }
    Write-ProtectedProfile $Paths $blob
}

function Write-ProtectedProfile($Paths,[byte[]]$blob) {
    Initialize-BackupEngine
    Assert-InstallPaths $Paths
    if ($blob.Length -gt 65536) { Stop-Sync 'Settings would exceed the saved profile size limit.' }
    # Replace the encrypted file atomically. Never write a plaintext copy.
    [PortSyncBackup.CopyJob]::WritePrivateAtomic($Paths.Profile,$blob)
}

function Get-SetupLogin {
    param([int]$Port,$Options,[Management.Automation.PSCredential]$Credentials=$null)
    if (!$Options) { $Options=New-WatcherOptions $Port }
    if ($Options.Source -eq 'Backups') { return ,(Protect-Login ([byte[]]::new(0)) $Port $Options) }
    $vpn = Get-SourceTunnel $Options
    if (!$vpn -and $Options.Source -ne 'Proton') { Stop-Sync 'Connect the selected VPN. Check its exact Windows adapter name and ensure it has one usable IPv4 address.' }
    if (!$vpn) { Stop-Sync 'For setup only, connect Proton VPN to a P2P server first.' }
    $session = New-LocalSession $Port $Options.Address
    $session.Pin=$Options
    $session.Skip=$Options.Skip
    $form=$null
    try {
        Invoke-LocalApi $session 'app/preferences' -Probe
        if ($session['Anonymous']) {
            if ($Credentials) { Stop-Sync 'This PC is exempt from login. Require login in qBittorrent before updating the saved password.' }
            $null=Get-SafePort $session $vpn
            return ,(Protect-Login ([byte[]]::new(0)) $Port $Options)
        }
        $form = if ($Credentials) { ConvertTo-LoginForm $Credentials.UserName $Credentials.Password } else { Read-LoginForm }
        Invoke-LocalApi $session 'auth/login' $form
        $null = Get-SafePort $session $vpn
        return ,(Protect-Login $form $Port $Options)
    } finally {
        if ($null -ne $form) { [Array]::Clear($form,0,$form.Length) }
        Close-LocalSession $session
    }
}

