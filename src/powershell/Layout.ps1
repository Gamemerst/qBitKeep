function Get-TrayLayout {
    # Fixed markup only. All runtime data is assigned to Text properties.
    # bundle: Tray.xaml
    return @'
# embed Tray.xaml
'@
}

function Get-TrayMenuLayout {
    # Fixed WPF context menu markup. Zero runtime data interpolated into XAML.
    # bundle: Menu.xaml
    return @'
# embed Menu.xaml
'@
}

function Get-TrayTip {
    param([string]$Message)
    $tip = 'qBitKeep - ' + ($Message -replace '^qBitKeep: ','')
    if ($tip.Length -gt 63) { return $tip.Substring(0,60) + '...' }
    return $tip
}

