#Requires -Version 5.1
# Portable deterministic checks. Test-WindowsFlow exercises native WPF and DPAPI.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'qBitKeep.ps1')
$passed=0
function Check([bool]$ok,[string]$what) {
    if (!$ok) { throw "FAILED $what" }
    $script:passed++
}
function Reject([scriptblock]$action,[string]$what) {
    $failed=$false
    try { $null=& $action } catch { $failed=$true }
    Check $failed $what
}
Initialize-TrayGraphics
$definition=(Get-Command Start-Tray).ScriptBlock.Ast.Find({
    param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-Presets'
},$true)
. ([scriptblock]::Create($definition.Extent.Text))
$presets=Get-Presets
Check ($presets.Count -eq 9 -and $presets.Contains('Tuta') -and $presets.Contains('Mullvad') -and $presets.Contains('OneDrive')) 'preset list'
$layout=[PortSyncDesktop.Palette]::Bind((Get-TrayLayout))
$menu=[PortSyncDesktop.Palette]::Bind((Get-TrayMenuLayout))
foreach ($bound in $layout,$menu) {
    $xml=[xml]$bound
    Check (!$xml.SelectSingleNode('//*[@Source or @UriSource or @NavigateUri]')) 'no URI in template'
    $names=@($xml.SelectNodes('//*[@Name]') | ForEach-Object { $_.GetAttribute('Name') })
    Check ($names.Count -eq ($names | Sort-Object -Unique).Count) 'unique fields'
}
# Artwork must come only from our bundled resources. A name is never a URI.
$keys=@(([xml]$layout).SelectNodes('//*[local-name()="DrawingImage"]') | ForEach-Object { $_.GetAttribute('x:Key') })
$adapters=@{
    'AirVPN'= 'Air'; 'Air VPN - UK'='Air'; 'ProtonVPN'='Proton'; 'PIA WireGuard'='Pia'
    'Private Internet Access'='Pia'; 'Mullvad'='Mullvad'; 'Windscribe'='Windscribe'
    'NordLynx'='Nord'; 'Surfshark'='Surfshark'; 'ExpressVPN'='Express'
    'CyberGhost'='Ghost'; 'IVPN'='Ivpn'; 'TorGuard'='TorGuard'; 'hide.me'='HideMe'
    'PrivateVPN'='Private'; 'PureVPN'='Pure'; 'AzireVPN'='Azire'; 'OVPN'='Ovpn'
    'WireGuard'='WireGuard'; 'OpenVPN'='OpenVPN'; ' '='Tunnel'
}
foreach ($adapter in $adapters.Keys) {
    $id=[PortSyncDesktop.VpnMark]::ForAdapter($adapter)
    Check ($id -ceq $adapters[$adapter] -and $keys -ccontains ('Vpn'+$id)) "local art for $adapter"
}
foreach ($test in 'My Tunnel','Olympia','NotAirVPN','<Image/>','https://example.invalid','Office WireGuard','Cafe 2') {
    $id=[PortSyncDesktop.VpnMark]::ForAdapter($test)
    Check ($id -cmatch '^Custom[0-7]#[A-F0-9]{6}$' -and $id -ceq [PortSyncDesktop.VpnMark]::ForAdapter($test.ToLowerInvariant())) 'stable custom illustration'
}
foreach ($key in @('Fixed','File')+@(0..7 | ForEach-Object { 'Custom'+$_ })) {
    Check ($keys -ccontains ('Vpn'+$key)) "embedded artwork for $key"
}
Check ([PortSyncDesktop.VpnMark]::ForAdapter('Office') -cne [PortSyncDesktop.VpnMark]::ForAdapter('Home')) 'different custom artwork'
function Luminance([string]$hex) {
    $v=0.0
    for ($i=0;$i -lt 3;$i++) {
        $x=[Convert]::ToInt32($hex.Substring(1+2*$i,2),16)/255.0
        $linear=if ($x -le .04045) { $x/12.92 } else { [math]::Pow(($x+.055)/1.055,2.4) }
        $v+=@(0.2126,0.7152,0.0722)[$i]*$linear
    }
    return $v
}
foreach ($name in @($presets.Keys)+@('000000','FFFFFF','F0FF00','0000FF','FF00FF')) {
    $colors=if ($presets.Contains($name)) { $presets[$name].Split(' ') } else { @($name)*9 }
    $palette=[PortSyncDesktop.Palette]::new([string[]]$colors)
    $palette.Define($layout)
    $palette.Define($menu)
    Check ($palette.Paints.Count -gt 80 -and !($palette.Paints.Values -cnotmatch '^#(?:[A-F0-9]{6}|[A-F0-9]{8})$')) "$name typed paint values"
    $base=Luminance $palette.Ink('141126',$false)
    $title=Luminance $palette.Ink('FAF9FF',$false)
    Check ((($title+.05)/($base+.05)) -ge 7) "$name title contrast"
    foreach ($label in '55F2BF','FF859F','C4BDDD','ADA6C9') {
        $text=Luminance $palette.Ink($label,$false)
        Check ((($text+.05)/($base+.05)) -ge 4.5) "$name status or label contrast"
    }
    if ($name -ne 'Proton') {
        $button=Luminance $palette.Ink('8362FF',$false)
        Check ((1.05/($button+.05)) -ge 4.5) "$name custom primary contrast"
    }
}
foreach ($bad in '1','GG2222','FFFFFF00','FFFFFF ','#FFFFFF','{Binding}','<Image>') {
    Reject { [PortSyncDesktop.Palette]::new([string[]](@($bad)*9)) } 'invalid custom color'
}
foreach ($zoom in 1,1.25,1.5,1.75,2,2.25,2.5,3) {
    foreach ($desktop in @(@(800,600),@(1024,768),@(1366,768),@(1920,1080),@(1080,1920),@(2560,1440),@(3840,2160))) {
        $w=$desktop[0]/$zoom
        $h=$desktop[1]/$zoom-48
        foreach ($panel in @(@(572,492),@(404,302),@(224,374))) {
            $fit=[PortSyncDesktop.Palette]::Fit($w,$h,$panel[0],$panel[1])
            Check ($fit -gt 0 -and $fit -le 1 -and $fit*$panel[0] -le $w-31 -and $fit*$panel[1] -le $h-31) "fit $desktop at $zoom"
        }
    }
    $size=[int](16*$zoom)
    foreach ($state in 0,1,2,3,4,5) {
        $ink=if ($state%2) { 0x010101 } else { 0xEFDCDC }
        $icon=[PortSyncDesktop.Native]::Artwork(($state -eq 5),$size,($state%5),$ink)
        $baseIcon=[PortSyncDesktop.Native]::Artwork(($state -eq 5),$size,($state%5))
        $changed=$false
        for ($i=62;$i -lt 62+4*$size*$size;$i+=4) {
            if ($icon[$i+3] -ne $baseIcon[$i+3]) { throw 'Shape changed' }
            if ($icon[$i] -ne $baseIcon[$i]) { $changed=$true }
        }
        Check ($changed -and $icon[6] -eq $size) "custom tray artwork $state at $size"
    }
}
foreach ($path in '\\server\share\picture.png','\\?\C:\temp\abc.jpg','https://example.invalid/image.jpg','folder\pic.png','C:\photo.png:alternate','C:\abc\..\pic.png') {
    Check (![PortSyncDesktop.Pictures]::Local($path,$true)) 'nonlocal or ambiguous photo'
}
Reject { [PortSyncDesktop.Pictures]::Bounds([byte[]]::new(256)) } 'nonimage data'
$header=[byte[]](137,80,78,71,13,10,26,10,0,0,0,13,73,72,68,82,0,0,16,0,0,0,8,0,8,2,0,0,0,0,0,0)
Check (([PortSyncDesktop.Pictures]::Bounds($header) -join 'x') -eq '4096x2048') 'PNG dimensions'
$deep=$header.Clone()
$deep[24]=16
$deep[25]=6
Check (([PortSyncDesktop.Pictures]::Bounds($deep) -join 'x') -eq '4096x2048') '16-bit RGBA PNG'
$deep[25]=3
Reject { [PortSyncDesktop.Pictures]::Bounds($deep) } 'invalid 16-bit palette'
$header[22]=20
Reject { [PortSyncDesktop.Pictures]::Bounds($header) } 'oversized image'
$header[16]=1
Reject { [PortSyncDesktop.Pictures]::Bounds($header) } 'oversized width'
$jpeg=[byte[]](255,216,255,224,0,4,0,0,255,192,0,17,8,0,100,0,240,3,1,34,0,2,17,1,3,17,1,255,217,0,0,0)
Check (([PortSyncDesktop.Pictures]::Bounds($jpeg) -join 'x') -eq '240x100') 'JPEG dimensions'
$jpeg[5]=1
Reject { [PortSyncDesktop.Pictures]::Bounds($jpeg) } 'invalid segment length'
Write-Host "PASS: $passed appearance checks."
