function Initialize-TrayGraphics {
    Initialize-BackupEngine

}

function Get-TrayArtwork {
    param([bool]$Verified=$false,[int]$Size=16)
    Initialize-TrayGraphics
    return ,([PortSyncDesktop.Native]::Artwork($Verified,$Size))
}

