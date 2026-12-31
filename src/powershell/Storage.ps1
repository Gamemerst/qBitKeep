function Initialize-BackupEngine {
    if ('PortSyncBackup.CopyJob' -as [type]) { return }
    # bundle: Storage.cs
    $compilerOptions=@{}
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $compilerOptions.ReferencedAssemblies=@('System.dll','System.Core.dll','System.Xml.dll','System.Runtime.Serialization.dll')
    }
    Add-Type @compilerOptions -TypeDefinition @'
# embed Storage.cs
'@
}

# This script block runs in a dedicated runspace. It is given no Web UI
# session, login or Proton credentials. The only persistent state is DPAPI.
