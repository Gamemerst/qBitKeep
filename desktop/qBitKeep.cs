// Optional Windows PowerShell 5.1 host compiled on the user's PC by setup.
// Only the reviewed script paired at build time can run, with one fixed action.
using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Security.Principal;
using Microsoft.PowerShell;

[assembly: AssemblyTitle("qBitKeep")]
[assembly: AssemblyProduct("qBitKeep")]
[assembly: AssemblyDescription("Port and backup watcher for qBittorrent")]
[assembly: AssemblyVersion("1.3.4.0")]

internal static class Desktop
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 1 || (args[0] != "-Auto" && args[0] != "-CheckHost")) return 2;
        try
        {
            string root = AppDomain.CurrentDomain.BaseDirectory;
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string installed = Path.Combine(local, "qBitKeep");
            string legacy = Path.Combine(local, "__UPSTREAM__-Hardened");
            bool upgrading = String.Equals(root.TrimEnd('\\'), legacy, StringComparison.OrdinalIgnoreCase);
            string path = Path.Combine(root, upgrading ? "__UPSTREAM__.ps1" : "qBitKeep.ps1");
            using (var input = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            {
                string digest = BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
                if (digest != "__SCRIPT_HASH__") return 3;
                var state = InitialSessionState.CreateDefault();
                state.AuthorizationManager = new PSAuthorizationManager("Microsoft.PowerShell");
                using (Runspace runspace = RunspaceFactory.CreateRunspace(state))
                using (PowerShell engine = PowerShell.Create())
                {
                    runspace.Open();
                    engine.Runspace = runspace;
                    if (args[0] == "-CheckHost")
                    {
                        var check = engine.AddCommand(path).AddParameter("CheckHost").Invoke();
                        return !engine.HadErrors && check.Count == 1 &&
                            check[0].ToString() == "Host ready" ? 0 : 7;
                    }
                    using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                    {
                        if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) return 4;
                    }
                    if (!upgrading && !String.Equals(root.TrimEnd('\\'), installed, StringComparison.OrdinalIgnoreCase)) return 5;
                    engine.AddCommand(path).AddParameter("Auto").Invoke();
                    return engine.HadErrors ? 6 : 0;
                }
            }
        }
        catch (Exception) { return 1; }
    }
}
