// Optional Windows PowerShell 5.1 host compiled on the user's PC by setup.
// Only the reviewed script paired at build time can run, with one fixed action.
using System;
using System.IO;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Reflection;
using System.Security.Cryptography;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Security.Principal;
using Microsoft.PowerShell;

[assembly: AssemblyTitle("qBitKeep")]
[assembly: AssemblyProduct("qBitKeep")]
[assembly: AssemblyDescription("Port and backup watcher for qBittorrent")]
[assembly: AssemblyVersion("1.4.3.0")]

internal static class Desktop
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInfoNative
    {
        public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh,
            WriteLow, WriteHigh, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("kernel32.dll")]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfoNative info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle, StringBuilder name, uint length, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern void OutputDebugStringW(string message);

    [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    private static extern int MessageBoxW(IntPtr window, string text, string title, uint flags);

    private static string statusPath;
    private static bool automatic;

    // Update only an existing single-link local status file at a verified
    // installation. Never create files from an elevated or redirected host.
    private static void ReportFailure(int code)
    {
        if (statusPath == null) return;
        try
        {
            if ((File.GetAttributes(statusPath) & FileAttributes.ReparsePoint) != 0) return;
            using (FileStream state = File.Open(statusPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                if (!Trusted(state, statusPath) || state.Length > 4096) return;
                string previous;
                using (var text = new StreamReader(state, Encoding.UTF8, true, 1024, true))
                    previous = text.ReadToEnd();
                // Preserve the failed-login interlock across host failures.
                string prefix = previous.StartsWith("Login rejected.", StringComparison.OrdinalIgnoreCase)
                    ? "Login rejected. " : "";
                byte[] message = Encoding.UTF8.GetBytes(prefix + "Host exit " + code + ". See docs/guide.md.");
                state.Position = 0;
                state.Write(message, 0, message.Length);
                state.SetLength(message.Length);
                state.Flush(true);
            }
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
        catch (System.Security.SecurityException) { }
    }

    private static int Fail(int code, Exception error = null)
    {
        // No raw text, command lines, file names, stack traces or user identifiers.
        string line = "qBitKeep host exit " + code;
        if (error != null) line += " HRESULT 0x" + error.GetBaseException().HResult.ToString("X8");
        OutputDebugStringW(line);
        if (automatic)
        {
            ReportFailure(code);
            if (code == 4 && Environment.UserInteractive)
                MessageBoxW(IntPtr.Zero, "Run qBitKeep as your regular Windows user. Host exit 4.",
                    "qBitKeep", 0x30);
        }
        return code;
    }

    private static bool Trusted(FileStream script, string path)
    {
        FileInfoNative info;
        if (!GetFileInformationByHandle(script.SafeFileHandle, out info) || info.Links != 1 ||
            (info.Attributes & (uint)(FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0) return false;
        var final = new StringBuilder(512);
        uint count = GetFinalPathNameByHandleW(script.SafeFileHandle, final, (uint)final.Capacity, 0);
        return count > 0 && count < final.Capacity &&
            String.Equals(final.ToString(), @"\\?\" + Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase);
    }

    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length != 1 || (args[0] != "-Auto" && args[0] != "-CheckHost")) return Fail(2);
        try
        {
            automatic = args[0] == "-Auto";
            using (WindowsIdentity id = WindowsIdentity.GetCurrent())
            {
                if (new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)) return Fail(4);
            }
            // This host always loads Windows PowerShell 5.1, even when the
            // installing shell inherited PowerShell 7 or a custom module path.
            string modules = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules");
            Environment.SetEnvironmentVariable("PSModulePath", modules, EnvironmentVariableTarget.Process);
            string root = AppDomain.CurrentDomain.BaseDirectory;
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string installed = Path.Combine(local, "qBitKeep");
            string legacy = Path.Combine(local, "__UPSTREAM__-Hardened");
            bool upgrading = String.Equals(root.TrimEnd('\\'), legacy, StringComparison.OrdinalIgnoreCase);
            string path = Path.Combine(root, upgrading ? "__UPSTREAM__.ps1" : "qBitKeep.ps1");
            if (automatic && !upgrading && !String.Equals(root.TrimEnd('\\'), installed, StringComparison.OrdinalIgnoreCase))
                return Fail(5);
            for (DirectoryInfo dir = new DirectoryInfo(root); dir != null; dir = dir.Parent)
                if ((dir.Attributes & FileAttributes.ReparsePoint) != 0) return Fail(8);
            if (automatic) statusPath = Path.Combine(root, "state.txt");
            try
            {
                if (path.Length > 248 || (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) return Fail(8);
            }
            catch (FileNotFoundException) { return Fail(10); }
            catch (DirectoryNotFoundException) { return Fail(10); }
            using (var input = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var sha = SHA256.Create())
            {
                if (!Trusted(input, path)) return Fail(8);
                string digest = BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
                if (digest != "__SCRIPT_HASH__") return Fail(3);
                var state = InitialSessionState.CreateDefault();
                state.AuthorizationManager = new PSAuthorizationManager("Microsoft.PowerShell");
                using (Runspace runspace = RunspaceFactory.CreateRunspace(state))
                using (PowerShell engine = PowerShell.Create())
                {
                    runspace.Open();
                    if (runspace.SessionStateProxy.LanguageMode != PSLanguageMode.FullLanguage) return Fail(9);
                    engine.Runspace = runspace;
                    if (args[0] == "-CheckHost")
                    {
                        var check = engine.AddCommand(path).AddParameter("CheckHost").Invoke();
                        return !engine.HadErrors && check.Count == 1 &&
                            check[0].ToString() == "Host ready" ? 0 : Fail(7);
                    }
                    engine.AddCommand(path).AddParameter("Auto").Invoke();
                    return engine.HadErrors ? Fail(6) : 0;
                }
            }
        }
        catch (Exception error) { return Fail(1, error); }
    }
}
