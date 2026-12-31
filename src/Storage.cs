using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Threading;
using System.Text.RegularExpressions;

namespace PortSyncLocal {
    public sealed class Listener {
        public string LocalAddress {get; private set;}
        public int OwningProcess {get; private set;}
        [DllImport("iphlpapi.dll",SetLastError=true)]
        static extern uint GetExtendedTcpTable(IntPtr table,ref int length,bool ordered,int family,int kind,uint reserved);

        // Ask Windows for local listening sockets only. Return just the
        // configured Web UI port. Never retain results between API calls.
        static void Read(int port,int family,List<Listener> found) {
            int size=0;
            const int listeners=3;
            const uint insufficientBuffer=122, noData=232, notSupported=50;
            const int ipv6=23;
            uint status=GetExtendedTcpTable(IntPtr.Zero,ref size,false,family,listeners,0);
            if (status==noData || (family==ipv6 && status==notSupported) || (status==0 && size<=4)) return;
            if (status!=insufficientBuffer && status!=0) throw new IOException();
            for (int attempt=0;attempt<3;attempt++) {
                if (size<4 || size>4194304) throw new IOException();
                int capacity=size;
                IntPtr ptr=Marshal.AllocHGlobal(size);
                try {
                    uint result=GetExtendedTcpTable(ptr,ref size,false,family,listeners,0);
                    if (result==insufficientBuffer) continue;
                    if (result==noData || (family==ipv6 && result==notSupported) || (result==0 && size==0)) return;
                    if (result!=0 || size>capacity || size<4) throw new IOException();
                    // MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID.
                    int count=Marshal.ReadInt32(ptr), stride=family==2?24:56;
                    if (count<0 || count>(size-4)/stride) throw new IOException();
                    for (int i=0;i<count;i++) {
                        int off=4+i*stride, p=off+(family==2?8:20);
                        if ((Marshal.ReadByte(ptr,p)*256+Marshal.ReadByte(ptr,p+1))!=port) continue;
                        var addr=new byte[family==2?4:16];
                        Marshal.Copy(IntPtr.Add(ptr,off+(family==2?4:0)),addr,0,addr.Length);
                        found.Add(new Listener { LocalAddress=new System.Net.IPAddress(addr).ToString(),
                            OwningProcess=Marshal.ReadInt32(ptr,off+stride-4) });
                    }
                    return;
                } finally { Marshal.FreeHGlobal(ptr); }
            }
            throw new IOException();
        }
        public static Listener[] ForPort(int port) {
            if (port<1024 || port>65535) throw new ArgumentOutOfRangeException("port");
            var found=new List<Listener>();
            Read(port,2,found);
            Read(port,23,found);
            return found.ToArray();
        }
    }
}

namespace PortSyncBackup {
    [Flags]
    public enum FileGroup { Settings=1, Progress=2, Feeds=4, Plugins=8, GeoIP=16 }

    // Only explicit local reviews display relative names. No file names
    // in persistent history, notifications or error messages.
    public sealed class Problem : Exception {
        public string Code;
        public Problem(string code) : base(code) { Code = code; }
    }

    public sealed partial class CopyJob {
        static readonly bool Windows = Path.DirectorySeparatorChar == '\\';
        static readonly StringComparison Ignore = StringComparison.OrdinalIgnoreCase;
        const int OpenExisting=3;
        const uint ReadAttributes=0x80, InspectLink=0x02200000;
        const uint RecallOrOffline=0x00400000 | 0x00040000 | (uint)FileAttributes.Offline;
        const uint CloudMask=0xFFFF0FFF, CloudTag=0x9000001A;
        const uint PictureExcluded=RecallOrOffline | (uint)(FileAttributes.Hidden|FileAttributes.System);
        public static void Cleanup(string file) {
            try { File.Delete(file); }
            catch(Exception error) { PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error); }
        }
        const long MaxFile = 512L * 1024 * 1024;
        readonly WaitHandle stop;
        readonly Hashtable bus;
        readonly List<Item> items = new List<Item>();
        readonly Dictionary<string,string> previous = new Dictionary<string,string>();
        readonly HashSet<string> keys = new HashSet<string>();
        string target, config, data, database;
        long total;
        int visited;
        public int Torrents, Resume, Changed;
        public long Bytes { get { return total; } }
        public int Count { get { return items.Count; } }
        public bool Icon;
        public string Manifest, Known, Pending, ReviewId;
        public readonly List<string> Differences=new List<string>();
        bool reconciling;
        int copyMask;
        public CopyJob(WaitHandle signal, Hashtable shared) { stop=signal; bus=shared; }

        [StructLayout(LayoutKind.Sequential)]
        struct TagInfo { public uint Attributes, Tag; }
        [StructLayout(LayoutKind.Sequential)]
        struct FileInfoNative {
            public uint Attributes, CreateLow, CreateHigh, AccessLow, AccessHigh,
                WriteLow, WriteHigh, Serial, High, Low, Links, IndexHigh, IndexLow;
        }
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern SafeFileHandle CreateFileW(string file, uint access, int share,
            IntPtr security, int creation, uint flags, IntPtr template);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int kind, out TagInfo tag, int size);
        [DllImport("kernel32.dll")]
        static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfoNative info);
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
        static extern uint GetFinalPathNameByHandleW(SafeFileHandle file, StringBuilder path, uint size, uint flags);

        // Inspect the same object that will supply or receive bytes. Request the
        // normalized DOS name, never FILE_NAME_OPENED (which can hide redirects).
        static FileInfoNative Verify(SafeFileHandle file, string expected, bool directory, bool cloud) {
            FileInfoNative info;
            if (file.IsInvalid || !GetFileInformationByHandle(file,out info) ||
                ((info.Attributes & (uint)FileAttributes.Directory)!=0)!=directory ||
                (!directory && info.Links!=1)) throw new Problem("Unsafe");
            if ((info.Attributes & (uint)FileAttributes.ReparsePoint)!=0) {
                TagInfo tag;
                if (!cloud || !GetFileInformationByHandleEx(file,9,out tag,8) ||
                    (tag.Tag & CloudMask)!=CloudTag) throw new Problem("Unsafe");
            }
            var path=new StringBuilder(512);
            uint n=GetFinalPathNameByHandleW(file,path,(uint)path.Capacity,0);
            if (n==0 || n>=path.Capacity || !String.Equals(path.ToString(),@"\\?\"+Path.GetFullPath(expected),Ignore))
                throw new Problem("Unsafe");
            return info;
        }

        // Hold the parent without delete sharing during staging and publication.
        // Refuse junctions, including an unexpected change since the tree walk.
        public static SafeFileHandle PinFolder(string path,bool cloud) {
            if (!Windows) return null;
            var h=CreateFileW(path,ReadAttributes,3,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero);
            try { Verify(h,path,true,cloud); return h; }
            catch { h.Dispose(); throw; }
        }

        static FileStream OpenChecked(string path,bool create,bool cloud,bool picture) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            var stream=create
                ? new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)
                : new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,65536,FileOptions.SequentialScan);
            try {
                if (Windows) {
                    var info=Verify(stream.SafeFileHandle,path,false,cloud);
                    if (picture && (info.Attributes & PictureExcluded)!=0) throw new Problem("Unsafe");
                }
                return stream;
            } catch { stream.Dispose(); throw; }
        }

        public static FileStream OpenPrivate(string path,bool create) {
            path=Canonical(path);
            CheckPrivateFile(path);
            return OpenChecked(path,create,false,false);
        }

        public static FileStream OpenShared(string path) {
            path=Canonical(path);
            CheckPrivateFile(path);
            var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete);
            try {
                if (Windows) Verify(stream.SafeFileHandle,path,false,false);
                return stream;
            } catch { stream.Dispose(); throw; }
        }

        public static void WritePrivateAtomic(string path,byte[] data) {
            path=Canonical(path);
            CheckPrivateFile(path);
            string parent=Path.GetDirectoryName(path);
            using(PinFolder(parent,false)) {
                string temp=Path.Combine(parent,Path.GetRandomFileName());
                bool mine=false;
                try {
                    using(var output=OpenPrivate(temp,true)) {
                        mine=true;
                        output.Write(data,0,data.Length);
                        output.Flush(true);
                    }
                    if(File.Exists(path)) {
                        // A shared read handle cannot pin a name. Close it before
                        // ReplaceFileW so the old file is not held delete-pending.
                        using(OpenShared(path)) { }
                        File.Replace(temp,path,null);
                    } else File.Move(temp,path);
                    mine=false;
                } finally { if(mine) Cleanup(temp); }
            }
        }

        public static byte[] ReadPrivate(string path,int limit) {
            using (var input=OpenPrivate(path,false)) {
                if (input.Length>limit) throw new Problem("Limit");
                byte[] data=new byte[(int)input.Length];
                int pos=0;
                while (pos<data.Length) {
                    int n=input.Read(data,pos,data.Length-pos);
                    if (n==0) throw new EndOfStreamException();
                    pos+=n;
                }
                return data;
            }
        }

        internal static FileStream OpenPicture(string path) {
            return OpenChecked(path,false,false,true);
        }


        [DllImport("kernel32.dll")] static extern ulong GetTickCount64();
        [DllImport("kernel32.dll")] static extern bool QueryUnbiasedInterruptTime(out ulong ticks);
        public static long SleepMillis() {
            ulong awake;
            if (!Windows || !QueryUnbiasedInterruptTime(out awake)) return 0;
            return (long)GetTickCount64() - (long)(awake/10000);
        }

        // Cloud Files placeholders are reparse points, too. Permit only the
        // Windows cloud tag family on the explicitly chosen destination.
        static bool Cloud(string path) {
            if (!Windows) return false;
            using (SafeFileHandle h=CreateFileW(path,0,7,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) {
                TagInfo t;
                return !h.IsInvalid && GetFileInformationByHandleEx(h,9,out t,8)
                    && (t.Tag & CloudMask)==CloudTag;
            }
        }
        static bool Check(string path, bool cloud, bool directory, bool optional) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            FileAttributes a;
            try { a=File.GetAttributes(path); }
            catch (FileNotFoundException) { if (optional) return false; throw; }
            catch (DirectoryNotFoundException) { if (optional) return false; throw; }
            if ((a & FileAttributes.ReparsePoint)!=0 && !(cloud && Cloud(path))) throw new Problem("Unsafe");
            if (((a & FileAttributes.Directory)!=0)!=directory) throw new Problem("Unsafe");
            return true;
        }
        static string Canonical(string path) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            if (String.IsNullOrWhiteSpace(path) || !Path.IsPathRooted(path)) throw new Problem("Paths");
            if (Windows) {
                if (path.Length<4 || !((path[0]>='A' && path[0]<='Z') || (path[0]>='a' && path[0]<='z')) || path[1]!=':' || path[2]!='\\' || path.IndexOf(':',2)>=0 ||
                    path.Contains("/") || new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed)
                    throw new Problem("Unsafe");
                foreach (string piece in path.Substring(3).TrimEnd('\\').Split('\\')) SafeLeaf(piece);
            }
            foreach (char c in path)
                if (Char.IsControl(c) || (c>=0x202A && c<=0x202E) || (c>=0x2066 && c<=0x2069))
                    throw new Problem("Unsafe");
            string full=Path.GetFullPath(path);
            if (full.Length<=Path.GetPathRoot(full).Length) throw new Problem("Unsafe");
            return full.TrimEnd(Path.DirectorySeparatorChar);
        }
        static bool Tree(string path, bool cloud, bool create) {
            if (Windows && path!=null && path.Length>248) throw new Problem("LongPath");
            var parts=new Stack<string>();
            for (var d=new DirectoryInfo(path); d.Parent!=null; d=d.Parent) parts.Push(d.FullName);
            while (parts.Count>0) {
                string part=parts.Pop();
                if (!Check(part,cloud,true,true)) {
                    if (!create) return false;
                    Directory.CreateDirectory(part);
                    Check(part,cloud,true,false);
                }
            }
            return true;
        }
        // Both folder dialogs must validate typed paths before any existence
        // probe. An unchecked UNC path can trigger a Windows network login.
        public static string PickerStart(string path, bool destination) {
            try {
                string full=Canonical(path);
                return Tree(full,destination,false) ? full : "";
            } catch (Exception) { return ""; }
        }
        public static long[] ReadPort(string path,long after,int maxAge) {
            string full=Canonical(path);
            if (!Tree(Path.GetDirectoryName(full),false,false)) throw new DirectoryNotFoundException();
            Check(full,false,false,false);
            long stamp=File.GetLastWriteTimeUtc(full).Ticks;
            using (var input=OpenChecked(full,false,false,false)) {
                if (Windows) {
                    FileInfoNative info;
                    if (!GetFileInformationByHandle(input.SafeFileHandle,out info) ||
                        DateTime.FromFileTimeUtc(((long)info.WriteHigh<<32)|info.WriteLow).Ticks!=stamp) return null;
                }
                if (input.Length<4 || input.Length>7) throw new Problem("Format");
                int value=0, digits=0, next;
                while ((next=input.ReadByte())>=48 && next<=57) {
                    if (++digits>5 || (value==0 && next==48)) throw new Problem("Format");
                    value=value*10+next-48;
                }
                if (next==13) { next=input.ReadByte(); if (next!=10) throw new Problem("Format"); }
                if ((next!=-1 && next!=10) || input.ReadByte()!=-1 || value<1024 || value>65535)
                    throw new Problem("Format");
                long now=DateTime.UtcNow.Ticks;
                if (stamp!=File.GetLastWriteTimeUtc(full).Ticks || stamp<=after || stamp>now ||
                    maxAge<15 || maxAge>3600 || now-stamp>=TimeSpan.FromSeconds(maxAge).Ticks) return null;
                return new long[]{value,stamp+TimeSpan.FromSeconds(maxAge).Ticks};
            }
        }
        public static string PrepareBuildRoot(string path) {
            string root=Canonical(path);
            Tree(root,false,true);
            return root;
        }
        public static void CheckPrivateFile(string path) {
            if (!Tree(Canonical(Path.GetDirectoryName(path)),false,false)) throw new Problem("Paths");
            Check(path,false,false,true);
        }
        static bool Overlap(string a,string b) {
            string x=a+Path.DirectorySeparatorChar, y=b+Path.DirectorySeparatorChar;
            return x.StartsWith(y,Ignore) || y.StartsWith(x,Ignore);
        }
        public static string[] Validate(string roaming,string local,string folder,string privateRoot) {
            string c=Canonical(roaming), d=Canonical(local), f=Canonical(folder);
            string t=Path.Combine(f,"qBittorrent");
            // Match the independence required by the restore path.
            string state=Canonical(privateRoot);
            if (Overlap(c,d) || Overlap(c,state) || Overlap(d,state) ||
                Overlap(f,c) || Overlap(f,d) || Overlap(f,state)) throw new Problem("Unsafe");
            if (String.Equals(Path.GetFileName(f),"qBittorrent",Ignore)) throw new Problem("Parent");
            if (Overlap(t,c) || Overlap(t,d)) throw new Problem("Unsafe");
            if (!Tree(c,false,false)) throw new Problem("Roaming");
            if (!Tree(d,false,false)) throw new Problem("Local");
            if (!Tree(f,true,false)) throw new Problem("Drive");
            Tree(t,true,false);
            if (!Check(Path.Combine(c,"qBittorrent.ini"),false,false,true)) throw new Problem("Paths");
            return new string[]{c,d,f};
        }
        public static string DetectDrive(string home) {
            string found="";
            string root=Path.Combine(Canonical(home),"Proton Drive");
            if (!Tree(root,true,false)) return "";
            var dirs=new List<string>(); dirs.Add(root);
            foreach (string child in Directory.EnumerateDirectories(root)) {
                if (dirs.Count>64) return "";
                dirs.Add(child);
            }
            foreach (string dir in dirs) {
                string candidate=Path.Combine(dir,"My files");
                if (Tree(candidate,true,false)) {
                    if (found.Length>0) return "";
                    found=candidate;
                }
            }
            return found;
        }

        // Recovery is an overlay of one verified selection, never a mirror.
        // The file list comes from the local DPAPI ledger, not from Drive.
        bool recovery, rollingBack;
        int group, selection;
        string liveConfig, liveData, safety;
        readonly List<Item> applied=new List<Item>();
        public int ReplaceCount, CreateCount, Groups;
        public string RecoveryId;
        bool committed;
        static void ClientClosed() {
            var clients=System.Diagnostics.Process.GetProcessesByName("qbittorrent");
            foreach (var p in clients) p.Dispose();
            if (clients.Length!=0) throw new Problem("ClientOpen");
        }
        void CheckClosed() {
            ClientClosed();
            if ((selection&2)==0) return;
            string db=Path.Combine(liveData,"torrents.db");
            if (Tree(liveData,false,false)) {
                bool exists=Check(db,false,false,true);
                if (exists && database==null) throw new Problem("Storage");
                foreach (string suffix in new string[]{"-wal","-shm","-journal"})
                    if (Check(db+suffix,false,false,true)) throw new Problem("Database");
            }
            CheckDatabase();
        }
        static void SafeLeaf(string leaf) {
            if (leaf.EndsWith(" ") || leaf.EndsWith(".") || leaf.Contains(":") ||
                leaf.Contains("\\") || leaf.Contains("/") || leaf.Length==0 ||
                System.Text.RegularExpressions.Regex.IsMatch(leaf,@"(?i)^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)|~[0-9]+(\.|$)"))
                throw new Problem("Unsafe");
            foreach (char c in leaf) if (Char.IsControl(c) || (c>=0x202A && c<=0x202E) ||
                (c>=0x2066 && c<=0x2069)) throw new Problem("Unsafe");
        }
        static void ParseLedger(string prior,Dictionary<string,string> map) {
            if (prior==null || prior.Length>12900000) throw new Problem("Profile");
            foreach (string entry in prior.Split(new char[]{'\n'},StringSplitOptions.RemoveEmptyEntries)) {
                if (entry.Length!=128 || map.ContainsKey(entry.Substring(0,64))) throw new Problem("Profile");
                foreach (char c in entry) if (!(c>='0' && c<='9' || c>='A' && c<='F')) throw new Problem("Profile");
                map.Add(entry.Substring(0,64),entry.Substring(64));
            }
        }
        void LoadLedger(string prior) { ParseLedger(prior,previous); }
        static string Ledger(Dictionary<string,string> map) {
            var result=new StringBuilder();
            foreach (var pair in map) result.Append(pair.Key).Append(pair.Value).Append('\n');
            return result.ToString();
        }
        // The protected write-ahead record names only expected hashes. Resolve
        // it from the destination, never from a possibly changed live profile.
        public void Reconcile(string folder,int mask,string active,string known,string pending) {
            reconciling=recovery=true;
            selection=mask;
            target=Path.Combine(Canonical(folder),"qBittorrent");
            if (!Tree(target,true,false)) {
                if (active.Length!=0 || known.Length!=0) throw new Problem("Drive");
                Manifest=Known="";
                return;
            }
            config=Path.Combine(target,Relative(false)); data=Path.Combine(target,Relative(true));
            LoadLedger(pending);
            var current=new Dictionary<string,string>();
            var other=new Dictionary<string,string>();
            ParseLedger(active,current);
            ParseLedger(known,other);
            Scan(mask);
            foreach (var f in items) {
                if (Digest(f.Source,true,null)!=f.Digest) continue;
                if (current.ContainsKey(f.Key)) current[f.Key]=f.Digest;
                else other[f.Key]=f.Digest;
            }
            Manifest=Ledger(current);
            Known=Ledger(other);
            Array.Clear(buffer,0,buffer.Length);
        }
        public void Preview(string roaming,string local,string folder,string privateRoot,
                int mask,int selected,string ledger) {
            if (recovery || items.Count!=0 || selected<1 || mask<1 || mask>31 || (selected&mask)!=selected)
                throw new Problem("Selection");
            recovery=true; selection=selected;
            ClientClosed();
            LoadLedger(ledger);
            if (previous.Count==0) throw new Problem("NoRecord");
            liveConfig=Canonical(roaming); liveData=Canonical(local);
            string drive=Canonical(folder), root=Canonical(privateRoot);
            if (Overlap(liveConfig,liveData) || Overlap(drive,root) || Overlap(drive,liveConfig) ||
                Overlap(drive,liveData) || Overlap(root,liveConfig) || Overlap(root,liveData)) throw new Problem("Unsafe");
            Tree(liveData,false,false); Tree(liveConfig,false,false);
            if (!Tree(root,false,false)) throw new Problem("Paths");
            target=Path.Combine(drive,"qBittorrent");
            config=Path.Combine(target,Relative(false)); data=Path.Combine(target,Relative(true));
            if (!Tree(target,true,false)) throw new Problem("Drive");
            Tree(config,true,false); Tree(data,true,false);
            bus["Progress"]="Reading the protected file list";
            Scan(mask);
            if (keys.Count!=previous.Count) throw new Problem("Missing");
            if (Count==0 || Groups!=selection) throw new Problem("NoFiles");
            int i=0;
            foreach (var f in items) {
                Progress("Checking recovery",i++);
                if (Digest(f.Source,true,null)!=f.Digest) throw new Problem("Damaged");
                f.Before=LiveDigest(f.Dest);
                if (f.Before==null) { CreateCount++; Differences.Add("Add   "+f.RelativePath); }
                else if (f.Before!=f.Digest) { ReplaceCount++; Differences.Add("Replace   "+f.RelativePath); }
            }
            CheckClosed();
            RecoveryId=DateTime.UtcNow.ToString("yyyyMMdd-HHmmss",System.Globalization.CultureInfo.InvariantCulture)
                +"-"+Guid.NewGuid().ToString("N").Substring(0,8);
            safety=Path.Combine(root,"Recovery",RecoveryId);
        }
        string LiveDigest(string path) {
            if (!Tree(Path.GetDirectoryName(path),false,false) || !Check(path,false,false,true)) return null;
            return Digest(path,false,null);
        }
        void Prepare(Item f) {
            if (Digest(f.Source,true,null)!=f.Digest || LiveDigest(f.Dest)!=f.Before)
                throw new Problem("Review");
            if (f.Before==null || f.Before==f.Digest) return;
            f.Back=Path.Combine(safety,f.RelativePath);
            Tree(Path.GetDirectoryName(f.Back),false,true);
            using (var output=OpenChecked(f.Back,true,false,false)) {
                if (Digest(f.Dest,false,output)!=f.Before) throw new Problem("Review");
                output.Flush(true);
            }
            if (LiveDigest(f.Back)!=f.Before) throw new Problem("Verify");
        }
        void Publish(Item f,bool undo) {
            string parent=Path.GetDirectoryName(f.Dest);
            Tree(parent,false,true);
            using (PinFolder(parent,false)) {
                string tmp=Path.Combine(parent,".portsync-"+Guid.NewGuid().ToString("N")+".tmp");
                string expected=undo ? f.Before : f.Digest;
                string original=undo ? f.Digest : f.Before;
                bool mine=false;
                try {
                    using (var output=OpenChecked(tmp,true,false,false)) {
                        mine=true;
                        if (Digest(undo?f.Back:f.Source,!undo,output)!=expected) throw new Problem("Review");
                        output.Flush(true);
                    }
                    if (LiveDigest(tmp)!=expected || LiveDigest(f.Dest)!=original) throw new Problem("Review");
                    Cancel();
                    ClientClosed();
                    if (original==null) File.Move(tmp,f.Dest);
                    else File.Replace(tmp,f.Dest,null);
                    mine=false;
                    if (!undo) applied.Add(f);
                    if (LiveDigest(f.Dest)!=expected) throw new Problem("Verify");
                } finally { if (mine && File.Exists(tmp)) Cleanup(tmp); }
            }
        }
        bool Rollback() {
            rollingBack=true;
            bool ok=true;
            for (int i=applied.Count-1;i>=0;i--) {
                Item f=applied[i];
                try {
                    ClientClosed();
                    if (LiveDigest(f.Dest)!=f.Digest) { ok=false; continue; }
                    if (f.Before==null) {
                        using (PinFolder(Path.GetDirectoryName(f.Dest),false)) {
                            if (LiveDigest(f.Dest)!=f.Digest) { ok=false; continue; }
                            File.Delete(f.Dest);
                        }
                    }
                    else Publish(f,true);
                } catch (Exception) { ok=false; }
            }
            return ok;
        }
        public void Restore() {
            if (committed || safety==null || !recovery || Count==0) throw new Problem("Review");
            committed=true;
            try {
                CheckClosed();
                if (Tree(safety,false,false)) throw new Problem("Unsafe");
                int i=0;
                foreach (var f in items) { Progress("Securing originals",i++); Prepare(f); }
                CheckClosed();
                i=0;
                foreach (var f in items) {
                    Cancel();
                    Progress("Restoring",i++);
                    if (f.Before!=f.Digest) {
                        if (f.Before!=null && LiveDigest(f.Back)!=f.Before) throw new Problem("Verify");
                        Publish(f,false);
                        Changed++;
                    }
                }
                i=0;
                foreach (var f in items) {
                    Progress("Checking restored files",i++);
                    if (LiveDigest(f.Dest)!=f.Digest) throw new Problem("Verify");
                }
                CheckClosed();
            } catch (Exception) {
                if (applied.Count!=0) throw new Problem(Rollback() ? "Reverted" : "Partial");
                throw;
            } finally { Array.Clear(buffer,0,buffer.Length); }
        }

        class Item {
            public string Source, Dest, Key, Digest, Before, Back, RelativePath;
            public long Size, Stamp;
        }
        void Cancel() {
            object cancel=bus["Cancel"];
            if (!rollingBack && (stop.WaitOne(0) || Object.Equals(cancel,true)
                || (cancel!=null && Object.ReferenceEquals(cancel,bus["Snapshot"])))) throw new Problem("Cancelled");
        }
        static string Hex(byte[] hash) { return BitConverter.ToString(hash).Replace("-",""); }
        static string Key(string relative) {
            using (var h=SHA256.Create()) return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(relative.ToUpperInvariant())));
        }
        void Add(string source,string relative) {
            Cancel();
            string key=Key(relative);
            if (recovery && !previous.ContainsKey(key)) return;
            if (!keys.Add(key)) throw new Problem("Unsafe");
            if (recovery && (selection&group)==0) return;
            Check(source,recovery,false,false);
            var file=new FileInfo(source);
            if (file.Length>MaxFile || items.Count>=100000 || (total+=file.Length)>16L*1024*1024*1024)
                throw new Problem("Limit");
            if (file.Length==0 && (file.Name.Equals("qBittorrent.ini",Ignore) ||
                file.Extension.Equals(".fastresume",Ignore) || file.Extension.Equals(".torrent",Ignore)
                || file.Name.Equals("torrents.db",Ignore))) throw new Problem("Empty");
            string dest=Path.Combine(target,relative);
            if (!recovery) Groups|=group;
            if (recovery && !reconciling) {
                bool isLocal=source.StartsWith(data+Path.DirectorySeparatorChar,Ignore);
                string part=source.Substring((isLocal ? data : config).Length+1);
                dest=Canonical(Path.Combine(isLocal?liveData:liveConfig,part));
                Groups|=group;
            }
            items.Add(new Item { Source=source, Dest=dest, Key=key, RelativePath=relative,
                Digest=recovery ? previous[key] : null,
                Size=file.Length, Stamp=file.LastWriteTimeUtc.Ticks });
        }
        static string Relative(bool local) {
            return Path.Combine("AppData",local?"Local":"Roaming","qBittorrent");
        }
        void Files(bool local,string sub,string[] extensions,int depth) {
            string dir=Path.Combine(local?data:config,sub);
            if (!Tree(dir,recovery,false)) return;
            foreach (string name in Directory.EnumerateFileSystemEntries(dir)) {
                Cancel();
                if (++visited>120000) throw new Problem("Limit");
                var a=File.GetAttributes(name);
                if ((a & FileAttributes.ReparsePoint)!=0 && !(recovery && Cloud(name))) throw new Problem("Unsafe");
                string leaf=Path.GetFileName(name);
                SafeLeaf(leaf);
                if ((a & FileAttributes.Directory)!=0) {
                    if (depth>0 && !leaf.Equals("__pycache__",Ignore))
                        Files(local,Path.Combine(sub,leaf),extensions,depth-1);
                    continue;
                }
                string ext=Path.GetExtension(name);
                foreach (string allowed in extensions) {
                    if (!allowed.Equals(ext,Ignore)) continue;
                    if (ext.Equals(".torrent",Ignore)) Torrents++;
                    if (ext.Equals(".fastresume",Ignore)) Resume++;
                    Add(name,Path.Combine(Relative(local),sub,leaf));
                    break;
                }
            }
        }
        void CheckDatabase() {
            if (database==null) return;
            foreach (string suffix in new string[]{"-wal","-shm","-journal"})
                if (Check(database+suffix,false,false,true)) throw new Problem("Database");
            var clients=System.Diagnostics.Process.GetProcessesByName("qbittorrent");
            foreach (var process in clients) process.Dispose();
            if (clients.Length!=0) throw new Problem("Database");
        }
        void Scan(int mask) {
            group=1;
            if ((mask & (int)FileGroup.Settings)!=0) {
                foreach (string leaf in new string[]{"qBittorrent.ini","qBittorrent-data.ini","categories.json",
                    "tags.json","watched_folders.json","watched_folders.ini","qBittorrent.conf"}) {
                    string path=Path.Combine(config,leaf);
                    if (Check(path,recovery,false,true)) Add(path,Path.Combine(Relative(false),leaf));
                }
            }
            group=2;
            if ((mask & (int)FileGroup.Progress)!=0) {
                Files(true,"BT_backup",new string[]{".torrent",".fastresume"},0);
                string db=Path.Combine(data,"torrents.db");
                if (onlinePath!=null && !recovery) {
                    Check(db,false,false,false);
                    Add(onlinePath,Path.Combine(Relative(true),"torrents.db"));
                } else if (Check(db,recovery,false,true)) {
                    if (!reconciling && (!recovery || ((selection&2)!=0 && previous.ContainsKey(Key(Path.Combine(Relative(true),"torrents.db")))))) {
                        database=db;
                        CheckDatabase();
                    }
                    Add(db,Path.Combine(Relative(true),"torrents.db"));
                }
                // A new profile may have no torrents. The count-drop guard below
                // still protects a populated profile that unexpectedly becomes empty.
            }
            group=4;
            if ((mask & (int)FileGroup.Feeds)!=0) {
                Files(false,"rss",new string[]{".json",".ini",".xml"},4);
                Files(true,"rss",new string[]{".json",".ini",".xml"},4);
            }
            group=8;
            if ((mask & (int)FileGroup.Plugins)!=0) Files(true,"nova3",new string[]{".py",".json",".ini"},4);
            group=16;
            if ((mask & (int)FileGroup.GeoIP)!=0) Files(true,"GeoDB",new string[]{".mmdb"},0);
            if (!recovery && items.Count==0) throw new Problem("Empty");
        }
        // All reads are bounded. FileShare.Read rejects an app still writing.
        string Digest(string path, bool destination, Stream output) {
            Cancel();
            if (!Tree(Path.GetDirectoryName(path),destination,false)) {
                if (destination) return null;
                throw new Problem("Paths");
            }
            if (!Check(path,destination,false,destination)) return null;
            using (var input=OpenChecked(path,false,destination,false))
            using (var hash=SHA256.Create()) {
                if (input.Length>MaxFile) throw new Problem("Limit");
                int n;
                while ((n=input.Read(buffer,0,buffer.Length))!=0) {
                    Cancel();
                    hash.TransformBlock(buffer,0,n,null,0);
                    if (output!=null) output.Write(buffer,0,n);
                }
                hash.TransformFinalBlock(buffer,0,0);
                return Hex(hash.Hash);
            }
        }
        readonly byte[] buffer=new byte[65536];
        void Write(Item f) {
            string parent=Path.GetDirectoryName(f.Dest);
            Tree(parent,true,true);
            using (PinFolder(parent,true)) {
                string tmp=Path.Combine(parent,".portsync-"+Guid.NewGuid().ToString("N")+".tmp");
                using (var output=OpenChecked(tmp,true,true,false)) {
                    try {
                        if (Digest(f.Source,false,output)!=f.Digest) throw new Problem("Changing");
                        output.Flush(true);
                    } catch { output.Dispose(); Cleanup(tmp); throw; }
                }
                try {
                    if (Digest(tmp,true,null)!=f.Digest) throw new Problem("Verify");
                    if (Digest(f.Dest,true,null)!=f.Before) throw new Problem("Conflict");
                    Cancel();
                    // Publish each complete file at a stable path. Never delete and
                    // recreate a destination as a fallback on unsupported providers.
                    if (f.Before==null) File.Move(tmp,f.Dest);
                    else File.Replace(tmp,f.Dest,null);
                    Changed++;
                } finally { if (File.Exists(tmp)) Cleanup(tmp); }
                if (Digest(f.Dest,true,null)!=f.Digest) throw new Problem("Verify");
            }
        }
        bool SetIcon() {
            // Use the icon embedded in the installed client. Never execute it,
            // link to a network icon, or overwrite an existing customization.
            if (!Windows) return false;
            string exe=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"qBittorrent","qbittorrent.exe");
            if (!File.Exists(exe)) return false;
            Tree(target,true,true);
            using (PinFolder(target,true)) {
                string ini=Path.Combine(target,"desktop.ini");
                const string spec="[.ShellClassInfo]\r\nIconResource=%ProgramFiles%\\qBittorrent\\qbittorrent.exe,0\r\n";
                if (Check(ini,true,false,true)) {
                    using (var file=OpenChecked(ini,false,true,false))
                    using (var reader=new StreamReader(file))
                        if (file.Length>1024 || reader.ReadToEnd()!=spec) return false;
                } else {
                    using (var file=OpenChecked(ini,true,true,false))
                    using (var writer=new StreamWriter(file,Encoding.Unicode)) writer.Write(spec);
                    File.SetAttributes(ini,FileAttributes.Hidden|FileAttributes.System);
                }
                if ((File.GetAttributes(target)&FileAttributes.ReadOnly)==0)
                    File.SetAttributes(target,File.GetAttributes(target)|FileAttributes.ReadOnly);
                return true;
            }
        }
        void Progress(string phase,int index) {
            if (index%16==0 || index==items.Count) bus["Progress"]=phase+"  /  "+index+" of "+items.Count;
        }
        public void PlanCopy(string roaming,string local,string folder,string privateRoot,int mask,
                string prior,string known,int torrentCount,int resumeCount,bool repair,string approval) {
            string[] paths=Validate(roaming,local,folder,privateRoot);
            config=paths[0]; data=paths[1]; target=Path.Combine(paths[2],"qBittorrent");
            if (mask<1 || mask>31) throw new Problem("Empty");
            copyMask=mask;
            LoadLedger(prior);
            LoadLedger(known);
            bus["Progress"]="Checking source health";
            Scan(mask);
            bool drop=(mask & (int)FileGroup.Progress)!=0 && (Torrents*4<torrentCount*3 || Resume*4<resumeCount*3);
            bool conflict=false;
            if (drop) Differences.Add("Torrents "+torrentCount+" to "+Torrents+"   /   Resume files "+resumeCount+" to "+Resume);
            int i=0;
            var pending=new StringBuilder();
            foreach (var f in items) {
                Progress("Comparing",i++);
                f.Digest=Digest(f.Source,false,null);
                f.Before=Digest(f.Dest,true,null);
                string old;
                previous.TryGetValue(f.Key,out old);
                previous.Remove(f.Key);
                if (f.Before==f.Digest) continue;
                bool unexpected=f.Before!=null && old!=f.Before;
                conflict|=unexpected;
                pending.Append(f.Key).Append(f.Digest).Append('\n');
                Differences.Add((unexpected?"Conflict   ":f.Before==null?"Add   ":"Update   ")+f.RelativePath);
            }
            CheckDatabase();
            // Excluded keys are for conflict detection only. They must never
            // reappear in recovery unless selected and verified in a full run.
            if (previous.Count+items.Count>100000) throw new Problem("Limit");
            Known=Ledger(previous);
            Pending=pending.ToString();
            if (conflict || drop || repair) {
                var identity=new List<string>();
                foreach (var f in items) identity.Add(f.Key+f.Digest+(f.Before??"-"));
                identity.Sort(StringComparer.Ordinal);
                using (var hash=SHA256.Create())
                    ReviewId=Hex(hash.ComputeHash(Encoding.ASCII.GetBytes(String.Join("\n",identity.ToArray()))));
                if (!repair || ReviewId!=approval)
                    throw new Problem(conflict?"Conflict":drop?"Drop":"Review");
            }
        }
        public void CommitCopy() {
            if (Pending==null || committed) throw new Problem("Review");
            committed=true;
            int mask=copyMask;
            int i=0;
            var next=new StringBuilder();
            foreach (var f in items) {
                Cancel();
                Progress("Verifying",i++);
                if (f.Digest!=f.Before) Write(f);
                next.Append(f.Key).Append(f.Digest).Append('\n');
            }
            foreach (var f in items) {
                Cancel();
                var info=new FileInfo(f.Source);
                if (!info.Exists || info.Length!=f.Size || info.LastWriteTimeUtc.Ticks!=f.Stamp) throw new Problem("Changing");
            }
            // A new or removed torrent during a long pass invalidates the result.
            var end=new CopyJob(stop,bus);
            end.config=config; end.data=data; end.target=target;
            end.onlinePath=onlinePath;
            end.Scan(mask);
            if (!keys.SetEquals(end.keys)) throw new Problem("Changing");
            CheckDatabase();
            Progress("Verified",i);
            Manifest=next.ToString();
            try { Icon=SetIcon(); } catch (Exception) { Icon=false; }
            Array.Clear(buffer,0,buffer.Length);
        }
    }
}

namespace PortSyncDesktop {
    public static class Pictures {
        // Restrict discovery to one explicitly selected folder. Never use a
        // shell preview, URL, file association, embedded thumbnail or SVG.
        public static bool Local(string path,bool file) {
            if (String.IsNullOrEmpty(path) || path.Length>248 || !Regex.IsMatch(path,@"\A[A-Za-z]:\\") ||
                path.IndexOfAny(new char[]{'\0','/','\r','\n','*','?','|','<' ,'>','"'})>=0 ||
                path.IndexOf(':',2)>=0 || path.Length<=3) return false;
            try {
                if (Path.GetFullPath(path)!=path || new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed) return false;
                string parent=path.Substring(0,3);
                foreach(string part in path.Substring(3).Split('\\')) {
                    if (part.Length==0 || part.EndsWith(".") || part.EndsWith(" ") ||
                        Regex.IsMatch(part,@"(?i)\A(?:CON|PRN|AUX|NUL|COM\d|LPT\d)(?:\.|\z)")) return false;
                    parent=Path.Combine(parent,part);
                    var attr=File.GetAttributes(parent);
                    if ((attr & (FileAttributes.ReparsePoint|FileAttributes.Offline|FileAttributes.System|
                        FileAttributes.Hidden|(FileAttributes)0x440000))!=0) return false;
                    if (((attr&FileAttributes.Directory)!=0)==(file && parent==path)) return false;
                }
                return true;
            } catch { return false; }
        }
        static bool Picture(string path) { return Regex.IsMatch(path,@"(?i)\.(png|jpe?g)\z"); }
        public static string[] List(string folder) {
            if (!Local(folder,false)) throw new IOException();
            List<string> files=new List<string>();
            int seen=0;
            foreach(string path in Directory.EnumerateFiles(folder)) {
                if (++seen>256) break;
                if (Picture(path) && Local(path,true)) files.Add(path);
            }
            files.Sort(StringComparer.OrdinalIgnoreCase);
            return files.ToArray();
        }
        static int Word(byte[] b,int i) { return b[i]*256+b[i+1]; }
        public static int[] Bounds(byte[] b) {
            if (b==null || b.Length<32 || b.Length>8388608) throw new InvalidDataException();
            int w=0,h=0;
            if (BitConverter.ToString(b,0,16)=="89-50-4E-47-0D-0A-1A-0A-00-00-00-0D-49-48-44-52" &&
                Word(b,16)==0 && Word(b,20)==0 && (b[24]<=8 || (b[24]==16 && (b[25]==0 || b[25]==2 || b[25]==4 || b[25]==6)))) {
                w=Word(b,18); h=Word(b,22);
            } else if (Word(b,0)==0xffd8) {
                for(int i=2; i+9<b.Length && i<262144;) {
                    if (b[i++]!=255) break;
                    int tag=b[i++];
                    if (tag==255) { i--; continue; }
                    int len=Word(b,i);
                    if (len<2 || i+len>b.Length || tag==0xda || tag==0xd9) break;
                    if (tag==192 || tag==194) {
                        if (len<8 || b[i+2]!=8) break;
                        h=Word(b,i+3); w=Word(b,i+5); break;
                    }
                    i+=len;
                }
            }
            if (w<1 || h<1 || w>8192 || h>8192 || (long)w*h>20000000) throw new InvalidDataException();
            return new int[]{w,h};
        }
        public static byte[] Read(string path) {
            if (!Local(path,true) || !Picture(path)) throw new IOException();
            using(var input=PortSyncBackup.CopyJob.OpenPicture(path)) {
                if(input.Length<32 || input.Length>8388608) throw new InvalidDataException();
                byte[] data=new byte[(int)input.Length];
                int pos=0;
                while(pos<data.Length) {
                    int count=input.Read(data,pos,data.Length-pos);
                    if(count<1) throw new EndOfStreamException();
                    pos+=count;
                }
                Bounds(data);
                return data;
            }
        }
    }
}
