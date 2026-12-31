
// Opt-in only. Use the Windows SQLite engine's online backup API to copy
// committed pages (including WAL changes) instead of copying open files.
namespace PortSyncBackup {
    public sealed partial class CopyJob {
        string onlinePath;
        const string Engine="winsqlite3.dll";
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_open_v2(byte[] path,out IntPtr db,int flags,IntPtr vfs);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_close(IntPtr db);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern IntPtr sqlite3_backup_init(IntPtr output,string targetName,IntPtr input,string sourceName);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_backup_step(IntPtr job,int pages);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_backup_finish(IntPtr job);
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        [DllImport(Engine,CallingConvention=CallingConvention.Cdecl)]
        static extern int sqlite3_exec(IntPtr db,string sql,Result callback,IntPtr arg,IntPtr err);
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        delegate int Result(IntPtr arg,int count,IntPtr values,IntPtr names);

        void Snapshot(string original,string temporary) {
            IntPtr input=IntPtr.Zero,output=IntPtr.Zero;
            const int ReadOnly=1, ReadWrite=2, PrivateCache=0x40000;
            try {
                if(sqlite3_open_v2(Utf.GetBytes(original+"\0"),out input,ReadOnly|PrivateCache,IntPtr.Zero)!=0 ||
                   sqlite3_open_v2(Utf.GetBytes(temporary+"\0"),out output,ReadWrite|PrivateCache,IntPtr.Zero)!=0)
                    throw new Problem("Database");
                var timer=System.Diagnostics.Stopwatch.StartNew();
                IntPtr copy=sqlite3_backup_init(output,"main",input,"main");
                if(copy==IntPtr.Zero) throw new Problem("Database");
                int finish;
                try {
                    for(;;) {
                        Cancel();
                        int rc=sqlite3_backup_step(copy,256);
                        if(new FileInfo(temporary).Length>MaxFile) throw new Problem("Limit");
                        if(rc==101) break; // SQLITE_DONE
                        if(timer.Elapsed.TotalSeconds>=15 || (rc!=0 && rc!=5 && rc!=6)) throw new Problem("Database");
                        if(rc!=0) Thread.Sleep(40);
                    }
                } finally { finish=sqlite3_backup_finish(copy); }
                if(finish!=0) throw new Problem("Database");
                bool valid=false;
                Result report=delegate(IntPtr arg,int count,IntPtr values,IntPtr names) {
                    valid=count==1 && Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values))=="ok";
                    return valid ? 0 : 1;
                };
                if(sqlite3_exec(output,"PRAGMA quick_check(1)",report,IntPtr.Zero,IntPtr.Zero)!=0 || !valid)
                    throw new Problem("Database");
            } finally {
                if(output!=IntPtr.Zero) sqlite3_close(output);
                if(input!=IntPtr.Zero) sqlite3_close(input);
            }
        }

        public bool BeginOnline(string local,string root) {
            string folder=Canonical(local);
            string dest=Canonical(root);
            if(Overlap(folder,dest) || !Tree(folder,false,false) || !Tree(dest,false,false)) throw new Problem("Unsafe");
            string file=Path.Combine(folder,"torrents.db");
            if(!Check(file,false,false,true)) return false;
            // A closed, settled database already has a safe file-copy path.
            bool active=false,wal=false,shm=false;
            foreach(var p in System.Diagnostics.Process.GetProcessesByName("qbittorrent")) { active=true; p.Dispose(); }
            foreach(string ext in new string[]{"-wal","-shm","-journal"}) {
                string side=file+ext;
                if(Check(side,false,false,true)) {
                    if(!Windows) throw new Problem("Database");
                    if(ext=="-journal") throw new Problem("Database");
                    if(ext=="-wal") wal=true;
                    if(ext=="-shm") shm=true;
                    using(var h=CreateFileW(side,ReadAttributes,3,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) Verify(h,side,false,false);
                    active=true;
                }
            }
            // Never ask SQLite to reconstruct a missing WAL index on the live profile.
            if(wal!=shm) throw new Problem("Database");
            if(!active) return false;
            if(!Windows || onlinePath!=null) throw new Problem("Database");
            using(PinFolder(dest,false))
            using(PinFolder(folder,false))
            using(var guard=new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)) {
                Verify(guard.SafeFileHandle,file,false,false);
                if(guard.Length==0 || guard.Length>MaxFile) throw new Problem("Limit");
                bus["Progress"]="Checking committed SQLite pages";
                string path=Path.Combine(dest,"sqlite-"+Guid.NewGuid().ToString("N")+".tmp");
                using(OpenChecked(path,true,false,false)) onlinePath=path;
                try { Snapshot(file,path); }
                catch(DllNotFoundException) { throw new Problem("Database"); }
                catch(EntryPointNotFoundException) { throw new Problem("Database"); }
                foreach(string ext in new string[]{"-wal","-shm","-journal"})
                    if(Check(path+ext,false,false,true)) throw new Problem("Database");
                return true;
            }
        }
        public void EndOnline() {
            if(onlinePath==null) return;
            try { CleanupOnline(); }
            catch(Exception failure) { PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,failure); }
            finally { onlinePath=null; }
        }
        void CleanupOnline() {
            string parent=Path.GetDirectoryName(onlinePath);
            if(Tree(parent,false,false)) using(PinFolder(parent,false)) {
                foreach(string ext in new string[]{"-wal","-shm","-journal",""}) {
                    string path=onlinePath+ext;
                    if(Check(path,false,false,true)) Cleanup(path);
                }
            }
            onlinePath=null;
        }
    }
}
