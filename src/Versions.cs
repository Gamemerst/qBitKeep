
// Encrypted, self-contained profile snapshots. No external archiver, executable
// metadata, command arguments or temporary plaintext on the synced drive.
namespace PortSyncBackup {
    public sealed partial class CopyJob {
        const long ArchiveLimit=17L*1024*1024*1024;
        static readonly byte[] Magic=Encoding.ASCII.GetBytes("QBK14001");
        static readonly Encoding Utf=new UTF8Encoding(false,true);
        public string Fingerprint, ArchiveHash;
        public long ArchiveBytes;
        readonly List<string> scratchFiles=new List<string>();
        string stage;
        static byte[] ReadExact(Stream s,int count) {
            byte[] b=new byte[count]; int n=0;
            while (n<count) {
                int k=s.Read(b,n,count-n);
                if (k==0) throw new Problem("Damaged");
                n+=k;
            }
            return b;
        }
        static bool Same(byte[] x,byte[] y) {
            if (x.Length!=y.Length) return false;
            int d=0;
            for(int i=0;i<x.Length;i++) d|=x[i]^y[i];
            return d==0;
        }
        static readonly byte[] CurrentMagic=Encoding.ASCII.GetBytes("QBK14002");
        const int CurrentHeader=73, TagLength=32;
        const byte LegacyEncoding=1, Utf8Encoding=2;

        static void Clear(Array data) { if(data!=null) Array.Clear(data,0,data.Length); }

        static byte[] Derive(System.Security.SecureString secret,byte[] salt,byte encoding,bool creating) {
            if(secret==null || secret.Length<12 || secret.Length>256) throw new Problem("Password");
            char[] chars=new char[secret.Length];
            byte[] bytes=null;
            IntPtr ptr=Marshal.SecureStringToGlobalAllocUnicode(secret);
            try {
                Marshal.Copy(ptr,chars,0,chars.Length);
                if(encoding==LegacyEncoding) {
                    // Preserve the original UTF-16 code units, including legacy edge cases.
                    bytes=new byte[chars.Length*2];
                    Marshal.Copy(ptr,bytes,0,bytes.Length);
                } else {
                    if(encoding!=Utf8Encoding) throw new Problem("Damaged");
                    int scalars=0;
                    bool varied=false;
                    int first=-1;
                    for(int i=0;i<chars.Length;i++) {
                        int scalar=chars[i];
                        if(Char.IsHighSurrogate(chars[i])) {
                            if(i+1>=chars.Length || !Char.IsLowSurrogate(chars[i+1])) throw new Problem("Password");
                            scalar=Char.ConvertToUtf32(chars[i],chars[i+1]);
                            i++;
                        } else if(Char.IsLowSurrogate(chars[i])) throw new Problem("Password");
                        if(first<0) first=scalar;
                        if(first!=scalar) varied=true;
                        scalars++;
                    }
                    if(creating && (scalars<12 || !varied)) throw new Problem("Password");
                    bytes=Utf.GetBytes(chars);
                }
                var method=typeof(Rfc2898DeriveBytes).GetMethod("Pbkdf2", new Type[]{
                    typeof(byte[]),typeof(byte[]),typeof(int),typeof(HashAlgorithmName),typeof(int)});
                if(method!=null) return (byte[])method.Invoke(null,new object[]{bytes,salt,600000,HashAlgorithmName.SHA256,32});
                // Windows PowerShell uses Framework 4.8, which lacks the static method.
                using(var kdf=(Rfc2898DeriveBytes)Activator.CreateInstance(typeof(Rfc2898DeriveBytes),bytes,salt,600000,HashAlgorithmName.SHA256))
                    return kdf.GetBytes(32);
            } finally {
                Marshal.ZeroFreeGlobalAllocUnicode(ptr);
                Clear(bytes);
                Clear(chars);
            }
        }

        // Only pass this short-lived buffer to DPAPI. Never serialize it into JSON.
        public static byte[] CreateKey(System.Security.SecureString secret,System.Security.SecureString confirm) {
            byte[] salt=new byte[16], a=null, b=null;
            using(var rng=RandomNumberGenerator.Create()) rng.GetBytes(salt);
            try {
                a=Derive(secret,salt,Utf8Encoding,true);
                b=Derive(confirm,salt,Utf8Encoding,true);
                if(!Same(a,b)) throw new Problem("Password");
                byte[] key=new byte[49];
                key[0]=Utf8Encoding;
                salt.CopyTo(key,1);
                a.CopyTo(key,17);
                return key;
            } finally { Clear(a); Clear(b); }
        }
        public static byte[] UpgradeKey(string old) {
            string[] pieces=old.Split('.');
            if(pieces.Length!=2) throw new Problem("Profile");
            byte[] salt=Convert.FromBase64String(pieces[0]);
            byte[] master=Convert.FromBase64String(pieces[1]);
            try {
                if(salt.Length!=16 || master.Length!=32) throw new Problem("Profile");
                byte[] key=new byte[49];
                key[0]=LegacyEncoding;
                salt.CopyTo(key,1);
                master.CopyTo(key,17);
                return key;
            } finally { Clear(master); }
        }
        static byte[] Unpack(byte[] key,byte[] salt,byte encoding) {
            if(key==null || key.Length!=49 || key[0]!=encoding) throw new Problem("Unlock");
            for(int i=0;i<16;i++) if(salt[i]!=key[i+1]) throw new Problem("Unlock");
            byte[] master=new byte[32];
            Buffer.BlockCopy(key,17,master,0,32);
            return master;
        }
        // RFC 5869 SHA-256 extract, then a single expand block per purpose.
        static byte[] Extract(byte[] master,byte[] nonce) {
            try { using(var mac=new HMACSHA256(nonce)) return mac.ComputeHash(master); }
            finally { Clear(master); }
        }
        static byte[] Subkey(byte[] master,string purpose,bool legacy) {
            string label=legacy?"QBK14001 "+purpose:"QBK14002 "+purpose+"\u0001";
            using(var mac=new HMACSHA256(master)) return mac.ComputeHash(Encoding.ASCII.GetBytes(label));
        }
        static Aes Cipher(byte[] master,byte[] iv,bool legacy) {
            Aes aes=Aes.Create();
            byte[] key=Subkey(master,"encryption",legacy);
            try {
                aes.Mode=CipherMode.CBC;
                aes.Padding=PaddingMode.PKCS7;
                aes.Key=key;
                aes.IV=iv;
                return aes;
            } catch { aes.Dispose(); throw; }
            finally { Clear(key); }
        }
        byte[] HashRange(Stream s,long left,HashAlgorithm alg) {
            s.Position=0;
            while(left>0) {
                Cancel();
                int n=s.Read(buffer,0,(int)Math.Min(buffer.Length,left));
                if(n<1) throw new Problem("Damaged");
                alg.TransformBlock(buffer,0,n,null,0); left-=n;
            }
            alg.TransformFinalBlock(buffer,0,0);
            return alg.Hash;
        }
        byte[] Tag(Stream s,long length,byte[] master,bool legacy) {
            byte[] key=Subkey(master,"authentication",legacy);
            try {
                using(var mac=new HMACSHA256(key)) return HashRange(s,length,mac);
            } finally { Clear(key); }
        }
        static string Versions(string folder) {
            return Path.Combine(Canonical(folder),"qBittorrent","Versions");
        }
        internal static bool ValidArchiveName(string id) {
            return id!=null && Regex.IsMatch(id,@"\A[0-9]{8}-[0-9]{6}-[0-9a-f]{32}\.qbk\z");
        }
        public static string VersionPath(string folder,string id) {
            if(!ValidArchiveName(id)) throw new Problem("Profile");
            return Path.Combine(Versions(folder),id);
        }
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool SetFileInformationByHandle(SafeFileHandle handle,int kind,ref byte info,uint size);

        void VerifyDigest(Stream input,string digest) {
            using(var hash=SHA256.Create()) {
                if(input.Length>ArchiveLimit || Hex(HashRange(input,input.Length,hash))!=digest)
                    throw new Problem("Damaged");
            }
        }
        public void VerifyVersion(string folder,string id,string digest,bool prune) {
            string path=VersionPath(folder,id);
            if (!Tree(Versions(folder),true,false)) throw new Problem("Missing");
            using(PinFolder(Versions(folder),true)) {
                if(!Check(path,true,false,prune)) return;
                if(prune && Windows) {
                    // Mark exactly the verified object for deletion while holding it
                    // against writes and renames. Never reopen by name on Windows.
                    const uint ReadAndDelete=0x80010000;
                    const uint SequentialScan=0x08000000;
                    // Inspect metadata without recalling an online-only archive.
                    using(var metadata=CreateFileW(path,ReadAttributes,7,IntPtr.Zero,OpenExisting,InspectLink,IntPtr.Zero)) {
                        if((Verify(metadata,path,false,true).Attributes & RecallOrOffline)!=0)
                            throw new Problem("Offline");
                    }
                    using(var h=CreateFileW(path,ReadAndDelete,1,IntPtr.Zero,OpenExisting,SequentialScan,IntPtr.Zero)) {
                        Verify(h,path,false,true);
                        using(var input=new FileStream(h,FileAccess.Read,65536)) {
                            VerifyDigest(input,digest);
                            Cancel();
                            const int FileDispositionInfo=4;
                            byte remove=1;
                            if(!SetFileInformationByHandle(h,FileDispositionInfo,ref remove,1)) throw new Problem("Prune");
                        }
                    }
                    return;
                }
                using(var input=OpenChecked(path,false,true,false)) VerifyDigest(input,digest);
                // Portable test harness. The application requires Windows.
                if(prune) { Cancel(); File.Delete(path); }
            }
        }
        public void PlanVersion(string roaming,string local,string folder,string root,int mask,string prior,
                int torrents,int resume,bool repair,string approval) {
            string[] paths=Validate(roaming,local,folder,root);
            config=paths[0]; data=paths[1]; target=Versions(folder);
            if(mask<1 || mask>31) throw new Problem("Selection");
            Scan(mask);
            LoadLedger(prior);
            var entries=new List<string>();
            int index=0;
            foreach(var f in items) {
                Progress("Checking changes",index++);
                f.Digest=Digest(f.Source,false,null);
                entries.Add(f.Key+f.Digest);
                string old;
                if(!previous.TryGetValue(f.Key,out old) || old!=f.Digest) {
                    Differences.Add((old==null?"Add   ":"Update   ")+f.RelativePath);
                    Changed++;
                }
                previous.Remove(f.Key);
            }
            entries.Sort(StringComparer.Ordinal);
            Manifest=String.Join("\n",entries.ToArray())+"\n";
            using(var hash=SHA256.Create()) Fingerprint=Hex(hash.ComputeHash(Encoding.ASCII.GetBytes(Manifest)));
            if(previous.Count>0) Differences.Add("Removed from selection   "+previous.Count);
            if(repair || previous.Count*4>Count+previous.Count ||
               ((mask&2)!=0 && (Torrents*4<torrents*3 || Resume*4<resume*3))) {
                ReviewId=Fingerprint;
                if(!repair || approval!=Fingerprint) throw new Problem(repair?"Review":"Drop");
            }
            copyMask=mask;
            CheckDatabase();
        }
        public string SaveVersion(string folder,byte[] key,long budget) {
            if(Manifest==null || committed || target!=Versions(folder)) throw new Problem("Review");
            if(key==null || key.Length!=49 || (key[0]!=LegacyEncoding && key[0]!=Utf8Encoding)) throw new Problem("Profile");
            long payload=8+Bytes;
            foreach(var f in items) {
                int nameLength=Utf.GetByteCount(f.RelativePath);
                if(nameLength>2048) throw new Problem("LongPath");
                payload+=12+nameLength;
            }
            long required=CurrentHeader+(payload/16+1)*16+TagLength;
            if(required>ArchiveLimit || (budget>0 && required>budget)) throw new Problem("Budget");
            committed=true;
            Tree(target,true,true);
            string id=DateTime.UtcNow.ToString("yyyyMMdd-HHmmss",System.Globalization.CultureInfo.InvariantCulture)
                +"-"+Guid.NewGuid().ToString("N")+".qbk";
            string final=VersionPath(folder,id);
            string temp=final+".part";
            byte[] salt=new byte[16], nonce=new byte[32], iv=new byte[16];
            Buffer.BlockCopy(key,1,salt,0,16);
            using(var rng=RandomNumberGenerator.Create()) { rng.GetBytes(nonce); rng.GetBytes(iv); }
            byte[] master=null;
            bool created=false;
            using(PinFolder(target,true)) try {
                using(var stream=OpenChecked(temp,true,true,false)) {
                    created=true;
                    master=Extract(Unpack(key,salt,key[0]),nonce);
                    stream.Write(CurrentMagic,0,8);
                    stream.WriteByte(key[0]);
                    stream.Write(salt,0,16);
                    stream.Write(nonce,0,32);
                    stream.Write(iv,0,16);
                    using(var aes=Cipher(master,iv,false))
                    using(var enc=new CryptoStream(stream,aes.CreateEncryptor(),CryptoStreamMode.Write,true))
                    using(var writer=new BinaryWriter(enc,Utf,true)) {
                        writer.Write(Groups); writer.Write(Count);
                        int index=0;
                        foreach(var f in items) {
                            Progress("Encrypting",index++);
                            byte[] name=Utf.GetBytes(f.RelativePath.Replace('\\','/'));
                            if(name.Length>2048) throw new Problem("LongPath");
                            writer.Write(name.Length); writer.Write(name); writer.Write(f.Size);
                            if(Digest(f.Source,false,enc)!=f.Digest) throw new Problem("Changing");
                        }
                    }
                    ArchiveBytes=stream.Length+32;
                    if(ArchiveBytes>ArchiveLimit || (budget>0 && ArchiveBytes>budget)) throw new Problem("Budget");
                    byte[] tag=Tag(stream,stream.Length,master,false);
                    stream.Write(tag,0,32); stream.Flush(true);
                    using(var sha=SHA256.Create()) ArchiveHash=Hex(HashRange(stream,stream.Length,sha));
                }
                var check=new CopyJob(stop,bus);
                check.config=config; check.data=data; check.target=target; check.onlinePath=onlinePath; check.Scan(copyMask);
                if(!keys.SetEquals(check.keys)) throw new Problem("Changing");
                foreach(var f in items) {
                    var fi=new FileInfo(f.Source);
                    if(!fi.Exists || f.Size!=fi.Length || f.Stamp!=fi.LastWriteTimeUtc.Ticks) throw new Problem("Changing");
                }
                CheckDatabase(); Cancel();
                File.Move(temp,final); created=false;
                VerifyVersion(folder,id,ArchiveHash,false);
                return id;
            } finally {
                Array.Clear(buffer,0,buffer.Length); Clear(master);
                if(created) Cleanup(temp);
            }
        }
        // Never pass the trailing MAC into the CBC reader.
        sealed class Bounded : Stream {
            readonly Stream input;
            long left;
            internal Bounded(Stream source,long size) { input=source; left=size; }
            public override int Read(byte[] b,int off,int count) {
                int n=input.Read(b,off,(int)Math.Min(left,count)); left-=n; return n;
            }
            public override bool CanRead {get{return true;}}
            public override bool CanWrite {get{return false;}}
            public override bool CanSeek {get{return false;}}
            public override long Length {get{throw new NotSupportedException();}}
            public override long Position {get{throw new NotSupportedException();}set{throw new NotSupportedException();}}
            public override void Flush(){}
            public override long Seek(long offset,SeekOrigin origin){throw new NotSupportedException();}
            public override void SetLength(long size){throw new NotSupportedException();}
            public override void Write(byte[] b,int off,int n){throw new NotSupportedException();}
        }
        public void ClearStage() {
            if(stage==null) return;
            foreach(string path in scratchFiles) {
                try {
                    string dir=Path.GetDirectoryName(path);
                    if(Tree(dir,false,false)) using(PinFolder(dir,false)) {
                        if(Check(path,false,false,true)) File.Delete(path);
                    }
                    while(dir.StartsWith(stage+Path.DirectorySeparatorChar,Ignore)) {
                        Directory.Delete(dir,false);
                        dir=Path.GetDirectoryName(dir);
                    }
                } catch(IOException) {} catch(UnauthorizedAccessException) {} catch(Problem) {}
            }
            try { Directory.Delete(stage,false); } catch(IOException) {} catch(UnauthorizedAccessException) {}
            stage=null;
        }
        public void PreviewVersion(string file,byte[] key,System.Security.SecureString password,string roaming,
                                   string local,string root,int selected) {
            ClientClosed();
            string path=Canonical(file);
            root=Canonical(root);
            if(!path.EndsWith(".qbk",Ignore) || !Tree(Path.GetDirectoryName(path),true,false)) throw new Problem("Paths");
            Check(path,true,false,false);
            if(Overlap(root,Canonical(roaming)) || Overlap(root,Canonical(local))) throw new Problem("Unsafe");
            byte[] master=null;
            try {
                var ledger=new Dictionary<string,string>();
                int mask;
                using(var input=OpenChecked(path,false,true,false)) {
                    if(input.Length<88 || input.Length>ArchiveLimit) throw new Problem("Damaged");
                    byte[] magic=ReadExact(input,8);
                    bool legacy=Same(magic,Magic);
                    if(!legacy && !Same(magic,CurrentMagic)) throw new Problem("Damaged");
                    int header=legacy?40:CurrentHeader;
                    long length=input.Length-header-TagLength;
                    if(length<16) throw new Problem("Damaged");
                    byte encoding=legacy?LegacyEncoding:ReadExact(input,1)[0];
                    var salt=ReadExact(input,16);
                    var nonce=legacy?null:ReadExact(input,32);
                    var iv=ReadExact(input,16);
                    master=password!=null?Derive(password,salt,encoding,false):Unpack(key,salt,encoding);
                    if(!legacy) master=Extract(master,nonce);
                    var tag=Tag(input,input.Length-TagLength,master,legacy);
                    if(!Same(tag,ReadExact(input,TagLength))) throw new Problem("Unlock");
                    input.Position=header;
                    stage=Path.Combine(root,"Preview-"+Guid.NewGuid().ToString("N"));
                    if(Tree(stage,false,false)) throw new Problem("Unsafe");
                    using(var aes=Cipher(master,iv,legacy))
                    using(var dec=new CryptoStream(new Bounded(input,length),aes.CreateDecryptor(),CryptoStreamMode.Read))
                    using(var reader=new BinaryReader(dec,Utf)) {
                        mask=reader.ReadInt32();
                        int count=reader.ReadInt32();
                        if(count<1 || count>100000 || mask<1 || mask>31) throw new Problem("Limit");
                        long sum=0;
                        for(int i=0;i<count;i++) {
                            Cancel();
                            int len=reader.ReadInt32();
                            if(len<1 || len>2048) throw new Problem("Unsafe");
                            string[] pieces=Utf.GetString(ReadExact(dec,len)).Split('/');
                            if(pieces.Length<4 || pieces.Length>10 || pieces[0]!="AppData" ||
                               (pieces[1]!="Roaming" && pieces[1]!="Local") || pieces[2]!="qBittorrent") throw new Problem("Unsafe");
                            foreach(string part in pieces) SafeLeaf(part);
                            string relative=Path.Combine(pieces);
                            string dest=Canonical(Path.Combine(stage,"qBittorrent",relative));
                            long remaining=reader.ReadInt64();
                            if(remaining<0 || remaining>MaxFile || (sum+=remaining)>16L*1024*1024*1024) throw new Problem("Limit");
                            string dir=Path.GetDirectoryName(dest);
                            Tree(dir,false,true);
                            using(PinFolder(dir,false))
                            using(var stream=OpenChecked(dest,true,false,false))
                            using(var sha=SHA256.Create()) {
                                scratchFiles.Add(dest);
                                while(remaining>0) {
                                    Cancel();
                                    int n=dec.Read(buffer,0,(int)Math.Min(remaining,buffer.Length));
                                    if(n==0) throw new Problem("Damaged");
                                    stream.Write(buffer,0,n); sha.TransformBlock(buffer,0,n,null,0); remaining-=n;
                                }
                                sha.TransformFinalBlock(buffer,0,0);
                                ledger.Add(Key(relative),Hex(sha.Hash));
                            }
                        }
                        if(dec.ReadByte()!=-1) throw new Problem("Damaged");
                    }
                }
                // Apply the same extension, group, conflict and rollback checks as a plain backup.
                string safe=Path.Combine(root,"Snapshots");
                Tree(safe,false,true);
                Preview(roaming,local,stage,safe,mask,selected,Ledger(ledger));
                safety=Path.Combine(root,"Recovery",RecoveryId);
            } catch { ClearStage(); throw; }
            finally { Array.Clear(buffer,0,buffer.Length); if(master!=null) Array.Clear(master,0,master.Length); }
        }
    }
}
