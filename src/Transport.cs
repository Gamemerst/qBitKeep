namespace PortSyncLocal {
    using System.Diagnostics;
    using System.Net;
    using System.Net.Sockets;
    using System.Threading.Tasks;

    public enum Stage { Poll, Backup, Cleanup, Tray, Settings, Startup }
    public static class Diagnostics {
        static readonly Queue<string> log=new Queue<string>();
        public static void Record(Stage stage,Exception error) {
            if(error==null || !Enum.IsDefined(typeof(Stage),stage)) return;
            Exception root=error.GetBaseException();
            string kind=root.GetType().Name;
            switch(kind) {
                case "IOException": case "SocketException": case "TimeoutException":
                case "UnauthorizedAccessException": case "InvalidOperationException":
                case "InvalidDataException": case "ArgumentException": case "Win32Exception":
                case "CryptographicException": case "Problem": case "FileNotFoundException": break;
                default: kind="Exception"; break;
            }
            string row=DateTime.UtcNow.ToString("HH:mm:ss",System.Globalization.CultureInfo.InvariantCulture)
                +"Z  "+stage+"  "+kind+"  0x"+root.HResult.ToString("X8");
            lock(log) {
                if(log.Count>=32) log.Dequeue();
                log.Enqueue(row);
            }
        }
        public static string[] Snapshot() { lock(log) return log.ToArray(); }
        public static void Clear() { lock(log) log.Clear(); }
    }

    [Flags]
    public enum WebExceptionFlags {
        TorrentUPnP=1, WebUPnP=2, ReverseProxy=4, Clickjacking=8, WebUIWhitelist=16,
        WhitelistScope=32, CSRF=64, HostHeader=128, LocalLogin=256,
        UnrestrictedList=WebUIWhitelist|WhitelistScope
    }

    // Read through EOF even after the capture limit. Neither pipe may block the child.
    public static class ClientOutput {
        static async Task<string> Drain(StreamReader reader, bool capture) {
            char[] buffer=new char[1024];
            var text=new StringBuilder(101);
            for (;;) {
                int n=await reader.ReadAsync(buffer,0,buffer.Length).ConfigureAwait(false);
                if(n==0) return text.ToString();
                if(capture && text.Length<101) text.Append(buffer,0,Math.Min(n,101-text.Length));
            }
        }
        public static string Read(Process child,int timeout) {
            Task<string> output=Drain(child.StandardOutput,true);
            Task<string> error=Drain(child.StandardError,false);
            if (!child.WaitForExit(timeout)) {
                try { child.Kill(); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
                throw new TimeoutException();
            }
            if(!Task.WaitAll(new Task[]{output,error},1000)) throw new TimeoutException();
            if(child.ExitCode!=0 || output.Result.Length>100) throw new InvalidDataException();
            return output.Result.Trim();
        }
    }

    public sealed class Lease {
        public readonly int Port, Lifetime;
        internal Lease(int port,int seconds) { Port=port; Lifetime=seconds; }
    }

    // The caller supplies a connected IPv4 socket pinned to the chosen VPN.
    public static class Pmp {
        const int Tcp=2, Udp=1, RequestedSeconds=60, MinSeconds=30;
        static int Word(byte[] bytes,int pos) { return 256*bytes[pos]+bytes[pos+1]; }
        static bool Valid(int port) { return port>=1024 && port<=65535; }
        public static byte[] Packet(int protocol,int local,int external,int seconds) {
            if((protocol!=Tcp && protocol!=Udp) || !Valid(local) || (external!=0 && !Valid(external))
                || seconds<0 || seconds>65535) throw new ArgumentException();
            return new byte[]{0,(byte)protocol,0,0,(byte)(local>>8),(byte)local,
                (byte)(external>>8),(byte)external,0,0,(byte)(seconds>>8),(byte)seconds};
        }
        public static Lease Parse(byte[] reply,int protocol,int local) {
            if(reply==null || reply.Length!=16 || reply[0]!=0 || reply[1]!=128+protocol
                || Word(reply,8)!=local) throw new InvalidDataException("Packet");
            int result=Word(reply,2);
            if(result!=0) throw new InvalidDataException("Rejected "+result);
            int port=Word(reply,10);
            long ttl=65536L*Word(reply,12)+Word(reply,14);
            if(!Valid(port) || ttl<MinSeconds) throw new InvalidDataException("Grant");
            return new Lease(port,(int)Math.Min(ttl,RequestedSeconds));
        }
        static Lease Exchange(UdpClient socket,int protocol,int local,int external,bool releasing=false) {
            byte[] packet=Packet(protocol,local,external,releasing ? 0 : RequestedSeconds);
            var remote=(IPEndPoint)socket.Client.RemoteEndPoint;
            // RFC 6886 exponential delays, bounded for an interactive watcher.
            for(int delay=250;delay<=2000;delay*=2) {
                socket.Send(packet,packet.Length);
                var timer=Stopwatch.StartNew();
                while(timer.ElapsedMilliseconds<delay) {
                    socket.Client.ReceiveTimeout=Math.Max(1,delay-(int)timer.ElapsedMilliseconds);
                    IPEndPoint from=new IPEndPoint(IPAddress.Any,0);
                    byte[] reply;
                    try { reply=socket.Receive(ref from); }
                    catch(SocketException e) {
                        if(e.SocketErrorCode==SocketError.TimedOut || e.SocketErrorCode==SocketError.WouldBlock) break;
                        throw;
                    }
                    if(!remote.Equals(from) || reply.Length!=16 || reply[0]!=0 ||
                       reply[1]!=128+protocol || Word(reply,8)!=local) continue;
                    if(Word(reply,2)!=0) throw new InvalidDataException("Rejected "+Word(reply,2));
                    bool released=Word(reply,12)==0 && Word(reply,14)==0;
                    // A delayed grant cannot confirm deletion and vice versa.
                    if(releasing) {
                        if(released) return null;
                        continue;
                    }
                    if(released) continue;
                    return Parse(reply,protocol,local);
                }
            }
            if(releasing) throw new InvalidDataException("Release");
            throw new TimeoutException();
        }

        // The renewal deadline is a scheduling hint. Check an in-flight write
        // against the actual lease using wall time and monotonic elapsed time.
        public static bool Usable(DateTimeOffset start, DateTimeOffset expiry, DateTimeOffset now,
                                  TimeSpan elapsed) {
            TimeSpan margin=TimeSpan.FromSeconds(2);
            return start<=now && expiry-now>margin && elapsed>=TimeSpan.Zero &&
                expiry-start>elapsed+margin;
        }

        static void Release(UdpClient socket,int protocol,int local) {
            // Never use internal port zero (delete-all).
            byte[] packet=Packet(protocol,local,0,0);
            try { socket.Send(packet,packet.Length); } catch(SocketException) {}
        }
        public static Lease Acquire(UdpClient socket,int preferred,int listening,int webPort) {
            int local=preferred==0?listening:preferred;
            if(!Valid(local) || local==webPort) throw new InvalidDataException("Local");
            var timer=Stopwatch.StartNew();
            Lease tcp=Exchange(socket,Tcp,local,preferred);
            if(preferred==0 && tcp.Port!=local) {
                // The client has only one port setting. Negotiate the new
                // internal port too, never advertise a translated mismatch.
                Exchange(socket,Tcp,local,0,true);
                if(tcp.Port==webPort) throw new InvalidDataException("Web");
                local=tcp.Port;
                tcp=Exchange(socket,Tcp,local,local);
            }
            Lease udp=null;
            try {
                if(tcp.Port!=local) throw new InvalidDataException("Mismatch");
                udp=Exchange(socket,Udp,local,local);
                if(udp.Port!=local) throw new InvalidDataException("Mismatch");
                int remaining=Math.Min(udp.Lifetime,tcp.Lifetime)-(int)Math.Ceiling(timer.Elapsed.TotalSeconds);
                if(remaining<20) throw new TimeoutException();
                return new Lease(local,remaining);
            } catch {
                if(udp!=null) Release(socket,Udp,local);
                Release(socket,Tcp,local);
                throw;
            }
        }
    }
}
