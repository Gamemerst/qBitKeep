// Shared code. Keep this file independent of WPF, PowerShell and the Windows host.
namespace PortSyncLocal {
    using System.Collections;
    using System.Diagnostics;
    using System.Globalization;
    using System.Runtime.Serialization.Json;
    using System.Xml;

    // Match decoded fields, even if two hosts escape or order them differently.
    // The form containing the credentials never reaches this reader.
    public static class ProfileHeader {
        static readonly string[] fields = {
            "Port","Address","Interval","Hide","Motion","Alerts","Source","Adapter","FixedPort",
            "PortFile","Gateway","MaxAge","Skip","Paused","ClientPath","ClientHash","Restart","Rebind"
        };
        static string Kind(string field) {
            switch (field) {
                case "Port": case "Interval": case "FixedPort": case "MaxAge": case "Skip":
                    return "number";
                case "Hide": case "Motion": case "Alerts": case "Paused": case "Restart": case "Rebind":
                    return "boolean";
                default: return "string";
            }
        }
        public static Hashtable Decode(string header) {
            if (header == null || header.Length > 8192 || !header.StartsWith("v6|",StringComparison.Ordinal))
                throw new InvalidDataException();
            byte[] bytes = Convert.FromBase64String(header.Substring(3));
            if (Convert.ToBase64String(bytes) != header.Substring(3)) throw new InvalidDataException();
            var result = new Hashtable(StringComparer.Ordinal);
            var limits = new XmlDictionaryReaderQuotas {
                MaxDepth=3, MaxStringContentLength=1024, MaxNameTableCharCount=1024
            };
            using (var reader=JsonReaderWriterFactory.CreateJsonReader(bytes,0,bytes.Length,
                        new UTF8Encoding(false,true),limits,null)) {
                if (reader.MoveToContent()!=XmlNodeType.Element || reader.GetAttribute("type")!="object")
                    throw new InvalidDataException();
                reader.ReadStartElement("root");
                while (reader.MoveToContent()==XmlNodeType.Element) {
                    string name=reader.LocalName;
                    if (Array.IndexOf(fields,name)<0 || result.ContainsKey(name) ||
                        reader.NamespaceURI.Length!=0 || reader.GetAttribute("type")!=Kind(name))
                        throw new InvalidDataException();
                    string text=reader.ReadElementContentAsString();
                    switch (Kind(name)) {
                        case "number":
                            int n;
                            if (!Int32.TryParse(text,NumberStyles.None,CultureInfo.InvariantCulture,out n)
                                || n.ToString(CultureInfo.InvariantCulture)!=text) throw new InvalidDataException();
                            result.Add(name,n);
                            break;
                        case "boolean":
                            if (text!="true" && text!="false") throw new InvalidDataException();
                            result.Add(name,text=="true");
                            break;
                        default: result.Add(name,text); break;
                    }
                }
                reader.ReadEndElement();
                if (!reader.EOF || result.Count!=fields.Length) throw new InvalidDataException();
            }
            return result;
        }
    }

    public static class BackupSchedule {
        // Calendar slots repeat by local date. Elapsed intervals advance in UTC,
        // including both occurrences of a repeated hour after daylight saving ends.
        public static string Slot(DateTimeOffset now, TimeZoneInfo zone, string time, int hours) {
            TimeSpan at;
            if (hours<0 || hours>720 || !TimeSpan.TryParseExact(time,@"hh\:mm",CultureInfo.InvariantCulture,out at))
                throw new ArgumentException("Schedule");
            if (hours==0 || hours==24 || hours==168) {
                DateTime wall=TimeZoneInfo.ConvertTime(now,zone).DateTime;
                DateTime start=wall.Date.Add(at);
                if (wall<start) start=start.AddDays(-1);
                if (hours==168) start=start.AddDays(-(((int)start.DayOfWeek+6)%7));
                return start.ToString(hours==168?"yyyyMMddHHmm":"yyyyMMdd",CultureInfo.InvariantCulture);
            }
            DateTime anchor=new DateTime(2000,1,3).Add(at);
            DateTime origin=anchor.Subtract(zone.GetUtcOffset(anchor));
            double intervals=Math.Floor((now.UtcDateTime-origin).TotalHours/hours);
            return origin.AddHours(intervals*hours).ToString("yyyyMMddHHmm",CultureInfo.InvariantCulture);
        }
    }

    // One instance belongs to one watcher. Only a continuous sequence of
    // matching observations can request a restart. Losing evidence resets the
    // timer but must not clear the cooldown or rearm an attempted restart.
    public sealed class RestartPolicy {
        string owner, tunnel;
        int port;
        bool attempted, tracking;
        TimeSpan first, last;
        TimeSpan? attemptedAt;
        public void Interrupt() { tracking=false; }
        public bool Observe(string status, bool enabled, string process, string adapter, int number, TimeSpan now) {
            if (status=="Connected") attempted=false;
            if (!enabled || status!="Disconnected" || attempted || String.IsNullOrEmpty(process) ||
                String.IsNullOrEmpty(adapter) || number<1024 || number>65535 || now<TimeSpan.Zero) {
                Interrupt();
                return false;
            }
            if (!tracking || owner!=process || tunnel!=adapter || port!=number ||
                now<last || now-last>TimeSpan.FromSeconds(65)) {
                tracking=true;
                owner=process;
                tunnel=adapter;
                port=number;
                first=last=now;
                return false;
            }
            last=now;
            if (now-first<TimeSpan.FromMinutes(3) ||
                (attemptedAt.HasValue && now-attemptedAt.Value<TimeSpan.FromMinutes(30))) return false;
            attemptedAt=now;
            attempted=true;
            Interrupt();
            return true;
        }

        // qBittorrent Preferences::setWinStartup emits a quoted pair, even
        // when both values are empty. Null refuses replay, "" means no args.
        public static string Arguments(string line,string executable) {
            if (String.IsNullOrEmpty(executable) || String.IsNullOrEmpty(line) || line.Length>32767 ||
                Regex.IsMatch(line,@"\p{Cc}")) return null;
            line=line.Trim(' ');
            string quoted="\""+executable+"\"";
            if (line.Equals(executable,StringComparison.OrdinalIgnoreCase) ||
                line.Equals(quoted,StringComparison.OrdinalIgnoreCase)) return "";
            if (!line.StartsWith(quoted+" ",StringComparison.OrdinalIgnoreCase)) return null;
            string args=line.Substring(quoted.Length+1);
            var pair=Regex.Match(args,@"\A""--profile=([^""]*)"" ""--configuration=([^""]*)""\z");
            if (!pair.Success) return null;
            string profile=pair.Groups[1].Value, config=pair.Groups[2].Value;
            if (profile.Length!=0) {
                if (!Regex.IsMatch(profile,@"\A[A-Za-z]:[\\/][^:*?""<>|]+\z")) return null;
                foreach (string leaf in profile.Substring(3).Split('\\','/'))
                    if (leaf.Length==0 || leaf.EndsWith(".",StringComparison.Ordinal) ||
                        leaf.EndsWith(" ",StringComparison.Ordinal)) return null;
            }
            if (Regex.IsMatch(config,@"[\\/:*?""<>|]|[. ]\z")) return null;
            return args;
        }
    }

    public enum ExitResult { Exited, Cancelled, TimedOut }
    public static class ShutdownWait {
        public const int TimeoutMs=60000;
        public static ExitResult Wait(Process process, WaitHandle stop) {
            return Until(process.WaitForExit,stop,TimeoutMs);
        }
        public static ExitResult Until(Func<int,bool> wait,WaitHandle stop,int timeoutMs) {
            var clock=Stopwatch.StartNew();
            while (stop==null || !stop.WaitOne(0)) {
                long remaining=timeoutMs-clock.ElapsedMilliseconds;
                if (remaining<=0) return ExitResult.TimedOut;
                if (wait((int)Math.Min(250L,remaining)))
                    return stop!=null && stop.WaitOne(0) ? ExitResult.Cancelled : ExitResult.Exited;
            }
            return ExitResult.Cancelled;
        }
    }

    public sealed class PortGrant {
        public readonly int Port;
        public readonly DateTimeOffset Expires;
        internal PortGrant(int port,DateTimeOffset expires) { Port=port; Expires=expires; }
    }
    public static class ProtonLog {
        static Regex Pattern(string value) {
            return new Regex(value,RegexOptions.CultureInvariant|RegexOptions.IgnoreCase,TimeSpan.FromMilliseconds(250));
        }
        static readonly Regex Relevant=Pattern(@"PortForwarding Status|Port forwarding (port|status) changed|Status updated to |Received VPN Status ");
        static readonly Regex Time=Pattern(@"^(?<time>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|[+-]\d\d:\d\d))\s*\|");
        static readonly Regex Tunnel=Pattern(@"Status updated to |Received VPN Status ");
        static readonly Regex Connected=Pattern(@"Status updated to Connected(?:\.|$)|Received VPN Status 'Connected'");
        static readonly Regex Changed=Pattern(@"changed from '[0-9]*' to '([1-9][0-9]{3,4})'\.");
        static readonly Regex Grant=Pattern(@"^[^|]+\|\s*INFO\s*\|\s*PROCESS\.COMM\s*\|\s*Received PortForwarding Status 'SleepingUntilRefresh' triggered at '[^']+', Port pair ([1-9][0-9]{3,4})->\1, expiring in (\d\d:[0-5]\d:[0-5]\d)(?:\.\d+)?(?:\s|$)");
        static bool Contains(string line,string part) {
            return line.IndexOf(part,StringComparison.OrdinalIgnoreCase)>=0;
        }
        public static PortGrant Read(string text, DateTimeOffset after, DateTimeOffset now) {
            if (String.IsNullOrEmpty(text) || text.Length>262144 || !text.EndsWith("\n",StringComparison.Ordinal))
                return null;
            PortGrant found=null;
            bool disconnected=false;
            int announced=0;
            DateTimeOffset last=DateTimeOffset.MinValue, barrier=last, changedAt=last, granted=last;
            using (var input=new StringReader(text)) {
                string line;
                while ((line=input.ReadLine())!=null) {
                    if (!Relevant.IsMatch(line)) continue;
                    DateTimeOffset stamp;
                    if (line.Length>4096 || !DateTimeOffset.TryParse(Time.Match(line).Groups["time"].Value,
                        CultureInfo.InvariantCulture,DateTimeStyles.None,out stamp)) {
                        found=null;
                        barrier=last;
                        continue;
                    }
                    if (stamp>now || (last-stamp).TotalMilliseconds>2) return null;
                    if (stamp<=after) continue;
                    if (stamp>last) last=stamp;
                    if (Tunnel.IsMatch(line)) {
                        found=null;
                        barrier=last;
                        // An older connection event cannot undo a newer disconnect.
                        disconnected=stamp<last || !Connected.IsMatch(line) || Contains(line,"Guest hole");
                        continue;
                    }
                    if (Contains(line,"Port forwarding port changed")) {
                        Match change=Changed.Match(line);
                        announced=change.Success?Int32.Parse(change.Groups[1].Value,CultureInfo.InvariantCulture):0;
                        changedAt=stamp;
                        if (announced==0) barrier=last;
                        if (found!=null && found.Port!=announced) found=null;
                        continue;
                    }
                    if (Contains(line,"Port forwarding status changed") && Contains(line,"to 'SleepingUntilRefresh'.")) continue;
                    Match lease=Grant.Match(line);
                    TimeSpan life;
                    if (disconnected || !lease.Success || !TimeSpan.TryParseExact(lease.Groups[2].Value,
                            @"hh\:mm\:ss",CultureInfo.InvariantCulture,out life)) {
                        found=null;
                        barrier=last;
                        continue;
                    }
                    int port=Int32.Parse(lease.Groups[1].Value,CultureInfo.InvariantCulture);
                    double seconds=Math.Min(55.0,life.TotalSeconds-5.0);
                    if (stamp<=barrier || port<1024 || port>65535 || seconds<=0 ||
                        (stamp<=changedAt && announced!=port) ||
                        (stamp<granted && found!=null && port!=found.Port)) {
                        found=null;
                        continue;
                    }
                    found=new PortGrant(port,stamp.AddSeconds(seconds));
                    granted=stamp;
                }
            }
            return found!=null && found.Expires>now?found:null;
        }
    }
}
