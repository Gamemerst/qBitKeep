// Runs against the same C# sources as the desktop app, without loading a shell.
using PortSyncLocal;
using PortSyncBackup;
using System.Text;

int checks = 0;
void Check(bool ok, string label)
{
    if (!ok) throw new InvalidOperationException(label);
    checks++;
}
void Refuses(Action action, string code)
{
    try { action(); }
    catch (Problem p) when (p.Code == code) { checks++; return; }
    throw new InvalidOperationException($"Expected rejection {code}");
}

const string json = """
{"Port":8080,"Address":"127.0.0.1","Interval":10,"Hide":false,"Motion":true,"Alerts":true,"Source":"File","Adapter":"A&B's <VPN>","FixedPort":0,"PortFile":"C:\\my files\\port","Gateway":"","MaxAge":30,"Skip":0,"Paused":false,"ClientPath":"","ClientHash":"","Restart":false,"Rebind":false}
""";
static string Header(string s) => "v6|" + Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
var escaped = json.Replace("A&B's <VPN>", @"A\u0026B\u0027s \u003cVPN\u003e");
Check(ProfileHeader.Decode(Header(json))["Adapter"].Equals(ProfileHeader.Decode(Header(escaped))["Adapter"]), "serializer compatibility");
foreach (var invalid in new[] { json.Replace("8080","\"8080\""), json.Replace("{","{\"Port\":1,"), json.Replace("PortFile","Other") })
{
    try { ProfileHeader.Decode(Header(invalid)); throw new Exception("Invalid header accepted"); }
    catch (InvalidDataException) { checks++; }
}
var now = DateTimeOffset.Parse("2026-01-01T00:00:11Z");
var hint = "2026-01-01T00:00:10.001Z | Port forwarding status changed to 'SleepingUntilRefresh'.\n";
var grant = "2026-01-01T00:00:10.000Z | INFO | PROCESS.COMM | Received PortForwarding Status 'SleepingUntilRefresh' triggered at 'x', Port pair 51234->51234, expiring in 00:01:00\n";
Check(ProtonLog.Read(hint+grant, now.AddMinutes(-1), now)?.Port == 51234, "initial grant jitter");
Check(ProtonLog.Read(hint.Replace("SleepingUntilRefresh","Stopped")+grant, now.AddMinutes(-1), now) == null, "revocation barrier");
Check(ProtonLog.Read(grant, now.AddMinutes(-1), now.AddMinutes(1)) == null, "grant expiry");
Check(Pmp.Usable(now, now.AddSeconds(60), now.AddSeconds(31), TimeSpan.FromSeconds(31)), "renewal midpoint");
Check(!Pmp.Usable(now, now.AddSeconds(60), now.AddSeconds(31), TimeSpan.FromSeconds(58)), "monotonic expiry");
Check(!Pmp.Usable(now, now.AddSeconds(60), now.AddSeconds(58), TimeSpan.FromSeconds(31)), "UTC expiry");

var zone = TimeZoneInfo.FindSystemTimeZoneById(OperatingSystem.IsWindows() ? "Eastern Standard Time" : "America/New_York");
string Slot(string time,int hours,string at="01:00") => BackupSchedule.Slot(DateTimeOffset.Parse(time),zone,at,hours);
const string early = "2026-11-01T05:30Z", late = "2026-11-01T06:30Z";
Check(Slot(early,1) == "202611010500" && Slot(late,1) == "202611010600", "repeated hour");
Check(Slot(early,24) == Slot(late,24) && Slot(early,168) == "202610260100", "calendar slots");
Check(Slot("2026-03-08T06:59Z",24,"02:30") == "20260307" && Slot("2026-03-08T07:00Z",24,"02:30") == "20260308", "spring gap");
using var stop = new ManualResetEvent(false);
int elapsed = 0;
Check(ShutdownWait.TimeoutMs == 60000 && ShutdownWait.Until(ms => (elapsed += ms) >= 18000,stop,ShutdownWait.TimeoutMs) == ExitResult.Exited && elapsed == 18000, "slow flush");
Check(ShutdownWait.Until(_ => throw new Exception("wait after timeout"),stop,0) == ExitResult.TimedOut, "bounded wait");
Check(ShutdownWait.Until(ms => { stop.Set(); return true; },stop,1000) == ExitResult.Cancelled, "stop during exit");
Check(ShutdownWait.Until(_ => throw new Exception("wait after stop"),stop,1000) == ExitResult.Cancelled, "stop before wait");

const string client = @"C:\Program Files\qBittorrent\qbittorrent.exe";
const string pair = "\"--profile=C:\\My Profile\" \"--configuration=Main\"";
Check(RestartPolicy.Arguments(client,client)=="", "no startup switches");
Check(RestartPolicy.Arguments($"\"{client}\" {pair}",client)==pair, "paired startup switches");
Check(RestartPolicy.Arguments($"\"{client}\" {pair} other",client)==null, "extra startup switches");
var policy=new RestartPolicy();
bool Due(int seconds,string status="Disconnected",string adapter="vpn") =>
    policy.Observe(status,true,"456/123",adapter,44000,TimeSpan.FromSeconds(seconds));
Check(!Due(0) && !Due(60) && !Due(120) && !Due(180,"Firewalled"), "no restart for firewalled");
Check(!Due(240) && !Due(310) && !Due(370) && !Due(430), "observation gap");
Check(!Due(490,adapter:"other") && !Due(550) && !Due(610) && !Due(670), "tunnel change");
policy.Interrupt();
Check(!Due(730) && !Due(790) && !Due(850) && Due(910), "continuous disconnect");
Check(!Due(970) && !Due(1030) && !Due(1090) && !Due(1150), "one attempt per outage");
Check(!Due(1160,"Connected") && !Due(1200) && !Due(1260) && !Due(1320) && !Due(1380), "cooldown");
Check(!Due(2530) && !Due(2590) && !Due(2650) && Due(2710), "cooldown ends");

string Id(int i) => $"20260101-010000-{i:x32}.qbk";
string digest = new('A',64);
var queue = new RetirementQueue([Id(0)]);
Refuses(() => queue.Add(Id(0),digest,false),"Profile");
Refuses(() => queue.Add("../"+Id(1),digest,false),"Profile");
queue.Add(Id(1),digest,false);
queue.Add(Id(1),digest,false);
Check(queue.Entries.Length==1,"deduplication");
Refuses(() => queue.Add(Id(1),new string('B',64),false),"Profile");
for (int i=2; i<=129; i++) queue.Add(Id(i),digest,i==2);
Check(queue.Released==1 && queue.Entries.Length==128 && queue.Entries.All(e=>e.Id!=Id(2)), "bounded queue");
int calls=0;
var retry=queue.Retry((_,_)=> { if (++calls==1) throw new Problem("Offline"); throw new Problem("Cancelled"); });
Check(calls==2 && retry.Deferred==1 && retry.Failures==127, "stop preserves unprocessed items");
Check(retry.Retry((_,_)=>{}).Entries.Length==0, "eventual cleanup");
Check(RetirementQueue.Keep([11,8,5],3,19)==2 && RetirementQueue.Keep([11,8,5],1,0)==1, "combined limits");
Refuses(()=>RetirementQueue.Keep([11],3,10),"Budget");
Console.WriteLine($"PASS {checks} independent C# checks");
