namespace PortSyncBackup {
    // Pending deletion is a separate ledger. It never grants permission to
    // remove an unrecognized file or an active recovery point.
    public sealed class RetiredArchive {
        public string Id { get; private set; }
        public string Hash { get; private set; }
        public bool Deferred { get; private set; }
        internal RetiredArchive(string id,string hash,bool deferred) {
            Id=id;
            Hash=hash;
            Deferred=deferred;
        }
    }

    public sealed class RetirementQueue {
        public const int Capacity=128;
        readonly HashSet<string> active;
        readonly List<RetiredArchive> queue=new List<RetiredArchive>();
        readonly Dictionary<string,string> seen=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        public int Released { get; private set; }
        public int Deferred { get; private set; }
        public int Failures { get { return queue.Count-Deferred; } }
        public RetiredArchive[] Entries { get { return queue.ToArray(); } }

        public RetirementQueue(string[] retained) {
            active=new HashSet<string>(retained,StringComparer.OrdinalIgnoreCase);
        }

        public void Add(string id,string hash,bool deferred) {
            if (String.IsNullOrEmpty(id) || !CopyJob.ValidArchiveName(id) || hash==null ||
                !Regex.IsMatch(hash,@"\A[0-9A-F]{64}\z") || active.Contains(id)) throw new Problem("Profile");
            string prior;
            if (seen.TryGetValue(id,out prior)) {
                if (prior!=hash) throw new Problem("Profile");
                return;
            }
            seen.Add(id,hash);
            queue.Add(new RetiredArchive(id,hash,deferred));
            if (deferred) Deferred++;
            if (queue.Count>Capacity) {
                // Relinquish cleanup of the oldest online-only file first.
                // No file is touched. The UI reports the number left for manual review.
                int index=queue.FindIndex(item=>item.Deferred);
                if (index<0) index=0;
                if (queue[index].Deferred) Deferred--;
                queue.RemoveAt(index);
                Released++;
            }
        }

        public RetirementQueue Retry(Action<string,string> verifyAndRemove) {
            var pending=new RetirementQueue(new string[0]);
            bool stopped=false;
            foreach (var entry in queue) {
                bool deferred=entry.Deferred;
                if (!stopped) {
                    try {
                        verifyAndRemove(entry.Id,entry.Hash);
                        continue;
                    } catch (Problem problem) {
                        stopped=problem.Code=="Cancelled";
                        if (!stopped) deferred=problem.Code=="Offline";
                    } catch (IOException error) {
                        // Windows ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING and
                        // ERROR_FILE_OFFLINE. Keep both out of the error badge.
                        int code=error.HResult & 65535;
                        deferred=code==362 || code==4350;
                        if (!deferred) PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error);
                    } catch (UnauthorizedAccessException error) {
                        deferred=false;
                        PortSyncLocal.Diagnostics.Record(PortSyncLocal.Stage.Cleanup,error);
                    }
                }
                pending.Add(entry.Id,entry.Hash,deferred);
            }
            return pending;
        }

        public static int Keep(long[] newestFirst,int count,long budget) {
            if (count<1 || count>30 || budget<0) throw new Problem("Profile");
            long remaining=budget;
            int keep=0;
            foreach (long bytes in newestFirst) {
                if (bytes<=0) throw new Problem("Profile");
                if (keep==count || (budget!=0 && bytes>remaining)) break;
                if (budget!=0) remaining-=bytes;
                keep++;
            }
            if (keep==0) throw new Problem("Budget");
            return keep;
        }
    }

    public sealed partial class CopyJob {
        public RetirementQueue RetryCleanup(string folder,RetirementQueue retirements) {
            return retirements.Retry((id,digest)=>VerifyVersion(folder,id,digest,true));
        }
    }
}
