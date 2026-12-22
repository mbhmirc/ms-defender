namespace DefenderEvidence
{
    // Character identities are ordinal. Merging process names or device paths
    // is an explicit dimension. The recording still has its original file keys.
    public sealed class BatchRecording
    {
        public int InputIndex,Pairs,Mapped;
        public string FileName,Sha256,State;
        public long Bytes,Records,LostEvents,LostBuffers,Starts,Stops,MissingActivity,OrphanStops,IdConflicts;
        public long InvalidTimes,DuplicateStarts,AmbiguousStops,DroppedStarts,ExpiredStarts,InvalidSchema,Pending;
        public int? Peak;
        public string Ticks,FirstFileTime,LastFileTime,BusyTicks,OverlapTicks,SpanTicks,P50Ticks,P95Ticks;
    }
    public sealed class BatchBreakdown
    {
        public int InputIndex,Keys,Missing,OtherCount;
        public string Dimension,MissingTicks,OtherTicks;
    }
    public sealed class BatchRank
    {
        public int InputIndex,Rank,Ordinal,Count;
        public string Dimension,Key,Ticks,MaxTicks;
    }
    public sealed class BatchVolume
    {
        public int InputIndex,Count;
        public string Device,Drive;
    }
    public sealed class BatchSource
    {
        public BatchRecording Recording;
        public BatchBreakdown[] Groups;
        public BatchRank[] Rankings;
        public BatchVolume[] Volumes;
    }

    public sealed class ScanBatchCollector
    {
        // A replay can evict every old detail row without changing these
        // distributions. Refuse totals if a principal budget was exceeded.
        const int PairLimit=2000000,KeyLimit=500000,TextLimit=32000000;
        internal static readonly string[] Dimensions={"Process","Executable","NativeFile","File","Folder","Extension"};
        sealed class Item
        {
            internal string Key;
            internal int First,Count;
            internal long Total,Max;
        }
        sealed class Group
        {
            internal readonly Dictionary<string,Item> Values=new Dictionary<string,Item>(StringComparer.Ordinal);
            internal int Empty;
            internal long EmptyTicks;
        }
        readonly Group[] groups=new Group[Dimensions.Length];
        readonly Dictionary<string,string> drives;
        readonly Dictionary<string,BatchVolume> used=new Dictionary<string,BatchVolume>(StringComparer.Ordinal);
        readonly List<long> starts=new List<long>(),ends=new List<long>(),durations=new List<long>();
        int keys,characters,mapped;
        long ticks;
        bool full,invalid,closed;
        public ScanBatchCollector(Dictionary<string,string> map)
        {
            for (int i=0;i<groups.Length;i++) groups[i]=new Group();
            drives=map==null?new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase):
                new Dictionary<string,string>(map,StringComparer.OrdinalIgnoreCase);
        }
        [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode,ExactSpelling=true)]
        static extern uint QueryDosDeviceW(string device,StringBuilder target,int length);
        public static Dictionary<string,string> LocalDrives()
        {
            var volumes=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            var ambiguous=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var b=new StringBuilder(32768);
            // Query the local DOS namespace only. Never open a recorded path
            // or consult a UNC destination, shell association or network share.
            for (char letter='A';letter<='Z';letter++)
            {
                string drive=letter+":";
                b.Length=0;
                if (QueryDosDeviceW(drive,b,b.Capacity)==0) continue;
                string volume=b.ToString();
                if (!System.Text.RegularExpressions.Regex.IsMatch(volume,@"\A\\Device\\HarddiskVolume[0-9]+\z",
                    System.Text.RegularExpressions.RegexOptions.IgnoreCase|System.Text.RegularExpressions.RegexOptions.CultureInvariant)) continue;
                if (volumes.ContainsKey(volume)) ambiguous.Add(volume);
                else volumes.Add(volume,drive);
            }
            foreach (string key in ambiguous) volumes.Remove(key);
            return volumes;
        }
        static string Number(long value) { return value.ToString(CultureInfo.InvariantCulture); }
        static int Separator(string path)
        { return Math.Max(path.LastIndexOf('\\'),path.LastIndexOf('/')); }
        internal static bool ValidKey(string value)
        {
            if (value==null || value.Length>32767) return false;
            foreach (char ch in value)
                if (Char.IsControl(ch) && ch!='\r' && ch!='\n' && ch!='\t') return false;
            return true;
        }
        internal static string Derived(string key,string target)
        {
            int slash=Separator(key);
            if (target=="Process") return slash<0?key:key.Substring(slash+1);
            if (target=="Folder")
                return slash<0?null:key.Substring(0,(slash==0 || (slash==2 && key[1]==':'))?slash+1:slash);
            int dot=key.LastIndexOf('.');
            return dot<=slash || dot+1==key.Length?null:key.Substring(dot);
        }
        internal static string VolumePrefix(string file)
        {
            const string prefix=@"\Device\HarddiskVolume";
            if (!file.StartsWith(prefix,StringComparison.OrdinalIgnoreCase)) return null;
            int slash=file.IndexOf('\\',prefix.Length);
            if (slash<=prefix.Length || slash>prefix.Length+10) return null;
            for (int i=0;i<slash;i++)
                if (file[i]>127 || (i>=prefix.Length && (file[i]<'0' || file[i]>'9'))) return null;
            return prefix+file.Substring(prefix.Length,slash-prefix.Length);
        }
        string Display(string file)
        {
            if (drives.Count==0) return file;
            string volume=VolumePrefix(file),drive;
            if (volume==null || !drives.TryGetValue(volume,out drive)) return file;
            BatchVolume item;
            if (!used.TryGetValue(volume,out item))
            {
                item=new BatchVolume {Device=volume,Drive=drive};
                used.Add(volume,item);
            }
            item.Count++;
            mapped++;
            return drive+file.Substring(volume.Length);
        }

        void Observe(Group g,string key,long duration)
        {
            if (String.IsNullOrEmpty(key))
            {
                g.Empty++;
                g.EmptyTicks+=duration;
                return;
            }
            Item v;
            if (!g.Values.TryGetValue(key,out v))
            {
                if (++keys>KeyLimit || (characters+=key.Length)>TextLimit) { full=true;return; }
                v=new Item {Key=key,First=starts.Count};
                g.Values.Add(key,v);
            }
            v.Count++;
            v.Total+=duration;
            v.Max=Math.Max(v.Max,duration);
        }
        // This method can run on a native callback. A budget violation makes
        // the entire projection unavailable, never a partial top list.
        void Collect(string path,string process,long stamp,long duration)
        {
            if (full || closed || invalid) return;
            try
            {
                if (starts.Count>=PairLimit) {full=true;return;}
                if (stamp<=0 || duration<0 || duration>TimeSpan.TicksPerDay ||
                    stamp>2650467743999999999L-duration || !ValidKey(path) || !ValidKey(process)) {invalid=true;return;}
                ticks+=duration;
                starts.Add(stamp);
                ends.Add(stamp+duration);
                durations.Add(duration);
                Observe(groups[0],Derived(process,"Process"),duration);
                Observe(groups[1],process,duration);
                Observe(groups[2],path,duration);
                string display=Display(path);
                Observe(groups[3],display,duration);
                Observe(groups[4],Derived(display,"Folder"),duration);
                Observe(groups[5],Derived(display,"Extension"),duration);
            }
            catch { invalid=true; }
        }
        public Action<string,string,long,long> Observer() { return Collect; }
        public bool InvalidData { get {return invalid;} }
        public bool LimitReached { get {return full;} }

        void Measure(BatchRecording r)
        {
            if (r.Pairs==0) return;
            starts.Sort();
            ends.Sort();
            durations.Sort();
            int enter=0,exit=0,active=0,peak=0;
            long busy=0,overlap=0,previous=starts[0];
            while (exit<ends.Count)
            {
                long t=enter<starts.Count?Math.Min(starts[enter],ends[exit]):ends[exit];
                if (active>0) busy+=t-previous;
                if (active>1) overlap+=t-previous;
                while (enter<starts.Count && starts[enter]==t) {enter++;active++;}
                while (exit<ends.Count && ends[exit]==t) {exit++;active--;}
                previous=t;
                peak=Math.Max(peak,active);
            }
            r.FirstFileTime=Number(starts[0]);
            r.LastFileTime=Number(ends[ends.Count-1]);
            r.Peak=peak;
            r.SpanTicks=Number(ends[ends.Count-1]-starts[0]);
            r.BusyTicks=Number(busy);
            r.OverlapTicks=Number(overlap);
            r.P50Ticks=Number(durations[(r.Pairs-1)/2]);
            r.P95Ticks=Number(durations[(r.Pairs*95+99)/100-1]);
        }
        public BatchSource Complete(BatchRecording record,int top)
        {
            if (closed || full || invalid || record.Pairs!=starts.Count || top<1 || top>100)
                throw new InvalidDataException("A complete scan distribution is required.");
            closed=true;
            record.Mapped=mapped;
            record.State=record.Pairs==0?"No pairs":"Read";
            record.Ticks=Number(ticks);
            Measure(record);
            var details=new List<BatchRank>();
            var coverage=new List<BatchBreakdown>();
            for (int i=0;i<groups.Length;i++)
            {
                var g=groups[i];
                var list=new List<Item>(g.Values.Values);
                list.Sort(delegate(Item a,Item b){
                    int byDuration=b.Total.CompareTo(a.Total);
                    return byDuration==0?a.First.CompareTo(b.First):byDuration;
                });
                int otherCount=record.Pairs-g.Empty;
                long otherTicks=ticks-g.EmptyTicks;
                for (int j=0;j<Math.Min(top,list.Count);j++)
                {
                    Item x=list[j];
                    details.Add(new BatchRank {InputIndex=record.InputIndex,Dimension=Dimensions[i],Key=x.Key,
                        Rank=j+1,Ordinal=x.First,Count=x.Count,Ticks=Number(x.Total),MaxTicks=Number(x.Max)});
                    otherCount-=x.Count;
                    otherTicks-=x.Total;
                }
                coverage.Add(new BatchBreakdown {InputIndex=record.InputIndex,Dimension=Dimensions[i],
                    Keys=list.Count,Missing=g.Empty,MissingTicks=Number(g.EmptyTicks),
                    OtherCount=otherCount,OtherTicks=Number(otherTicks)});
            }
            var volumes=new List<BatchVolume>(used.Values);
            volumes.Sort(delegate(BatchVolume a,BatchVolume b){return String.CompareOrdinal(a.Drive,b.Drive);});
            foreach (var item in volumes) item.InputIndex=record.InputIndex;
            return new BatchSource {Recording=record,Groups=coverage.ToArray(),Rankings=details.ToArray(),Volumes=volumes.ToArray()};
        }
    }
}
