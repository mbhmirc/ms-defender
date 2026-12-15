namespace DefenderEvidence
{
    internal sealed partial class FeedDocument
    {
        internal ScanBatchReport ReadScanBatch()
        {
            Require('{');
            var result=new ScanBatchReport();
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key!="ScanBatch") {Header.Add(key,ReadValue(1));continue;}
                Header.Add(key,null);
                var seen=new HashSet<string>();
                Require('{');
                do
                {
                    string name=Field();
                    if (!seen.Add(name)) throw Invalid();
                    switch (name)
                    {
                        case "LocalDrives":
                            object flag=ReadValue(2);
                            if (!(flag is bool)) throw Invalid();
                            result.LocalDrives=(bool)flag;break;
                        case "Top": result.Top=(int)((JsonNumber)ReadValue(2)).Unsigned(100);break;
                        case "Recordings": result.Recordings=ReviewList<BatchRecording>(128);break;
                        case "Groups": result.Groups=ReviewList<BatchBreakdown>(768);break;
                        case "Volumes": result.Volumes=ReviewList<BatchVolume>(3328);break;
                        case "Rankings": result.Rankings=ReviewList<BatchRank>(76800);break;
                        default: throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=(seen.Contains("Volumes")?6:5)) throw Invalid();
            } while (More('}'));
            Space();
            if (Peek()!=-1 || result.Top<1 || !ReviewMeta(Header.Map("ReportMetadata"),"ScanBatch")) throw Invalid();
            return result;
        }
    }

    public sealed class ScanBatchReport
    {
        public bool LocalDrives;
        public int Top;
        public BatchRecording[] Recordings;
        public BatchBreakdown[] Groups;
        public BatchRank[] Rankings;
        public BatchVolume[] Volumes=new BatchVolume[0];
        const long Day=TimeSpan.TicksPerDay;

        static void Check(bool ok)
        { if (!ok) throw new InvalidDataException("Inconsistent scan batch."); }
        static long Ticks(string s)
        {
            long n;
            Check(Int64.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n) &&
                n.ToString(CultureInfo.InvariantCulture)==s);
            return n;
        }
        static void Timing(BatchRecording r,long total)
        {
            long start=Ticks(r.FirstFileTime),end=Ticks(r.LastFileTime),span=Ticks(r.SpanTicks);
            long busy=Ticks(r.BusyTicks),overlap=Ticks(r.OverlapTicks);
            long p50=Ticks(r.P50Ticks),p95=Ticks(r.P95Ticks);
            int peak=r.Peak??-1,n=r.Pairs;
            Check(start>0 && end<=2650467743999999999L && end-start==span && peak>=0 && peak<=n &&
                busy<=span && overlap<=busy && busy+overlap+Math.Max(0,peak-2)<=total && (peak>0)==(busy>0) &&
                (peak>1)==(overlap>0) && total<=busy+(decimal)(peak-1)*overlap &&
                p50<=p95 && p95<=Math.Min(busy,Day) && (n!=1 || (span==total && p50==p95)));
            int median=(n+1)/2,high=(n*95+99)/100;
            Check(total>=p50*(high-median)+p95*(n-high+1) &&
                total<=p50*median+p95*(high-median)+Math.Min(busy,Day)*(n-high));
        }
        static void EmptyTiming(BatchRecording r)
        {
            Check(!r.Peak.HasValue && r.BusyTicks==null && r.OverlapTicks==null && r.SpanTicks==null &&
                r.P50Ticks==null && r.P95Ticks==null && r.FirstFileTime==null && r.LastFileTime==null);
        }
        static void Counters(BatchRecording r)
        {
            long remaining=r.Starts-r.Pairs-r.DroppedStarts-r.Pending-r.ExpiredStarts-
                r.DuplicateStarts-r.AmbiguousStops-r.IdConflicts;
            long missingStarts=remaining-r.InvalidTimes;
            long missingStops=r.MissingActivity-missingStarts;
            long badStops=r.Stops-r.Pairs-r.OrphanStops-r.AmbiguousStops-r.IdConflicts-missingStops;
            Check(r.LostEvents<=UInt32.MaxValue && r.LostBuffers<=UInt32.MaxValue && r.Pending<=32768 &&
                r.Starts+r.Stops+r.InvalidSchema<=r.Records && r.AmbiguousStops<=r.DuplicateStarts &&
                missingStarts>=0 && missingStops>=0 && badStops>=0 && badStops<=r.InvalidTimes);
        }

        sealed class VolumeMap
        {
            readonly Dictionary<string,string> drives=new Dictionary<string,string>(StringComparer.Ordinal);
            readonly Dictionary<string,int>[] counts;
            internal VolumeMap(ScanBatchReport batch)
            {
                counts=new Dictionary<string,int>[batch.Recordings.Length];
                var devices=new Dictionary<string,string>(StringComparer.Ordinal);
                int prior=0;
                string last=null;
                foreach (var item in batch.Volumes)
                {
                    int input=item.InputIndex;
                    Check(batch.LocalDrives && input>=1 && input<=counts.Length &&
                        (input>prior || (input==prior && String.CompareOrdinal(last,item.Drive)<0)) &&
                        !String.IsNullOrEmpty(item.Device) && ScanBatchCollector.VolumePrefix(item.Device+@"\")==item.Device &&
                        item.Drive!=null && item.Drive.Length==2 && item.Drive[1]==':' && item.Drive[0]>='A' && item.Drive[0]<='Z' &&
                        item.Count>0 && item.Count<=batch.Recordings[input-1].Pairs);
                    string value;
                    Check((!drives.TryGetValue(item.Device,out value) || value==item.Drive) &&
                        (!devices.TryGetValue(item.Drive,out value) || value==item.Device));
                    drives[item.Device]=item.Drive;
                    devices[item.Drive]=item.Device;
                    if (input!=prior) counts[input-1]=new Dictionary<string,int>(StringComparer.Ordinal);
                    counts[input-1].Add(item.Drive,item.Count);
                    prior=input;
                    last=item.Drive;
                }
                for (int i=0;i<counts.Length;i++)
                {
                    int mapped=0;
                    if (counts[i]!=null) foreach (int n in counts[i].Values) mapped+=n;
                    Check(mapped==batch.Recordings[i].Mapped);
                }
            }

            internal string Translate(string key,int input,int rows)
            {
                if (drives.Count==0) return key;
                string device=ScanBatchCollector.VolumePrefix(key),drive;
                if (device==null || !drives.TryGetValue(device,out drive)) return key;
                var remaining=counts[input-1];
                int n;
                Check(remaining!=null && remaining.ContainsKey(drive));
                n=remaining[drive]-rows;
                Check(n>=0);
                remaining[drive]=n;
                return drive+key.Substring(device.Length);
            }

            // The retained native labels are already fixed. Every unassigned
            // request must fit either a displayed label or the one shared
            // pool of omitted labels. A drive can only contribute to its own
            // DOS prefix. A fixed native key cannot supply another raw row.
            internal void CheckRemainder(BatchBreakdown native,BatchBreakdown display,
                BatchRank[] rows,int raw,int shown,int top,int unlabelled,Dictionary<string,Contribution> known)
            {
                var left=counts[native.InputIndex-1]??new Dictionary<string,int>(StringComparer.Ordinal);
                int rawRows=native.OtherCount-unlabelled,kinds=0;
                foreach (int n in left.Values) { rawRows-=n;if (n>0) kinds++; }
                if (rawRows>0) kinds++;
                Check(rawRows>=0 && kinds<=native.Keys-Math.Min(top,native.Keys));
                var fixedLabels=new HashSet<string>(StringComparer.Ordinal);
                for (int j=0;j<Math.Min(top,native.Keys);j++) fixedLabels.Add(rows[raw+j].Key);
                int spare=native.OtherCount-unlabelled;
                var hidden=new HashSet<string>(known.Keys,StringComparer.Ordinal);
                var space=new Dictionary<string,int>(StringComparer.Ordinal);
                var required=new Dictionary<string,int>(StringComparer.Ordinal);
                int rawSpace=0;
                for (int j=0;j<Math.Min(top,display.Keys);j++)
                {
                    var item=rows[shown+j];
                    string path=item.Key,prefix=ScanBatchCollector.VolumePrefix(path);
                    Check(prefix==null || !drives.ContainsKey(prefix));
                    hidden.Remove(path);
                    Contribution before;
                    int n=item.Count-(known.TryGetValue(path,out before)?before.Count:0);
                    Check(n>=0);
                    if (n==0) continue;
                    spare-=n;
                    bool free=display.Dimension!="File" || !fixedLabels.Contains(path);
                    if (free) rawSpace+=n;
                    string drive=path.Length>2 && path[2]=='\\'?path.Substring(0,2):"";
                    if (!left.ContainsKey(drive)) { Check(free);continue; }
                    int previous;
                    space.TryGetValue(drive,out previous);
                    space[drive]=previous+n;
                    if (!free)
                    {
                        required.TryGetValue(drive,out previous);
                        required[drive]=previous+n;
                    }
                }
                // Omitted labels already established by retained native
                // keys cannot be reassigned to another destination drive.
                int open=display.Keys-Math.Min(top,display.Keys)-hidden.Count;
                var destinations=new HashSet<string>(StringComparer.Ordinal);
                bool rawHidden=open>0;
                foreach (string path in hidden)
                {
                    if (path.Length>2 && path[2]=='\\') destinations.Add(path.Substring(0,2));
                    if (display.Dimension!="File" || !fixedLabels.Contains(path)) rawHidden=true;
                }
                Check(rawHidden || rawRows<=rawSpace);
                spare-=Math.Max(0,rawRows-rawSpace);
                int omittedDrives=0;
                foreach (var item in left)
                {
                    int capacity,minimum;
                    space.TryGetValue(item.Key,out capacity);
                    required.TryGetValue(item.Key,out minimum);
                    Check(item.Value>=minimum);
                    if (item.Value>capacity)
                    {
                        spare-=item.Value-capacity;
                        if (!destinations.Contains(item.Key)) omittedDrives++;
                    }
                }
                Check(spare>=0 && omittedDrives<=open);
            }
        }

        // Derive what each retained source label fixes about its coarser
        // group. Unknown source labels may add observations, never erase them.
        sealed class Contribution
        {
            internal long Total,Max;
            internal int Count,First;
            internal void Add(BatchRank item)
            {
                Total+=Ticks(item.Ticks);
                Max=Math.Max(Max,Ticks(item.MaxTicks));
                Count+=item.Count;
                First=First==0?item.Ordinal:Math.Min(First,item.Ordinal);
            }
        }
        void Project(int source,int target,int[] offsets,int first,VolumeMap map=null)
        {
            var a=Groups[first+source];
            var b=Groups[first+target];
            var known=new Dictionary<string,Contribution>(StringComparer.Ordinal);
            int empty=a.Missing;
            long emptyTime=Ticks(a.MissingTicks);
            for (int j=0;j<Math.Min(a.Keys,Top);j++)
            {
                var item=Rankings[offsets[source]+j];
                string key=map==null?item.Key:map.Translate(item.Key,item.InputIndex,target==3?item.Count:0);
                if (b.Dimension!="File") key=ScanBatchCollector.Derived(key,b.Dimension);
                if (String.IsNullOrEmpty(key))
                {
                    empty+=item.Count;emptyTime+=Ticks(item.Ticks);
                    continue;
                }
                Contribution v;
                if (!known.TryGetValue(key,out v)) { v=new Contribution();known.Add(key,v); }
                v.Add(item);
            }
            if (map!=null && target!=5) map.CheckRemainder(a,b,Rankings,offsets[source],offsets[target],Top,b.Missing-empty,known);
            int unseen=a.Keys-Math.Min(a.Keys,Top);
            Check(known.Count<=b.Keys && b.Keys<=known.Count+unseen && b.Missing>=empty && Ticks(b.MissingTicks)>=emptyTime &&
                Ticks(b.MissingTicks)-emptyTime<=(b.Missing-empty)*Day);
            int extra=b.Missing>empty?1:0;
            for (int j=0;j<Math.Min(b.Keys,Top);j++)
            {
                var item=Rankings[offsets[target]+j];
                Contribution v;
                if (!known.TryGetValue(item.Key,out v)) {extra++;continue;}
                int n=item.Count-v.Count;
                long ticks=Ticks(item.Ticks)-v.Total,max=Ticks(item.MaxTicks);
                Check(n>=0 && ticks>=0 && v.Max<=max && item.Ordinal<=v.First && ticks<=n*max &&
                    (v.Max==max || ticks>=max) && (n>0 || item.Ordinal==v.First));
                if (n>0) extra++;
                known.Remove(item.Key);
            }
            int omitted=b.Keys-Math.Min(b.Keys,Top),rows=0;
            long duration=0;
            foreach (var v in known.Values)
            {
                Check(omitted>0 && v.Total<=Ticks(Rankings[offsets[target]+Top-1].Ticks));
                rows+=v.Count;
                duration+=v.Total;
            }
            Check(known.Count<=omitted && extra+omitted-known.Count<=unseen && rows<=b.OtherCount &&
                duration<=Ticks(b.OtherTicks) && Ticks(b.OtherTicks)-duration<=(b.OtherCount-rows)*Day);
        }

        // A nearest-rank value limits both the number above the threshold
        // and the number that can reach it. Use each retained maximum and
        // total, including the two pools of rows without selected keys.
        sealed class Quantile
        {
            readonly int count,position;
            readonly long value;
            int above,possible;
            internal Quantile(int n,int order,string text)
            { count=n;position=order;value=n==0?0:Ticks(text); }
            internal void Include(int rows,long sum,long max,bool observed)
            {
                if (rows==0) return;
                Check(sum<=rows*max);
                if (max>value)
                {
                    long excess=Math.Max(0L,sum-rows*value);
                    int needed=(int)((excess+max-value-1)/(max-value));
                    above+=Math.Max(observed?1:0,needed);
                }
                if (max>=value) possible+=value==0?rows:(int)Math.Min(rows,sum/value);
            }
            internal void Verify()
            { Check(count==0 || (above<=count-position && possible>=count-position+1)); }
        }

        // Verify all retained leaders and the disjoint counts of other and
        // unidentified rows. Omitted labels cannot be reconstructed here.
        int ValidateGroup(BatchRecording f,BatchBreakdown g,string dimension,long total,int at)
        {
            int kept=Math.Min(Top,g.Keys),otherKeys=g.Keys-kept;
            long empty=Ticks(g.MissingTicks),other=Ticks(g.OtherTicks);
            Check(g.InputIndex==f.InputIndex && g.Dimension==dimension && g.Keys+g.Missing<=f.Pairs &&
                otherKeys<=g.OtherCount && (otherKeys==0)==(g.OtherCount==0) &&
                g.OtherCount+g.Missing<=f.Pairs && empty<=g.Missing*Day && other<=g.OtherCount*Day);
            long sum=empty+other,previous=Int64.MaxValue;
            int count=g.Missing+g.OtherCount,ordinal=0;
            var keys=new HashSet<string>(StringComparer.Ordinal);
            var positions=new HashSet<int>();
            long maximum=f.Pairs==0?0:Math.Min(Ticks(f.BusyTicks),Day);
            var lower=new Quantile(f.Pairs,(f.Pairs+1)/2,f.P50Ticks);
            var upper=new Quantile(f.Pairs,(f.Pairs*95+99)/100,f.P95Ticks);
            lower.Include(g.Missing,empty,maximum,false);
            lower.Include(g.OtherCount,other,maximum,false);
            upper.Include(g.Missing,empty,maximum,false);
            upper.Include(g.OtherCount,other,maximum,false);
            for (int i=1;i<=kept;i++)
            {
                Check(at<Rankings.Length);
                var row=Rankings[at++];
                long ticks=Ticks(row.Ticks),peak=Ticks(row.MaxTicks);
                Check(row.Dimension==dimension && row.InputIndex==f.InputIndex &&
                    !String.IsNullOrEmpty(row.Key) && ScanBatchCollector.ValidKey(row.Key) && keys.Add(row.Key) && row.Rank==i && row.Count>0 &&
                    row.Ordinal>0 && row.Ordinal<=f.Pairs-row.Count+1 && positions.Add(row.Ordinal) &&
                    peak<=maximum && ticks>=peak && ticks<=row.Count*peak &&
                    (ticks<previous || (ticks==previous && row.Ordinal>ordinal)));
                lower.Include(row.Count,ticks,peak,true);
                upper.Include(row.Count,ticks,peak,true);
                count+=row.Count;
                Check(count<=f.Pairs && ticks<=total-sum);
                sum+=ticks;
                previous=ticks;
                ordinal=row.Ordinal;
            }
            Check(sum==total && count==f.Pairs && other<=(decimal)previous*otherKeys);
            lower.Verify();upper.Verify();
            return at;
        }

        public void CheckEvidence()
        {
            Check(Recordings.Length>=1 && Recordings.Length<=128 && Top>=1 && Top<=100);
            var volumes=new VolumeMap(this);
            int input=0,group=0,rank=0;
            foreach (var f in Recordings)
            {
                Check(f.InputIndex==++input && f.FileName!=null && f.FileName.Length>4 &&
                    f.FileName.EndsWith(".etl",StringComparison.OrdinalIgnoreCase) && f.FileName.IndexOfAny(new char[]{'\\','/',':'})==-1 &&
                    f.Bytes>0 && f.Bytes<=2147483648L &&
                    System.Text.RegularExpressions.Regex.IsMatch(f.Sha256??"",@"\A[A-F0-9]{64}\z") &&
                    f.Pairs>=0 && f.Pairs<=2000000 && f.Mapped<=f.Pairs && (LocalDrives || f.Mapped==0));
                foreach (char ch in f.FileName) Check(!Char.IsControl(ch));
                Counters(f);
                if (f.Pairs==0) EmptyTiming(f);
                if (f.State=="Unreadable" || f.State=="Limit exceeded")
                {
                    Check(f.Records==0 && f.LostEvents==0 && f.LostBuffers==0 && f.Pairs==0 && f.Ticks==null);
                    continue;
                }
                Check(f.State==(f.Pairs==0?"No pairs":"Read"));
                long total=Ticks(f.Ticks);
                Check(total<=f.Pairs*Day);
                if (f.Pairs>0) Timing(f,total);
                int raw=0,firstGroup=group;
                var offsets=new int[ScanBatchCollector.Dimensions.Length];
                foreach (string dimension in ScanBatchCollector.Dimensions)
                {
                    Check(group<Groups.Length);
                    offsets[group-firstGroup]=rank;
                    int start=rank;
                    rank=ValidateGroup(f,Groups[group],dimension,total,start);
                    if (dimension=="NativeFile") raw=start;
                    if (dimension=="File")
                    {
                        var a=Groups[group-1];
                        var b=Groups[group];
                        Check(a.Keys>=b.Keys && a.Missing==b.Missing && a.MissingTicks==b.MissingTicks &&
                            f.Mapped<=f.Pairs-b.Missing);
                        if (f.Mapped==0)
                        {
                            Check(a.Keys==b.Keys && a.OtherCount==b.OtherCount && a.OtherTicks==b.OtherTicks);
                            for(int j=start;j<rank;j++)
                            {
                                var x=Rankings[raw++];
                                var y=Rankings[j];
                                Check(x.Key==y.Key && x.Ordinal==y.Ordinal && x.Count==y.Count && x.Ticks==y.Ticks && x.MaxTicks==y.MaxTicks);
                            }
                        }
                    }
                    group++;
                }
                Project(1,0,offsets,firstGroup);
                if (Volumes.Length!=0)
                {
                    Project(2,3,offsets,firstGroup,volumes);
                    Project(2,4,offsets,firstGroup,volumes);
                    Project(2,5,offsets,firstGroup,volumes);
                }
                Project(3,4,offsets,firstGroup);
                Project(3,5,offsets,firstGroup);
            }
            Check(group==Groups.Length && rank==Rankings.Length);
        }
        public static ScanBatchReport Validate(string json)
        {
            if (json==null || json.Length>67108864) throw new InvalidDataException("Batch exceeds the text limit.");
            var b=new FeedDocument(new StringReader(json)).ReadScanBatch();
            b.CheckEvidence();
            return b;
        }
    }
}
