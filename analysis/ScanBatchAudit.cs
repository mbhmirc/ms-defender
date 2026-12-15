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
                        case "Rankings": result.Rankings=ReviewList<BatchRank>(76800);break;
                        default: throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=5) throw Invalid();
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
                busy<=span && overlap<=busy && busy+overlap<=total && (peak>0)==(busy>0) &&
                (peak>1)==(overlap>0) && total<=busy+(decimal)(peak-1)*overlap &&
                p50<=p95 && p95<=Math.Min(busy,Day));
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
            Check(r.LostEvents<=UInt32.MaxValue && r.LostBuffers<=UInt32.MaxValue &&
                r.Starts+r.Stops+r.InvalidSchema<=r.Records && r.Starts>=r.Pairs && r.Stops>=r.Pairs &&
                r.Starts-r.Pairs>=r.DroppedStarts+r.Pending+r.ExpiredStarts+r.DuplicateStarts+r.IdConflicts &&
                r.Stops-r.Pairs>=r.OrphanStops+r.AmbiguousStops+r.IdConflicts &&
                r.Starts+r.Stops-2*r.Pairs>=r.MissingActivity+r.OrphanStops+2*r.IdConflicts+r.InvalidTimes+
                r.DuplicateStarts+r.AmbiguousStops+r.DroppedStarts+r.ExpiredStarts+r.Pending);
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
            for (int i=1;i<=kept;i++)
            {
                Check(at<Rankings.Length);
                var row=Rankings[at++];
                long ticks=Ticks(row.Ticks),peak=Ticks(row.MaxTicks);
                Check(row.Dimension==dimension && row.InputIndex==f.InputIndex &&
                    row.Key!=null && keys.Add(row.Key) && row.Rank==i && row.Count>0 &&
                    row.Ordinal>0 && row.Ordinal<=f.Pairs-row.Count+1 && positions.Add(row.Ordinal) &&
                    peak<=maximum && ticks>=peak && ticks<=row.Count*peak &&
                    (ticks<previous || (ticks==previous && row.Ordinal>ordinal)));
                count+=row.Count;
                Check(count<=f.Pairs && ticks<=total-sum);
                sum+=ticks;
                previous=ticks;
                ordinal=row.Ordinal;
            }
            Check(sum==total && count==f.Pairs && other<=(decimal)previous*otherKeys);
            return at;
        }

        public void CheckEvidence()
        {
            Check(Recordings.Length>=1 && Recordings.Length<=128 && Top>=1 && Top<=100);
            int input=0,group=0,rank=0;
            foreach (var f in Recordings)
            {
                Check(f.InputIndex==++input && f.FileName!=null && f.FileName.Length>4 &&
                    f.FileName.EndsWith(".etl",StringComparison.OrdinalIgnoreCase) && f.FileName.IndexOfAny(new char[]{'\\','/',':'})==-1 &&
                    f.Bytes>0 && f.Bytes<=2147483648L &&
                    System.Text.RegularExpressions.Regex.IsMatch(f.Sha256??"",@"\A[A-F0-9]{64}\z") &&
                    f.Pairs>=0 && f.Pairs<=2000000 && f.Mapped<=f.Pairs && (LocalDrives || f.Mapped==0));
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
                int raw=0;
                foreach (string dimension in ScanBatchCollector.Dimensions)
                {
                    Check(group<Groups.Length);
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
