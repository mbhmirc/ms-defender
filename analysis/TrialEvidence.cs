// Join a supplied series of elapsed observations with a single native top
// scan list. Treat every filename in either JSON input as inert text.
namespace DefenderEvidence
{
    public static class TrialClock
    {
        [System.Runtime.InteropServices.DllImport("kernel32.dll",ExactSpelling=true)]
        static extern void GetSystemTimePreciseAsFileTime(out long stamp);
        public static long Read()
        {
            long stamp;
            GetSystemTimePreciseAsFileTime(out stamp);
            return stamp;
        }
    }
    public sealed class TrialSource
    {
        public int SchemaVersion;
        public string ComputerName;
        [MeasurementCounter] public long Frequency;
        public string FileName;
        public long Bytes;
        public string Sha256;
        public int Listed,KnownFamilies;
        [MeasurementCounter] public long ReportedCount;
        public string CountCheck;
    }
    public sealed class TrialSeries
    {
        public int Id;
        public string Label,Target,Folder,Sha256;
    }
    public sealed class TrialRun
    {
        public int Ordinal,SeriesId,Cycle;
        public bool Warmup;
        public string StartFileTime,EndFileTime;
        [MeasurementCounter] public long ElapsedQpc;
        public int ExitCode;
    }
    public sealed class TrialWindow
    {
        public int Ordinal;
        public string Coverage;
        [MeasurementCounter] public long WallTicks,CounterTicks,CoveredTicks;
        public int AllRequests,Related,Measured,Skipped,Unknown,TargetHits,CallerHits,FolderHits;
        [MeasurementCounter] public long MeasuredSumTicks,MeasuredBusyTicks,TargetBusyTicks,CallerBusyTicks,
            FolderBusyTicks,SkippedBusyTicks,UnknownBusyTicks;
    }
    public sealed class TrialHit
    {
        public int Ordinal,ScanId;
        public bool Target,Caller,Folder;
        [MeasurementCounter] public long OverlapTicks;
    }
    public sealed class TrialSummary
    {
        public int SeriesId,Count,Warmups,Covered;
        [MeasurementCounter] public long FirstTicks;
        [MeasurementCounter] public long? RepeatMedianTicks;
        [MeasurementCounter] public long MedianTicks,P95Ticks;
        public int MeasuredWindows;
        [MeasurementCounter] public long MeasuredBusyTicks;
        public int SkippedWindows,RequestLinks;
    }
    public sealed class TrialEvidence
    {
        public TrialSource Source;
        public TrialSeries[] Series;
        public TrialRun[] Trials;
        public TrialWindow[] Windows;
        public TrialHit[] Links;
        public TrialSummary[] Summary;
    }
    internal sealed partial class FeedDocument
    {
        internal TrialEvidence ReadTrialLedger(string name,long length,string hash)
        {
            Require('{');
            var seen=new HashSet<string>();
            var result=new TrialEvidence {Source=new TrialSource {FileName=name,Bytes=length,Sha256=hash}};
            do
            {
                string key=Field();
                if (!seen.Add(key)) throw Invalid();
                switch (key)
                {
                    case "SchemaVersion":result.Source.SchemaVersion=(int)((JsonNumber)ReadValue(1)).Unsigned(1);break;
                    case "ComputerName":result.Source.ComputerName=Quoted(256);break;
                    case "Frequency":result.Source.Frequency=((JsonNumber)ReadValue(1)).Unsigned(10000000000L);break;
                    case "Series":result.Series=ReviewList<TrialSeries>(32,true);break;
                    case "Trials":result.Trials=ReviewList<TrialRun>(2000);break;
                    default:throw Invalid();
                }
            } while (More('}'));
            Space();
            if (Peek()!=-1 || seen.Count!=5) throw Invalid();
            return result;
        }
        internal TrialEvidence ReadSavedTrials()
        {
            Space();
            if (Peek()=='n') {Literal("null");return null;}
            var result=new TrialEvidence();
            var seen=new HashSet<string>();
            Require('{');
            do
            {
                string key=Field();
                if (!seen.Add(key)) throw Invalid();
                switch (key)
                {
                    case "Source":result.Source=ReviewFields<TrialSource>.Restore(ReadValue(3) as JsonFields);break;
                    case "Series":result.Series=ReviewList<TrialSeries>(32,true);break;
                    case "Trials":result.Trials=ReviewList<TrialRun>(2000);break;
                    case "Windows":result.Windows=ReviewList<TrialWindow>(2000);break;
                    case "Links":result.Links=ReviewList<TrialHit>(100000);break;
                    case "Summary":result.Summary=ReviewList<TrialSummary>(32);break;
                    default:throw Invalid();
                }
            } while(More('}'));
            if (seen.Count!=6) throw Invalid();
            return result;
        }
    }

    public sealed partial class ScanBreakdown
    {
        public TrialEvidence TrialLink;
        public static ScanBreakdown ImportTrials(BreakdownScope scope,string document,string ledger,string file,long bytes,string sha256)
        {
            Check(scope.Format=="TrialETL" || scope.Format=="TrialRaw");
            Check(ledger!=null && ledger.Length<=1048576);
            var trials=new FeedDocument(new StringReader(ledger)).ReadTrialLedger(file,bytes,sha256);
            return Analyze(scope,new[]{document},null,null,null,trials);
        }
        static bool Digest(string value)
        {
            if (value==null || value.Length!=64) return false;
            foreach(char c in value) if (!(c>='0'&&c<='9') && !(c>='A'&&c<='F')) return false;
            return true;
        }
        static void TrialText(string value,int length)
        {
            Check(!String.IsNullOrWhiteSpace(value) && value.Length<=length);
            foreach (char c in value) Check(!Char.IsControl(c));
        }
        // Only accept drive-qualified, unambiguous text. Never resolve a
        // device, alias, environment variable or a path read from a report.
        static bool TrialPath(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length<4 || value.Length>32767 ||
                !((value[0]>='A' && value[0]<='Z') || (value[0]>='a' && value[0]<='z')) ||
                value[1]!=':' || value[2]!='\\' || value.IndexOfAny(new[]{':','/','*','?','<','>','"','|'},2)>=0) return false;
            foreach(char c in value) if (Char.IsControl(c)) return false;
            foreach(string part in value.Substring(3).Split('\\'))
            {
                if (part.Length<1 || part.Length>255 || part[part.Length-1]=='.' || part[part.Length-1]==' ') return false;
                string prefix=part.Split('.')[0].TrimEnd(' ').ToUpperInvariant();
                if (prefix=="CON" || prefix=="NUL" || prefix=="PRN" || prefix=="AUX" ||
                    (prefix.Length==4 && (prefix.StartsWith("COM",StringComparison.Ordinal) ||
                     prefix.StartsWith("LPT",StringComparison.Ordinal)) && prefix[3]>='0' && prefix[3]<='9')) return false;
            }
            return true;
        }

        public static void ValidateTrialScope(string label,string target,string folder)
        {
            TrialText(label,256);
            Check(TrialPath(target) && TrialPath(folder));
        }

        static long RankTicks(List<long> values,int percentile)
        {
            values.Sort();
            return values[(values.Count*percentile+99)/100-1];
        }
        sealed class TrialTotals
        {
            internal readonly TrialSummary result=new TrialSummary();
            readonly List<long> times=new List<long>();
            bool InSeries {get {return result.Count>0;}}
            internal void Add(TrialRun t,TrialWindow w)
            {
                Check(t.Cycle==1+result.Count+result.Warmups);
                if (t.Warmup) {Check(!InSeries);result.Warmups++;return;}
                if (!InSeries) result.FirstTicks=w.CounterTicks;
                result.Count++;
                times.Add(w.CounterTicks);
                if (w.Coverage!="Covered") return;
                result.Covered++;
                if (w.Measured>0) result.MeasuredWindows++;
                if (w.Skipped>0) result.SkippedWindows++;
                result.RequestLinks+=w.Related;
                result.MeasuredBusyTicks+=w.MeasuredBusyTicks;
            }
            internal TrialSummary Finish(int id)
            {
                Check(InSeries);
                result.SeriesId=id;
                if (times.Count>1) result.RepeatMedianTicks=RankTicks(times.GetRange(1,times.Count-1),50);
                result.MedianTicks=RankTicks(times,50);
                result.P95Ticks=RankTicks(times,95);
                return result;
            }
        }
        // One independent interval union per scope and state. A matched
        // request can be both a file hit and a caller hit. Never sum them.
        sealed class TrialInterval
        {
            internal long Start,Stop;
            internal bool Target,Caller,Folder;
            internal string State;
        }
        sealed class TrialSpan
        {
            internal long Start,Stop;
            internal TrialWindow row;
            internal TrialSeries source;
            readonly List<TrialInterval> intervals=new List<TrialInterval>();
            internal TrialSpan(TrialRun t,TrialSeries series,long frequency,long begin,long end,long prior)
            {
                source=series;
                Start=TimeValue(t.StartFileTime);
                Stop=TimeValue(t.EndFileTime);
                Check(Start>=prior && Stop>Start && Stop-Start<=TimeSpan.TicksPerHour);
                Check(t.ElapsedQpc>=1 && t.ElapsedQpc<=frequency*3600 && t.ExitCode==0);
                long wall=Stop-Start;
                long ticks=(long)((t.ElapsedQpc*10000000m+frequency/2)/frequency);
                long covered=Math.Max(0,Math.Min(Stop,end)-Math.Max(Start,begin));
                bool skew=Math.Abs(ticks-wall)>Math.Max(20000L,ticks/100);
                row=new TrialWindow {Ordinal=t.Ordinal,WallTicks=wall,CounterTicks=ticks,CoveredTicks=covered,
                    Coverage=skew?"Clock mismatch":covered==0?"Outside":covered<wall?"Partial":"Covered"};
            }
            internal void Observe(BreakdownScan scan,long first,long last,bool qualified,List<TrialHit> links)
            {
                if (row.Coverage=="Clock mismatch") return;
                long left=Math.Max(first,Start),right=Math.Min(last,Stop);
                if (right<=left) return;
                row.AllRequests++;
                bool target=scan.Path==source.Target,caller=scan.ProcessPath==source.Target;
                bool folder=qualified && scan.Path.Length>source.Folder.Length+1 &&
                    scan.Path[source.Folder.Length]=='\\' && scan.Path.StartsWith(source.Folder,StringComparison.Ordinal);
                if (!(target || caller || folder)) return;
                links.Add(new TrialHit {Ordinal=row.Ordinal,ScanId=scan.Id,Target=target,Caller=caller,Folder=folder,OverlapTicks=right-left});
                intervals.Add(new TrialInterval {Start=left,Stop=right,Target=target,Caller=caller,Folder=folder,State=scan.State});
                row.Related++;
                if (target) row.TargetHits++;
                if (caller) row.CallerHits++;
                if (folder) row.FolderHits++;
                if (scan.State=="Measured") {row.Measured++;row.MeasuredSumTicks+=right-left;}
                else if (scan.State=="Skipped") row.Skipped++;
                else row.Unknown++;
            }
            long Union(Predicate<TrialInterval> select)
            {
                long total=0,end=0;
                foreach(var interval in intervals)
                    if (select(interval) && interval.Stop>end)
                    {
                        total+=interval.Stop-Math.Max(interval.Start,end);
                        end=interval.Stop;
                    }
                return total;
            }
            internal void Finish()
            {
                intervals.Sort((a,b)=>a.Start.CompareTo(b.Start));
                row.MeasuredBusyTicks=Union(i=>i.State=="Measured");
                row.TargetBusyTicks=Union(i=>i.State=="Measured" && i.Target);
                row.CallerBusyTicks=Union(i=>i.State=="Measured" && i.Caller);
                row.FolderBusyTicks=Union(i=>i.State=="Measured" && i.Folder);
                row.SkippedBusyTicks=Union(i=>i.State=="Skipped");
                row.UnknownBusyTicks=Union(i=>i.State!="Measured" && i.State!="Skipped");
            }
        }
        static void SameProjection<T>(T[] expected,T[] saved)
        {
            Check(saved!=null && expected.Length==saved.Length);
            var fields=typeof(T).GetFields(System.Reflection.BindingFlags.Public|System.Reflection.BindingFlags.Instance);
            for (int i=0;i<saved.Length;i++)
                foreach(var field in fields)
                    Check(Object.Equals(field.GetValue(expected[i]),field.GetValue(saved[i])));
        }
        void TrialCounts(TrialSource source,bool restore)
        {
            long?[] counts={Overview.RealTimeScans,Overview.FileScans,Overview.ProcessScans,Overview.OnDemandScans};
            string[] types={"RealTimeScan","FileScan","ProcessScan","OnDemandScan"};
            int[] provided=new int[4];
            string[] durations={Overview.RealTimeTicks,Overview.FileTicks,Overview.ProcessTicks,Overview.OnDemandTicks};
            int known=0,skipped=0,measured=0;
            long total=0;
            bool extra=false,shortList=false;
            foreach(var scan in Scans)
            {
                if (scan.State=="Skipped") skipped++;
                if (scan.State=="Measured") measured++;
                int i=Array.IndexOf(types,scan.ScanType);
                if (i<0 || !counts[i].HasValue) extra=true;
                else provided[i]++;
            }
            for (int i=0;i<counts.Length;i++)
            {
                if (!counts[i].HasValue)
                {
                    if (durations[i]!=null && TickValue(durations[i])>0) extra=true;
                    continue;
                }
                total+=counts[i].Value;
                known++;
                if (provided[i]<counts[i].Value) shortList=true;
            }
            if (Overview.SkipScanCount.HasValue)
            {
                long n=Overview.SkipScanCount.Value;
                Check(n>=skipped && (known<4 || n<=total-measured));
                if (n!=skipped) shortList=true;
            }
            string state=shortList?"Partial":extra || known==0?"Unknown":"Reported counts match";
            if (restore) Check(source.Listed==Scans.Length && source.ReportedCount==total &&
                source.KnownFamilies==known && source.CountCheck==state);
            source.Listed=Scans.Length;
            source.ReportedCount=total;
            source.KnownFamilies=known;
            source.CountCheck=state;
        }
        void ValidateTrials(bool restore)
        {
            var b=TrialLink;
            bool trial=Scope.Format=="TrialETL" || Scope.Format=="TrialRaw";
            Check(trial==(b!=null));
            if (!trial) return;
            Check(Overview!=null && Overview.StartFileTime!=null && Scope.Sections=="Scan" &&
                Groups.Length==0 && Scans.Length<=50000);
            var source=b.Source;
            Check(source.SchemaVersion==1 && source.Bytes>0 && source.Bytes<=1048576 && Digest(source.Sha256));
            TrialText(source.FileName,512);
            Check(source.FileName.IndexOfAny(new[]{':','/','\\'})<0 && source.FileName.EndsWith(".json",StringComparison.OrdinalIgnoreCase));
            TrialText(source.ComputerName,256);
            Check(source.Frequency>=1000 && source.Frequency<=10000000000L);
            TrialCounts(source,restore);
            var names=new HashSet<string>(StringComparer.Ordinal);
            Check(b.Series.Length>0 && b.Trials.Length>0);
            var per=new TrialTotals[b.Series.Length];
            long chars=0;
            for (int i=0;i<per.Length;i++)
            {
                var s=b.Series[i];
                ValidateTrialScope(s.Label,s.Target,s.Folder);
                Check(s.Id==i+1 && names.Add(s.Label) && (s.Sha256==null || Digest(s.Sha256)));
                Check((chars+=s.Label.Length+s.Target.Length+s.Folder.Length)<=1048576);
                per[i]=new TrialTotals();
            }
            long start=TimeValue(Overview.StartFileTime),end=TimeValue(Overview.EndFileTime),last=0;
            Check(start<end);
            var spans=new TrialSpan[b.Trials.Length];
            var windows=new TrialWindow[spans.Length];
            for (int i=0;i<spans.Length;i++)
            {
                var t=b.Trials[i];
                Check(t.Ordinal==i+1 && t.SeriesId>0 && t.SeriesId<=per.Length);
                var span=new TrialSpan(t,b.Series[t.SeriesId-1],source.Frequency,start,end,last);
                windows[i]=span.row;
                last=span.Stop;
                spans[i]=span;
            }

            // Binary-search disjoint trials, then visit only positive
            // intersections. Bound even the unmatched background workload.
            int intersections=0;
            long compared=0;
            var links=new List<TrialHit>();
            foreach(var scan in Scans)
            {
                long first=TimeValue(scan.StartFileTime),stop=TimeValue(scan.EndFileTime);
                if (stop==first) continue;
                bool qualified=TrialPath(scan.Path);
                // Account for every variable-length string in the flat
                // match export. One request may span thousands of trials.
                int text=0;
                foreach(string value in new[]{scan.Path,scan.ProcessPath,scan.ScanType,scan.Reason,scan.SkipReason})
                    if (value!=null) text+=value.Length;
                int a=0,z=spans.Length;
                while (a<z)
                {
                    int mid=(a+z)/2;
                    if (spans[mid].Stop<=first) a=mid+1; else z=mid;
                }
                for (;a<spans.Length && spans[a].Start<stop;a++)
                {
                    Check(++intersections<=100000);
                    compared+=text+spans[a].source.Label.Length;
                    Check(compared<=67108864L);
                    spans[a].Observe(scan,first,stop,qualified,links);
                }
            }
            links.Sort((a,d)=>a.Ordinal==d.Ordinal?a.ScanId.CompareTo(d.ScanId):a.Ordinal.CompareTo(d.Ordinal));
            for (int i=0;i<spans.Length;i++)
            {
                spans[i].Finish();
                var t=b.Trials[i];
                per[t.SeriesId-1].Add(t,spans[i].row);
            }
            var summaries=new TrialSummary[per.Length];
            for (int i=0;i<per.Length;i++) summaries[i]=per[i].Finish(i+1);
            var hits=links.ToArray();
            if (restore)
            {
                SameProjection(hits,b.Links);
                SameProjection(windows,b.Windows);
                SameProjection(summaries,b.Summary);
            }
            b.Windows=windows;
            b.Links=hits;
            b.Summary=summaries;
        }
    }
}
