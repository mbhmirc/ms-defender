// Read Defender Watch v1 windows and processor journals. Input labels are
// opaque evidence. Nothing in a saved file is opened as a path or a URL.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.Text;
    using System.Globalization;
    using System.Security.Cryptography;
    using System.Collections.Generic;

    public sealed class WatchSource
    {
        public int Id,Rows,Copies;
        public long Bytes;
        public string Kind,Sha256;
        internal WatchSource Copy() { return (WatchSource)MemberwiseClone(); }
    }
    public sealed class WatchWindow
    {
        public int Id,SourceId,RecordSeconds,CpuSamples;
        public string StartUtc,EndUtc,TraceHash;
        public long? TraceBytes;
        public int? DuplicateStartWarnings,CpuDrops;
        public string CpuStatus;
        public long? CpuTailTicks;
        internal WatchWindow Copy() { return (WatchWindow)MemberwiseClone(); }
        public long OffsetTicks,SpanTicks,ScanTicks,ListedTicks,CollectorTicks;
        public double? MeanCpu,PeakCpu;
    }
    public sealed class WatchSeries
    {
        public int Id,WindowsSeen;
        public string Category,Item;
        public long Count,TotalTicks,PeakTicks;
        public int[] WindowIds;
        public long[] Counts,Totals,Peaks;
    }
    public sealed class WatchSample
    {
        public long OffsetTicks,SpanTicks;
        public double CpuPct,RollingPct;
        public int WindowSamples;
        public string State;
    }
    public sealed class WatchSummary
    {
        public string BaseUtc;
        public int RecordSeconds,Windows,Samples,Series,Measurements,DuplicateSources,DuplicateSamples,MissingLabels;
        public int CadenceSeconds,ThresholdPct,AverageMinutes,HighSamples,Episodes,InsufficientSamples;
        public long ScanTicks,ListedTicks,AmsiTicks,CoveredTicks,OverlapTicks,GapTicks;
        public double? MeanCpu,PeakCpu;
    }

    public sealed partial class WatchHistory
    {
        const long Second=TimeSpan.TicksPerSecond,MaxTime=366L*TimeSpan.TicksPerDay,MaxNumber=9007199254740991L;
        const int MaxWindows=12000,MaxSources=13000,MaxSeries=100000,MaxMeasures=1000000,MaxSamples=200000;
        const long MaxBytes=512L*1024*1024;
        static readonly string[] Names={"Path","Process","Extension","File"};
        static readonly string[] InputFields={"paths","processes","extensions","files"};
        public WatchSummary Summary;
        public WatchWindow[] Windows;
        public WatchSample[] Samples;
        public WatchSource[] Sources;
        public WatchSeries[] Series;
        // Only the allowlisted redacted view supplies these aliases.
        public string[] FoldedNames;
        static string TrimItem(string label)
        {
            int a=0,b=label.Length;
            while (a<b && (Char.IsWhiteSpace(label[a]) || label[a]=='\ufeff')) a++;
            while (b>a && (Char.IsWhiteSpace(label[b-1]) || label[b-1]=='\ufeff')) b--;
            return label.Substring(a,b-a);
        }

        static InvalidDataException Bad(string field)
        {
            return new InvalidDataException("Invalid window history. Check "+field+".");
        }
        static string Utc(long ticks)
        {
            return new DateTime(ticks,DateTimeKind.Utc).ToString("o",CultureInfo.InvariantCulture);
        }
        static long Clock(string value)
        {
            if (value==null) throw Bad("UTC time");
            return DateTime.ParseExact(FeedDocument.EventClock(value),"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind).Ticks;
        }
        static long Units(JsonFields row,string key,int places,long bound)
        {
            var n=row.Value(key) as JsonNumber;
            if (n==null) throw Bad(key);
            return n.WatchUnits(places,bound);
        }
        static int Depth(string item)
        {
            bool part=false;
            int n=0;
            foreach (char c in item)
            {
                if (c=='\\' || c=='/') part=false;
                else if (!part) { part=true; n++; }
            }
            return n;
        }
        static string CheckItem(string name)
        {
            if (name==null || name.Length>32768) throw Bad("label");
            foreach (char c in name) if (c<32) throw Bad("label");
            return name;
        }
        static void ValidateTrace(WatchWindow w,HashSet<string> traces)
        {
            if (w.TraceHash!=null || w.TraceBytes.HasValue || w.DuplicateStartWarnings.HasValue)
            {
                if (w.TraceHash==null || !traces.Add(w.TraceHash) || w.TraceHash.Length!=64 || !w.TraceBytes.HasValue ||
                    w.TraceBytes.Value<=0 || w.TraceBytes.Value>2147483648L ||
                    !w.DuplicateStartWarnings.HasValue || w.DuplicateStartWarnings.Value<0) throw Bad("trace evidence");
                foreach (char c in w.TraceHash) if ((c<'0'||c>'9')&&(c<'A'||c>'F')) throw Bad("trace digest");
            }
            if (w.CpuStatus!=null || w.CpuDrops.HasValue)
            {
                if (w.TraceHash==null || !w.CpuDrops.HasValue || w.CpuDrops<0 || w.CpuDrops>MaxSamples ||
                    (w.CpuStatus!="Running" && w.CpuStatus!="Stopped" && w.CpuStatus!="Budget exhausted" &&
                    !(w.CpuStatus=="Disabled" && w.CpuDrops==0))) throw Bad("sampler coverage");
            }
        }
        static void CheckMeasurement(long count,long ticks,long peak)
        {
            if (count<=0 || count>MaxNumber || ticks<0 || ticks>MaxNumber || peak<0 || peak>ticks ||
                (peak==0?ticks>0:(ticks-1)/peak>=count)) throw Bad("count, total or maximum");
        }
        static long Add(long a,long b)
        {
            if (a<0 || b<0 || b>MaxNumber-a) throw Bad("combined values");
            return a+b;
        }
        static string IdKey(string category,string item) { return category+"\0"+item; }
        sealed class Parts
        {
            internal string Category,Item;
            internal readonly List<int> Ids=new List<int>();
            internal readonly List<long> Totals=new List<long>(),Peaks=new List<long>(),Counts=new List<long>();
            internal WatchSeries Pack(int id,int[] sortedIds)
            {
                var ids=Ids.ToArray();
                var counts=Counts.ToArray();
                var totals=Totals.ToArray();
                var peaks=Peaks.ToArray();
                bool ordered=true;
                for (int i=0;i<ids.Length;i++)
                {
                    ids[i]=sortedIds[ids[i]];
                    if (i>0 && ids[i]<ids[i-1]) ordered=false;
                }
                if (!ordered)
                {
                    // Sort all four columns together, preserving repeated labels within a window.
                    var order=new int[ids.Length];
                    for (int i=0;i<ids.Length;i++) order[i]=i;
                    Array.Sort(order,(a,b)=>ids[a]==ids[b]?a.CompareTo(b):ids[a].CompareTo(ids[b]));
                    for (int i=0;i<ids.Length;i++)
                    {
                        int k=order[i];
                        ids[i]=sortedIds[Ids[k]];
                        counts[i]=Counts[k]; totals[i]=Totals[k]; peaks[i]=Peaks[k];
                    }
                }
                return new WatchSeries { Id=id,Category=Category,Item=Item,WindowIds=ids,Counts=counts,Totals=totals,Peaks=peaks };
            }
        }

        // Import by open handle. The same read-only handle supplies both
        // the digest and parser. No context or directory names are retained.
        public sealed class Builder
        {
            readonly List<WatchSource> sources=new List<WatchSource>();
            readonly Dictionary<string,WatchSource> byHash=new Dictionary<string,WatchSource>(StringComparer.Ordinal);
            readonly HashSet<string> traces=new HashSet<string>(StringComparer.Ordinal);
            readonly HashSet<long> starts=new HashSet<long>();
            readonly List<WatchWindow> windows=new List<WatchWindow>();
            readonly SortedDictionary<long,int> cpu=new SortedDictionary<long,int>();
            readonly List<Parts> series=new List<Parts>();
            readonly Dictionary<string,Parts> byKey=new Dictionary<string,Parts>(StringComparer.Ordinal);
            readonly char[] block=new char[32768];
            readonly long[] counts=new long[4],totals=new long[4];
            long bytes,labels,rootTicks,earliest=long.MaxValue,latest;
            int rows,files,sampleRows;
            // A live writer publishes the source immediately after Read.
            // Check cumulative limits here too, before that publication.
            void CheckClock(long value)
            {
                earliest=Math.Min(value,earliest);
                latest=Math.Max(value,latest);
                if (latest-earliest>MaxTime) throw Bad("combined time range");
            }
            public void Read(string path,bool journal)
            {
                if (++files>MaxSources) throw Bad("source count");
                using (var stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
                {
                    long size=stream.Length;
                    if (size<=0 || size>(journal?32:8)*1024*1024 || (bytes+=size)>MaxBytes) throw Bad("source size");
                    string digest;
                    using (var sha=SHA256.Create()) digest=BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
                    string kind=journal?"CPU":"Window";
                    WatchSource src;
                    if (byHash.TryGetValue(digest,out src))
                    {
                        if (src.Kind!=kind) throw Bad("source type");
                        src.Copies++;
                        return;
                    }
                    src=new WatchSource { Id=sources.Count+1,Kind=kind,Bytes=size,Sha256=digest,Copies=1 };
                    sources.Add(src); byHash.Add(digest,src);
                    stream.Position=0;
                    using (var input=new StreamReader(new FeedStream(stream,size),new UTF8Encoding(false,true),false,32768))
                    {
                        if (journal) ReadCpu(input,src);
                        else ReadWindow(new FeedDocument(input,block).Descriptor(),src);
                    }
                }
            }
            void ReadCpu(TextReader input,WatchSource src)
            {
                var line=new StringBuilder(128);
                for (;;)
                {
                    int c=input.Read();
                    if (c!='\n' && c>=0)
                    {
                        if (line.Length>=1024) throw Bad("CPU line length");
                        line.Append((char)c); continue;
                    }
                    if (line.Length>0)
                    {
                        if (++sampleRows>2*MaxSamples) throw Bad("CPU source rows");
                        var row=new FeedDocument(new StringReader(line.ToString()),block).Descriptor();
                        long tick=Clock(row.Text("t"));
                        CheckClock(tick);
                        int value=(int)Units(row,"pct",2,10000),prior;
                        if (cpu.TryGetValue(tick,out prior) && prior!=value) throw Bad("conflicting CPU samples");
                        cpu[tick]=value;
                        if (cpu.Count>MaxSamples) throw Bad("CPU sample count");
                        src.Rows++;
                        line.Length=0;
                    }
                    if (c<0) break;
                }
                if (src.Rows==0) throw Bad("empty CPU log");
            }
            void ReadWindow(JsonFields row,WatchSource src)
            {
                if (windows.Count>=MaxWindows || row.CountOf("schema")!=1) throw Bad("window count or schema");
                long start=Clock(row.Text("start")),end=Clock(row.Text("end"));
                var window=new WatchWindow {Id=windows.Count+1,SourceId=src.Id,StartUtc=Utc(start),EndUtc=Utc(end),
                    RecordSeconds=row.CountOf("recordSeconds"),ScanTicks=Units(row,"totalScanSeconds",7,MaxNumber),
                    CollectorTicks=Units(row,"collectorSeconds",7,TimeSpan.TicksPerDay)};
                if (row.ContainsKey("traceHash") || row.ContainsKey("traceBytes") || row.ContainsKey("duplicateStartWarnings"))
                {
                    window.TraceHash=row.Text("traceHash");
                    window.TraceBytes=Units(row,"traceBytes",0,2147483648L);
                    window.DuplicateStartWarnings=row.CountOf("duplicateStartWarnings");
                }
                if (row.ContainsKey("cpuStatus") || row.ContainsKey("cpuDrops"))
                {
                    window.CpuStatus=row.Text("cpuStatus");
                    window.CpuDrops=row.CountOf("cpuDrops");
                }
                ValidateTrace(window,traces);
                if (!starts.Add(start) || end<=start || end-start>TimeSpan.TicksPerDay ||
                    window.RecordSeconds<1 || window.RecordSeconds>3600) throw Bad("window bounds or duplicate start");
                CheckClock(start);
                CheckClock(end);
                rootTicks=Add(rootTicks,window.ScanTicks);
                windows.Add(window);
                for (int t=0;t<Names.Length;t++)
                {
                    string field=InputFields[t];
                    if (!row.ContainsKey(field)) throw Bad(field);
                    object group=row.Value(field);
                    if (group==null) continue;
                    if (group is JsonFields) Append((JsonFields)group,src,window.Id,t);
                    else
                    {
                        foreach (object value in row.Array(field)) Append(value as JsonFields,src,window.Id,t);
                    }
                }
            }
            void Append(JsonFields row,WatchSource src,int id,int t)
            {
                if (row==null || ++rows>MaxMeasures) throw Bad("measurement");
                string item=CheckItem(row.Text(t==2?"extension":"path"));
                if (t==0 && row.CountOf("depth")!=Depth(item)) throw Bad("path depth");
                string key=IdKey(Names[t],item);
                Parts parts;
                if (!byKey.TryGetValue(key,out parts))
                {
                    if (series.Count>=MaxSeries || (labels+=item.Length)>16*1024*1024) throw Bad("label budget");
                    parts=new Parts { Category=Names[t],Item=item };
                    byKey.Add(key,parts); series.Add(parts);
                }
                long count=Units(row,"count",0,MaxNumber),ticks=Units(row,"seconds",7,MaxNumber),peak=Units(row,"maxSeconds",7,MaxNumber);
                CheckMeasurement(count,ticks,peak);
                if (src.Rows>=65536) throw Bad("window rows");
                counts[t]=Add(counts[t],count);
                totals[t]=Add(totals[t],ticks);
                parts.Ids.Add(id); parts.Counts.Add(count); parts.Totals.Add(ticks); parts.Peaks.Add(peak);
                src.Rows++;
            }
            public WatchHistory Finish(int averageMinutes,int thresholdPct,int cadenceSeconds)
            {
                if (windows.Count==0) throw Bad("no windows");
                var history=new WatchHistory { Summary=new WatchSummary { AverageMinutes=averageMinutes,ThresholdPct=thresholdPct,
                    CadenceSeconds=cadenceSeconds },Sources=new WatchSource[sources.Count],Windows=new WatchWindow[windows.Count],
                    Samples=new WatchSample[cpu.Count],Series=new WatchSeries[series.Count] };
                // A preview owns its window IDs and derived counters even
                // when the next input changes the order or has the same hash.
                for (int i=0;i<windows.Count;i++) history.Windows[i]=windows[i].Copy();
                for (int i=0;i<sources.Count;i++) history.Sources[i]=sources[i].Copy();
                Array.Sort(history.Windows,(a,b)=>String.CompareOrdinal(a.StartUtc,b.StartUtc));
                int[] ids=new int[windows.Count+1];
                for (int i=0;i<history.Windows.Length;i++)
                {
                    var w=history.Windows[i];
                    ids[w.Id]=i+1;
                    w.Id=i+1;
                }
                long origin=Clock(history.Windows[0].StartUtc);
                int k=0;
                foreach (var pair in cpu)
                {
                    if (k==0) origin=Math.Min(origin,pair.Key);
                    history.Samples[k++]=new WatchSample {OffsetTicks=pair.Key-origin,CpuPct=pair.Value/100.0};
                }
                history.Summary.BaseUtc=Utc(origin);
                for (int i=0;i<series.Count;i++) history.Series[i]=series[i].Pack(i+1,ids);
                history.Analyze();
                return history;
            }
        }

        // Recompute every derived value both at import and on reopening a
        // saved report. Observation envelopes can overlap. Their union is
        // separate from the requested recording durations and the scan sum.
        void Analyze()
        {
            var s=Summary;
            if (Windows.Length==0 || s.AverageMinutes<1 || s.AverageMinutes>120 || s.ThresholdPct<1 ||
                s.ThresholdPct>100 || s.CadenceSeconds<1 || s.CadenceSeconds>300) throw Bad("parameters");
            s.Samples=Samples.Length; s.Windows=Windows.Length; s.Series=Series.Length;
            long origin=Clock(s.BaseUtc),bytes=0,labels=0;
            int[] used=new int[Sources.Length];
            bool[] assigned=new bool[Sources.Length];
            var hashes=new HashSet<string>(StringComparer.Ordinal);
            var traces=new HashSet<string>(StringComparer.Ordinal);
            for (int i=0;i<Sources.Length;i++)
            {
                var src=Sources[i];
                bool journal=src.Kind=="CPU";
                if (src.Id!=i+1 || (!journal && src.Kind!="Window") || src.Copies<1 || src.Copies>MaxSources ||
                    src.Rows<0 || src.Rows>(journal?2*MaxSamples:65536) || src.Bytes<=0 || src.Bytes>(journal?32:8)*1024*1024 ||
                    (bytes+=src.Bytes*src.Copies)>MaxBytes || src.Sha256==null || src.Sha256.Length!=64 ||
                    !hashes.Add(src.Sha256)) throw Bad("source");
                foreach (char c in src.Sha256) if ((c<'0'||c>'9')&&(c<'A'||c>'F')) throw Bad("hash");
                s.DuplicateSources+=src.Copies-1;
                if (journal)
                {
                    if (src.Rows==0 || (s.DuplicateSamples+=src.Rows)>2*MaxSamples || Samples.Length==0) throw Bad("CPU source");
                    assigned[i]=true;
                    used[i]=src.Rows;
                }
            }
            s.DuplicateSamples-=Samples.Length;
            if (s.DuplicateSamples<0 || Sources.Length+s.DuplicateSources>MaxSources) throw Bad("source counts");
            long first=-1,last=-1,previous=-1,sharedEnd=-1;
            for (int i=0;i<Windows.Length;i++)
            {
                var w=Windows[i];
                long start=Clock(w.StartUtc)-origin,end=Clock(w.EndUtc)-origin;
                int index=w.SourceId-1;
                if (w.Id!=i+1 || index<0 || index>=assigned.Length || assigned[index] || start<=previous || end<=start ||
                    end>MaxTime || end-start>TimeSpan.TicksPerDay || w.RecordSeconds<1 || w.RecordSeconds>3600 ||
                    w.CollectorTicks<0 || w.CollectorTicks>TimeSpan.TicksPerDay) throw Bad("window bounds or duplicate start");
                ValidateTrace(w,traces);
                assigned[index]=true;
                if (i==0) first=last=start;
                w.OffsetTicks=previous=start; w.SpanTicks=end-start;
                if (w.CpuStatus!=null && w.CpuStatus!="Disabled") w.CpuTailTicks=w.SpanTicks;
                long overlap=Math.Max(0,Math.Min(end,last)-start);
                s.RecordSeconds+=w.RecordSeconds;
                s.CoveredTicks+=w.SpanTicks-overlap;
                // Merge the intersection with the preceding coverage.
                // Three or more concurrent windows still contribute once.
                long endShared=start+overlap;
                s.OverlapTicks+=Math.Max(0,endShared-Math.Max(start,sharedEnd));
                sharedEnd=Math.Max(sharedEnd,endShared);
                s.ScanTicks=Add(s.ScanTicks,w.ScanTicks);
                last=Math.Max(last,end);
            }
            s.GapTicks=last-first-s.CoveredTicks;
            if (first!=0 && (Samples.Length==0 || Samples[0].OffsetTicks!=0)) throw Bad("origin");
            var unique=new HashSet<string>(StringComparer.Ordinal);
            long[] totals=new long[4],counts=new long[4];
            for (int n=0;n<Series.Length;n++)
            {
                var item=Series[n];
                int kind=Array.IndexOf(Names,item.Category);
                int rows=item.WindowIds.Length;
                if (item.Id!=n+1 || kind<0 || (labels+=CheckItem(item.Item).Length)>16*1024*1024 ||
                    !unique.Add(IdKey(item.Category,item.Item)) || rows==0 || rows!=item.Counts.Length ||
                    rows!=item.Totals.Length || rows!=item.Peaks.Length || (s.Measurements+=rows)>MaxMeasures) throw Bad("series");
                bool amsi=kind==0 && String.Equals(TrimItem(item.Item),"AMSI memory scans",StringComparison.OrdinalIgnoreCase);
                if (kind!=2 && TrimItem(item.Item).Length==0) s.MissingLabels+=rows;
                int prev=0;
                for (int k=0;k<rows;k++)
                {
                    int id=item.WindowIds[k];
                    if (id<1 || id<prev || id>Windows.Length) throw Bad("window id");
                    if (id!=prev) item.WindowsSeen++;
                    prev=id;
                    long ticks=item.Totals[k],count=item.Counts[k],peak=item.Peaks[k];
                    CheckMeasurement(count,ticks,peak);
                    item.PeakTicks=Math.Max(item.PeakTicks,peak);
                    item.Count=Add(item.Count,count);
                    item.TotalTicks=Add(item.TotalTicks,ticks);
                    var w=Windows[id-1];
                    used[w.SourceId-1]++;
                    if (kind==0)
                    {
                        w.ListedTicks=Add(w.ListedTicks,ticks);
                        if (amsi) s.AmsiTicks=Add(s.AmsiTicks,ticks);
                    }
                }
                totals[kind]=Add(totals[kind],item.TotalTicks);
                counts[kind]=Add(counts[kind],item.Count);
            }
            s.ListedTicks=totals[0];
            for (int i=0;i<Sources.Length;i++)
                if (!assigned[i] || used[i]!=Sources[i].Rows) throw Bad("unmatched source records");
            if (Samples.Length>0) Cpu(origin);
        }

        int Bound(long tick,bool inclusive)
        {
            int lo=0,hi=Samples.Length;
            while (lo<hi)
            {
                int m=lo+(hi-lo)/2;
                long t=Samples[m].OffsetTicks;
                if (t<tick || (inclusive && t==tick)) lo=m+1;
                else hi=m;
            }
            return lo;
        }
        // Prefix sums, a moving lower bound and a range maximum tree avoid
        // rescanning the journal for each overlapping window.
        void Cpu(long origin)
        {
            var s=Summary;
            int n=Samples.Length,begin=0;
            long gapEnd=-1;
            var sums=new long[n+1];
            var peaks=new int[n*2];
            long span=s.AverageMinutes*60L*Second;
            long minimum=Math.Max(span-30*Second,span*4/5);
            long interval=s.CadenceSeconds*Second,last=-1;
            for (int i=0;i<n;i++)
            {
                var q=Samples[i];
                long time=q.OffsetTicks;
                int basis=(int)Math.Round(q.CpuPct*100);
                if (time<=last || time>MaxTime || origin+time>DateTime.MaxValue.Ticks ||
                    basis<0 || basis>10000 || q.CpuPct!=basis/100.0) throw Bad("CPU data");
                if (i>0 && time-last>3*interval) gapEnd=time;
                last=time;
                while (time-Samples[begin].OffsetTicks>span) begin++;
                sums[i+1]=sums[i]+basis;
                peaks[n+i]=basis;
                q.WindowSamples=i+1-begin;
                q.SpanTicks=time-Samples[begin].OffsetTicks;
                long sum=sums[i+1]-sums[begin];
                q.RollingPct=sum/(100.0*q.WindowSamples);
                bool enough=q.WindowSamples>=2 && q.SpanTicks>=minimum && (gapEnd<0 || time-span>=gapEnd) &&
                    q.WindowSamples*10L*interval>=span*7;
                if (!enough) { q.State="Insufficient"; s.InsufficientSamples++; }
                else if (sum>(long)s.ThresholdPct*100*q.WindowSamples)
                {
                    q.State="High"; s.HighSamples++;
                    if (i==0 || Samples[i-1].State!="High") s.Episodes++;
                }
                else q.State="Normal";
            }
            for (int i=n-1;i>0;i--) peaks[i]=Math.Max(peaks[2*i],peaks[2*i+1]);
            s.MeanCpu=sums[n]/(100.0*n);
            s.PeakCpu=peaks[1]/100.0;
            foreach (var w in Windows)
            {
                int lo=Bound(w.OffsetTicks,false),hi=Bound(w.OffsetTicks+w.SpanTicks,true);
                w.CpuSamples=hi-lo;
                if (hi==lo) continue;
                if (w.CpuTailTicks.HasValue) w.CpuTailTicks=w.OffsetTicks+w.SpanTicks-Samples[hi-1].OffsetTicks;
                w.MeanCpu=(sums[hi]-sums[lo])/(100.0*(hi-lo));
                int peak=0;
                for (lo+=n,hi+=n;lo<hi;lo/=2,hi/=2)
                {
                    if ((lo&1)==1) peak=Math.Max(peak,peaks[lo++]);
                    if ((hi&1)==1) peak=Math.Max(peak,peaks[--hi]);
                }
                w.PeakCpu=peak/100.0;
            }
        }
    }
}
