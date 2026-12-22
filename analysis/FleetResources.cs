// Compare resource usage on the clocks supplied by the workers. No remote
// connection, script or counter collection is performed by this reader.
namespace DefenderEvidence
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed class WorkerSummary
    {
        public int Input, Readings, Pairs, OutsideWindow, Clustered, Incompatible, GroupConflicts, GroupFrames, ProcessFrames, InvalidGroups, InvalidProcesses;
        public string Host, State, Attention, Leader, ObservedLeader;
        public int ObservedFrames;
        public int? ObservedDefenderRank;
        public double? ObservedCoveragePct, ObservedLeaderSeconds;
        public bool Latest, Assigned;
        public int? Cores, DefenderRank;
        public double ShareWarningPct;
        public long? DurationMs, LongestGapMs;
        public double? CoveragePct, HostCpu, DefenderCpu, DefenderPeak, DefenderP95, CpuCores, CpuSharePct,
            RestPerDefender, DefenderMiB, MemorySharePct, DefenderPrivateMiB, PrivateSharePct, DefenderIoMiBs, IoSharePct,
            ObserverCpu, UnassignedCpu, LeaderCpu;
    }

    public sealed class WorkerCounter
    {
        public string Name, Group;
        public int Readings, CpuReadings, InstancesPeak;
        // Compare CPU-percent milliseconds before division. Round the
        // percentage to 12 decimal places first so binary conversion
        // differences between runtimes cannot split a decimal tie.
        internal decimal IntervalWork, ObservedWork;
        public int? Rank, ObservedRank;
        public double? ObservedCpuSeconds, ObservedCoveragePct, ObservedSharePct;
        public double? Cpu, Peak, P95, CpuSharePct, CpuCores, CpuSeconds, MiB, MemorySharePct, PrivateMiB, PrivateSharePct, IoMiBs, IoSharePct;
        public double CoveragePct;
    }

    public class WorkloadColumns
    {
        public double? Defender, Office, Citrix, Browsers, Windows, FSLogix, Other;
    }

    public sealed class WorkerTick : WorkloadColumns
    {
        public long AtMs, CoveredMs;
        public double? HostCpu, DefenderCpu, CpuSharePct, ObserverCpu, UnassignedCpu;
        public bool Paired, HasGroups, HasProcesses, CpuConflict, FamilyConflict, OutsideWindow, Clustered, Observed;
    }

    public sealed class WorkerProfile
    {
        public WorkerSummary Summary=new WorkerSummary();
        public WorkerCounter[] Groups=new WorkerCounter[0], Processes=new WorkerCounter[0];
        public WorkerTick[] Timeline=new WorkerTick[0];
        public WorkloadColumns Matrix;
    }

    public static class FleetResources
    {
        private const long Maximum=9007199254740991L;
        private const long LastMs=253402300799999L;
        private static readonly HashSet<string> Categories=new HashSet<string>(StringComparer.Ordinal)
            {"Defender","Office","FSLogix","Citrix","Browsers","Windows","Other"};

        private struct Row
        {
            private readonly PSObject obj;
            private readonly IDictionary map;
            internal Row(object o)
            {
                obj=o as PSObject;
                map=(obj==null?o:obj.BaseObject) as IDictionary;
            }
            internal object Get(string key)
            {
                if (map!=null)
                {
                    foreach (object k in map.Keys) if (k is string && (string)k==key) return map[key];
                    return null;
                }
                var field=obj==null?null:obj.Properties[key] as PSNoteProperty;
                return field==null || field.Name!=key ? null : field.Value;
            }
            internal double? Value(string key,double maximum,ref bool bad)
            {
                object raw=Get(key);
                if (raw==null) return null;
                var value=Numeric(raw,maximum);
                if (!value.HasValue) bad=true;
                return value;
            }
        }

        private static double? Numeric(object raw,double max)
        {
            if (!(raw is int || raw is long || raw is double || raw is decimal)) return null;
            double n=Convert.ToDouble(raw);
            if (!(n>=0 && n<=max)) return null;
            return n;
        }

        private static long Int(object raw,long lo,long hi)
        {
            var n=Numeric(raw,hi);
            if (!n.HasValue || n.Value<lo || Math.Truncate(n.Value)!=n.Value ||
                (raw is decimal && Decimal.Truncate((decimal)raw)!=(decimal)raw)) return -1;
            return (long)n.Value;
        }

        private static bool Label(string s,int maximum)
        {
            if (String.IsNullOrWhiteSpace(s) || s.Length>maximum) return false;
            foreach (char c in s) if (Char.IsControl(c)) return false;
            return true;
        }

        private struct Weighted
        {
            internal long Duration;
            internal double Value;
            internal Weighted(double value,long duration) { Value=value;Duration=duration; }
        }

        private sealed class Mean
        {
            internal double Sum;
            private double lost;
            internal long Ms;
            internal int Count;
            internal void Add(double? value,long ms)
            {
                if (!value.HasValue || ms<=0) return;
                Count++;
                Ms+=ms;
                double next=value.Value*ms-lost;
                double total=Sum+next;
                lost=(total-Sum)-next;
                Sum=total;
            }
            internal double? Value { get { if (Ms==0) return null;return Sum/Ms; } }
            internal bool Covered(long window) { return Count>=3 && Ms*10>=window*7; }
        }

        private sealed class Distribution
        {
            internal readonly Mean Average=new Mean();
            internal readonly List<Weighted> Observed=new List<Weighted>();
            internal double? Peak;
            internal void Add(double? n,long ms)
            {
                if (!n.HasValue || ms<=0) return;
                Observed.Add(new Weighted(n.Value,ms));
                Average.Add(n,ms);
                if (!Peak.HasValue || n.Value>Peak.Value) Peak=n;
            }
            internal double? P95()
            {
                Observed.Sort((a,b)=>a.Value.CompareTo(b.Value));
                long cumulative=0;
                foreach (var point in Observed)
                {
                    cumulative+=point.Duration;
                    if (20*cumulative>=19*Average.Ms) return point.Value;
                }
                return null;
            }
        }

        private sealed class Share
        {
            internal readonly Mean Part=new Mean(), Total=new Mean();
            internal void Add(double? part,double? total,long duration)
            {
                if (part==null || total==null || part>total) return;
                Part.Add(part,duration);
                Total.Add(total,duration);
            }
            internal double? Percent(long window)
            {
                if (!Part.Covered(window) || !(Total.Sum>0)) return null;
                return Math.Min(100.0,100*Part.Sum/Total.Sum);
            }
        }

        private sealed class Observation
        {
            internal string Name, Category;
            internal double? Cpu, MiB, Private, Io;
            internal int Count;
        }

        // Use the same usable periods for each share in a table. A
        // short-lived family still contributes to observed CPU seconds.
        private sealed class Denominators
        {
            internal long Cpu, Ram, Private, Io;
            internal void Add(long ms,double? cpu,double? ram,double? memory,double? io)
            {
                if (cpu!=null) Cpu+=ms;
                if (ram!=null) Ram+=ms;
                if (memory!=null) Private+=ms;
                if (io!=null) Io+=ms;
            }
        }

        private sealed class Usage
        {
            internal readonly WorkerCounter Row=new WorkerCounter();
            internal readonly Mean Observed=new Mean();
            internal readonly Distribution Cpu=new Distribution();
            internal readonly Mean Ram=new Mean(), Private=new Mean(), Io=new Mean();
            internal readonly Share Busy=new Share(), Memory=new Share(), PrivateMemory=new Share(), IO=new Share();

            internal void Add(Observation o,long span,double? totalCpu,double? totalRam,double? privateRam,double? totalIo)
            {
                Row.Name=o.Name;
                Row.Group=o.Category;
                Row.Readings++;
                Row.InstancesPeak=Math.Max(o.Count,Row.InstancesPeak);
                Cpu.Add(o.Cpu,span);
                if (o.Cpu.HasValue) Row.IntervalWork+=Decimal.Round((decimal)o.Cpu.Value,12)*span;
                Ram.Add(o.MiB,span);
                Private.Add(o.Private,span);
                Io.Add(o.Io,span);
                Busy.Add(o.Cpu,totalCpu,span);
                Memory.Add(o.MiB,totalRam,span);
                PrivateMemory.Add(o.Private,privateRam,span);
                IO.Add(o.Io,totalIo,span);
            }

            internal void Observe(double? cpu,long span)
            {
                if (!cpu.HasValue) return;
                Observed.Add(cpu,span);
                Row.ObservedWork+=Decimal.Round((decimal)cpu.Value,12)*span;
            }

            internal WorkerCounter Finish(long window,int? cores,Denominators common,Mean observedHost)
            {
                var mean=Cpu.Average;
                Row.CpuReadings=mean.Count;
                Row.Cpu=mean.Value;
                Row.CpuCores=Row.Cpu*cores/100;
                if (mean.Count>0) Row.CpuSeconds=(double)Row.IntervalWork*cores/100000;
                Row.CoveragePct=100.0*mean.Ms/window;
                Row.P95=Cpu.P95();
                Row.Peak=Cpu.Peak;
                Row.MiB=Ram.Value;
                Row.PrivateMiB=Private.Value;
                if (PrivateMemory.Part.Ms==common.Private) Row.PrivateSharePct=PrivateMemory.Percent(window);
                Row.IoMiBs=Io.Value;
                if (Busy.Part.Ms==common.Cpu) Row.CpuSharePct=Busy.Percent(window);
                if (Memory.Part.Ms==common.Ram) Row.MemorySharePct=Memory.Percent(window);
                if (IO.Part.Ms==common.Io) Row.IoSharePct=IO.Percent(window);
                if (Observed.Count>0)
                {
                    Row.ObservedCpuSeconds=(double)Row.ObservedWork*cores/100000;
                    Row.ObservedCoveragePct=100.0*Observed.Ms/window;
                    if (observedHost!=null && observedHost.Sum>0 && Observed.Sum<=observedHost.Sum)
                        Row.ObservedSharePct=100.0*Observed.Sum/observedHost.Sum;
                }
                return Row;
            }
        }

        // A missing component leaves the corresponding sum unknown.
        private static bool Consistent(double? a,double? b,int terms)
        {
            if (!a.HasValue || !b.HasValue) return !a.HasValue && !b.HasValue;
            return Math.Abs(a.Value-b.Value)<=(terms+1)*0.000500001;
        }

        private static Dictionary<string,Observation> ReadRows(object raw,bool processes,bool unix)
        {
            var list=raw as object[];
            if (list==null || list.Length==0 || list.Length>(processes?4096:Categories.Count)) return null;
            var rows=new Dictionary<string,Observation>(unix?StringComparer.Ordinal:StringComparer.OrdinalIgnoreCase);
            foreach (object item in list)
            {
                var fields=new Row(item);
                var group=fields.Get("Group") as string;
                if (!Categories.Contains(group)) return null;
                string name=processes?fields.Get("Name") as string:group;
                if (!Label(name,4096)) return null;
                string key=processes?group+"|"+name:group;
                if (rows.ContainsKey(key)) return null;
                int count=(int)Int(fields.Get("Count"),1,10000000);
                if (count<1) return null;
                bool bad=false;
                var row=new Observation {Name=name,Category=group,Count=count,
                    Cpu=fields.Value("Cpu",100,ref bad),MiB=fields.Value("MiB",Maximum,ref bad),
                    Private=fields.Value("PrivateMiB",Maximum,ref bad),Io=fields.Value("IoMiBs",Maximum,ref bad)};
                if (row.Private!=null && (!row.MiB.HasValue || row.Private>row.MiB)) return null;
                if (bad) return null;
                rows.Add(key,row);
            }
            return rows;
        }

        // The per-component rounding tolerance used to reconcile the
        // lists cannot be reused as extra capacity on a nearly idle host.
        private static bool ExceedsHost(double sum,double? measured)
        {
            double limit=measured??100.0;
            return sum-limit>1e-12*limit;
        }

        private static bool WindowsCounts(Row point,Dictionary<string,Observation> groups,double? defender,double? observer)
        {
            long pairs=Int(point.Get("ProcessPairs"),0,100000);
            long gaps=Int(point.Get("ProcessGaps"),0,200000);
            long births=Int(point.Get("InstanceStarts"),0,100000);
            long exits=Int(point.Get("InstanceStops"),0,100000);
            long reuse=Int(point.Get("ReusedIds"),0,100000);
            long cpuResets=Int(point.Get("CpuResets"),0,100000);
            long ioResets=Int(point.Get("IoResets"),0,100000);
            if (pairs<0 || gaps<0 || births<0 || exits<0 || reuse<0 || cpuResets<0 || ioResets<0 ||
                !(point.Get("CpuConflict") is bool) || (pairs==0 && (defender.HasValue || observer.HasValue))) return false;
            long active=pairs+gaps-exits;
            if (active<1 || active>100000 || active-births+exits>100000 || births+exits+reuse+cpuResets>gaps ||
                ioResets>active-births-reuse) return false;
            if (groups==null) return true;
            long instances=0,withCpu=0,withIo=0;
            foreach (var group in groups.Values)
            {
                instances+=group.Count;
                if (group.Cpu.HasValue) withCpu+=group.Count;
                if (group.Io.HasValue) withIo+=group.Count;
            }
            return instances==active && withCpu<=pairs && withIo<=active-births-reuse-ioResets;
        }

        private static bool Reconcile(Dictionary<string,Observation> groups,Dictionary<string,Observation> families,bool gaps)
        {
            if (groups==null || families==null) return false;
            var sums=new Dictionary<string,Observation>();
            var terms=new Dictionary<string,int>();
            foreach (var row in families.Values)
            {
                if (!groups.ContainsKey(row.Category)) return false;
                Observation total;
                if (!sums.TryGetValue(row.Category,out total))
                {
                    total=new Observation {Cpu=0,MiB=0,Private=0,Io=0};
                    sums.Add(row.Category,total);
                    terms[row.Category]=0;
                }
                if (row.Count>10000000-total.Count) return false;
                total.Count+=row.Count;
                total.Cpu+=row.Cpu;
                total.MiB+=row.MiB;
                total.Private+=row.Private;
                total.Io+=row.Io;
                terms[row.Category]++;
            }
            foreach (var group in groups.Values)
            {
                Observation total;
                if (!sums.TryGetValue(group.Category,out total) || total.Count!=group.Count) return false;
                int n=terms[group.Category];
                // A departed macOS process can make a group duration unknown
                // without invalidating the identities still present at the end.
                if (group.Cpu!=null || !gaps)
                    if (!Consistent(group.Cpu,total.Cpu,n)) return false;
                if (group.Io!=null || !gaps)
                    if (!Consistent(group.Io,total.Io,n)) return false;
                if (!Consistent(group.MiB,total.MiB,n) || !Consistent(group.Private,total.Private,n)) return false;
            }
            return true;
        }

        private static void Accumulate(Dictionary<string,Usage> result,Dictionary<string,Observation> current,
            long support,double? host,double? ram,double? privateRam,double? io)
        {
            foreach (var pair in current)
            {
                Usage usage;
                if (!result.TryGetValue(pair.Key,out usage))
                {
                    usage=new Usage();
                    result.Add(pair.Key,usage);
                }
                usage.Add(pair.Value,support,host,ram,privateRam,io);
            }
        }

        private static void SetGroup(WorkloadColumns tick,string category,double? value)
        {
            switch (category)
            {
                case "Defender":tick.Defender=value;break;
                case "Office":tick.Office=value;break;
                case "FSLogix":tick.FSLogix=value;break;
                case "Citrix":tick.Citrix=value;break;
                case "Browsers":tick.Browsers=value;break;
                case "Windows":tick.Windows=value;break;
                case "Other":tick.Other=value;break;
            }
        }

        private static void RankObserved(WorkerCounter[] source,WorkerSummary summary)
        {
            var order=(WorkerCounter[])source.Clone();
            Array.Sort(order,(a,b)=>{
                int score=b.ObservedWork.CompareTo(a.ObservedWork);
                if (score==0) score=String.CompareOrdinal(a.Group,b.Group);
                return score!=0?score:String.CompareOrdinal(a.Name,b.Name);
            });
            int rank=0;
            decimal? last=null;
            for (int i=0;i<order.Length;i++)
            {
                var row=order[i];
                if (!(row.ObservedCpuSeconds>0)) break;
                if (row.ObservedWork!=last) rank=i+1;
                row.ObservedRank=rank;
                last=row.ObservedWork;
                if (summary.ObservedLeader==null)
                {
                    summary.ObservedLeader=row.Name;
                    summary.ObservedLeaderSeconds=row.ObservedCpuSeconds;
                }
                if (!summary.ObservedDefenderRank.HasValue && row.Group=="Defender") summary.ObservedDefenderRank=rank;
            }
        }

        private static WorkerCounter[] Finish(Dictionary<string,Usage> buckets,long window,int? cores,bool ranks,Denominators common,Mean observedHost)
        {
            var rows=new List<WorkerCounter>(buckets.Count);
            foreach (var bucket in buckets.Values) rows.Add(bucket.Finish(window,cores,common,observedHost));
            // Rank only families observed throughout the usable measurement.
            rows.Sort((a,b)=>{
                int order=ranks?b.IntervalWork.CompareTo(a.IntervalWork):Nullable.Compare(b.Cpu,a.Cpu);
                if (order==0) order=String.CompareOrdinal(a.Group,b.Group);
                return order!=0?order:String.CompareOrdinal(a.Name,b.Name);
            });
            if (ranks)
            {
                int rank=0;
                decimal? last=null;
                for (int i=0;i<rows.Count;i++)
                {
                    var r=rows[i];
                    if (!r.Cpu.HasValue) break;
                    if (r.IntervalWork!=last) rank=i+1;
                    r.Rank=rank;
                    last=r.IntervalWork;
                }
            }
            return rows.ToArray();
        }

        // A caller can replay a recorded report but cannot assert its
        // coverage or process ranking by supplying a precomputed summary.
        public static WorkerProfile Measure(object[] samples,object metadata,int input,double warnAt)
        {
            var result=new WorkerProfile();
            var s=result.Summary;
            var meta=new Row(metadata);
            var label=meta.Get("ComputerName") as string;
            s.Input=input;
            s.ShareWarningPct=warnAt;
            s.Assigned=Label(label,1024);
            s.Host=s.Assigned?label.Trim():"Unassigned "+input;
            s.Attention="Insufficient data";
            s.State="Unavailable";
            if (samples==null || samples.Length==0) return result;
            s.Readings=samples.Length;
            s.State="Invalid";
            if (samples.Length>100000 || !(warnAt>0 && warnAt<=100)) return result;
            long period=Int(meta.Get("SampleIntervalSeconds"),1,3600)*1000;
            if (period<=0) return result;
            // The public reader only accepts full inputs. Redaction happens
            // after measuring, so a client cannot manufacture a shorter window.
            if (meta.Get("Redacted")!=null && !Object.Equals(meta.Get("Redacted"),false)) return result;
            bool history=String.Equals(meta.Get("Kind") as string,"History",StringComparison.Ordinal);
            long start=Int(meta.Get("RecordingStartUnixMs"),1,LastMs);
            double? seconds=Numeric(meta.Get("RecordDuration"),253402300799);
            int cores=(int)Int(meta.Get("LogicalProcessors"),1,65536);
            if (meta.Get("LogicalProcessors")!=null && cores<1) return result;
            if (start<1 || !seconds.HasValue || seconds.Value<=0) return result;
            long end=start+(long)Math.Floor(1000*seconds.Value+0.5);
            if (end>LastMs || end<=start) return result;
            // History records the end of the first observation as its
            // start. Preserve the declared bounds if an edge went missing.
            long firstAllowed=history?start:start+1;
            if (history)
            {
                long firstSpan=period;
                var first=new Row(samples[0]);
                if (Object.Equals(first.Get("CounterSource"),"Windows process deltas") && Int(first.Get("AtMs"),0,LastMs)==start)
                {
                    var ms=Numeric(first.Get("CounterElapsedMs"),3600000);
                    if (!(ms>=1)) return result;
                    firstSpan=Math.Min(period,(long)Math.Floor(ms.Value+0.5));
                }
                start-=firstSpan;
            }
            long window=end-start;
            s.DurationMs=window;
            // previous ends the last counted interval. lastAt is the last reading.
            long previous=start,lastAt=0,lastPair=start,gap=0;
            int early=0;
            bool bad=false,canRank=true;
            object counter=new Row(samples[0]).Get("CounterSource");
            bool unix=Object.Equals(counter,"macOS top / ps");
            bool windows=Object.Equals(counter,"Windows process deltas");
            var allGroups=new Dictionary<string,Usage>(StringComparer.Ordinal);
            var allFamilies=new Dictionary<string,Usage>(unix?StringComparer.Ordinal:StringComparer.OrdinalIgnoreCase);
            var timeline=new List<WorkerTick>(samples.Length);
            var busy=new Share();
            var commonGroups=new Denominators();
            var commonFamilies=new Denominators();
            var observedHost=new Mean();
            long lastObserved=start,observedGap=0;
            var appMemory=new Share();
            var appPrivate=new Share();
            var appIo=new Share();
            var distribution=new Distribution();
            var memory=new Mean();
            var privateMemory=new Mean();
            var io=new Mean();
            var observer=new Mean();
            var residual=new Mean();
            long processRows=0;
            foreach (var sample in samples)
            {
                var point=new Row(sample);
                if (!Object.Equals(point.Get("CounterSource"),counter)) return result;
                long at=Int(point.Get("AtMs"),0,LastMs);
                if (at<=lastAt || at>end || (history && at<firstAllowed)) return result;
                if ((point.Get("Readings")!=null && Int(point.Get("Readings"),1,1)!=1) ||
                    (point.Get("LastAtMs")!=null && Int(point.Get("LastAtMs"),at,at)!=at))
                {
                    s.State="Aggregated";
                    return result;
                }
                int count=(int)Int(point.Get("Cores"),1,65536);
                if (count<1 || (cores>0 && cores!=count)) return result;
                cores=count;
                // Leave out a reading from before the recording. An interval
                // cannot start before it either.
                if (at<firstAllowed)
                {
                    early++;
                    s.OutsideWindow++;
                    timeline.Add(new WorkerTick {AtMs=at,OutsideWindow=true});
                    lastAt=at;
                    continue;
                }
                long span=Math.Min(period,at-previous);
                if (windows)
                {
                    var ms=Numeric(point.Get("CounterElapsedMs"),3600000);
                    if (!(ms>=1) || Int(point.Get("ProcessGaps"),0,200000)<0 || Int(point.Get("ProcessPairs"),0,100000)<0) return result;
                    // A missing frame can shorten the measured portion
                    // of a gap. It cannot make two CPU intervals overlap.
                    if (timeline.Count>0 && ms.Value>at-lastAt+1.001) return result;
                    if (!history && timeline.Count==early && ms.Value>at-start+1.001)
                    {
                        s.OutsideWindow++;
                        timeline.Add(new WorkerTick {AtMs=at,OutsideWindow=true});
                        previous=lastAt=at;
                        continue;
                    }
                    span=Math.Min(span,(long)Math.Floor(ms.Value+0.5));
                }
                lastAt=at;
                // Formatted counters can repeat a value when read too soon.
                // The raw Windows collector times a one-second primer
                // and any recovery interval independently of its cadence.
                if (!windows && span*2<period)
                {
                    s.Clustered++;
                    timeline.Add(new WorkerTick {AtMs=at,Clustered=true});
                    continue;
                }
                previous=at;
                var host=point.Value("HostCpu",100,ref bad);
                var def=point.Value("DefenderCpu",100,ref bad);
                var mem=point.Value("DefenderMiB",Maximum,ref bad);
                var privateMem=point.Value("DefenderPrivateMiB",Maximum,ref bad);
                if (privateMem.HasValue && (!mem.HasValue || privateMem>mem)) return result;
                var throughput=point.Value("DefenderIoMiBs",Maximum,ref bad);
                var overhead=point.Value("ObserverCpu",100,ref bad);
                var rawGroups=point.Get("Groups");
                var groups=ReadRows(rawGroups,false,unix);
                if (windows && !WindowsCounts(point,groups,def,overhead)) return result;
                long expected=def==null?0:1;
                if (bad || (point.Get("DefenderCpuSamples")!=null && Int(point.Get("DefenderCpuSamples"),expected,expected)!=expected))
                    return result;
                var tick=new WorkerTick {AtMs=at,CoveredMs=span,HostCpu=host,DefenderCpu=def,ObserverCpu=overhead};
                timeline.Add(tick);
                memory.Add(mem,span);
                privateMemory.Add(privateMem,span);
                io.Add(throughput,span);
                observer.Add(overhead,span);
                if (host!=null && def!=null)
                {
                    if (def<=host)
                    {
                        busy.Add(def,host,span);
                        distribution.Add(def,span);
                        s.Pairs++;
                        gap=Math.Max(gap,at-lastPair);
                        lastPair=at;
                        tick.Paired=true;
                        if (host>0) tick.CpuSharePct=100*def/host;
                    }
                    else s.Incompatible++;
                }
                Observation av;
                if (groups!=null && groups.TryGetValue("Defender",out av))
                {
                    if ((def!=null && !Consistent(av.Cpu,def,1)) ||
                        (mem!=null && !Consistent(av.MiB,mem,1)) ||
                        (privateMem!=null && !Consistent(av.Private,privateMem,1)) ||
                        (throughput!=null && !Consistent(av.Io,throughput,1))) groups=null;
                }
                else if (def!=null || mem!=null || throughput!=null) groups=null;

                double? totalRam=null,totalPrivate=null,totalIo=null,groupHost=null;
                bool gaps=(unix || windows) && Int(point.Get("ProcessGaps"),1,10000000)>0;
                if (gaps) canRank=false;
                if (groups!=null)
                {
                    s.GroupFrames++;
                    tick.HasGroups=true;
                    totalRam=totalPrivate=totalIo=0;
                    double knownCpu=0;
                    bool complete=true;
                    foreach (var group in groups.Values)
                    {
                        if (group.Cpu.HasValue) knownCpu+=group.Cpu.Value;
                        else complete=false;
                        totalRam+=group.MiB;
                        totalPrivate+=group.Private;
                        totalIo+=group.Io;
                        SetGroup(tick,group.Category,group.Cpu);
                    }
                    // Host and process meters can have different update
                    // clocks. Never divide conflicting groups by the host.
                    tick.CpuConflict=ExceedsHost(knownCpu,host) || (windows && Object.Equals(point.Get("CpuConflict"),true));
                    if (tick.CpuConflict) s.GroupConflicts++;
                    if (gaps) totalIo=null;
                    if (!complete || tick.CpuConflict || gaps) canRank=false;
                    else if (host!=null)
                    {
                        groupHost=host;
                        tick.UnassignedCpu=Math.Max(0,host.Value-knownCpu);
                        residual.Add(tick.UnassignedCpu,span);
                    }
                    appMemory.Add(mem,totalRam,span);
                    appPrivate.Add(privateMem,totalPrivate,span);
                    appIo.Add(throughput,totalIo,span);
                    commonGroups.Add(span,groupHost,totalRam,totalPrivate,totalIo);
                    Accumulate(allGroups,groups,span,groupHost,totalRam,totalPrivate,totalIo);
                }
                else if (rawGroups!=null) s.InvalidGroups++;

                object raw=point.Get("Processes");
                var list=raw as object[];
                if (list!=null) processRows+=list.Length;
                if (processRows>2000000) { s.State="Limit";return result; }
                var families=ReadRows(raw,true,unix);
                if (!Reconcile(groups,families,gaps) || (windows && !WindowsCounts(point,families,def,overhead)))
                {
                    if (raw!=null) s.InvalidProcesses++;
                    canRank=false;
                    continue;
                }
                double known=0;
                int terms=0;
                // The family readings and group readings were rounded
                // independently. Use each table's own additive denominators.
                if (totalRam!=null) totalRam=0;
                if (totalPrivate!=null) totalPrivate=0;
                if (totalIo!=null) totalIo=0;
                foreach (var family in families.Values)
                {
                    if (family.Cpu.HasValue) { known+=family.Cpu.Value;terms++; }
                    totalRam+=family.MiB;
                    totalPrivate+=family.Private;
                    totalIo+=family.Io;
                }
                if (ExceedsHost(known,host))
                {
                    groupHost=null;
                    canRank=false;
                    tick.FamilyConflict=true;
                }
                commonFamilies.Add(span,groupHost,totalRam,totalPrivate,totalIo);
                Accumulate(allFamilies,families,span,groupHost,totalRam,totalPrivate,totalIo);
                if (allFamilies.Count>50000) { s.State="Limit";return result; }
                s.ProcessFrames++;
                tick.HasProcesses=true;
                // A changing process list can support a ranking of *observed*
                // work. Only use reconciled lists on a compatible host clock.
                // Keep a common busy denominator even for short-lived names.
                if (tick.Paired && !tick.CpuConflict)
                {
                    if (terms>0 && !tick.FamilyConflict)
                    {
                        tick.Observed=true;
                        observedGap=Math.Max(observedGap,at-lastObserved);
                        lastObserved=at;
                        observedHost.Add(host,span);
                        foreach (var family in families)
                            allFamilies[family.Key].Observe(family.Value.Cpu,span);
                    }
                    else canRank=false;
                }
                else canRank=false;
            }
            if (early==samples.Length) return result;
            if (cores>0) s.Cores=cores;
            s.LongestGapMs=Math.Max(gap,end-lastPair);
            s.CoveragePct=100.0*busy.Part.Ms/window;
            bool adequate=busy.Part.Covered(window) && s.LongestGapMs<=3*period;
            s.State=adequate?"Measured":"Partial";
            s.HostCpu=busy.Total.Value;
            s.DefenderCpu=busy.Part.Value;
            s.DefenderP95=distribution.P95();
            s.DefenderPeak=distribution.Peak;
            s.CpuCores=s.DefenderCpu*s.Cores/100;
            s.DefenderMiB=memory.Value;
            s.DefenderPrivateMiB=privateMemory.Value;
            s.PrivateSharePct=appPrivate.Percent(window);
            s.DefenderIoMiBs=io.Value;
            s.ObserverCpu=observer.Value;
            s.UnassignedCpu=residual.Value;
            s.MemorySharePct=appMemory.Percent(window);
            s.IoSharePct=appIo.Percent(window);
            if (adequate)
            {
                s.CpuSharePct=busy.Percent(window);
                if (busy.Part.Sum>0) s.RestPerDefender=(busy.Total.Sum-busy.Part.Sum)/busy.Part.Sum;
                // The dashboard applies the same sub-picopoint allowance
                // at an inclusive threshold to absorb binary summation error.
                if (s.CpuSharePct.HasValue && s.Assigned) s.Attention=s.CpuSharePct+1e-13>=warnAt?"Review":"Within limit";
            }
            foreach (var family in allFamilies.Values)
                if (family.Cpu.Average.Count!=samples.Length-s.OutsideWindow-s.Clustered) canRank=false;
            s.ObservedFrames=observedHost.Count;
            s.ObservedCoveragePct=100.0*observedHost.Ms/window;
            bool observed=adequate && observedHost.Covered(window) && Math.Max(observedGap,end-lastObserved)<=3*period && observedHost.Sum>0;
            result.Groups=Finish(allGroups,window,s.Cores,false,commonGroups,null);
            result.Processes=Finish(allFamilies,window,s.Cores,canRank && adequate,commonFamilies,observed?observedHost:null);
            if (observed) RankObserved(result.Processes,s);
            if (adequate && result.Groups.Length>0)
            {
                result.Matrix=new WorkloadColumns();
                foreach (var group in result.Groups) SetGroup(result.Matrix,group.Group,group.CpuSharePct);
            }
            result.Timeline=timeline.ToArray();
            foreach (var proc in result.Processes)
            {
                if (!proc.Rank.HasValue) break;
                if (s.Leader==null && proc.Cpu>0) { s.Leader=proc.Name;s.LeaderCpu=proc.Cpu; }
                if (!s.DefenderRank.HasValue && proc.Group=="Defender" && proc.Cpu>0) s.DefenderRank=proc.Rank;
            }
            return result;
        }
    }
}
