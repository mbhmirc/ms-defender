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
        public int Input, Readings, Pairs, Incompatible, GroupFrames, ProcessFrames, InvalidGroups, InvalidProcesses;
        public string Host, State, Attention, Leader;
        public bool Latest, Assigned;
        public int? Cores, DefenderRank;
        public double ShareWarningPct;
        public long? DurationMs, LongestGapMs;
        public double? CoveragePct, HostCpu, DefenderCpu, DefenderPeak, DefenderP95, CpuCores, CpuSharePct,
            RestPerDefender, DefenderMiB, MemorySharePct, DefenderIoMiBs, IoSharePct,
            ObserverCpu, UnassignedCpu, LeaderCpu;
    }

    public sealed class WorkerCounter
    {
        public string Name, Group;
        public int Readings, CpuReadings, InstancesPeak;
        public int? Rank;
        public double? Cpu, Peak, P95, CpuSharePct, CpuCores, CpuSeconds, MiB, MemorySharePct, IoMiBs, IoSharePct;
        public double CoveragePct;
    }

    public sealed class WorkerTick
    {
        public long AtMs, CoveredMs;
        public double? HostCpu, DefenderCpu, CpuSharePct, ObserverCpu, UnassignedCpu;
        public double? Defender, Office, Citrix, Browsers, Windows, FSLogix, Other;
        public bool Paired, HasGroups, HasProcesses;
    }

    public sealed class WorkerProfile
    {
        public WorkerSummary Summary=new WorkerSummary();
        public WorkerCounter[] Groups=new WorkerCounter[0], Processes=new WorkerCounter[0];
        public WorkerTick[] Timeline=new WorkerTick[0];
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
            internal long Ms;
            internal int Count;
            internal void Add(double? value,long ms)
            {
                if (!value.HasValue || ms<=0) return;
                Count++;
                Ms+=ms;
                Sum+=value.Value*ms;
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
                return 100*Part.Sum/Total.Sum;
            }
        }

        private sealed class Observation
        {
            internal string Name, Category;
            internal double? Cpu, MiB, Io;
            internal int Count;
        }

        private sealed class Usage
        {
            internal readonly WorkerCounter Row=new WorkerCounter();
            internal readonly Distribution Cpu=new Distribution();
            internal readonly Mean Ram=new Mean(), Io=new Mean();
            internal readonly Share Busy=new Share(), Memory=new Share(), IO=new Share();

            internal void Add(Observation o,long span,double? totalCpu,double? totalRam,double? totalIo)
            {
                Row.Name=o.Name;
                Row.Group=o.Category;
                Row.Readings++;
                Row.InstancesPeak=Math.Max(o.Count,Row.InstancesPeak);
                Cpu.Add(o.Cpu,span);
                Ram.Add(o.MiB,span);
                Io.Add(o.Io,span);
                Busy.Add(o.Cpu,totalCpu,span);
                Memory.Add(o.MiB,totalRam,span);
                IO.Add(o.Io,totalIo,span);
            }

            internal WorkerCounter Finish(long window,int? cores)
            {
                var mean=Cpu.Average;
                Row.CpuReadings=mean.Count;
                Row.Cpu=mean.Value;
                Row.CpuCores=Row.Cpu*cores/100;
                if (mean.Count>0) Row.CpuSeconds=mean.Sum*cores/100000;
                Row.CoveragePct=100.0*mean.Ms/window;
                Row.P95=Cpu.P95();
                Row.Peak=Cpu.Peak;
                Row.MiB=Ram.Value;
                Row.IoMiBs=Io.Value;
                Row.CpuSharePct=Busy.Percent(window);
                Row.MemorySharePct=Memory.Percent(window);
                Row.IoSharePct=IO.Percent(window);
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
                    Io=fields.Value("IoMiBs",Maximum,ref bad)};
                if (bad) return null;
                rows.Add(key,row);
            }
            return rows;
        }

        private static bool Reconcile(Dictionary<string,Observation> groups,Dictionary<string,Observation> families)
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
                    total=new Observation {Cpu=0,MiB=0,Io=0};
                    sums.Add(row.Category,total);
                    terms[row.Category]=0;
                }
                if (row.Count>10000000-total.Count) return false;
                total.Count+=row.Count;
                total.Cpu+=row.Cpu;
                total.MiB+=row.MiB;
                total.Io+=row.Io;
                terms[row.Category]++;
            }
            foreach (var group in groups.Values)
            {
                Observation total;
                if (!sums.TryGetValue(group.Category,out total) || total.Count!=group.Count) return false;
                int n=terms[group.Category];
                if (!Consistent(group.Cpu,total.Cpu,n) || !Consistent(group.MiB,total.MiB,n) || !Consistent(group.Io,total.Io,n)) return false;
            }
            return true;
        }

        private static void Accumulate(Dictionary<string,Usage> result,Dictionary<string,Observation> current,
            long support,double? host,double? ram,double? io)
        {
            foreach (var pair in current)
            {
                Usage usage;
                if (!result.TryGetValue(pair.Key,out usage))
                {
                    usage=new Usage();
                    result.Add(pair.Key,usage);
                }
                usage.Add(pair.Value,support,host,ram,io);
            }
        }

        private static void TickGroup(WorkerTick tick,Observation o)
        {
            switch (o.Category)
            {
                case "Defender":tick.Defender=o.Cpu;break;
                case "Office":tick.Office=o.Cpu;break;
                case "FSLogix":tick.FSLogix=o.Cpu;break;
                case "Citrix":tick.Citrix=o.Cpu;break;
                case "Browsers":tick.Browsers=o.Cpu;break;
                case "Windows":tick.Windows=o.Cpu;break;
                case "Other":tick.Other=o.Cpu;break;
            }
        }

        private static WorkerCounter[] Finish(Dictionary<string,Usage> buckets,long window,int? cores,bool ranks)
        {
            var rows=new List<WorkerCounter>(buckets.Count);
            foreach (var bucket in buckets.Values) rows.Add(bucket.Finish(window,cores));
            // Rank only families observed throughout the usable measurement.
            rows.Sort((a,b)=>{
                int order=Nullable.Compare(b.Cpu,a.Cpu);
                if (order==0) order=String.CompareOrdinal(a.Group,b.Group);
                return order!=0?order:String.CompareOrdinal(a.Name,b.Name);
            });
            if (ranks)
            {
                int rank=0;
                double? last=null;
                for (int i=0;i<rows.Count;i++)
                {
                    var r=rows[i];
                    if (!r.Cpu.HasValue) break;
                    if (r.Cpu!=last) rank=i+1;
                    r.Rank=rank;
                    last=r.Cpu;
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
            bool shared=Object.Equals(meta.Get("Redacted"),true);
            bool history=String.Equals(meta.Get("Kind") as string,"History",StringComparison.Ordinal);
            long start=Int(meta.Get("RecordingStartUnixMs"),1,LastMs);
            double? seconds=Numeric(meta.Get("RecordDuration"),253402300799);
            int cores=(int)Int(meta.Get("LogicalProcessors"),1,65536);
            if (meta.Get("LogicalProcessors")!=null && cores<1) return result;
            long end;
            if (shared || history)
            {
                // In history views the oldest sample ends at the recorded
                // start. Include the period it represents once.
                long first=Int(new Row(samples[0]).Get("AtMs"),0,LastMs);
                end=Int(new Row(samples[samples.Length-1]).Get("AtMs"),0,LastMs);
                if (first<0 || end<first) return result;
                start=first-period;
            }
            else
            {
                if (start<1 || !seconds.HasValue || seconds.Value<=0) return result;
                end=start+(long)Math.Floor(1000*seconds.Value+0.5);
                if (end>LastMs || end<=start) return result;
            }
            long window=end-start;
            s.DurationMs=window;
            long previous=start,lastPair=start,gap=0;
            bool bad=false,canRank=true;
            bool unix=Object.Equals(new Row(samples[0]).Get("CounterSource"),"macOS top / ps");
            var allGroups=new Dictionary<string,Usage>(StringComparer.Ordinal);
            var allFamilies=new Dictionary<string,Usage>(unix?StringComparer.Ordinal:StringComparer.OrdinalIgnoreCase);
            var timeline=new List<WorkerTick>(samples.Length);
            var busy=new Share();
            var appMemory=new Share();
            var appIo=new Share();
            var distribution=new Distribution();
            var memory=new Mean();
            var io=new Mean();
            var observer=new Mean();
            var residual=new Mean();
            long processRows=0;
            foreach (var sample in samples)
            {
                var point=new Row(sample);
                if (Object.Equals(point.Get("CounterSource"),"macOS top / ps")!=unix) return result;
                long at=Int(point.Get("AtMs"),0,LastMs);
                if (at<0 || at<=previous || at>end) return result;
                int count=(int)Int(point.Get("Cores"),1,65536);
                if (!shared && (count<1 || (cores>0 && cores!=count))) return result;
                if (count>0) cores=count;
                if ((point.Get("Readings")!=null && Int(point.Get("Readings"),1,1)!=1) ||
                    (point.Get("LastAtMs")!=null && Int(point.Get("LastAtMs"),at,at)!=at))
                {
                    s.State="Aggregated";
                    return result;
                }
                long span=Math.Min(period,at-previous);
                previous=at;
                if (span*2<period) return result;
                var host=point.Value("HostCpu",100,ref bad);
                var def=point.Value("DefenderCpu",100,ref bad);
                var mem=point.Value("DefenderMiB",Maximum,ref bad);
                var throughput=point.Value("DefenderIoMiBs",Maximum,ref bad);
                var overhead=point.Value("ObserverCpu",100,ref bad);
                long expected=def==null?0:1;
                if (bad || (point.Get("DefenderCpuSamples")!=null && Int(point.Get("DefenderCpuSamples"),expected,expected)!=expected))
                    return result;
                var tick=new WorkerTick {AtMs=at,CoveredMs=span,HostCpu=host,DefenderCpu=def,ObserverCpu=overhead};
                timeline.Add(tick);
                memory.Add(mem,span);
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
                var rawGroups=point.Get("Groups");
                var groups=ReadRows(rawGroups,false,unix);
                Observation av;
                if (groups!=null && groups.TryGetValue("Defender",out av))
                {
                    if ((def!=null && !Consistent(av.Cpu,def,1)) ||
                        (mem!=null && !Consistent(av.MiB,mem,1)) ||
                        (throughput!=null && !Consistent(av.Io,throughput,1))) groups=null;
                }
                else if (def!=null || mem!=null || throughput!=null) groups=null;

                double? totalRam=null,totalIo=null;
                if (groups!=null)
                {
                    s.GroupFrames++;
                    tick.HasGroups=true;
                    totalRam=totalIo=0;
                    double? totalCpu=0;
                    foreach (var group in groups.Values)
                    {
                        totalCpu+=group.Cpu;
                        totalRam+=group.MiB;
                        totalIo+=group.Io;
                        TickGroup(tick,group);
                    }
                    if (totalCpu!=null && host!=null && totalCpu<=host+0.000501*groups.Count)
                    {
                        tick.UnassignedCpu=Math.Max(0,host.Value-totalCpu.Value);
                        residual.Add(tick.UnassignedCpu,span);
                    }
                    appMemory.Add(mem,totalRam,span);
                    appIo.Add(throughput,totalIo,span);
                    Accumulate(allGroups,groups,span,host,totalRam,totalIo);
                }
                else if (rawGroups!=null) s.InvalidGroups++;

                object raw=point.Get("Processes");
                var list=raw as object[];
                if (list!=null) processRows+=list.Length;
                if (processRows>2000000) { s.State="Limit";return result; }
                var families=ReadRows(raw,true,unix);
                if (!Reconcile(groups,families))
                {
                    if (raw!=null) s.InvalidProcesses++;
                    canRank=false;
                    continue;
                }
                Accumulate(allFamilies,families,span,host,totalRam,totalIo);
                if (allFamilies.Count>50000) { s.State="Limit";return result; }
                s.ProcessFrames++;
                tick.HasProcesses=true;
            }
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
            s.DefenderIoMiBs=io.Value;
            s.ObserverCpu=observer.Value;
            s.UnassignedCpu=residual.Value;
            s.MemorySharePct=appMemory.Percent(window);
            s.IoSharePct=appIo.Percent(window);
            if (adequate)
            {
                s.CpuSharePct=busy.Percent(window);
                if (busy.Part.Sum>0) s.RestPerDefender=(busy.Total.Sum-busy.Part.Sum)/busy.Part.Sum;
                if (s.CpuSharePct.HasValue && s.Assigned) s.Attention=s.CpuSharePct>=warnAt?"Review":"Within limit";
            }
            foreach (var family in allFamilies.Values)
                if (family.Cpu.Average.Count!=samples.Length) canRank=false;
            result.Groups=Finish(allGroups,window,s.Cores,false);
            result.Processes=Finish(allFamilies,window,s.Cores,canRank && adequate);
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
