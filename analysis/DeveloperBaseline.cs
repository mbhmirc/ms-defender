namespace DefenderEvidence
{
    // At most Number.MAX_SAFE_INTEGER in both the offline reader and the browser.
    [AttributeUsage(AttributeTargets.Field)]
    internal sealed class MeasurementCounterAttribute:Attribute {}

    public sealed class DeveloperPlan
    {
        public string Machine,Os,PowerShell,Runtime;
        public int ProcessBits;
        public bool IsAdmin;
        public string Volume;
        public int Iterations,Warmups;
        public bool Paced;
        public int SizeBytes;
        [MeasurementCounter] public long Frequency,TotalQpc;
        public string ClockCheck;
    }
    public sealed class DeveloperProcessor
    {
        public int Socket;
        public string Model;
        public int? Cores,LogicalProcessors,Threads,MaximumMHz;
    }
    public sealed class DeveloperStatus
    {
        public string Point;
        [MeasurementCounter] public long AtUnixMs;
        public string Platform,Engine,Intelligence;
        public bool? RealTime,OnAccess,Behavior,Antivirus,Antispyware,IOAV,Tamper;
    }
    public sealed class DeveloperAssembly
    {
        public string Name,Identity;
    }
    public sealed class DeveloperSample
    {
        public int Ordinal;
        public string Operation;
        public int Cycle;
        public bool Warmup;
        [MeasurementCounter] public long OffsetQpc,ElapsedQpc,ElapsedNs;
        public bool? AlreadyLoaded;
        public int? ExitCode;
    }
    public sealed class DeveloperSummary
    {
        public string Operation;
        public int Count;
        [MeasurementCounter] public long? FirstNs,RepeatP50Ns;
        [MeasurementCounter] public long MinNs,MeanNs,P50Ns,P95Ns,P99Ns,MaxNs,MadNs;

        // Round once after scaling. Mean is based on the sum of counter
        // ticks, independent of the rounding of individual rows.
        internal static long Nano(long ticks,long denominator)
        {return (long)((ticks*1000000000m+denominator/2)/denominator);}
        static long Rank(List<long> sorted,int percentile)
        {return sorted[(sorted.Count*percentile+99)/100-1];}
        internal static DeveloperSummary Calculate(string op,List<long> data,long frequency)
        {
            var result=new DeveloperSummary {Operation=op,Count=data.Count};
            if (op!="Assembly")
            {
                result.FirstNs=Nano(data[0],frequency);
                var repeated=data.GetRange(1,data.Count-1);
                repeated.Sort();
                result.RepeatP50Ns=Nano(Rank(repeated,50),frequency);
            }
            data.Sort();
            long sum=0,median=Rank(data,50);
            var deviations=new List<long>();
            foreach(long ticks in data)
            {
                sum+=ticks;
                deviations.Add(Math.Abs(ticks-median));
            }
            deviations.Sort();
            result.MinNs=Nano(data[0],frequency);
            result.MeanNs=Nano(sum,frequency*data.Count);
            result.P50Ns=Nano(median,frequency);
            result.P95Ns=Nano(Rank(data,95),frequency);
            result.P99Ns=Nano(Rank(data,99),frequency);
            result.MaxNs=Nano(data[data.Count-1],frequency);
            result.MadNs=Nano(Rank(deviations,50),frequency);
            return result;
        }
        internal bool Same(DeveloperSummary b)
        {
            return b!=null && Operation==b.Operation && Count==b.Count && FirstNs==b.FirstNs &&
                RepeatP50Ns==b.RepeatP50Ns && MinNs==b.MinNs && MeanNs==b.MeanNs && P50Ns==b.P50Ns &&
                P95Ns==b.P95Ns && P99Ns==b.P99Ns && MaxNs==b.MaxNs && MadNs==b.MadNs;
        }
    }

    internal sealed partial class FeedDocument
    {
        internal DeveloperBaseline ReadDeveloper()
        {
            Require('{');
            var result=new DeveloperBaseline();
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key!="DeveloperBaseline") {Header.Add(key,ReadValue(1));continue;}
                Header.Add(key,null);
                var seen=new HashSet<string>();
                Require('{');
                do
                {
                    string name=Field();
                    if (!seen.Add(name)) throw Invalid();
                    switch (name)
                    {
                        case "Plan":result.Plan=ReviewFields<DeveloperPlan>.Restore(ReadValue(2) as JsonFields);break;
                        case "Processors":result.Processors=ReviewList<DeveloperProcessor>(256);break;
                        case "Status":result.Status=ReviewList<DeveloperStatus>(2);break;
                        case "Assemblies":result.Assemblies=ReviewList<DeveloperAssembly>(5);break;
                        case "Summary":result.Summary=ReviewList<DeveloperSummary>(10);break;
                        case "Samples":result.Samples=ReviewList<DeveloperSample>(990);break;
                        default:throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=6) throw Invalid();
            } while (More('}'));
            Space();
            var meta=Header.Map("ReportMetadata");
            if (Peek()!=-1 || result.Plan==null || !ReviewMeta(meta,"DeveloperBaseline") ||
                !new HashSet<string>(meta.Keys,StringComparer.Ordinal).Contains("ComputerName") ||
                meta.Text("ComputerName")!=result.Plan.Machine) throw Invalid();
            return result;
        }
    }
    public sealed partial class DeveloperBaseline
    {
        public DeveloperPlan Plan;
        public DeveloperProcessor[] Processors;
        public DeveloperStatus[] Status;
        public DeveloperAssembly[] Assemblies;
        public DeveloperSummary[] Summary;
        public DeveloperSample[] Samples;

        static void Check(bool ok)
        {if (!ok) throw new InvalidDataException("Inconsistent developer baseline.");}
        static bool ValidCounts(DeveloperPlan plan)
        {
            return plan!=null && plan.Iterations>=3 && plan.Iterations<=100 && plan.Warmups>=0 &&
                plan.Warmups<=10 && plan.SizeBytes==Bytes;
        }
        static bool VersionText(string value)
        {
            if (String.IsNullOrEmpty(value)) return false;
            string[] parts=value.Split('.');
            if (parts.Length!=4) return false;
            foreach(string part in parts)
            {
                int n;
                if (part.Length>9 || !Int32.TryParse(part,NumberStyles.None,CultureInfo.InvariantCulture,out n) ||
                    n.ToString(CultureInfo.InvariantCulture)!=part) return false;
            }
            return true;
        }
        static bool ValidIdentity(string name,string full)
        {
            string first=name+", Version=",last=", Culture=neutral, PublicKeyToken="+Token(name);
            return full!=null && full.Length>first.Length+last.Length && full.StartsWith(first,StringComparison.Ordinal) &&
                full.EndsWith(last,StringComparison.Ordinal) &&
                VersionText(full.Substring(first.Length,full.Length-first.Length-last.Length));
        }
        void ValidateContext()
        {
            var p=Plan;
            Check(ValidCounts(p) && (p.ProcessBits==32 || p.ProcessBits==64) &&
                p.Frequency>=1000 && p.Frequency<=10000000000L && p.TotalQpc>0 && p.TotalQpc<=p.Frequency*3600);
            foreach(string s in new[]{p.Machine,p.Os,p.Runtime,p.PowerShell}) Check(!String.IsNullOrWhiteSpace(s));
            Check(p.Volume!=null && p.Volume.Length==3 && p.Volume[0]>='A' && p.Volume[0]<='Z' && p.Volume.Substring(1)==":\\");
            Check(Processors!=null && Processors.Length<=256);
            for (int i=0;i<Processors.Length;i++)
            {
                var socket=Processors[i];
                Check(socket.Socket==i+1 && (socket.Model==null || !String.IsNullOrWhiteSpace(socket.Model)));
                foreach (int? n in new[]{socket.Cores,socket.LogicalProcessors,socket.Threads,socket.MaximumMHz})
                    Check(!n.HasValue || (n>0 && n<=2000000));
            }
            Check(Status!=null && Status.Length==2 && Status[0].Point=="Before" && Status[1].Point=="After");
            foreach(var s in Status)
            {
                Check(s.AtUnixMs>0 && s.AtUnixMs<=253402300799999L);
                foreach(string value in new[]{s.Platform,s.Engine,s.Intelligence}) Check(value==null || VersionText(value));
            }
            Check(Assemblies!=null && Assemblies.Length==5);
            for (int i=0;i<Assemblies.Length;i++)
                Check(Assemblies[i].Name==Operations[i+3] && ValidIdentity(Operations[i+3],Assemblies[i].Identity));
        }
        void Evaluate(bool restore)
        {
            ValidateContext();
            // The status reads bracket the workload. Coarse wall clocks can
            // disagree at the edges. Preserve monotonic counter observations
            // when the bracket reverses or falls short by more than 32 ms.
            long ms=Status[1].AtUnixMs-Status[0].AtUnixMs;
            string clock=ms<0?"Reversed":(ms+32m)*Plan.Frequency<Plan.TotalQpc*1000m?"Short interval":"Consistent";
            if (restore) Check(Plan.ClockCheck==clock); else Plan.ClockCheck=clock;
            int n=Plan.Iterations+Plan.Warmups;
            Check(Samples!=null && Samples.Length==9*n);
            var series=new List<long>[Operations.Length];
            for(int i=0;i<series.Length;i++) series[i]=new List<long>();
            long end=0;
            for (int i=0;i<Samples.Length;i++)
            {
                var s=Samples[i];
                int k=i<3*n?i%3:i/n,cycle=1+(i<3*n?i/3:i%n);
                bool binding=k>=3 && k<=7;
                Check(s.Ordinal==i+1 && s.Operation==Operations[k] && s.Cycle==cycle && s.Warmup==(cycle<=Plan.Warmups));
                Check(s.AlreadyLoaded.HasValue==binding && (!binding || cycle==1 || s.AlreadyLoaded==true));
                Check(k==8?s.ExitCode==0:!s.ExitCode.HasValue);
                Check(s.OffsetQpc>=end && s.ElapsedQpc>=0 && s.ElapsedQpc<=Plan.TotalQpc-s.OffsetQpc);
                if (k==1 || k==2) Check(s.OffsetQpc==end);
                end=s.OffsetQpc+s.ElapsedQpc;
                long nano=DeveloperSummary.Nano(s.ElapsedQpc,Plan.Frequency);
                if (restore) Check(s.ElapsedNs==nano); else s.ElapsedNs=nano;
                if (s.Warmup) continue;
                series[k].Add(s.ElapsedQpc);
                if (binding) series[9].Add(s.ElapsedQpc);
            }
            if (restore) Check(Summary!=null && Summary.Length==Operations.Length);
            else Summary=new DeveloperSummary[Operations.Length];
            for (int i=0;i<Operations.Length;i++)
            {
                var row=DeveloperSummary.Calculate(Operations[i],series[i],Plan.Frequency);
                if (restore) Check(row.Same(Summary[i])); else Summary[i]=row;
            }
        }
        public void Complete() {Evaluate(false);}
        public static DeveloperBaseline Restore(string json)
        {
            var b=new FeedDocument(new StringReader(json)).ReadDeveloper();
            b.Evaluate(true);
            return b;
        }
    }
}
