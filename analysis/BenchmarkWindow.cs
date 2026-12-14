// Read benchmark counters once. Used by verification and workbook export.
// The saved summary covers all original readings. Time-weighted statistics
// use only observations paired on the same host clock.
namespace DefenderEvidence
{
    using System;
    using System.Collections;
    using System.Management.Automation;

    public sealed class BenchmarkCounter
    {
        public string Metric;
        public int Count;
        public long CoveredMs;
        public double? Mean, Median, P95, Peak;
        internal double[] Values;
        internal long[] Weights;
        internal int Samples;
        internal double Total, Maximum;

        internal BenchmarkCounter(string key,int capacity)
        {
            Metric=key;
            Values=new double[capacity];
            Weights=new long[capacity];
        }

        internal void Observe(double value)
        {
            Samples++;
            Total+=value;
            Maximum=Math.Max(Maximum,value);
        }

        internal void Pair(double value,long duration)
        {
            Values[Count]=value;
            Weights[Count]=duration;
            Count++;
            CoveredMs+=duration;
        }

        internal void Finish()
        {
            if (Count!=0)
            {
                double sum=0;
                for (int i=0;i<Count;i++) sum+=Values[i]*Weights[i];
                Mean=sum/CoveredMs;
                Array.Sort(Values,Weights,0,Count);
                // Each millisecond of support has equal weight. Average
                // the middle two for even support. P95 uses nearest rank.
                long seen=0;
                for (int i=0;i<Count;i++)
                {
                    seen+=Weights[i];
                    if (Median==null && seen*2>=CoveredMs)
                    {
                        Median=Values[i];
                        if (seen*2==CoveredMs) Median+=(Values[i+1]-Values[i])/2;
                    }
                    if (seen*20>=CoveredMs*19) { P95=Values[i];break; }
                }
                Peak=Values[Count-1];
            }
            Values=null;
            Weights=null;
        }
    }

    public sealed class BenchmarkWindow
    {
        private static readonly string[] Names={"HostCpu","HostRam","DefenderCpu","OtherCpu","EngineCpu","DefenderMiB","DefenderIoMiBs"};
        public BenchmarkCounter[] Metrics;
        public long LongestGapMs, CoveredMs;
        public int JointSamples;
        public bool BadClock, Aggregated, Invalid, Clustered, Inconsistent;

        private BenchmarkWindow(int size)
        {
            Metrics=new BenchmarkCounter[Names.Length];
            for (int k=0;k<Names.Length;k++) Metrics[k]=new BenchmarkCounter(Names[k],size);
        }

        // Accept only saved values. Do not invoke adapted or script properties.
        private struct Row
        {
            private readonly PSObject obj;
            private readonly IDictionary map;
            public Row(object item)
            {
                obj=item as PSObject;
                map=(obj==null?item:obj.BaseObject) as IDictionary;
            }
            public object Read(string key)
            {
                if (map!=null)
                {
                    foreach (object k in map.Keys) if (k is string && (string)k==key) return map[key];
                    return null;
                }
                var field=obj==null?null:obj.Properties[key] as PSNoteProperty;
                return field==null || field.Name!=key ? null : field.Value;
            }
        }

        private static bool Numeric(object raw,long maximum,out double value)
        {
            value=0;
            if (!(raw is int || raw is long || raw is double || raw is decimal)) return false;
            value=Convert.ToDouble(raw);
            return value>=0 && value<=maximum;
        }

        private static bool Integer(object raw,long low,long high)
        {
            double value;
            return Numeric(raw,high,out value) && value>=low && Math.Truncate(value)==value &&
                (!(raw is decimal) || Decimal.Truncate((decimal)raw)==(decimal)raw);
        }

        public static BenchmarkWindow Read(object[] points,long start,long duration,long interval,long cores,object rawSummary)
        {
            if (points==null || points.Length>100000 || start<1 || start>253402300799999L ||
                duration<1 || duration>253402300799999L-start || interval<1 || interval>3600000 || cores<1)
                throw new ArgumentOutOfRangeException("points");
            var run=new BenchmarkWindow(points.Length);
            var data=new double?[Names.Length];
            long previous=-1, lastPair=start, end=start+duration;
            foreach (var item in points)
            {
                var point=new Row(item);
                var time=point.Read("AtMs");
                if (!Integer(time,start,end) || !Integer(point.Read("Cores"),cores,cores))
                {
                    run.BadClock=true;
                    continue;
                }
                long at=Convert.ToInt64(time);
                if (at<=previous) { run.BadClock=true;continue; }
                previous=at;
                var readings=point.Read("Readings");
                var last=point.Read("LastAtMs");
                var cpuCount=point.Read("DefenderCpuSamples");
                if ((readings!=null && !Integer(readings,1,1)) || (last!=null && !Integer(last,at,at)) ||
                    (cpuCount!=null && !Integer(cpuCount,0,1)))
                {
                    run.Aggregated=true;
                    continue;
                }
                if (cpuCount!=null && (Convert.ToInt32(cpuCount)==1)!=(point.Read("DefenderCpu")!=null))
                {
                    run.Invalid=true;
                    continue;
                }
                Array.Clear(data,0,data.Length);
                for (int k=0;k<Names.Length;k++)
                {
                    if (k==3) continue; // Remaining CPU is always derived.
                    var value=point.Read(Names[k]);
                    if (value==null) continue;
                    double n;
                    if (!Numeric(value,k<5?100:9007199254740991L,out n)) { run.Invalid=true;continue; }
                    data[k]=n;
                    if (k<2) run.Metrics[k].Observe(n);
                }
                if (!data[0].HasValue || !data[1].HasValue) continue;
                if (data[2]<=data[0]) data[3]=data[0]-data[2];

                // Do not attribute overlapping intervals to two samples.
                long distance=at-lastPair, support=Math.Min(interval,distance);
                if (2*support<interval) run.Clustered=true;
                if (support<=0) continue;
                for (int k=0;k<data.Length;k++)
                    if (data[k].HasValue) run.Metrics[k].Pair(data[k].Value,support);
                run.JointSamples++;
                run.CoveredMs+=support;
                run.LongestGapMs=Math.Max(run.LongestGapMs,distance);
                lastPair=at;
            }
            run.LongestGapMs=Math.Max(run.LongestGapMs,end-lastPair);
            if (rawSummary!=null)
            {
                var summary=new Row(rawSummary);
                run.Inconsistent=!Integer(summary.Read("Count"),points.Length,points.Length);
                for (int k=0;k<2;k++)
                {
                    var v=run.Metrics[k];
                    double mean,peak;
                    if (!Integer(summary.Read(v.Metric+"Samples"),v.Samples,v.Samples)) run.Inconsistent=true;
                    if (v.Samples!=0 && (!Numeric(summary.Read(v.Metric+"Mean"),100,out mean) ||
                        !Numeric(summary.Read(v.Metric+"Peak"),100,out peak) ||
                        Math.Abs(mean-v.Total/v.Samples)>0.000500001 || Math.Abs(peak-v.Maximum)>0.000500001))
                        run.Inconsistent=true;
                }
            }
            foreach (var metric in run.Metrics) metric.Finish();
            return run;
        }
    }
}
