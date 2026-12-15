// Summary replay and the complete analyzer use the same fields, tick
// conversions, scan states, size limits and rank consistency checks.
#if DEFENDER_REPLAY
namespace DefenderReplay
#else
namespace DefenderEvidence
#endif
{
    public sealed class BreakdownGroup
    {
        public int Id,ParentId,Position;
        public string Dimension,Label,Sections;
        public long Count;
        public string TotalTicks,MinTicks,MeanTicks,MedianTicks,MaxTicks;
    }

    public sealed partial class ScanBreakdown
    {
        static readonly string[] Roots={"TopFiles","TopProcesses","TopExtensions","TopPaths","TopScans"};
        static readonly string[] Labels={"Path","ProcessPath","Extension","Path"};
        static readonly string[] Stats={"Count","TotalDuration","MinDuration","AverageDuration","MedianDuration","MaxDuration"};
        static readonly string[] ProviderScan={"ScanType","Reason","SkipReason","Path","ProcessPath","ProcessId","Image",
            "ScannedProcessId","ScannedProcessIdPath","Type","Flags","ResourceType","ThreadId","StartTime","EndTime","Duration","Extra"};
        static readonly string[] SubScan={"ScanType","Path","ProcessPath","StartTime","EndTime","Duration"};
        static readonly string[] SubOperation={"Name","Message","StartTime","EndTime","Duration","Debug"};
        static readonly string[] SummaryKeys={"StartTime","EndTime","RealTimeScans","OnDemandScans","FileScans","ProcessScans",
            "SkipScanCount","RealTimeScansDuration","OnDemandScansDuration","FileScansDuration","ProcessScansDuration",
            "MaxScanDuration","MedianScanDuration","PerfHints"};

        static void Check(bool ok)
        { if (!ok) throw new InvalidDataException("Inconsistent performance breakdown."); }
        static long Number(JsonFields row,string key,long limit)
        {
            var n=row.Value(key) as JsonNumber;
            Check(n!=null);
            return n.Unsigned(limit);
        }
        static long? CountOf(JsonFields row,string key)
        { return row.ContainsKey(key)?(long?)Number(row,key,UInt32.MaxValue):null; }
        static string NumberText(JsonFields row,string key,bool optional)
        {
            if (optional && !row.ContainsKey(key)) return null;
            return Number(row,key,Int64.MaxValue).ToString(CultureInfo.InvariantCulture);
        }
        static string ScanStatus(string kind,string reason)
        {
            string type=(kind??"").ToUpperInvariant();
            if (type=="SKIPPED" || type=="SKIPPEDSCAN" || type=="SCANSKIPPED") return "Skipped";
            switch ((reason??"").ToUpperInvariant())
            {
                case "OPTIMIZATION":case "EXCLUDED":case "EXCLUSION":case "SKIPPED":return "Skipped";
                case "0":case "NONE":case "NOT SKIPPED":case "NOTSKIPPED":return "Measured";
                default:return String.IsNullOrWhiteSpace(reason)?"Unspecified":"Unknown";
            }
        }

        static void ValidateText(string text,bool required)
        {
            if (text==null) { Check(!required);return; }
            Check(text.Length<=32767);
            foreach (char ch in text) if (Char.IsControl(ch)) Check(ch=='\r'||ch=='\n'||ch=='\t');
        }

        static long TickValue(string value)
        {
            long ticks;
            Check(Int64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out ticks)
                && value==ticks.ToString(CultureInfo.InvariantCulture));
            return ticks;
        }

        // Native medians truncate the average of the middle two ticks. The
        // samples, when provided, are a descending prefix. Require a possible
        // completion with exactly the supplied extrema, median and total.
        static bool Possible(BreakdownGroup row,List<long> prefix)
        {
            long length=row.Count,low=TickValue(row.MinTicks),high=TickValue(row.MaxTicks);
            long median=TickValue(row.MedianTicks),total=TickValue(row.TotalTicks);
            int k=prefix==null?0:prefix.Count;
            if (k==0) { prefix=new List<long> {high}; k=1; }
            long edge=prefix[k-1];
            if (prefix[0]!=high || k>length || (k==length && edge!=low)) return false;
            if (length==1) return low==median && median==high && high==total;
            if (length==2) return low+(decimal)high==total && median==total/2;
            decimal known=0;
            foreach(long v in prefix) known+=v;
            long left=(length-1)/2,right=length/2;
            for (int extra=0;extra<=(left==right?0:1);extra++)
            {
                // With neither middle rank fixed, the closest pair permits
                // the widest range of sums on the two sides.
                decimal a=k>left?prefix[(int)left]:median+(decimal)extra;
                decimal z=2m*median+extra-a;
                if (a<z || a>high || z<low || (left==right && a!=z)) continue;
                if (k>right && z!=prefix[(int)right]) continue;
                if (k<=left && a>edge) continue;
                long upper=Math.Max(0,left-k),lower=Math.Max(0,length-1-Math.Max(k,right+1));
                decimal fixedPart=known+(k<=left?a:0)+(left!=right && k<=right?z:0)+(k<length?low:0);
                if (fixedPart+upper*a+lower*(decimal)low<=total &&
                    fixedPart+upper*(decimal)edge+lower*Math.Min(z,edge)>=total) return true;
            }
            return false;
        }
    }
}
