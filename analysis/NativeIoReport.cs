// Normalize a scoped Windows event window to the saved latency model.
// The reader records names while the process identity is still verifiable.
namespace DefenderEvidence
{
    using System;
    using System.Globalization;
    using System.Management.Automation;

    public sealed partial class FileIoTrace
    {
        public void ReadWindows(object[][] records,DateTime captureUtc,bool names)
        {
            if (Rows!=null || rows.Count!=0 || records==null || records.Length>100000 ||
                captureUtc.Kind!=DateTimeKind.Utc) throw Bad("window");
            Summary.Origin="Windows ETW";
            Summary.Clock="Request start";
            Summary.CapturedUtc=captureUtc.ToString("o",CultureInfo.InvariantCulture);
            long first=Int64.MaxValue;
            foreach (var r in records)
            {
                if (r==null || (r.Length!=7 && r.Length!=6)) throw Bad("row");
                first=Math.Min(first,(long)r[0]);
            }
            foreach (var r in records)
            {
                long time=(long)r[0],ticks=(long)r[4];
                int pid=(int)r[1];
                if (time<=0 || ticks<0 || ticks>TimeSpan.TicksPerDay || time-first>TimeSpan.TicksPerDay ||
                    pid< -1 || String.IsNullOrEmpty((string)r[2])) throw Bad("native event");
                var record=new IoRow {
                    Utc=DateTime.FromFileTimeUtc(time).ToString("o",CultureInfo.InvariantCulture),
                    ProcessId=pid<0?(int?)null:pid,ProcessName=names && pid>0 && r.Length==7?(string)r[6]:"",
                    Path=(string)r[2],Operation=(string)r[3],DurationUs=ticks/10,
                    OffsetTicks=time-first,DurationTicks=ticks
                };
                Append(record,(uint)r[5]);
            }
            Finish(null);
        }
        const long SafeInteger=9007199254740991L;
        static long TicksOf(string clock)
        {
            return DateTime.ParseExact(clock,"o",CultureInfo.InvariantCulture,DateTimeStyles.RoundtripKind).ToFileTimeUtc();
        }
        static void ValidateCapture(PSObject io,PSObject metadata,PSObject summary,IoRow[] rows,int filterCount)
        {
            var c=Obj(Get(io,"Capture"));
            int version=(int)Integer(metadata,"SchemaVersion",4);
            if (version<3) throw Bad("SchemaVersion");
            // Accept the original v3 reader with all three counters
            // unavailable, or a full set. Never infer zero for missing data.
            bool legacy=version==3 && c.Properties["InvalidNames"]==null &&
                c.Properties["SkippedDirectories"]==null && c.Properties["StreamRequests"]==null;
            if (legacy && io.Properties["ScanCoverage"]!=null) throw Bad("legacy capture");
            if (!legacy) { Integer(c,"InvalidNames",SafeInteger); Integer(c,"SkippedDirectories",SafeInteger); }
            string scope=Str(c,"ScopeRoot",32767,false);
            if (scope.Length<4 || !(scope[0]>='A'&&scope[0]<='Z' || scope[0]>='a'&&scope[0]<='z') ||
                scope[1]!=':' || scope[2]!='\\' || scope.EndsWith("\\",StringComparison.Ordinal) ||
                scope.IndexOfAny(new[]{'/','*','?'})>=0 || scope.IndexOf(':',2)>=0) throw Bad("ScopeRoot");
            string prefix=scope+"\\";
            long seconds=Integer(c,"DurationSeconds",300),limit=Integer(c,"Limit",100000);
            if (seconds<1 || seconds!=Integer(metadata,"RecordDuration",300) || limit<1 || limit<rows.Length ||
                !Object.Equals(Get(c,"SessionClosed"),true)) throw Bad("session");
            string inventory=Str(c,"FilterStatus",24,false);
            if (inventory=="Collected"?filterCount==0:(inventory!="Not collected" && inventory!="Unavailable" || filterCount!=0))
                throw Bad("FilterStatus");
            if (Get(summary,"SourceHash")!=null || Get(summary,"Description")!=null ||
                Get(summary,"ProcessFilter")!=null || Get(summary,"ReportedFraction")!=null ||
                Integer(summary,"ImportedGroups",30000)!=0) throw Bad("source context");
            long pid=Integer(c,"ProcessId",Int32.MaxValue),eligible=Integer(c,"Eligible",SafeInteger);
            long pairs=Integer(c,"Pairs",SafeInteger),omitted=Integer(c,"Omitted",SafeInteger);
            long pending=Integer(c,"Pending",32768),capacity=Integer(c,"CapacityDrops",SafeInteger);
            long missing=Integer(c,"MissingKeys",SafeInteger),unknown=Integer(c,"UnknownPids",SafeInteger);
            foreach (var field in new[]{"ReusedRequests","ReusedObjects","InvalidTimes","InvalidSchema","Unconfirmed"})
                Integer(c,field,SafeInteger);
            Integer(c,"OpenFiles",32768);
            Integer(c,"LostBuffers",UInt32.MaxValue);
            Integer(c,"LostEvents",UInt32.MaxValue);
            if (pairs!=rows.Length+omitted || eligible<pairs+pending+missing+capacity || unknown>pairs ||
                (rows.Length==0 && pairs!=0) || (pid>0 && unknown!=0)) throw Bad("retention");
            long captured=TicksOf(Utc(summary,"CapturedUtc")),min=Int64.MaxValue,duration=0;
            int noPid=0,streams=0;
            long chars=0,maxTicks=(seconds+15)*TimeSpan.TicksPerSecond;
            foreach (IoRow row in rows) min=Math.Min(min,TicksOf(row.Utc));
            foreach (IoRow row in rows)
            {
                long start=TicksOf(row.Utc),ticks=row.DurationTicks.Value;
                if (start<captured || start+ticks>captured+(seconds+15)*TimeSpan.TicksPerSecond ||
                    row.OffsetTicks.Value!=start-min || row.DurationUs!=ticks/10 || row.Operation=="Other" ||
                    !row.Path.StartsWith(prefix,StringComparison.Ordinal) || (pid!=0 && row.ProcessId!=pid)) throw Bad("scope");
                string path=row.Path.Substring(3);
                if (!NativeIoNames.Valid(path)) throw Bad("Path");
                if (path.IndexOf(':')>=0) streams++;
                if (!row.ProcessId.HasValue)
                {
                    if (row.ProcessName.Length!=0) throw Bad("ProcessName");
                    noPid++;
                }
                duration+=ticks;
                chars+=row.Path.Length;
            }
            if (legacy?streams>0:Integer(c,"StreamRequests",rows.Length)!=streams) throw Bad("StreamRequests");
            // The final eviction is either a capacity eviction or just
            // crossed the cumulative path budget by at most one path.
            if (chars>25165824 || (omitted>0 && rows.Length<limit && chars<=25165824-32768))
                throw Bad("retained paths");
            long total=Integer(c,"TotalTicks",SafeInteger);
            if (omitted<=SafeInteger/maxTicks && total-duration>omitted*maxTicks) throw Bad("omitted time");
            if (unknown<noPid || unknown>omitted+noPid || total<duration || (omitted==0 && total!=duration) ||
                Integer(c,"RetainedTicks",SafeInteger)!=duration) throw Bad("duration coverage");
        }
    }
}
