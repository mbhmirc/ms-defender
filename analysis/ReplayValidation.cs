// Check the values being reopened. A digest links a recording, without
// authenticating a supplied report or causing the reader to open any file.
namespace DefenderEvidence
{
    using System.Management.Automation;
    using IO=DefenderEvidence.FileIoTrace;

    public sealed partial class ScanBreakdown
    {
        static string ReplayText(PSObject row,string key,bool optional)
        {
            object value=IO.Get(row,key);
            string text=value as string;
            Check(text!=null || (optional && value==null));
            ValidateText(text,!optional);
            return text;
        }

        static long? OptionalId(PSObject row,string key)
        {
            return IO.Get(row,key)==null?null:(long?)IO.Integer(row,key,UInt32.MaxValue);
        }

        static ReplayPoint ReadPoint(PSObject row)
        {
            string token=ReplayText(row,"CallerIdToken",true);
            long? caller=null,target=OptionalId(row,"ScannedProcessId");
            if (token!=null && token!="-1" && token!="0")
            {
                caller=TickValue(token);
                Check(caller>0 && caller<=UInt32.MaxValue);
            }
            long? expected=caller??(target>0?target:null);
            string role=caller.HasValue?"Caller":expected.HasValue?"Target":"Unavailable";
            Check(OptionalId(row,"Pid")==expected && ReplayText(row,"PidSource",false)==role);
            string type=ReplayText(row,"Type",false);
            Check(type.Length>0);
            return new ReplayPoint {
                OffsetMs=IO.Real(row,"OffsetMs",false).Value,DurationMs=IO.Real(row,"DurationMs",false).Value,
                State=ReplayText(row,"State",false),Type=type,Skip=ReplayText(row,"Skip",false),
                Reason=ReplayText(row,"Reason",false),Target=ReplayText(row,"Target",true),Process=ReplayText(row,"Process",true),
                ThreadId=IO.Integer(row,"ThreadId",UInt32.MaxValue),CallerIdToken=token,ScannedProcessId=target,
                PidSource=role,Pid=expected
            };
        }

        static Dictionary<string,object> ReadReplayHeader(PSObject header)
        {
            var fields=new Dictionary<string,object>(StringComparer.Ordinal);
            foreach (var prop in header.Properties)
            {
                string key=prop.Name;
                Check(Array.IndexOf(SummaryKeys,key)>=0);
                if (key=="PerfHints")
                {
                    foreach (var value in IO.ArrayOf(header,key,1024)) ValidateText(value as string,true);
                    continue;
                }
                object raw=IO.Get(header,key);
                if (raw is string)
                {
                    long ticks=TickValue((string)raw);
                    Check(key=="StartTime" || key=="EndTime" || (key.EndsWith("Duration",StringComparison.Ordinal) && ticks>9007199254740991L));
                    fields.Add(key,ticks);
                }
                else fields.Add(key,IO.Integer(header,key,Int64.MaxValue));
            }
            return fields;
        }

        static void CompareProfile(PSObject p,ReplayProfile expected,bool native=false)
        {
            foreach(var field in typeof(ReplayProfile).GetFields())
            {
                string key=field.Name;
                if (key=="Rows" || (native && (key=="RequestedLimit" || key=="ReportedTotal" || key=="ReportedSkipped"))) continue;
                if (native && key=="StartRemainderTicks" && (p.Properties[key]==null || IO.Get(p,key)==null)) continue;
                object value=field.GetValue(expected),actual=IO.Get(p,key);
                if (value==null) Check(actual==null);
                else if (value is string) Check(actual as string==(string)value);
                else if (value is double) Check(IO.Real(p,key,false)==(double)value);
                else Check((actual is int || actual is long) && Convert.ToInt64(actual)==Convert.ToInt64(value));
            }
        }

        static long RankedStart(ReplayProfile profile,ReplayPoint row)
        {
            return profile.StartUnixMs+(profile.StartRemainderTicks+RequestTicks(row.OffsetMs))/10000L;
        }

        static bool StartMatches(PSObject ctx,ReplayProfile profile,ReplayPoint row)
        {
            object start=IO.Get(ctx,"StartUnixMs");
            if (start==null) return profile.StartUnixMs==-11644473600000L && profile.StartRemainderTicks==0 && row.OffsetMs==0;
            return (start is int || start is long) && Convert.ToInt64(start)==RankedStart(profile,row);
        }

        static void VerifyReplayContexts(PSObject report,ReplayProfile profile,int rank)
        {
            var contexts=IO.ArrayOf(report,"TopScanContexts",rank);
            var rows=profile.Rows;
            Check(contexts.Length==Math.Min(rows.Length,rank));
            for(int i=0;i<contexts.Length;i++)
            {
                var ctx=IO.Obj(contexts[i]);
                var q=rows[i];
                string image=ReplayText(ctx,"ProcessImage",true),name=ReplayText(ctx,"ProcessName",true);
                if (name!=null)
                {
                    Check(q.PidSource=="Caller" && !String.IsNullOrEmpty(image) &&
                        name==image+" ("+q.CallerIdToken+")");
                }
                Check(ReplayText(ctx,"ScanType",false)==q.Type && ReplayText(ctx,"SkipReason",false)==q.Skip &&
                    ReplayText(ctx,"TargetPath",false)==(q.Target??"<unresolved scan target>") &&
                    IO.Real(ctx,"DurationMs",false)==q.DurationMs && StartMatches(ctx,profile,q) &&
                    ReplayText(ctx,"ScanState",false)==ScanStatus(q.Type,q.Skip) && ReplayText(ctx,"Reason",false)==q.Reason);
                string path=ReplayText(ctx,"ProcessPath",true);
                Check(q.Process==(String.IsNullOrEmpty(path)?(String.IsNullOrEmpty(image)?null:image):path));
            }
        }

        static bool ReplayHash(string text)
        {
            return System.Text.RegularExpressions.Regex.IsMatch(text,@"\A[0-9A-F]{64}\z");
        }

        static double? RecordedNumber(PSObject obj,string key)
        {
            if (obj==null || obj.Properties[key]==null) return null;
            object n=IO.Get(obj,key);
            if (!(n is int || n is long || n is double || n is decimal)) return null;
            double v=Convert.ToDouble(n);
            return Double.IsNaN(v) || Double.IsInfinity(v)?null:(double?)v;
        }

        static void VerifyLinkClock(PSObject report,PSObject meta,PSObject link,ReplayProfile p)
        {
            double at=RecordedNumber(meta,"RecordingStartUnixMs").GetValueOrDefault();
            double seconds=RecordedNumber(meta,"RecordDuration").GetValueOrDefault();
            Check(p.StartUnixMs>0 && p.SpanMs>0 && at>0 && at==Math.Round(at) && seconds>0);
            double f=p.StartRemainderTicks/10000.0;
            double left=at-p.StartUnixMs-f,right=left+1000.0*seconds;
            Check(left<p.SpanMs && right>0 && RecordedNumber(link,"RequestedStartMs")==left &&
                RecordedNumber(link,"RequestedEndMs")==right);
            var load=report.Properties["LoadEvidence"]==null?null:IO.Get(report,"LoadEvidence") as PSObject;
            double? from=RecordedNumber(load,"StartMs"),to=RecordedNumber(load,"EndMs");
            if (from.HasValue && to>from)
            {
                Check(RecordedNumber(link,"WorkloadStartMs")==from-p.StartUnixMs-f &&
                    RecordedNumber(link,"WorkloadEndMs")==to-p.StartUnixMs-f);
            }
            else Check(IO.Get(link,"WorkloadStartMs")==null && IO.Get(link,"WorkloadEndMs")==null);
            int inside=0,outside=0;
            if (report.Properties["ResourceSamples"]!=null && IO.Get(report,"ResourceSamples")!=null)
            {
                foreach(object item in IO.ArrayOf(report,"ResourceSamples",Int32.MaxValue))
                {
                    double? sample=RecordedNumber(item as PSObject,"AtMs")-p.StartUnixMs;
                    if (sample>=f && sample-f<p.SpanMs) inside++; else outside++;
                }
            }
            Check(IO.Integer(link,"SamplesInTrace",Int32.MaxValue)==inside &&
                IO.Integer(link,"SamplesOutside",Int32.MaxValue)==outside);
        }

        static void VerifyReplayLink(PSObject report,PSObject meta,PSObject link,ReplayProfile p,
            int rank,int threshold,string digest,string name)
        {
            Check(IO.Integer(link,"ReplayScanLimit",100000)==p.RequestedLimit &&
                IO.Real(link,"TraceSpanMs",false)==p.SpanMs && ReplayText(link,"RecordingSha256",false)==digest &&
                ReplayHash(ReplayText(link,"AuditSha256",false)) && ReplayHash(ReplayText(link,"ReplaySha256",false)));
            VerifyLinkClock(report,meta,link,p);
            string method=ReplayText(link,"Method",false);
            if (method=="Recording SHA-256")
            {
                Check(IO.Get(link,"MatchedRanks")==null && String.Equals(ReplayText(meta,"RecordingSha256",false),digest,
                    StringComparison.OrdinalIgnoreCase));
                return;
            }
            Check(method=="Ranked scan match" && (meta.Properties["RecordingSha256"]==null || IO.Get(meta,"RecordingSha256")==null));
            string file=ReplayText(meta,"RecordingFile",false);
            string leaf=file.Substring(Math.Max(file.LastIndexOf('/'),file.LastIndexOf('\\'))+1);
            Check(String.Equals(leaf,name,StringComparison.OrdinalIgnoreCase) && IO.Integer(meta,"MinDurationMs",900000)==threshold);
            var old=IO.ArrayOf(report,"TopScanContexts",rank);
            Check(old.Length>=3 && old.Length<=p.Rows.Length && IO.Integer(link,"MatchedRanks",rank)==old.Length);
            var starts=new HashSet<long>();
            bool rounded=meta.Properties["RankedDurationDecimals"]==null || IO.Get(meta,"RankedDurationDecimals")==null;
            for(int i=0;i<old.Length;i++)
            {
                var ctx=IO.Obj(old[i]);
                var q=p.Rows[i];
                double time=IO.Real(ctx,"DurationMs",false).Value;
                string path=ReplayText(ctx,"ProcessPath",true);
                Check(StartMatches(ctx,p,q) && ReplayText(ctx,"TargetPath",false)==(q.Target??"<unresolved scan target>") &&
                    (String.IsNullOrEmpty(path)?(String.IsNullOrEmpty(q.Process) || (ctx.Properties["ProcessImage"]!=null &&
                        ReplayText(ctx,"ProcessImage",true)==q.Process)):path==q.Process) &&
                    ReplayText(ctx,"ScanType",false)==q.Type && ReplayText(ctx,"SkipReason",false)==q.Skip &&
                    (time==q.DurationMs || (rounded && time==Math.Round(time,2) && Math.Abs(RequestTicks(time)-RequestTicks(q.DurationMs))<=50)));
                long start=RankedStart(p,q);
                if (!String.IsNullOrEmpty(q.Target) && q.Target!="<unresolved scan target>" &&
                    time>0 && q.OffsetMs>=0 && q.OffsetMs<p.SpanMs) starts.Add(start);
            }
            Check(starts.Count>=3);
        }

        public static void ValidateReplayReport(PSObject report)
        {
            var meta=IO.Obj(IO.Get(report,"ReportMetadata"));
            string kind=ReplayText(meta,"Kind",false);
            bool joined=kind=="Investigation";
            Check(joined || kind=="Replay");
            var link=joined?IO.Obj(IO.Get(report,"TraceLink")):null;
            var source=joined?IO.Obj(IO.Get(link,"ReplaySource")):IO.Obj(IO.Get(report,"SourceInfo"));
            string name=ReplayText(source,"Name",false);
            string digest=ReplayText(source,"Sha256",false);
            Check(name.EndsWith(".etl",StringComparison.OrdinalIgnoreCase) && name.IndexOfAny(new[]{'/', '\\', ':'})<0 &&
                ReplayText(source,"Reader",false)=="Platform" && ReplayText(source,"Format",false)=="ETL" &&
                ReplayHash(digest) &&
                ReplayHash(ReplayText(source,"ReaderSha256",false)) &&
                System.Text.RegularExpressions.Regex.IsMatch(ReplayText(source,"ReaderVersion",false),@"\A[0-9]{1,5}(\.[0-9]{1,5}){3}\z"));
            int rank=(int)IO.Integer(link??meta,joined?"ReplayTopN":"TopN",1000);
            int threshold=(int)IO.Integer(link??meta,joined?"ReplayMinDurationMs":"MinDurationMs",900000);
            long warnings=IO.Integer(meta,joined?"ReplayDuplicateStartWarnings":"DuplicateStartWarnings",Int32.MaxValue);
            var p=IO.Obj(IO.Get(report,"ScanProfile"));
            int limit=(int)IO.Integer(p,"RequestedLimit",100000);
            Check(rank>0 && limit>=rank);
            var raw=IO.ArrayOf(p,"Rows",limit);
            Check(warnings==0 || raw.Length>0);
            var rows=new ReplayPoint[raw.Length];
            for(int i=0;i<rows.Length;i++) rows[i]=ReadPoint(IO.Obj(raw[i]));
            var header=ReadReplayHeader(IO.Obj(IO.Get(source,"Overview")));
            var rebuilt=MeasureReplay(header,rows,limit,threshold);
            CompareProfile(p,rebuilt);
            if (joined) VerifyReplayLink(report,meta,link,rebuilt,rank,threshold,digest,name);
            else
            {
                Check(report.Properties["TraceLink"]==null && ReplayText(meta,"RecordingFile",false)==name);
                VerifyReplayContexts(report,rebuilt,rank);
            }
        }
    }
}
