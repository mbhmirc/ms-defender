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

        static void CompareProfile(PSObject p,ReplayProfile expected)
        {
            foreach(var field in typeof(ReplayProfile).GetFields())
            {
                string key=field.Name;
                if (key=="Rows") continue;
                object value=field.GetValue(expected),actual=IO.Get(p,key);
                if (value==null) Check(actual==null);
                else if (value is string) Check(actual as string==(string)value);
                else if (value is double) Check(IO.Real(p,key,false)==(double)value);
                else Check((actual is int || actual is long) && Convert.ToInt64(actual)==Convert.ToInt64(value));
            }
        }

        static void VerifyReplayContexts(PSObject report,ReplayPoint[] rows,int rank)
        {
            var contexts=IO.ArrayOf(report,"TopScanContexts",rank);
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
                    IO.Real(ctx,"DurationMs",false)==q.DurationMs);
                string path=ReplayText(ctx,"ProcessPath",true);
                if (!String.IsNullOrEmpty(path)) Check(q.Process==path);
            }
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
                System.Text.RegularExpressions.Regex.IsMatch(digest,@"\A[0-9A-F]{64}\z") &&
                System.Text.RegularExpressions.Regex.IsMatch(ReplayText(source,"ReaderSha256",false),@"\A[0-9A-F]{64}\z") &&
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
            if (joined)
            {
                Check(IO.Integer(link,"ReplayScanLimit",100000)==limit &&
                    IO.Real(link,"TraceSpanMs",false)==rebuilt.SpanMs && ReplayText(link,"RecordingSha256",false)==digest);
                string method=ReplayText(link,"Method",false);
                Check(method=="Recording SHA-256"?String.Equals(ReplayText(meta,"RecordingSha256",false),digest,
                    StringComparison.OrdinalIgnoreCase):method=="Ranked scan match");
            }
            else
            {
                Check(report.Properties["TraceLink"]==null && ReplayText(meta,"RecordingFile",false)==name);
                VerifyReplayContexts(report,rows,rank);
            }
        }
    }
}
