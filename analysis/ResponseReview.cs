namespace DefenderEvidence
{
    // Keep service records, threat-wide flags and Operational events separate.
    // Threat and event numbers are decimal strings so a browser can join
    // adjacent identifiers above 2^53 without rounding either of them.
    public sealed class ResponseCoverage
    {
        public string StartedUtc,FinishedUtc,Events,Detections,Threats;
        public int Limit,SkippedEvents,SkippedDetections,SkippedThreats;
    }
    public sealed class ResponseDetection
    {
        public string DetectionId,ThreatId,DetectedUtc,ChangedUtc,RemediationUtc,ErrorCode,Additional;
        public int? StatusId,ExecutionId,ActionId,SourceId;
        public bool? Success;
    }
    public sealed class ResponseThreat
    {
        public string ThreatId,Label;
        public int? SeverityId;
        public bool? Active,ExecutionReported;
    }
    public sealed class ResponseEvent
    {
        public string Record,Timestamp,DetectionId,ThreatId,Label,ErrorCode;
        public int Id;
        public int? ActionId;
    }
    public sealed class ResponseCase
    {
        public string DetectionId,ThreatId,Link,Assessment,DetectionRecord,ActionRecord,DetectedUtc,ActionUtc,DelayMs;
        public int Records,Detections,Responses,EventErrors,DetectionErrors;
        public bool ClockConflict;
    }
    public sealed class ResponseSummary
    {
        public int Detections,Threats,Events,MissingRecordIds,MissingEventIds,Blocked,ActiveReported,ExecutionReported;
        public int SuccessWithError,FollowUp,EventErrors,DetectionErrors,ClockConflicts,Cases,Repeated,Paired,Corroborated,Review;
    }
    public sealed class ThreatActivity
    {
        public string ThreatId,Flag,FirstDetectionUtc,LastDetectionUtc,LastUnansweredUtc;
        public int Summaries,ActiveFlags,InactiveFlags,UnknownFlags,ExecutionFlags;
        public int Cases,Blocked,Corroborated,Conflicts,NoActionEvents,DetectedWithoutAction;
        public int DetectionEvents,ActionEvents,ClockConflicts;
    }
    public sealed class ResponseHistory
    {
        public ResponseCoverage Coverage;
        public ResponseDetection[] Detections;
        public ResponseEvent[] Events;
        public ResponseThreat[] Threats;
        public ResponseCase[] Cases;
        public ResponseSummary Summary;
        public ThreatActivity[] Activity;
    }

    public static class ResponseReview
    {
        const string Zero="0x00000000";
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        static void Check(bool ok)
        { if (!ok) throw new InvalidDataException("Inconsistent response history."); }
        static void CheckSource(string status,int count,int skipped,int limit)
        {
            int read=count+skipped;
            Check(skipped>=0 && read<=limit && ((status=="Available" && skipped==0) ||
                (status=="Partial" && skipped>0) || (status=="Limited" && read==limit) ||
                (status=="Interrupted" && read>0) || (status=="Unavailable" && read==0)));
        }
        static void CheckId(string id)
        {
            if (id==null) return;
            Guid key;
            Check(Guid.TryParseExact(id,"D",out key) && key!=Guid.Empty && key.ToString("D")==id);
        }
        static ulong Number(string text)
        {
            ulong value;
            Check(UInt64.TryParse(text,NumberStyles.None,Inv,out value) && value>0 && value.ToString(Inv)==text);
            return value;
        }
        static void CheckCode(string code)
        {
            if (code==null) return;
            uint value;
            Check(code.Length==10 && UInt32.TryParse(code.Substring(2),NumberStyles.AllowHexSpecifier,Inv,out value) &&
                code=="0x"+value.ToString("X8",Inv));
        }
        static void CheckLabel(string label)
        { Check(label=="EICAR label" || label=="Other label" || label=="Missing"); }
        static void CheckByte(int? value)
        { Check(!value.HasValue || (value>=0 && value<=255)); }
        static DateTime Time(string value)
        {
            DateTime stamp;
            Check(DateTime.TryParseExact(value,"yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",Inv,DateTimeStyles.None,out stamp));
            return stamp;
        }
        static bool Error(string value)
        { return value!=null && value!=Zero; }
        static bool Failed(ResponseDetection item)
        { return item.StatusId>=100 || Error(item.ErrorCode); }
        static int ExpectedStatus(int? action)
        { return action==1?2:action==2?3:action==3?4:action==10?6:-1; }

        sealed class Group
        {
            internal readonly ResponseCase Row=new ResponseCase();
            ResponseDetection source;
            ResponseEvent last;
            bool incomplete,conflict,order,unconfirmed;
            string earlier,label;
            internal void Identify(string threat)
            {
                if (threat==null) { incomplete=true;return; }
                Number(threat);
                if (Row.ThreatId==null) Row.ThreatId=threat;
                else if (Row.ThreatId!=threat) conflict=true;
            }
            internal void Observe(ResponseDetection item,string end)
            {
                Row.Records++;
                Identify(item.ThreatId);
                source=item;
                if (String.CompareOrdinal(item.DetectedUtc,end)>0 || String.CompareOrdinal(item.ChangedUtc,end)>0 ||
                    String.CompareOrdinal(item.RemediationUtc,end)>0 || (item.DetectedUtc!=null &&
                    ((item.ChangedUtc!=null && String.CompareOrdinal(item.DetectedUtc,item.ChangedUtc)>0) ||
                    (item.RemediationUtc!=null && String.CompareOrdinal(item.DetectedUtc,item.RemediationUtc)>0))))
                    Row.ClockConflict=true;
            }
            internal void Observe(ResponseEvent e,bool failed,string end)
            {
                Identify(e.ThreatId);
                if (e.Label!="Missing")
                {
                    if (label!=null && e.Label!=label) conflict=true;
                    label=e.Label;
                }
                if (earlier!=null && String.CompareOrdinal(earlier,e.Timestamp)>0) {order=true;Row.ClockConflict=true;}
                if (String.CompareOrdinal(e.Timestamp,end)>0) Row.ClockConflict=true;
                earlier=e.Timestamp;
                if (e.Id==1116)
                {
                    Row.Detections++;
                    if (Error(e.ErrorCode)) Row.DetectionErrors++;
                    if (e.ErrorCode!=Zero) unconfirmed=true;
                    Row.DetectionRecord=e.Record;
                    Row.DetectedUtc=e.Timestamp;
                    return;
                }
                if (Row.Detections==0) order=true;
                Row.Responses++;
                if (failed) Row.EventErrors++;
                if (e.ErrorCode!=Zero || ExpectedStatus(e.ActionId)<0) unconfirmed=true;
                Row.ActionRecord=e.Record;
                Row.ActionUtc=e.Timestamp;
                last=e;
            }
            internal ResponseCase Close(bool limited)
            {
                if (conflict) Row.ThreatId=null;
                Row.Link=conflict?"Identity conflict":incomplete?"Incomplete identity":
                    Row.Detections==0?(Row.Responses==0?"No events":"Action only"):
                    Row.Responses==0?"Detection only":
                    order || Number(Row.ActionRecord)<Number(Row.DetectionRecord)?"Ordering conflict":"Paired";
                if (Row.Link=="Paired" && !Row.ClockConflict)
                {
                    long ticks=(Time(Row.ActionUtc)-Time(Row.DetectedUtc)).Ticks;
                    Row.DelayMs=(ticks/10000m).ToString("F4",Inv);
                }
                Row.Assessment=Assessment(limited);
                return Row;
            }
            string Assessment(bool limited)
            {
                if (Row.Records>1) return "Ambiguous records";
                if (conflict) return "Identity conflict";
                if (source!=null && source.Success==true && (Failed(source) || Row.EventErrors>0))
                    return "Conflicting results";
                if (Row.EventErrors>0 || (source!=null && (Failed(source) || source.Success==false)))
                    return "Action error";
                if (Row.DetectionErrors>0) return "Detection error";
                if (Row.ClockConflict) return "Clock conflict";
                if (source!=null && Error(source.Additional)) return "Follow-up indicated";
                if (source==null || Row.Link!="Paired") return "Incomplete history";
                if (limited) return "Limited history";
                if (unconfirmed || source.Success!=true || source.Additional!=Zero || source.ErrorCode!=Zero ||
                    (source.ExecutionId!=1 && source.ExecutionId!=4)) return "Review status";
                if (source.ActionId!=last.ActionId || source.StatusId!=ExpectedStatus(last.ActionId))
                    return "Review status";
                return "Corroborated";
            }
        }

        static Group Lookup(Dictionary<string,Group> keys,List<Group> groups,string id)
        {
            CheckId(id);
            Group g;
            if (!keys.TryGetValue(id,out g))
            {
                g=new Group();
                g.Row.DetectionId=id;
                keys.Add(id,g);
                groups.Add(g);
            }
            return g;
        }

        static ThreatActivity ById(string id,Dictionary<string,ThreatActivity> known,List<ThreatActivity> rows)
        {
            ThreatActivity row;
            if (!known.TryGetValue(id,out row))
            {
                row=new ThreatActivity { ThreatId=id };
                known.Add(id,row);
                rows.Add(row);
            }
            return row;
        }
        // Scope active/execution flags to the threat. A single status can
        // describe multiple files, while a case can have repeated 1116s.
        static ThreatActivity[] BuildActivity(ResponseThreat[] threats,List<ResponseCase> cases,
            ResponseDetection[] detections,ResponseEvent[] events)
        {
            var known=new Dictionary<string,ThreatActivity>(StringComparer.Ordinal);
            var rows=new List<ThreatActivity>();
            foreach (var t in threats)
            {
                if (t.ThreatId==null) continue;
                var row=ById(t.ThreatId,known,rows);
                row.Summaries++;
                if (t.Active==true) row.ActiveFlags++;
                else if (t.Active==false) row.InactiveFlags++;
                else row.UnknownFlags++;
                if (t.ExecutionReported==true) row.ExecutionFlags++;
            }
            var records=new Dictionary<string,ResponseDetection>(StringComparer.Ordinal);
            foreach (var d in detections) if (d.DetectionId!=null) records[d.DetectionId]=d;
            var clocks=new Dictionary<string,ThreatActivity>(StringComparer.Ordinal);
            var unanswered=new HashSet<string>(StringComparer.Ordinal);
            foreach (var c in cases)
            {
                // Incomplete or conflicting IDs remain in the ungrouped view.
                if (c.ThreatId==null || c.Link=="Incomplete identity") continue;
                var row=ById(c.ThreatId,known,rows);
                row.Cases++;
                row.DetectionEvents+=c.Detections;
                row.ActionEvents+=c.Responses;
                if (c.ClockConflict) row.ClockConflicts++;
                else clocks.Add(c.DetectionId,row);
                if (c.Assessment=="Corroborated") row.Corroborated++;
                if (c.Assessment=="Conflicting results") row.Conflicts++;
                if (c.Responses==0) row.NoActionEvents++;
                if (c.Records!=1) continue;
                var item=records[c.DetectionId];
                if (item.ExecutionId==1) row.Blocked++;
                if (item.StatusId==1 && c.Responses==0)
                {
                    row.DetectedWithoutAction++;
                    unanswered.Add(c.DetectionId);
                }
            }
            foreach (var e in events)
            {
                ThreatActivity row;
                if (e.Id!=1116 || e.DetectionId==null || !clocks.TryGetValue(e.DetectionId,out row)) continue;
                if (row.FirstDetectionUtc==null || String.CompareOrdinal(e.Timestamp,row.FirstDetectionUtc)<0)
                    row.FirstDetectionUtc=e.Timestamp;
                if (String.CompareOrdinal(e.Timestamp,row.LastDetectionUtc)>0) row.LastDetectionUtc=e.Timestamp;
                if (unanswered.Contains(e.DetectionId) && String.CompareOrdinal(e.Timestamp,row.LastUnansweredUtc)>0)
                    row.LastUnansweredUtc=e.Timestamp;
            }
            foreach (var row in rows)
                row.Flag=row.ActiveFlags>0?(row.InactiveFlags>0?"Mixed":"Active"):
                    row.Summaries==0?"No summary":row.UnknownFlags>0?"Unknown":"Inactive";
            return rows.ToArray();
        }
        public static ResponseHistory Build(ResponseCoverage coverage,ResponseDetection[] detections,
            ResponseThreat[] threats,ResponseEvent[] events)
        {
            Check(coverage!=null && coverage.Limit>=1 && coverage.Limit<=10000);
            Check(Time(coverage.StartedUtc)<=Time(coverage.FinishedUtc));
            CheckSource(coverage.Events,events.Length,coverage.SkippedEvents,coverage.Limit);
            CheckSource(coverage.Detections,detections.Length,coverage.SkippedDetections,coverage.Limit);
            CheckSource(coverage.Threats,threats.Length,coverage.SkippedThreats,coverage.Limit);
            var keys=new Dictionary<string,Group>(StringComparer.Ordinal);
            var groups=new List<Group>();
            var s=new ResponseSummary { Detections=detections.Length,Threats=threats.Length,Events=events.Length };
            foreach (var t in threats)
            {
                if (t.ThreatId!=null) Number(t.ThreatId);
                CheckLabel(t.Label);
                CheckByte(t.SeverityId);
                if (t.Active==true) s.ActiveReported++;
                if (t.ExecutionReported==true) s.ExecutionReported++;
            }
            foreach (var d in detections)
            {
                if (d.ThreatId!=null) Number(d.ThreatId);
                if (d.DetectedUtc!=null) Time(d.DetectedUtc);
                if (d.ChangedUtc!=null) Time(d.ChangedUtc);
                if (d.RemediationUtc!=null) Time(d.RemediationUtc);
                CheckByte(d.ActionId);CheckByte(d.StatusId);CheckByte(d.ExecutionId);CheckByte(d.SourceId);
                CheckCode(d.ErrorCode);CheckCode(d.Additional);
                if (d.ExecutionId==1) s.Blocked++;
                if (d.Success==true && Failed(d)) s.SuccessWithError++;
                if (Error(d.Additional)) s.FollowUp++;
                if (d.DetectionId==null) s.MissingRecordIds++;
                else Lookup(keys,groups,d.DetectionId).Observe(d,coverage.FinishedUtc);
            }
            // The input is newest first. Process records in ascending order.
            ulong previous=0;
            for (int i=events.Length-1;i>=0;i--)
            {
                var e=events[i];
                ulong record=Number(e.Record);
                Check(record>previous && record<=Int64.MaxValue && e.Id>=1116 && e.Id<=1119);
                previous=record;
                CheckLabel(e.Label);
                CheckByte(e.ActionId);
                CheckCode(e.ErrorCode);
                Time(e.Timestamp);
                if (e.ThreatId!=null) Number(e.ThreatId);
                bool failed=e.Id>=1118 || (e.Id==1117 && Error(e.ErrorCode));
                if (failed) s.EventErrors++;
                if (e.Id==1116 && Error(e.ErrorCode)) s.DetectionErrors++;
                if (e.DetectionId==null) s.MissingEventIds++;
                else Lookup(keys,groups,e.DetectionId).Observe(e,failed,coverage.FinishedUtc);
            }
            var cases=new List<ResponseCase>();
            bool limited=coverage.Detections!="Available" || coverage.Events!="Available";
            foreach (var g in groups)
            {
                var row=g.Close(limited);
                cases.Add(row);
                if (row.Detections>1) s.Repeated++;
                if (row.ClockConflict) s.ClockConflicts++;
                if (row.Link=="Paired") s.Paired++;
                if (row.Assessment=="Corroborated") s.Corroborated++;
            }
            s.Cases=cases.Count;
            s.Review=s.Cases-s.Corroborated;
            return new ResponseHistory { Coverage=coverage,Detections=detections,Threats=threats,Events=events,
                Cases=cases.ToArray(),Summary=s,Activity=BuildActivity(threats,cases,detections,events) };
        }
        static void Same<T>(T actual,T stored)
        {
            Check(actual!=null && stored!=null);
            foreach (var f in typeof(T).GetFields()) Check(Object.Equals(f.GetValue(actual),f.GetValue(stored)));
        }
        public static ResponseHistory Validate(string json)
        {
            if (json==null || json.Length>67108864) throw new InvalidDataException("Response input exceeds the text limit.");
            var saved=new FeedDocument(new StringReader(json)).ReadResponses();
            var calculated=Build(saved.Coverage,saved.Detections,saved.Threats,saved.Events);
            Same(calculated.Summary,saved.Summary);
            Check(calculated.Cases.Length==saved.Cases.Length);
            for (int i=0;i<saved.Cases.Length;i++) Same(calculated.Cases[i],saved.Cases[i]);
            if (saved.Activity!=null)
            {
                Check(calculated.Activity.Length==saved.Activity.Length);
                for (int i=0;i<saved.Activity.Length;i++) Same(calculated.Activity[i],saved.Activity[i]);
            }
            return calculated;
        }
    }

    internal sealed partial class FeedDocument
    {
        internal ResponseHistory ReadResponses()
        {
            Require('{');
            var rows=new ResponseHistory();
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key!="ResponseHistory") { Header.Add(key,ReadValue(1));continue; }
                Header.Add(key,null);
                var seen=new HashSet<string>();
                Require('{');
                do
                {
                    string name=Field();
                    if (!seen.Add(name)) throw Invalid();
                    switch (name)
                    {
                        case "Coverage": rows.Coverage=ReviewFields<ResponseCoverage>.Restore(ReadValue(2) as JsonFields);break;
                        case "Summary": rows.Summary=ReviewFields<ResponseSummary>.Restore(ReadValue(2) as JsonFields);break;
                        case "Activity": rows.Activity=ReviewList<ThreatActivity>(30000);break;
                        case "Cases": rows.Cases=ReviewList<ResponseCase>(20000);break;
                        case "Detections": rows.Detections=ReviewList<ResponseDetection>(10000);break;
                        case "Threats": rows.Threats=ReviewList<ResponseThreat>(10000);break;
                        case "Events": rows.Events=ReviewList<ResponseEvent>(10000);break;
                        default: throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=(seen.Contains("Activity")?7:6)) throw Invalid();
            } while (More('}'));
            Space();
            var meta=Header.Map("ReportMetadata");
            if (Peek()!=-1 || rows.Coverage==null || !ReviewMeta(meta,"Response")) throw Invalid();
            return rows;
        }
    }
}
