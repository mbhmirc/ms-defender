// Check saved reports against the projected rows and their header history.
// A digest identifies the original bytes. Reopening does not authenticate them.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed partial class FirewallLog
    {
        sealed class Coverage
        {
            public FirewallInput Input;
            public int Headers, Records, Rejected, LossMarkers, LayoutLine;
            public bool Invalid;
            public int[] Fields;
            public string Clock="Unspecified";
        }

        static readonly string[] rejectedKinds={"No supported fields","Oversized record","Column count","Invalid loss marker","Invalid record"};
        static readonly string[] profileNames={"Domain","Private","Public"};
        static void ValidateSource(FirewallInput input,bool live,HashSet<string> profiles,Dictionary<string,FirewallInput> hashes)
        {
            if (live)
            {
                Check(!String.IsNullOrEmpty(input.Profiles),"profile association");
                int prev=-1;
                foreach (var label in input.Profiles.Split(','))
                {
                    int n=Array.IndexOf(profileNames,label);
                    Check(n>prev && profiles.Add(label),"profile coverage");
                    prev=n;
                }
            }
            else Check(input.Profiles==null,"saved source profiles");
            bool missing=input.Status=="Unavailable" || input.Status=="Limit reached";
            if (missing)
            {
                Check(live && input.Bytes==null && input.File==null && input.Sha256==null && input.DuplicateOf==null,"unavailable source");
            }
            else
            {
                Check(input.Bytes.HasValue && input.Bytes<=67108864L && !String.IsNullOrWhiteSpace(input.File) &&
                    input.File!="." && input.File!=".." && !Regex.IsMatch(input.File,@"[\\/\x00-\x1f]") &&
                    input.Sha256!=null && Regex.IsMatch(input.Sha256,@"\A[0-9A-F]{64}\z"),"source identity");
                FirewallInput prior;
                if (hashes.TryGetValue(input.Sha256,out prior))
                    Check(input.DuplicateOf==prior.SourceId && input.Status=="Duplicate" && input.Bytes==prior.Bytes,"duplicate identity");
                else
                {
                    Check(!input.DuplicateOf.HasValue && input.Status!="Duplicate","original identity");
                    hashes.Add(input.Sha256,input);
                }
            }
            if (missing || input.Status=="Duplicate") Check(input.Lines==0,"skipped lines");
            Check(input.Lines<=250000 && input.Lines<=input.Bytes.GetValueOrDefault() &&
                (long)input.Records+input.Rejected+input.LossMarkers+input.Comments+input.BlankLines==input.Lines,"source accounting");
        }

        static int Position(FirewallInput[] inputs,int id,int line,int prev)
        {
            int key=id*300000+line;
            Check(id>=1 && id<=inputs.Length && line>=1 && line<=inputs[id-1].Lines && key>prev,"record order");
            return key;
        }

        static void CheckHeader(Coverage state,FirewallHeader h)
        {
            state.Headers++;
            if (h.Kind=="Version" || h.Kind=="Invalid version")
            {
                if (h.Kind=="Invalid version") state.Invalid=true;
                Check(h.Value==null,"version header");
                state.Clock="Unspecified";
                state.Fields=null;
                state.LayoutLine=0;
            }
            else if (h.Kind=="Clock")
            {
                Check(h.Value==null || h.Value=="Local" || h.Value=="UTC" || h.Value=="GMT","time basis");
                state.Clock=h.Value??"Unspecified";
                if (h.Value==null) state.Invalid=true;
            }
            else
            {
                Check(h.Kind=="Fields","header type");
                state.Fields=Layout(h.Value);
                state.LayoutLine=h.Line;
                Check(h.Value==null || state.Fields!=null,"field list");
                if (state.Fields==null) state.Invalid=true;
            }
        }

        static void CheckIssue(Coverage state,FirewallIssue issue)
        {
            Check(issue.Clock==state.Clock,"issue clock");
            if (issue.Kind=="INFO-EVENTS-LOST")
            {
                Check(state.Fields!=null && issue.Reported>0 && issue.Reported<=UInt32.MaxValue &&
                    ValidTime(issue.Timestamp),"loss marker");
                state.LossMarkers++;
            }
            else if (issue.Kind=="Incomplete live line")
            {
                Check(state.Input.Profiles!=null && issue.Line==state.Input.Lines && issue.Reported==null &&
                    issue.Timestamp==null,"incomplete live line");
                state.Rejected++;
            }
            else
            {
                Check(Array.IndexOf(rejectedKinds,issue.Kind)>=0 && issue.Reported==null && issue.Timestamp==null &&
                    (issue.Kind=="No supported fields")== (state.Fields==null),"issue");
                state.Rejected++;
            }
        }

        public static void ValidateReport(PSObject log,PSObject report)
        {
            PSObject meta=SavedLog.Value(report,"ReportMetadata") as PSObject;
            string origin=SavedLog.Value(meta,"FirewallOrigin") as string;
            string kind=SavedLog.Value(meta,"Kind") as string;
            bool live=origin=="Active profiles";
            Check((live || origin=="Saved logs") && (kind=="Firewall" || (kind=="Diagnostics" && live && SavedLog.Value(report,"Endpoint") is PSObject)),"report type");
            Check(SavedLog.Value(report,"FirewallLog") is PSObject,"report field");
            Check(log.Properties["Coverage"]==null,"unexpected coverage on a full report");
            var sources=SavedLog.Rows<FirewallInput>(log,"Sources",32);
            var headers=SavedLog.Rows<FirewallHeader>(log,"Headers",4096);
            var rows=SavedLog.Rows<FirewallRow>(log,"Rows",maxRows);
            var issues=SavedLog.Rows<FirewallIssue>(log,"Issues",maxRows);
            var groups=SavedLog.Rows<FirewallGroup>(log,"Groups",maxRows);
            Check(sources.Length>0 && rows.Length+issues.Length<=maxRows,"size");
            var profiles=new HashSet<string>(StringComparer.Ordinal);
            var hashes=new Dictionary<string,FirewallInput>(StringComparer.Ordinal);
            var states=new Dictionary<int,Coverage>();
            long bytes=0;
            for (int i=0;i<sources.Length;i++)
            {
                var s=sources[i];
                Check(s.SourceId==i+1,"source order");
                ValidateSource(s,live,profiles,hashes);
                states.Add(s.SourceId,new Coverage {Input=s});
                bytes+=s.Bytes.GetValueOrDefault();
            }
            Check(bytes<=67108864L && (!live || profiles.Count==3),"total sources");
            int prev=0;
            var ordered=new SortedDictionary<int,object>();
            foreach (var h in headers) {prev=Position(sources,h.SourceId,h.Line,prev);ordered.Add(prev,h);}
            prev=0;
            foreach (var r in rows) {prev=Position(sources,r.SourceId,r.Line,prev);ordered.Add(prev,r);}
            prev=0;
            foreach (var e in issues) {prev=Position(sources,e.SourceId,e.Line,prev);ordered.Add(prev,e);}
            var expected=new FirewallLog();
            foreach (var obj in ordered.Values)
            {
                var header=obj as FirewallHeader;
                var issue=obj as FirewallIssue;
                if (header!=null) CheckHeader(states[header.SourceId],header);
                else if (issue!=null) CheckIssue(states[issue.SourceId],issue);
                else
                {
                    var r=(FirewallRow)obj;
                    var state=states[r.SourceId];
                    Check(state.Fields!=null && r.LayoutLine==state.LayoutLine && r.Clock==state.Clock &&
                        (state.Fields[16]>=0 || r.Direction==null) && (state.Fields[17]>=0 || r.Pid==null) &&
                        ValidRecord(r),"traffic row");
                    state.Records++;
                    expected.AddGroup(r);
                }
            }
            foreach (var state in states.Values)
            {
                var s=state.Input;
                Check(s.Comments>=state.Headers && s.Records==state.Records && s.Rejected==state.Rejected &&
                    s.LossMarkers==state.LossMarkers,"coverage");
                if (s.Status!="Duplicate" && s.Status!="Unavailable" && s.Status!="Limit reached")
                    Check(s.Status==(state.Invalid || state.Rejected>0 || state.LossMarkers>0?"Gaps":state.Records>0?"Parsed":"Empty"),"status");
            }
            if (kind=="Diagnostics") ValidatePreview((PSObject)SavedLog.Value(report,"Endpoint"),sources,rows);
            Check(expected.Groups.Count==groups.Length,"group count");
            for (int k=0;k<groups.Length;k++)
            {
                var a=groups[k];var b=expected.Groups[k];
                Check(a.Action==b.Action && a.Protocol==b.Protocol && a.Direction==b.Direction && a.Records==b.Records,"group");
            }
        }
    }
}
