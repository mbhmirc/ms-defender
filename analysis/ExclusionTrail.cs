// Check references in saved reports. The member hashes come from the
// inventory in the report. Verification against original files is separate.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class ExclusionLocation
    {
        public int EntryIndex;
        public string Type,Kind,SourceFile,SourceHash,Store;
        public int? Line,SettingIndex,ItemIndex,PolicyIndex,ChangeIndex;
    }

    public static class ExclusionTrail
    {
        static void Check(bool ok,string field) { SavedLog.Require(ok,"exclusion trail "+field); }
        static object Optional(PSObject row,string field)
        {
            return row!=null && row.Properties[field]!=null?SavedLog.Value(row,field):null;
        }
        static string Text(object source,string field) {return SavedLog.Value(source as PSObject,field) as string;}
        static int Count(PSObject obj,string name)
        {
            object v=SavedLog.Value(obj,name);
            Check((v is int || v is long) && Convert.ToInt64(v)>=0,name);
            return Convert.ToInt32(v);
        }
        static void Shape(PSObject data,int size)
        {
            int fields=0;
            if (data!=null) foreach (var p in data.Properties) {Check(p is PSNoteProperty,"field");fields++;}
            Check(fields==size,"field count");
        }
        static readonly string[] Types={"Paths","Processes","Extensions","IpAddresses","ASR only"};
        static string Category(PSObject setting)
        {
            string key=Optional(setting,"Key") as string,name=Text(setting,"Setting");
            foreach (var label in new string[]{Optional(setting,"CSP") as string,name}) {
                switch ((label??"").ToLowerInvariant()) {
                    case "excludedpaths":case "exclusionpath":return Types[0];
                    case "excludedprocesses":case "exclusionprocess":return Types[1];
                    case "excludedextensions":case "exclusionextension":return Types[2];
                    case "excludedipaddresses":case "exclusionipaddress":return Types[3];
                    case "attacksurfacereductiononlyexclusions":return Types[4];
                }
            }
            if (key!=null && (String.Equals(key,"Exclusions",StringComparison.OrdinalIgnoreCase) ||
                key.EndsWith(@"\Exclusions",StringComparison.OrdinalIgnoreCase)))
                for (int i=0;i<4;i++) if (String.Equals(name,Types[i],StringComparison.OrdinalIgnoreCase)) return Types[i];
            return null;
        }
        sealed class Scope
        {
            internal string Type,File,Hash;
            internal int Remaining,Slots;
            internal HashSet<int> Entries=new HashSet<int>();
        }
        static Dictionary<int,Scope> Lists(PSObject cab,HashSet<string> complete)
        {
            var scopes=new Dictionary<int,Scope>();
            var partial=new HashSet<string>();
            var settings=Optional(cab,"Settings") as object[]??new object[0];
            for (int i=0;i<settings.Length;i++) {
                var item=settings[i] as PSObject;
                string type=Category(item);
                if (type==null) continue;
                if (Optional(item,"ScopeInvalid")!=null) {partial.Add(type);continue;}
                var s=new Scope{Type=type,File=Text(item,"File"),Hash=Text(item,"SourceHash")};
                scopes.Add(i+1,s);
                string display=Text(item,"Value");
                if (display=="Unavailable") {partial.Add(type);continue;}
                var m=Regex.Match(display??"",@"\A([0-9]{1,9}) readable, ([0-9]{1,9}) unsupported\z");
                Check(m.Success,"setting summary");
                s.Remaining=Int32.Parse(m.Groups[1].Value);
                int missing=Int32.Parse(m.Groups[2].Value);
                s.Slots=s.Remaining+missing;
                if (missing==0) complete.Add(type); else partial.Add(type);
            }
            complete.ExceptWith(partial);
            return scopes;
        }
        static void CheckLine(ExclusionLocation r,object[] changes,HashSet<int> seen)
        {
            Check(r.Line>0 && r.ItemIndex==null && r.PolicyIndex==null && r.SettingIndex==null,"text position");
            bool store=r.Store=="Local registry" || r.Store=="Policy registry";
            string pattern;
            switch (r.Kind) {
                case "Registry value":
                    Check(store && !r.ChangeIndex.HasValue && r.Type!=Types[4],"registry");
                    pattern=@"MPRegistry\.txt";break;
                case "MPLog mention":
                    Check(r.Store==null && !r.ChangeIndex.HasValue && Array.IndexOf(Types,r.Type)<3,"mention");
                    pattern=@"MPLog(?:-.+)?\.log";break;
                case "5007 old":case "5007 new":
                    Check(store && r.Type!=Types[4],"change");
                    if (r.ChangeIndex.HasValue) {
                        int n=r.ChangeIndex.Value;
                        Check(n>0 && n<=changes.Length && seen.Add(n),"history position");
                        object c=changes[n-1];
                        Check(Text(c,"Source")==r.Store && Text(c,"File")==r.SourceFile &&
                            String.Equals(Text(c,"Setting"),@"Exclusions\"+r.Type,StringComparison.OrdinalIgnoreCase) &&
                            String.Equals(Text(c,"Field"),r.Kind.Substring(5),StringComparison.OrdinalIgnoreCase),"history link");
                    } else Check(changes.Length==1000,"missing history link");
                    pattern=@"MPOperationalEvents\.txt";break;
                default:throw new System.IO.InvalidDataException("Unknown source kind.");
            }
            Check(SavedLog.Matches(r.SourceFile,@"(?:[^\\/\x00-\x1f]+/)*"+pattern),"text member");
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            object limited=SavedLog.Value(data,"Limited");
            var entries=SavedLog.Value(cab,"ExclusionEvidence") as object[];
            Shape(data,8);
            Check(Text(data,"Format")=="ExclusionTrail/1" && limited is bool && entries!=null &&
                entries.Length==Count(data,"EntryCount"),"header");
            var rows=SavedLog.Rows<ExclusionLocation>(data,"Rows",20000);
            int items=Count(data,"PolicyItems"),unmatched=Count(data,"PolicyUnmatched"),unreadable=Count(data,"PolicyUnreadable");
            Check(Count(data,"Observations")==rows.Length && items<=100000 && unmatched<=items && unreadable<=items,"counts");
            if ((bool)limited) {Check(rows.Length==0 && items==0,"withheld details");return;}
            Check((rows.Length>0 || items>0) && (Optional(cab,"Manifest") is PSObject ||
                Optional(report,"SupportBundle") is PSObject),"inventory");
            foreach (object record in (object[])SavedLog.Value(data,"Rows")) Shape(record as PSObject,11);
            var changes=SavedLog.Value(cab,"ChangeHistory") as object[];
            Check(changes!=null && changes.Length<=1000,"history");
            var origins=Optional(cab,"SettingOrigins") as PSObject;
            var policies=new HashSet<string>();
            if (origins!=null) {
                foreach (object record in (object[])SavedLog.Value(origins,"Policies")) {
                    if (Text(record,"Kind")=="Array") policies.Add(Count(record as PSObject,"SettingIndex")+"/"+Count(record as PSObject,"Position"));
                }
            }
            var sources=new Dictionary<string,LogSource>(StringComparer.Ordinal);
            var complete=new HashSet<string>();
            var scopes=Lists(cab,complete);
            var visited=new HashSet<string>(StringComparer.Ordinal);
            var history=new HashSet<int>();
            var covered=new bool[entries.Length];
            var listed=new bool[entries.Length];
            int matches=0;
            foreach (var r in rows) {
                int i=r.EntryIndex-1;
                Check(i>=0 && i<entries.Length && r.Type==Text(entries[i],"Type") && Array.IndexOf(Types,r.Type)>=0 &&
                    !String.IsNullOrWhiteSpace(Text(entries[i],"Value")),"entry");
                LogSource prior;
                Check(SavedLog.Matches(r.SourceHash,"[a-fA-F0-9]{64}") && r.SourceFile!=null &&
                    (!sources.TryGetValue(r.SourceFile,out prior) || prior.Sha256==r.SourceHash),"member digest");
                sources[r.SourceFile]=new LogSource{File=r.SourceFile,Sha256=r.SourceHash};
                if (r.Kind=="Effective list" || r.Kind=="Policy overlap") {
                    Scope scope=null;
                    Check(r.Line==null && r.Store==null && r.ChangeIndex==null && r.ItemIndex>0 && r.SettingIndex>0 &&
                        scopes.TryGetValue(r.SettingIndex.Value,out scope) && scope.Type==r.Type && scope.File==r.SourceFile &&
                        scope.Hash==r.SourceHash && SavedLog.Matches(r.SourceFile,@"(?:[^\\/\x00-\x1f]+/)*MPSupportEffectiveConfig\.json"),"list source");
                    string key=r.SettingIndex+"/"+r.PolicyIndex;
                    Check(visited.Add("I/"+key+"/"+r.ItemIndex),"repeated item");
                    if (r.Kind=="Policy overlap") {
                        Check(r.PolicyIndex>0 && policies.Contains(key) && r.ItemIndex<=items &&
                            scope.Entries.Contains(r.EntryIndex),"policy link");
                        matches++;
                    } else {
                        Check(!r.PolicyIndex.HasValue && r.ItemIndex<=scope.Slots && --scope.Remaining>=0,"effective position");
                        scope.Entries.Add(r.EntryIndex);
                        listed[i]=true;
                    }
                } else {
                    Check(visited.Add("L/"+r.SourceFile+"/"+r.Line),"repeated line");
                    CheckLine(r,changes,history);
                }
                covered[i]=true;
            }
            Check(items==matches+unmatched+unreadable,"policy totals");
            foreach (var scope in scopes.Values) Check(scope.Remaining==0,"missing effective entry");
            for (int i=0;i<entries.Length;i++) {
                string state=listed[i]?"Listed":complete.Contains(Text(entries[i],"Type"))?"Not observed":"Unknown";
                Check(covered[i] && Text(entries[i],"Effective")==state,"list status");
            }
            SavedLog.Bind(new List<LogSource>(sources.Values).ToArray(),report);
        }
    }
}
