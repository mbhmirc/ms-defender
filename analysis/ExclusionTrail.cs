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
        public string Type,Kind,SourceFile,SourceHash,Store,EntryLabel;
        public int? Line,SettingIndex,ItemIndex,PolicyIndex,ChangeIndex;
    }

    public sealed class PolicyList
    {
        public int SettingIndex,PolicyIndex,Items,Matched,Unmatched,Unreadable;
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
        internal static string Category(PSObject setting)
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
            internal string Type,File,Hash,Label;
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
                var s=new Scope{Type=type,File=Text(item,"File"),Hash=Text(item,"SourceHash"),Label=Text(item,"Source")};
                Check(!String.IsNullOrWhiteSpace(s.Label),"list label");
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
        sealed class Observation
        {
            readonly List<string> labels=new List<string>(),lists=new List<string>(),
                stores=new List<string>(),history=new List<string>(),files=new List<string>();
            static void Add(List<string> values,string value)
            {
                if (String.IsNullOrEmpty(value)) return;
                foreach (string known in values) if (String.Equals(known,value,StringComparison.OrdinalIgnoreCase)) return;
                values.Add(value);
            }
            internal void Record(ExclusionLocation r,Scope list)
            {
                if (r.Kind=="Policy overlap") return;
                Add(files,r.Kind=="MPLog mention"?"MPLog":r.SourceFile);
                if (r.Kind=="Effective list") {
                    Add(lists,list.Label);
                    Add(labels,r.EntryLabel);
                } else if (r.Kind=="Registry value") Add(stores,r.Store);
                else if (r.Kind=="MPLog mention") Add(history,r.Kind);
                else Add(history,(r.Kind=="5007 new"?"5007 New":"5007 Old")+" value ("+r.Store+")");
            }
            internal void Validate(object row,bool complete)
            {
                string state=lists.Count>0?"Listed":complete?"Not observed":"Unknown";
                string assessment=labels.Count>1?"Multiple entry labels":labels.Count>0?"Entry label":
                    stores.Count>1?"Multiple stores":stores.Count>0?"Registry evidence":lists.Count>0?"List only":"Historical only";
                var sources=new List<string>(labels);
                sources.AddRange(stores);
                string list=String.Join(", ",lists.ToArray());
                Check(files.Count>0 && Text(row,"Effective")==state && Text(row,"Assessment")==assessment &&
                    Text(row,"ListConfiguredBy")==list && Text(row,"EntryConfiguredBy")==String.Join(", ",labels.ToArray()) &&
                    Text(row,"RegistryStores")==String.Join(", ",stores.ToArray()) &&
                    Text(row,"Locations")==String.Join(", ",files.ToArray()) &&
                    Text(row,"HistoricalEvidence")==String.Join(", ",history.ToArray()) &&
                    Text(row,"Sources")== (sources.Count>0?String.Join(", ",sources.ToArray()):list.Length>0?"List - "+list:"Unknown"),"entry summary");
            }
        }
        internal static Dictionary<string,long> MemberBytes(PSObject cab,PSObject report)
        {
            var bytes=new Dictionary<string,long>(StringComparer.Ordinal);
            foreach (var table in new object[]{Optional(cab,"Manifest"),Optional(report,"SupportBundle")}) {
                if (table==null) continue;
                foreach (var raw in (object[])SavedLog.Value(table as PSObject,"Files")) {
                    string name=Text(raw,"File");
                    object size=SavedLog.Value(raw as PSObject,"Bytes");
                    long existing;
                    Check(size is int || size is long,"member size");
                    long length=Convert.ToInt64(size);
                    Check(length>=0 && (!bytes.TryGetValue(name,out existing) || existing==length),"member length");
                    bytes[name]=length;
                }
            }
            return bytes;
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
                            Count(c as PSObject,"Line")==r.Line &&
                            String.Equals(Text(c,"Setting"),@"Exclusions\"+r.Type,StringComparison.OrdinalIgnoreCase) &&
                            String.Equals(Text(c,"Field"),r.Kind.Substring(5),StringComparison.OrdinalIgnoreCase),"history link");
                    } else Check(false,"missing history link");
                    pattern=@"MPOperationalEvents\.txt(?:\.bak)?";break;
                default:throw new System.IO.InvalidDataException("Unknown source kind.");
            }
            Check(SavedLog.Matches(r.SourceFile,@"(?:[^\\/\x00-\x1f]+/)*"+pattern),"text member");
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            object limited=SavedLog.Value(data,"Limited");
            var entries=SavedLog.Value(cab,"ExclusionEvidence") as object[];
            Shape(data,9);
            Check(Text(data,"Format")=="ExclusionTrail/1" && limited is bool && entries!=null &&
                entries.Length==Count(data,"EntryCount"),"header");
            var rows=SavedLog.Rows<ExclusionLocation>(data,"Rows",20000);
            int items=Count(data,"PolicyItems"),unmatched=Count(data,"PolicyUnmatched"),unreadable=Count(data,"PolicyUnreadable");
            Check(Count(data,"Observations")==rows.Length && items<=100000 && unmatched<=items && unreadable<=items,"counts");
            var lists=SavedLog.Rows<PolicyList>(data,"Lists",12000);
            if ((bool)limited) {Check(rows.Length==0 && items==0 && lists.Length==0,"withheld details");return;}
            Check((rows.Length>0 || items>0) && (Optional(cab,"Manifest") is PSObject ||
                Optional(report,"SupportBundle") is PSObject),"inventory");
            foreach (object record in (object[])SavedLog.Value(data,"Rows")) Shape(record as PSObject,12);
            foreach (object record in (object[])SavedLog.Value(data,"Lists")) Shape(record as PSObject,6);
            var changes=SavedLog.Value(cab,"ChangeHistory") as object[];
            Check(changes!=null && changes.Length<=20000,"history");
            var origins=Optional(cab,"SettingOrigins") as PSObject;
            var sources=new Dictionary<string,LogSource>(StringComparer.Ordinal);
            var bytes=MemberBytes(cab,report);
            var complete=new HashSet<string>();
            var scopes=Lists(cab,complete);
            var policies=new Dictionary<string,PolicyList>();
            long total=0,hidden=0,missing=0;
            if (origins!=null) {
                foreach (object record in (object[])SavedLog.Value(origins,"Policies")) {
                    int s=Count(record as PSObject,"SettingIndex"),p=Count(record as PSObject,"Position");
                    if (Text(record,"Kind")!="Array" || !scopes.ContainsKey(s)) continue;
                    Check(policies.Count<lists.Length,"missing policy");
                    var list=lists[policies.Count];
                    Check(list.SettingIndex==s && list.PolicyIndex==p &&
                        (long)list.Matched+list.Unmatched+list.Unreadable==list.Items,"policy slots");
                    policies.Add(s+"/"+p,list);
                    total+=list.Items;hidden+=list.Unreadable;missing+=list.Unmatched;
                }
            }
            Check(policies.Count==lists.Length && total==items && missing==unmatched && hidden==unreadable,"list totals");
            var positions=new Dictionary<string,int>();
            var history=new HashSet<int>();
            var evidence=new Observation[entries.Length];
            foreach (var r in rows) {
                int i=r.EntryIndex-1;
                Check(i>=0 && i<entries.Length && r.Type==Text(entries[i],"Type") && Array.IndexOf(Types,r.Type)>=0 &&
                    !String.IsNullOrWhiteSpace(Text(entries[i],"Value")),"entry");
                LogSource prior;
                Check(SavedLog.Matches(r.SourceHash,"[a-fA-F0-9]{64}") && r.SourceFile!=null &&
                    (!sources.TryGetValue(r.SourceFile,out prior) || prior.Sha256==r.SourceHash),"member digest");
                sources[r.SourceFile]=new LogSource{File=r.SourceFile,Sha256=r.SourceHash};
                Scope scope=null;
                string slot;
                int position;
                if (r.Kind=="Effective list" || r.Kind=="Policy overlap") {
                    Check(r.Line==null && r.Store==null && r.ChangeIndex==null && r.ItemIndex>0 && r.SettingIndex>0 &&
                        scopes.TryGetValue(r.SettingIndex.Value,out scope) && scope.Type==r.Type && scope.File==r.SourceFile &&
                        scope.Hash==r.SourceHash && SavedLog.Matches(r.SourceFile,@"(?:[^\\/\x00-\x1f]+/)*MPSupportEffectiveConfig\.json"),"list source");
                    string key=r.SettingIndex+"/"+r.PolicyIndex;
                    slot="I/"+key;
                    position=r.ItemIndex.Value;
                    if (r.Kind=="Policy overlap") {
                        PolicyList list=null;
                        Check(r.PolicyIndex>0 && policies.TryGetValue(key,out list) && r.ItemIndex<=list.Items &&
                            scope.Entries.Contains(r.EntryIndex) && list.Matched-- > 0,"policy link");
                    } else {
                        Check(!r.PolicyIndex.HasValue && r.ItemIndex<=scope.Slots && --scope.Remaining>=0,"effective position");
                        scope.Entries.Add(r.EntryIndex);
                    }
                } else {
                    slot="L/"+r.SourceFile;
                    position=r.Line.GetValueOrDefault();
                    Check(position<=bytes[r.SourceFile],"line beyond file");
                    CheckLine(r,changes,history);
                }
                int previous;
                Check((!positions.TryGetValue(slot,out previous) || previous<position) && position>0,"source order");
                positions[slot]=position;
                Check(r.EntryLabel==null || (r.Kind=="Effective list" && !String.IsNullOrWhiteSpace(r.EntryLabel)),"entry label");
                if (evidence[i]==null) evidence[i]=new Observation();
                evidence[i].Record(r,scope);
            }
            foreach (var list in lists) Check(list.Matched==0,"missing policy items");
            foreach (var scope in scopes.Values) Check(scope.Remaining==0,"missing effective entry");
            for (int i=0;i<changes.Length;i++)
                if (SavedLog.Matches(Text(changes[i],"Setting"),@"Exclusions\\(?:Paths|Processes|Extensions|IpAddresses)"))
                    Check(history.Contains(i+1),"missing history observation");
            for (int i=0;i<entries.Length;i++) {
                Check(evidence[i]!=null,"missing entry observations");
                evidence[i].Validate(entries[i],complete.Contains(Text(entries[i],"Type")));
            }
            SavedLog.Bind(new List<LogSource>(sources.Values).ToArray(),report);
        }
    }
}
