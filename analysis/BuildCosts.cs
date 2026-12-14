// Path and cost projection over saved rankings. No filesystem, process,
// environment or policy lookup. Folder and process work are separate views.
namespace DefenderEvidence
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class BuildSummary
    {
        public string Kind, ListSource;
        public int InputRows, Accepted, Omitted, UnknownTime, Groups, Labelled, LiteralMatches, UnresolvedEntries;
        public double DurationMs, UnassignedMs, LabelledMs;
        internal long Timed, Assigned, Recognised;
    }

    public sealed class BuildGroup
    {
        public string Target, Style, Label, Pattern, Match, Entry;
        public int FirstRow, Rank, Rows, MissingCounts, ExactFiles;
        public long? Scans=0;
        public double DurationMs, ExactFileMs;
        public double? MeanMs, SharePct, CumulativePct;
        internal long Ticks, FileTicks;
    }

    public sealed class BuildMember
    {
        public int Row, FirstRow;
        public string Kind, Item;
        public double DurationMs;
        public long? Scans;
        public bool ExactFile;
    }

    public sealed class BuildOmission
    {
        public int Row;
        public int? Rank;
        public string Kind, Reason, Item;
        public long? Scans;
        public double? DurationMs, SharePct;
    }

    public sealed class BuildProfile
    {
        public BuildSummary[] Summary;
        public BuildGroup[] Folders, Processes;
        public BuildMember[] Members;
        public BuildOmission[] Omitted;
    }

    public static class BuildCosts
    {
        private const long Maximum=9007199254740991L;
        private static readonly char[] InvalidWindows={':','*','?','"','<','>','|'};
        private static readonly char[] Expressions={'*','?','%','$'};
        private static object Read(object value,string name)
        {
            var obj=value as PSObject;
            var map=(obj==null?value:obj.BaseObject) as IDictionary;
            if (map!=null)
            {
                foreach (var key in map.Keys) if (key as string==name) return map[key];
                return null;
            }
            var p=obj==null?null:obj.Properties[name] as PSNoteProperty;
            return p!=null && p.Name==name ? p.Value : null;
        }
        private static long? Units(object value,int scale)
        {
            if (!(value is int || value is long || value is double || value is decimal)) return null;
            double n=Convert.ToDouble(value)*scale;
            if (!(n>=0 && n<=Maximum)) return null;
            double rounded=Math.Round(n,MidpointRounding.AwayFromZero);
            if (scale==1 ? n!=rounded : Math.Abs(n-rounded)>Math.Max(0.000001,n*2.23e-16)) return null;
            return (long)rounded;
        }
        // Fold ASCII only. Avoid conflating unrelated names through Unicode
        // normalisation or locale conversions in either runtime.
        private static string Fold(string name)
        {
            var chars=name.ToCharArray();
            for (int i=0;i<chars.Length;i++) if (chars[i]>='A' && chars[i]<='Z') chars[i]=(char)(chars[i]+32);
            return new string(chars);
        }

        private sealed class Address
        {
            internal string Style, Value, Key, Leaf;
            internal string[] Parts;
            internal int RootParts;
            internal char Sep;
            internal bool Posix;
        }

        // Interpret directory syntax on the recorded platform. Never resolve a
        // traversal, device namespace, variable, relative path or symbolic link.
        private static Address Parse(string raw,bool directory,bool image)
        {
            if (String.IsNullOrEmpty(raw) || raw.Length>32767 || raw.Trim()!=raw ||
                Fold(raw)=="unknown" || raw=="-") return null;
            foreach (char ch in raw) if (ch<32 || ch==127) return null;
            bool drive=raw.Length>=3 && raw[1]==':' && (raw[2]=='\\' || raw[2]=='/') &&
                ((raw[0]>='A' && raw[0]<='Z') || (raw[0]>='a' && raw[0]<='z'));
            bool share=raw.StartsWith(@"\\",StringComparison.Ordinal) || raw.StartsWith("//",StringComparison.Ordinal);
            bool posix=!share && raw[0]=='/';
            bool bare=!drive && !share && !posix;
            if (bare && (!image || raw.IndexOf('/')>=0 || raw.IndexOf('\\')>=0)) return null;
            char sep=posix?'/':'\\';
            string value=posix?raw:raw.Replace('/','\\');
            int start=drive?3:share?2:posix?1:0;
            if (directory && value.Length>start && value[value.Length-1]==sep) value=value.Substring(0,value.Length-1);
            string body=value.Substring(start);
            string[] parts=body.Length==0?new string[0]:body.Split(sep);
            if (parts.Length>256 || parts.Length<(share?2:0)+(directory?0:1)) return null;
            foreach (var part in parts)
            {
                if (part=="" || part=="." || part=="..") return null;
                if (!posix && (part.IndexOfAny(InvalidWindows)>=0 || part[part.Length-1]==' ' || part[part.Length-1]=='.')) return null;
            }
            return new Address {
                Style=posix?"POSIX":bare?"Name":share?"UNC":"Windows",
                Value=value,Key=posix?value:Fold(value),Leaf=parts.Length==0?"":parts[parts.Length-1],
                Parts=parts,RootParts=share?2:0,Sep=sep,Posix=posix
            };
        }

        private static string Parent(string path,char sep)
        {
            int end=path.LastIndexOf(sep);
            if (end<0 || end==path.Length-1) return null;
            if (end==0 || (sep=='\\' && end==2 && path[1]==':')) end++;
            return path.Substring(0,end);
        }

        private sealed class Lists
        {
            private readonly HashSet<string> literals=new HashSet<string>(StringComparer.Ordinal);
            private readonly Dictionary<string,string> paths=new Dictionary<string,string>(StringComparer.Ordinal);
            private readonly Dictionary<string,string> names=new Dictionary<string,string>(StringComparer.Ordinal);
            private readonly Dictionary<string,string> exactNames=new Dictionary<string,string>(StringComparer.Ordinal);
            private readonly BuildSummary summary;
            internal Lists(string[] entries,string source,BuildSummary total,bool image)
            {
                summary=total;
                if (entries==null || String.IsNullOrEmpty(source)) return;
                total.ListSource=source;
                foreach (var entry in entries)
                {
                    var path=Parse(entry,!image,image);
                    if (path==null || entry.IndexOfAny(Expressions)>=0) { total.UnresolvedEntries++;continue; }
                    if (path.Style=="Name")
                    {
                        if (!names.ContainsKey(path.Key)) names.Add(path.Key,entry);
                        exactNames[entry]=entry;
                    }
                    else
                    {
                        if (!paths.ContainsKey(path.Key)) paths.Add(path.Key,entry);
                        char last=entry[entry.Length-1];
                        if (!image && last!='/' && (path.Posix || last!='\\')) literals.Add(path.Key);
                    }
                }
            }
            internal bool ExactFile(Address file) { return literals.Contains(file.Key); }
            internal void Describe(Address target,BuildGroup group,bool image)
            {
                if (summary.ListSource==null) { group.Match="Unavailable";return; }
                if (paths.TryGetValue(target.Key,out group.Entry)) group.Match="Exact";
                else if (image)
                {
                    if (target.Posix?exactNames.TryGetValue(target.Leaf,out group.Entry):names.TryGetValue(Fold(target.Leaf),out group.Entry))
                        group.Match="Name";
                }
                else
                {
                    string key=target.Key;
                    for (int i=target.Parts.Length;i>target.RootParts;i--)
                    {
                        key=Parent(key,target.Sep);
                        if (paths.TryGetValue(key,out group.Entry)) { group.Match="Ancestor";break; }
                    }
                }
                if (group.Match!=null) summary.LiteralMatches++;
                else group.Match=summary.UnresolvedEntries>0?"Unresolved":"None";
            }
        }

        private static void Classify(Address path,BuildGroup group,IDictionary rules,bool image)
        {
            if (image)
            {
                string key=path.Posix?path.Leaf:Fold(path.Leaf);
                if (rules.Contains(key)) group.Pattern=key;
            }
            else
            {
                // Nearest complete marker. Prefer the longest form at a tie.
                string previous=null,priorPair=null;
                for (int i=path.RootParts;i<path.Parts.Length;i++)
                {
                    string key=path.Posix?path.Parts[i]:Fold(path.Parts[i]);
                    string pair=previous==null?null:previous+"/"+key;
                    string triple=priorPair==null?null:priorPair+"/"+key;
                    if (triple!=null && rules.Contains(triple)) group.Pattern=triple;
                    else if (pair!=null && rules.Contains(pair)) group.Pattern=pair;
                    else if (rules.Contains(key)) group.Pattern=key;
                    priorPair=pair;
                    previous=key;
                }
            }
            if (group.Pattern!=null) group.Label=(string)rules[group.Pattern];
        }

        private static string LabelReason(string name)
        {
            if (String.IsNullOrEmpty(name)) return "Unresolved target";
            string s=Fold(name);
            if (s=="unknown" || s=="n/a" || s=="-" || (s[0]=='<' && s[s.Length-1]=='>')) return "Placeholder";
            if (Regex.IsMatch(s,@"\Apid:[0-9]+\z")) return "Process ID label";
            if (Regex.IsMatch(s,@"\A\\\\\.\\[a-z]+\\process:[0-9]+\z")) return "Process reference";
            if (Regex.IsMatch(s,@"\Apowershell_[a-z]:[\\/]")) return "PowerShell label";
            return "Unresolved target";
        }

        // Repeated numbers can refer to unrelated process lifetimes. Rank the
        // original rows independently and never propagate their list matches.
        private static void RankUnassigned(List<BuildOmission> list,BuildSummary summary)
        {
            var values=list.FindAll(delegate(BuildOmission x) { return x.Kind==summary.Kind && x.DurationMs.HasValue; });
            values.Sort(delegate(BuildOmission x,BuildOmission y) { return y.DurationMs.Value.CompareTo(x.DurationMs.Value); });
            int rank=1;
            for (int i=0;i<values.Count;i++)
            {
                BuildOmission v=values[i];
                if (i>0 && v.DurationMs!=values[i-1].DurationMs) rank=i+1;
                v.Rank=rank;
                if (summary.UnassignedMs>0) v.SharePct=100.0*v.DurationMs.Value/summary.UnassignedMs;
            }
        }

        private sealed class Category
        {
            private readonly Dictionary<string,BuildGroup> groups=new Dictionary<string,BuildGroup>(StringComparer.Ordinal);
            internal readonly BuildSummary Total=new BuildSummary();
            private readonly bool image;
            private readonly Lists lists;
            private readonly IDictionary rules;
            internal Category(bool process,string[] entries,string source,IDictionary patterns)
            {
                image=process;
                Total.Kind=image?"Process":"Folder";
                lists=new Lists(entries,source,Total,image);
                rules=patterns;
            }
            internal void Add(object row,int index,List<BuildMember> members,List<BuildOmission> omitted)
            {
                Total.InputRows++;
                long? ticks=Units(Read(row,"DurationMs"),10000);
                if (ticks.HasValue && ticks.Value>Maximum-Total.Timed) ticks=null;
                if (ticks.HasValue) Total.Timed+=ticks.Value;
                else Total.UnknownTime++;
                string item=Read(row,"Item") as string;
                Address path=Parse(item,false,image);
                Address target=path;
                if (!image && path!=null) target=Parse(Parent(path.Value,path.Sep),true,false);
                if (!ticks.HasValue || target==null)
                {
                    Total.Omitted++;
                    omitted.Add(new BuildOmission {
                        Row=index,Kind=Total.Kind,DurationMs=ticks/10000.0,
                        Item=item,Scans=Units(Read(row,"Count"),1),
                        Reason=ticks.HasValue?LabelReason(item):"Invalid duration"
                    });
                    return;
                }
                BuildGroup g;
                if (!groups.TryGetValue(target.Key,out g))
                {
                    g=new BuildGroup {Target=target.Value,Style=target.Style,FirstRow=index};
                    Classify(target,g,rules,image);
                    lists.Describe(target,g,image);
                    groups.Add(target.Key,g);
                }
                long? count=Units(Read(row,"Count"),1);
                if (count==0 && ticks.Value>0) count=null;
                if (count.HasValue && g.Scans.HasValue && count.Value>Maximum-g.Scans.Value) count=null;
                if (!count.HasValue) g.MissingCounts++;
                g.Scans+=count;
                g.Ticks+=ticks.Value;
                g.Rows++;
                bool exact=!image && lists.ExactFile(path);
                if (exact) { g.ExactFiles++;g.FileTicks+=ticks.Value; }
                Total.Assigned+=ticks.Value;
                Total.Accepted++;
                members.Add(new BuildMember {
                    Row=index,FirstRow=g.FirstRow,Kind=Total.Kind,Item=item,ExactFile=exact,
                    DurationMs=ticks.Value/10000.0,Scans=count
                });
            }
            internal BuildGroup[] Finish()
            {
                BuildGroup[] output=new BuildGroup[groups.Count];
                groups.Values.CopyTo(output,0);
                Array.Sort(output,delegate(BuildGroup a,BuildGroup b) {
                    return a.Ticks==b.Ticks?a.FirstRow.CompareTo(b.FirstRow):b.Ticks.CompareTo(a.Ticks);
                });
                long sum=0;
                for (int i=0;i<output.Length;)
                {
                    int end=i;
                    while (end<output.Length && output[end].Ticks==output[i].Ticks) sum+=output[end++].Ticks;
                    for (int j=i;j<end;j++)
                    {
                        BuildGroup g=output[j];
                        g.Rank=i+1;
                        g.DurationMs=g.Ticks/10000.0;
                        g.ExactFileMs=g.FileTicks/10000.0;
                        if (g.Scans>0) g.MeanMs=g.DurationMs/g.Scans.Value;
                        if (g.Label!=null) { Total.Labelled++;Total.Recognised+=g.Ticks; }
                        if (Total.Assigned>0)
                        {
                            g.SharePct=100.0*g.Ticks/Total.Assigned;
                            g.CumulativePct=100.0*sum/Total.Assigned;
                        }
                    }
                    i=end;
                }
                Total.Groups=output.Length;
                Total.DurationMs=Total.Assigned/10000.0;
                Total.UnassignedMs=(Total.Timed-Total.Assigned)/10000.0;
                Total.LabelledMs=Total.Recognised/10000.0;
                return output;
            }
        }

        public static BuildProfile Measure(object[] rows,IDictionary folders,IDictionary tools,
            string[] paths,string[] processes,string pathSource,string processSource)
        {
            var files=new Category(false,paths,pathSource,folders);
            var apps=new Category(true,processes,processSource,tools);
            var members=new List<BuildMember>();
            var omissions=new List<BuildOmission>();
            for (int i=0;i<rows.Length;i++)
            {
                string category=Read(rows[i],"Category") as string;
                if (category=="File") files.Add(rows[i],i+1,members,omissions);
                else if (category=="Process") apps.Add(rows[i],i+1,members,omissions);
            }
            var summary=new List<BuildSummary>();
            if (files.Total.InputRows>0) summary.Add(files.Total);
            if (apps.Total.InputRows>0) summary.Add(apps.Total);
            var foldersByCost=files.Finish();
            var imagesByCost=apps.Finish();
            foreach (var total in summary) RankUnassigned(omissions,total);
            return new BuildProfile {
                Summary=summary.ToArray(),Folders=foldersByCost,Processes=imagesByCost,
                Members=members.ToArray(),Omitted=omissions.ToArray()
            };
        }
    }
}
