// Compare saved identities only within a single support bundle. The builder
// holds identifiers temporarily and exports first-seen group numbers per field.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class SensorSource
    {
        public int Id;
        public string File,Sha256,Role,Status;
    }

    public sealed class SensorReading
    {
        public int SourceId,Occurrences;
        public string Field,Side,State;
        public int? Group,Observation;
    }

    public sealed class SensorCheck
    {
        public string Field,Left,Right,Outcome;
        public int LeftSources,RightSources;
    }

    public sealed class SensorComparison
    {
        public string Format="SensorIdentity/1";
        public SensorSource[] Sources;
        public SensorReading[] Readings;
        public SensorCheck[] Checks;
    }

    public sealed partial class SensorIdentity
    {
        sealed class Rule
        {
            internal string Field,Role,Side,Key,Section;
        }
        sealed class Sample
        {
            internal int Count;
            internal bool Invalid,Conflict;
            internal int? First;
            internal string Value;
            internal void Add(string raw,int? observation)
            {
                if (Count++==0) First=observation;
                string value=Normalize(raw);
                if (value==null) Invalid=true;
                else if (Value==null) Value=value;
                else if (!String.Equals(value,Value,StringComparison.OrdinalIgnoreCase)) Conflict=true;
            }
        }
        readonly Dictionary<string,string> roles=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,string> parsers=new Dictionary<string,string>(StringComparer.Ordinal);
        readonly List<Rule> rules=new List<Rule>();
        readonly List<SensorSource> files=new List<SensorSource>();
        readonly List<SensorReading> readings=new List<SensorReading>();
        readonly Dictionary<string,Dictionary<string,int>> groups=new Dictionary<string,Dictionary<string,int>>();
        readonly Dictionary<Rule,Sample> samples=new Dictionary<Rule,Sample>();
        SensorSource current;
        public bool? CurrentMatchesPolicy { get; private set; }

        public SensorIdentity(PSObject policy)
        {
            foreach (PSObject x in (object[])SavedLog.Value(policy,"Members")) {
                string role=(string)SavedLog.Value(x,"Role");
                parsers.Add(role,(string)SavedLog.Value(x,"Parser"));
                foreach (string name in (object[])SavedLog.Value(x,"Files")) roles.Add(name,role);
            }
            foreach (PSObject x in (object[])SavedLog.Value(policy,"Readings"))
                rules.Add(new Rule {
                    Field=(string)SavedLog.Value(x,"Field"),Role=(string)SavedLog.Value(x,"Role"),
                    Side=(string)SavedLog.Value(x,"Side"),Key=(string)SavedLog.Value(x,"Key"),
                    Section=(string)SavedLog.Value(x,"Section")
                });
        }

        string Role(string file,string parser)
        {
            string role;
            string name=file.Substring(file.LastIndexOf('/')+1);
            return roles.TryGetValue(name,out role) && parsers[role]==parser?role:null;
        }

        static readonly Regex label=new Regex(@"\A[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*\z",
            RegexOptions.CultureInvariant,TimeSpan.FromSeconds(1));
        static readonly HashSet<string> missing=new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            "none","unknown","null","notset","notfound","absent","empty","yes","no","true","false","error","missing",
            "na","unavailable","disabled","enabled","onboarded","notonboarded","notavailable","unconfigured",
            "withheld","redacted","notapplicable","notassigned","notconfigured","notprovided","notreported",
            "notregistered","omitted","unspecified","obfuscated","placeholder","nodata","hidden","undefined"
        };
        static string Normalize(string input)
        {
            if (input==null || input.Length>256) return null;
            string value=input.Trim();
            if (value.Length<2 || value.Length>128) return null;
            Guid id;
            if (Guid.TryParseExact(value,"D",out id) || Guid.TryParseExact(value,"B",out id) || Guid.TryParseExact(value,"N",out id))
                return id==Guid.Empty?null:id.ToString("D");
            if (!label.IsMatch(value) || missing.Contains(value.Replace("-","").Replace("_","").Replace(".",""))) return null;
            return value;
        }
        public static bool HasValue(string input) {return Normalize(input)!=null;}

        public bool Begin(string file,string parser,string hash)
        {
            string role=Role(file,parser);
            if (role==null) return false;
            current=new SensorSource {Id=files.Count+1,File=file,Sha256=String.IsNullOrEmpty(hash)?null:hash,Role=role};
            foreach (var rule in rules) if (rule.Role==role) samples.Add(rule,new Sample());
            return true;
        }

        public bool Document(Dictionary<string,string> values)
        {
            bool org=false;
            foreach (var pair in samples) {
                string value;
                if (values.TryGetValue(pair.Key.Key,out value)) {
                    pair.Value.Add(value,null);
                    if (pair.Key.Field=="Organisation" && pair.Value.Value!=null) org=true;
                }
            }
            return org;
        }
        internal void Component(string area,string field,string value,int observation)
        {
            foreach (var pair in samples)
                if (pair.Key.Section==area && pair.Key.Key==field) pair.Value.Add(value,observation);
        }

        int Group(string field,string value)
        {
            Dictionary<string,int> seen;
            if (!groups.TryGetValue(field,out seen)) {
                seen=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
                groups.Add(field,seen);
            }
            int group;
            if (!seen.TryGetValue(value,out group)) seen.Add(value,group=seen.Count+1);
            return group;
        }

        internal static bool Readable(string state)
        {
            return state=="Analysed" || state=="CAB parser" || state=="Unknown schema";
        }
        public void Finish(string status,bool componentLimit)
        {
            current.Status=status;
            files.Add(current);
            foreach (var rule in rules) {
                Sample sample;
                if (!samples.TryGetValue(rule,out sample)) continue;
                var row=new SensorReading {SourceId=current.Id,Field=rule.Field,Side=rule.Side,State="Unavailable"};
                if (Readable(status) || (status=="Truncated" && !componentLimit)) {
                    row.Occurrences=sample.Count;
                    row.Observation=sample.First;
                    row.State=sample.Conflict?"Conflict":sample.Invalid?"Invalid":sample.Count==0?"Missing":"Reported";
                    if (row.State=="Reported") row.Group=Group(rule.Field,sample.Value);
                } else if (status=="Additional snapshot") row.State="Duplicate";
                else if (status=="Conflicting snapshots") row.State="Conflict";
                readings.Add(row);
            }
            samples.Clear();
            current=null;
        }

        sealed class Side
        {
            internal int Count,Missing;
            internal bool Incomplete,Conflict;
            internal int? Group;
            internal void Add(SensorReading row)
            {
                if (row.State=="Duplicate") return;
                Count++;
                if (row.State=="Conflict") Conflict=true;
                else if (row.State=="Missing") Missing++;
                else if (!row.Group.HasValue) Incomplete=true;
                else if (Group.HasValue && Group!=row.Group) Conflict=true;
                else Group=row.Group;
            }
        }
        static string Outcome(Side a,Side b)
        {
            if (a.Conflict || b.Conflict) return "Conflict";
            if (a.Incomplete || b.Incomplete || (a.Group.HasValue && a.Missing>0) || (b.Group.HasValue && b.Missing>0)) return "Incomplete";
            if (!a.Group.HasValue || !b.Group.HasValue) return "Missing";
            return a.Group==b.Group?"Match":"Mismatch";
        }
        SensorCheck[] Compare(IList<SensorReading> rows)
        {
            var sides=new Dictionary<string,Side>();
            foreach (var rule in rules) sides.Add(rule.Field+"/"+rule.Side,new Side());
            foreach (var row in rows) sides[row.Field+"/"+row.Side].Add(row);
            var results=new List<SensorCheck>();
            CurrentMatchesPolicy=null;
            for (int i=0;i<rules.Count;i++) for (int j=i+1;j<rules.Count;j++) {
                Rule l=rules[i],r=rules[j];
                if (l.Field!=r.Field) continue;
                Side a=sides[l.Field+"/"+l.Side],b=sides[r.Field+"/"+r.Side];
                bool primary=l.Field=="Organisation" && l.Side=="Current" && r.Side=="Onboarding policy";
                if (a.Count==0 && b.Count==0 || (!primary && (a.Count==0 || b.Count==0))) continue;
                string outcome=Outcome(a,b);
                if (primary && (outcome=="Match" || outcome=="Mismatch")) CurrentMatchesPolicy=outcome=="Match";
                results.Add(new SensorCheck {Field=l.Field,Left=l.Side,Right=r.Side,Outcome=outcome,
                    LeftSources=a.Count,RightSources=b.Count});
            }
            return results.ToArray();
        }
        public SensorComparison Export()
        {
            groups.Clear();
            if (files.Count==0) return null;
            return new SensorComparison {Sources=files.ToArray(),Readings=readings.ToArray(),Checks=Compare(readings)};
        }
    }
}
