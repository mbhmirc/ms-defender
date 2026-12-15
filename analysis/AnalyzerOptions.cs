// Read the saved argument log only. Keep canonical option names and line
// numbers. No path, duration, tenant, region or other argument value is saved.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class AnalyzerOptionRow
    {
        public string Option, Scenario, Request, Coverage, Evidence, SourceFile, SourceHash;
        public int HeaderLine, Line, LastLine, Mentions, Disabled;
        public int[] Lines, OffLines;
        public int Full, Limited, Unavailable, RelatedCount, CompanionCount;
        public string[] Members, Companions;
    }

    public sealed class AnalyzerOptionLog
    {
        public int LineCount;
        public bool Limited;
        public AnalyzerOptionRow[] Rows;
    }

    public sealed partial class AnalyzerOptions
    {
        sealed class Rule
        {
            internal string Option, Scenario;
            internal bool Connection;
            internal Regex Output, Related;
        }
        readonly Dictionary<string,Rule> rules=new Dictionary<string,Rule>(StringComparer.Ordinal);
        readonly Dictionary<string,Rule> names=new Dictionary<string,Rule>(StringComparer.OrdinalIgnoreCase);
        static void Check(bool yes,string field) { SavedLog.Require(yes,"option "+field); }
        static Regex Pattern(string pattern)
        {
            return String.IsNullOrEmpty(pattern)?null:new Regex(@"\A(?:"+pattern+@")\z",
                RegexOptions.IgnoreCase|RegexOptions.CultureInvariant,TimeSpan.FromSeconds(1));
        }
        public AnalyzerOptions(PSObject config)
        {
            foreach (PSObject item in (object[])SavedLog.Value(config,"Rules")) {
                string code=(string)SavedLog.Value(item,"Option");
                string output=(string)SavedLog.Value(item,"Output");
                var rule=new Rule {Option=code,Scenario=(string)SavedLog.Value(item,"Scenario"),
                    Connection=output=="Connectivity",Output=Pattern(output=="Connectivity"?"":output),
                    Related=Pattern((string)SavedLog.Value(item,"Related"))};
                rules.Add(code,rule);
                names.Add(code.Substring(1),rule);
                foreach (string alias in (object[])SavedLog.Value(item,"Aliases")) names.Add(alias,rule);
            }
        }

        static readonly Regex banner=Pattern(@"#{3,}[ \t]+MDE CommandLine usage information[ \t]+#{3,}");
        static readonly Regex argument=Pattern(@"-([a-zA-Z]+)(?:(:|[ \t]+)(.*))?");
        static readonly Regex stop=new Regex(@"\A(?:#{3}|[0-9]{4}-[0-9]{2}-[0-9]{2}T)");
        sealed class Entry
        {
            internal Rule Rule;
            internal int Header;
            internal List<int> Lines=new List<int>(), Off=new List<int>();
        }
        public AnalyzerOptionLog Read(string text,string file,string hash,int limit)
        {
            Check(text!=null && text.Length<=16777216 && limit>=0 && limit<=100,"source");
            var result=new AnalyzerOptionLog();
            var entries=new List<Entry>();
            var current=new Dictionary<string,Entry>();
            using (var reader=new StringReader(text)) {
                string s;
                int header=0;
                while ((s=reader.ReadLine())!=null) {
                    if (result.LineCount==250000) { result.Limited=true;break; }
                    int line=++result.LineCount;
                    if (s.Length>32767) { if (header>0) result.Limited=true;header=0;continue; }
                    s=s.Trim();
                    if (banner.IsMatch(s)) { current.Clear();header=line;continue; }
                    if (header==0) continue;
                    if (stop.IsMatch(s)) { header=0;continue; }
                    if (line-header>100) { result.Limited=true;header=0;continue; }
                    Match match=argument.Match(s);
                    Rule rule;
                    if (!match.Success || !names.TryGetValue(match.Groups[1].Value,out rule)) continue;
                    bool off=false;
                    if (match.Groups[2].Value==":" && rule.Option!="-m" && rule.Option!="-o" && rule.Option!="-g") {
                        string flag=match.Groups[3].Value.Trim().ToLowerInvariant();
                        if (flag=="$false" || flag=="false" || flag=="0") off=true;
                        else if (flag!="$true" && flag!="true" && flag!="1") continue;
                    }
                    Entry item;
                    if (!current.TryGetValue(rule.Option,out item)) {
                        if (entries.Count==limit) { result.Limited=true;continue; }
                        item=new Entry {Rule=rule,Header=header};
                        entries.Add(item);
                        current.Add(rule.Option,item);
                    }
                    item.Lines.Add(line);
                    if (off) item.Off.Add(line);
                }
            }
            var rows=new List<AnalyzerOptionRow>();
            foreach (Entry entry in entries) {
                rows.Add(new AnalyzerOptionRow {Option=entry.Rule.Option,Scenario=entry.Rule.Scenario,HeaderLine=entry.Header,
                    Line=entry.Lines[0],LastLine=entry.Lines[entry.Lines.Count-1],Mentions=entry.Lines.Count,
                    Disabled=entry.Off.Count,Lines=entry.Lines.ToArray(),OffLines=entry.Off.ToArray(),SourceFile=file,SourceHash=hash});
            }
            result.Rows=rows.ToArray();
            return result;
        }

        // Build a bounded display sample only after counting the entire
        // inventory. A companion may be present even when no output survived.
        sealed class Member
        {
            internal string File,Leaf,State,Hash,Parser;
            internal bool Connection;
        }
        readonly List<Member> top=new List<Member>();
        public void Add(string file,string hash,string parser,string status,bool connection)
        {
            top.Add(new Member {File=file,Leaf=file.Substring(file.LastIndexOf('/')+1),Hash=hash,
                Parser=parser,State=status,Connection=connection});
        }
        static readonly HashSet<string> full=new HashSet<string> {"Analysed","Expanded","CAB parser","Replayed"};
        static readonly HashSet<string> partial=new HashSet<string> {"Sampled","Metadata only","Header only","Truncated",
            "Partial event data","Line count only","XML text only"};
        static bool Context(Rule rule) { return !rule.Connection && rule.Output==null && rule.Related==null; }
        sealed class Summary
        {
            internal int Full,Limited,Unavailable,Related,Companions,Processed;
            internal List<string> Files=new List<string>(),Other=new List<string>();
        }
        readonly Dictionary<string,Summary> counts=new Dictionary<string,Summary>();
        Summary Count(Rule rule,AnalyzerInventory inventory)
        {
            Summary sum;
            if (counts.TryGetValue(rule.Option,out sum)) return sum;
            sum=new Summary();
            foreach (var member in top) {
                bool direct=rule.Connection?member.Connection:rule.Output!=null && rule.Output.IsMatch(member.Leaf);
                if (!direct && (rule.Related==null || !rule.Related.IsMatch(member.Leaf))) continue;
                if (inventory!=null) inventory.Verify(member.File,member.Hash,member.Parser,true);
                if (!direct) {
                    if (++sum.Companions<=100) sum.Other.Add(member.File);
                    continue;
                }
                if (++sum.Related<=100) sum.Files.Add(member.File);
                if (full.Contains(member.State)) sum.Full++;
                else if (partial.Contains(member.State)) sum.Limited++;
                else sum.Unavailable++;
                if (full.Contains(member.State) || member.State=="Sampled") sum.Processed++;
            }
            counts.Add(rule.Option,sum);
            return sum;
        }
        public void Complete(AnalyzerOptionRow row) { Complete(row,null); }
        void Complete(AnalyzerOptionRow row,AnalyzerInventory inventory)
        {
            var rule=rules[row.Option];
            row.Scenario=rule.Scenario;
            row.Request=row.Disabled==0?"Listed":row.Disabled==row.Mentions?"Disabled":"Mixed";
            bool context=Context(rule);
            Summary s=row.Request=="Listed" && !context?Count(rule,inventory):new Summary();
            row.Full=s.Full;
            row.Limited=s.Limited;
            row.Unavailable=s.Unavailable;
            row.RelatedCount=s.Related;
            row.CompanionCount=s.Companions;
            row.Members=s.Files.ToArray();
            row.Companions=s.Other.ToArray();
            row.Coverage=row.Request!="Listed"?row.Request:context?"Context only":
                s.Related==0?(s.Companions==0?"Missing":"Supporting only"):
                s.Full==s.Related?"Processed":s.Full+s.Limited>0?"Partial":"Unavailable";
            row.Evidence=row.Request=="Disabled"?"Explicitly off in log":row.Request=="Mixed"?"Conflicting entries":
                context?"Context only":s.Related==0?"No corresponding file found":s.Related+" related, "+s.Processed+" processed";
        }
    }
}
