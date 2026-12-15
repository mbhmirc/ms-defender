namespace DefenderEvidence
{
    // Every key is scoped to its parent. A scan can occur in many rankings.
    // IDs identify its appearance in this report, never a global event.
    public sealed class BreakdownScope
    {
        public string Format,FileName,Sha256,Sections;
        public long Bytes;
        public int? TopN,Nested,ScansPerGroup,PathDepth,MinDurationMs;
    }
    public sealed class BreakdownQuery
    {
        public string Name;
        public long? DuplicateStartWarnings;
    }
    public sealed class BreakdownOverview
    {
        public string StartFileTime,EndFileTime;
        public long? RealTimeScans,OnDemandScans,FileScans,ProcessScans,SkipScanCount;
        public string RealTimeTicks,OnDemandTicks,FileTicks,ProcessTicks,MaxScanTicks,MedianScanTicks;
    }
    public sealed class BreakdownGroup
    {
        public int Id,ParentId,Position;
        public string Dimension,Label,Sections;
        public long Count;
        public string TotalTicks,MinTicks,MeanTicks,MedianTicks,MaxTicks;
    }
    public sealed class BreakdownScan
    {
        public int Id,GroupId,Position;
        public string ScanType,Reason,SkipReason,State,Path,ProcessPath,ProcessName,Image;
        public long? ProcessId;
        public string StartFileTime,EndFileTime,Ticks;
    }
    public sealed class BreakdownNote
    {
        public int ScanId,Position;
        public string Text;
    }

    internal sealed partial class FeedDocument
    {
        internal JsonFields NativeBreakdown(bool platform)
        {
            platformKeys=platform;
            maxNodes=1100000;
            maxText=16777216;
            return Descriptor();
        }

        internal ScanBreakdown SavedBreakdown()
        {
            Require('{');
            var result=new ScanBreakdown();
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key!="ScanBreakdown") {Header.Add(key,ReadValue(1));continue;}
                Header.Add(key,null);
                var seen=new HashSet<string>();
                Require('{');
                do
                {
                    string name=Field();
                    if (!seen.Add(name)) throw Invalid();
                    switch (name)
                    {
                        case "Provider":result.Provider=ReadProvider();break;
                        case "TrialLink":result.TrialLink=ReadSavedTrials();break;
                        case "Scope":
                            result.Scope=ReviewFields<BreakdownScope>.Restore(ReadValue(2) as JsonFields,true);
                            break;
                        case "Overview":
                            object summary=ReadValue(2);
                            if (summary!=null) result.Overview=ReviewFields<BreakdownOverview>.Restore(summary as JsonFields,true);
                            break;
                        case "Queries": result.Queries=ReviewList<BreakdownQuery>(4,true);break;
                        case "Groups": result.Groups=ReviewList<BreakdownGroup>(50000,true);break;
                        case "Scans": result.Scans=ReviewList<BreakdownScan>(75000,true);break;
                        case "Notes": result.Notes=ReviewList<BreakdownNote>(50000,true);break;
                        default: throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=6+(seen.Contains("Provider")?1:0)+(seen.Contains("TrialLink")?1:0)) throw Invalid();
            } while (More('}'));
            Space();
            if (Peek()!=-1 || result.Scope==null || !ReviewMeta(Header.Map("ReportMetadata"),"ScanBreakdown")) throw Invalid();
            return result;
        }
    }

    public sealed partial class ScanBreakdown
    {
        public BreakdownScope Scope;
        public BreakdownQuery[] Queries;
        public BreakdownOverview Overview;
        public BreakdownGroup[] Groups;
        public BreakdownScan[] Scans;
        public BreakdownNote[] Notes;
        static readonly string[] Kinds={"File","Process","Extension","Folder","Scan"};
        static readonly string[] Roots={"TopFiles","TopProcesses","TopExtensions","TopPaths","TopScans"};
        static readonly string[] Children={"Files","Processes","Extensions","Folder","Scans"};
        static readonly string[] Labels={"Path","ProcessPath","Extension","Path"};
        static readonly string[] Stats={"Count","TotalDuration","MinDuration","AverageDuration","MedianDuration","MaxDuration"};
        static readonly string[] Details={"ScanType","Reason","SkipReason","Path","ProcessPath","ProcessName","Image","ProcessId",
            "StartTime","EndTime","Duration","Comments"};
        static readonly string[] SummaryKeys={"StartTime","EndTime","RealTimeScans","OnDemandScans","FileScans","ProcessScans",
            "SkipScanCount","RealTimeScansDuration","OnDemandScansDuration","FileScansDuration","ProcessScansDuration",
            "MaxScanDuration","MedianScanDuration","PerfHints"};

        static void Check(bool ok)
        { if (!ok) throw new InvalidDataException("Inconsistent performance breakdown."); }
        static long Number(JsonFields row,string key,long limit)
        {
            var n=row.Value(key) as JsonNumber;
            Check(n!=null);
            return n.Unsigned(limit);
        }
        static long? CountOf(JsonFields row,string key)
        { return row.ContainsKey(key)?(long?)Number(row,key,UInt32.MaxValue):null; }
        static string NumberText(JsonFields row,string key,bool optional)
        {
            if (optional && !row.ContainsKey(key)) return null;
            return Number(row,key,Int64.MaxValue).ToString(CultureInfo.InvariantCulture);
        }
        static string ScanStatus(string kind,string reason)
        {
            string type=(kind??"").ToUpperInvariant();
            if (type=="SKIPPED" || type=="SKIPPEDSCAN" || type=="SCANSKIPPED") return "Skipped";
            switch ((reason??"").ToUpperInvariant())
            {
                case "OPTIMIZATION":case "EXCLUDED":case "EXCLUSION":case "SKIPPED":return "Skipped";
                case "0":case "NONE":case "NOT SKIPPED":case "NOTSKIPPED":return "Measured";
                default:return String.IsNullOrWhiteSpace(reason)?"Unspecified":"Unknown";
            }
        }
        static string Provided(JsonFields row,string[] names)
        {
            var sections=new List<string>();
            for (int i=0;i<names.Length;i++)
                if (row.ContainsKey(names[i]))
                {
                    Check(row.Array(names[i])!=null);
                    sections.Add(Kinds[i]);
                }
            return sections.Count==0?"None":String.Join("|",sections);
        }
        // Native queries share the same overview and top scan list. Compare
        // them in full before retaining a single copy of each.
        static bool Equivalent(object a,object b)
        {
            if (a==null || b==null) return a==b;
            if (a.GetType()!=b.GetType()) return false;
            if (a is JsonNumber)
            {
                var left=(JsonNumber)a;
                var right=(JsonNumber)b;
                if (left.IsNegativeOne || right.IsNegativeOne) return left.IsNegativeOne && right.IsNegativeOne;
                return left.Unsigned(Int64.MaxValue)==right.Unsigned(Int64.MaxValue);
            }
            if (a is List<object>)
            {
                var x=(List<object>)a;
                var y=(List<object>)b;
                if (x.Count!=y.Count) return false;
                for (int j=0;j<x.Count;j++) if (!Equivalent(x[j],y[j])) return false;
                return true;
            }
            if (a is JsonFields)
            {
                var x=(JsonFields)a;
                var y=(JsonFields)b;
                if (!new HashSet<string>(x.Keys,StringComparer.Ordinal).SetEquals(y.Keys)) return false;
                foreach(string k in x.Keys) if (!Equivalent(x[k],y[k])) return false;
                return true;
            }
            return a.Equals(b);
        }

        sealed class Collector
        {
            internal PlatformData provider;
            internal readonly List<BreakdownGroup> groups=new List<BreakdownGroup>();
            internal readonly List<BreakdownScan> scans=new List<BreakdownScan>();
            internal readonly List<BreakdownNote> notes=new List<BreakdownNote>();
            internal readonly List<BreakdownQuery> queries=new List<BreakdownQuery>();

            void AddNotes(int id,JsonFields item,string key)
            {
                if (!item.ContainsKey(key)) return;
                var values=item.Array(key);
                Check(values!=null && values.Count<=1024);
                foreach (object value in values)
                {
                    Check(value is string && notes.Count<50000);
                    notes.Add(new BreakdownNote {ScanId=id,Position=notes.Count>0 && notes[notes.Count-1].ScanId==id?
                        notes[notes.Count-1].Position+1:1,Text=(string)value});
                }
            }
            internal BreakdownOverview Summary(JsonFields row)
            {
                if (row==null) return null;
                foreach (string key in row.Keys) Check(Array.IndexOf(SummaryKeys,key)>=0);
                AddNotes(0,row,"PerfHints");
                return new BreakdownOverview {
                    StartFileTime=NumberText(row,"StartTime",true),EndFileTime=NumberText(row,"EndTime",true),
                    RealTimeScans=CountOf(row,"RealTimeScans"),OnDemandScans=CountOf(row,"OnDemandScans"),
                    FileScans=CountOf(row,"FileScans"),ProcessScans=CountOf(row,"ProcessScans"),SkipScanCount=CountOf(row,"SkipScanCount"),
                    RealTimeTicks=NumberText(row,"RealTimeScansDuration",true),OnDemandTicks=NumberText(row,"OnDemandScansDuration",true),
                    FileTicks=NumberText(row,"FileScansDuration",true),ProcessTicks=NumberText(row,"ProcessScansDuration",true),
                    MaxScanTicks=NumberText(row,"MaxScanDuration",true),MedianScanTicks=NumberText(row,"MedianScanDuration",true)};
            }
            void Examples(int parent,List<object> rows)
            {
                if (rows==null) return;
                int index=0;
                foreach (object value in rows)
                {
                    var r=value as JsonFields;
                    Check(r!=null && scans.Count<75000);
                    foreach (string key in r.Keys) Check(Array.IndexOf(provider==null?Details:ProviderScan,key)>=0);
                    var item=new BreakdownScan {
                        Id=scans.Count+1,GroupId=parent,Position=++index,
                        ScanType=r.Text("ScanType"),Reason=r.Text("Reason"),SkipReason=r.Text("SkipReason"),
                        Path=r.Text("Path"),ProcessPath=r.Text("ProcessPath"),ProcessName=r.Text("ProcessName"),
                        Image=r.Text("Image"),ProcessId=provider==null?CountOf(r,"ProcessId"):null,
                        StartFileTime=NumberText(r,"StartTime",false),EndFileTime=NumberText(r,"EndTime",false),
                        Ticks=NumberText(r,"Duration",false)};
                    item.State=ScanStatus(item.ScanType,item.SkipReason);
                    scans.Add(item);
                    if (provider==null) AddNotes(item.Id,r,"Comments");
                    else item.ProcessId=provider.Add(item.Id,r);
                }
            }

            internal void Branch(int parent,JsonFields data,int depth)
            {
                Check(depth<=16);
                string[] names=parent==0?Roots:Children;
                Examples(parent,data.Array(names[4]));
                for (int k=0;k<4;k++)
                {
                    var list=data.Array(names[k]);
                    if (list==null) continue;
                    int index=0;
                    foreach (object value in list)
                    {
                        var r=value as JsonFields;
                        Check(r!=null && groups.Count<50000);
                        string label=provider!=null && k==1?"Process":Labels[k];
                        foreach (string key in r.Keys)
                            Check(key==label || Array.IndexOf(Stats,key)>=0 || Array.IndexOf(Children,key)>=0);
                        var group=new BreakdownGroup {
                            Id=groups.Count+1,ParentId=parent,Position=++index,Dimension=Kinds[k],Sections=Provided(r,Children),
                            Label=r.Text(label),Count=Number(r,"Count",UInt32.MaxValue),
                            TotalTicks=NumberText(r,"TotalDuration",false),MinTicks=NumberText(r,"MinDuration",false),
                            MeanTicks=NumberText(r,"AverageDuration",false),MedianTicks=NumberText(r,"MedianDuration",false),
                            MaxTicks=NumberText(r,"MaxDuration",false)};
                        groups.Add(group);
                        Branch(group.Id,r,depth+1);
                    }
                }
            }
        }

        public static ScanBreakdown Import(BreakdownScope scope,string[] documents)
        {
            Check(scope.Format!="Platform");
            return Analyze(scope,documents,null,null,null);
        }
        public static ScanBreakdown ImportPlatform(BreakdownScope scope,string[] documents,int[] warnings,string version,string hash)
        {
            Check(scope.Format=="Platform" && warnings!=null && warnings.Length==4);
            return Analyze(scope,documents,warnings,version,hash);
        }
        static ScanBreakdown Analyze(BreakdownScope scope,string[] documents,int[] warnings,string version,string hash,TrialEvidence trials=null)
        {
            bool platform=warnings!=null,etl=scope.Format=="ETL" || platform;
            Check(documents.Length==(etl?4:1));
            var tree=new Collector();
            if (platform) tree.provider=new PlatformData();
            var root=new JsonFields();
            long size=0;
            for (int i=0;i<documents.Length;i++)
            {
                string json=documents[i];
                Check(json!=null && (size+=json.Length)<=33554432L);
                var part=new FeedDocument(new StringReader(json)).NativeBreakdown(platform);
                if (platform)
                {
                    Check(warnings[i]>=0 && !part.ContainsKey("DuplicateStartWarnings"));
                    part.Add("DuplicateStartWarnings",new JsonNumber(warnings[i].ToString(CultureInfo.InvariantCulture)));
                }
                foreach(string key in part.Keys) Check(Array.IndexOf(Roots,key)>=0 || key=="Overview" || key=="DuplicateStartWarnings");
                if (etl)
                {
                    Check(part.Count==4 && part.ContainsKey(Roots[i]) && part.Array("TopScans")!=null &&
                        part.Map("Overview")!=null && part.ContainsKey("DuplicateStartWarnings"));
                }
                if (part.ContainsKey("Overview")) Check(part.Map("Overview")!=null);
                tree.queries.Add(new BreakdownQuery {Name=etl?Kinds[i]:"Raw",DuplicateStartWarnings=CountOf(part,"DuplicateStartWarnings")});
                foreach (string key in part.Keys)
                {
                    if (key=="DuplicateStartWarnings") continue;
                    if (root.ContainsKey(key)) Check(Equivalent(root[key],part[key]));
                    else root.Add(key,part[key]);
                }
            }
            scope.Sections=Provided(root,Roots);
            var view=new ScanBreakdown {Scope=scope,Queries=tree.queries.ToArray(),Overview=tree.Summary(root.Map("Overview"))};
            tree.Branch(0,root,0);
            view.Groups=tree.groups.ToArray();
            view.Scans=tree.scans.ToArray();
            view.Notes=tree.notes.ToArray();
            if (platform) view.Provider=tree.provider.Finish(version,hash);
            view.TrialLink=trials;
            view.Validate();
            view.ValidateTrials(false);
            return view;
        }

        public static ScanBreakdown Restore(string json)
        {
            Check(json!=null && json.Length<=67108864);
            var result=new FeedDocument(new StringReader(json)).SavedBreakdown();
            result.Validate();
            result.ValidateTrials(true);
            return result;
        }
    }
}
