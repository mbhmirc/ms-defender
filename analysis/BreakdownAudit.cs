namespace DefenderEvidence
{
    public sealed partial class ScanBreakdown
    {
        static void ValidateText(string text,bool required)
        {
            if (text==null) { Check(!required);return; }
            Check(text.Length<=32767);
            foreach (char ch in text) if (Char.IsControl(ch)) Check(ch=='\r'||ch=='\n'||ch=='\t');
        }

        static long TickValue(string value)
        {
            long ticks;
            Check(Int64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out ticks)
                && value==ticks.ToString(CultureInfo.InvariantCulture));
            return ticks;
        }
        static long TimeValue(string value)
        {
            long time=TickValue(value);
            Check(time<=2650467743999999999L);
            return time;
        }

        const int FileBit=1,ProcessBit=2,ExtensionBit=4,FolderBit=8,ScanBit=16,Full=31;
        static int Coverage(string value)
        {
            if (value=="None") return 0;
            Check(value!=null && value.Length<64);
            int mask=0;
            foreach(string name in value.Split('|'))
            {
                int i=Array.IndexOf(Kinds,name);
                Check(i>=0 && mask<(1<<i));
                mask|=1<<i;
            }
            return mask;
        }
        static void Bounded(int? value,int first,int last)
        { Check(value>=first && value<=last); }

        void ValidateScope()
        {
            var s=Scope;
            bool etl=s.Format=="ETL" || s.Format=="Platform";
            bool timed=s.Format=="TrialETL",file=etl||timed;
            Check(file || s.Format=="Raw" || s.Format=="TrialRaw");
            Check(!String.IsNullOrEmpty(s.FileName) && s.FileName.Length<=512 &&
                s.FileName.EndsWith(file?".etl":".json",StringComparison.OrdinalIgnoreCase));
            foreach(char ch in s.FileName) Check(!Char.IsControl(ch) && ch!='/' && ch!='\\' && ch!=':');
            Check(s.Sha256!=null && s.Sha256.Length==64);
            foreach(char ch in s.Sha256) Check((ch>='0' && ch<='9') || (ch>='A' && ch<='F'));
            Check(s.Bytes>=1 && s.Bytes<=(file?2147483648L:33554432L));
            Check(Queries.Length==(etl?4:1));
            for(int i=0;i<Queries.Length;i++)
            {
                Check(Queries[i].Name==(etl?Kinds[i]:"Raw"));
                Check(!file || Queries[i].DuplicateStartWarnings.HasValue);
            }
            int supplied=Coverage(s.Sections);
            Check(supplied!=0 || Overview!=null);
            if (etl)
            {
                Check(supplied==Full && Overview!=null);
                Bounded(s.TopN,1,100); Bounded(s.Nested,1,25); Bounded(s.ScansPerGroup,1,25);
                Bounded(s.PathDepth,1,8); Bounded(s.MinDurationMs,0,900000);
            }
            else if (timed)
            {
                Bounded(s.TopN,1,50000);
                Check(s.Nested==null && s.ScansPerGroup==null && s.PathDepth==null && s.MinDurationMs==0);
            }
            else Check(s.TopN==null && s.Nested==null && s.ScansPerGroup==null && s.PathDepth==null && s.MinDurationMs==null);
        }

        // Native medians truncate the average of the middle two ticks. The
        // samples, when provided, are a descending prefix. Require a possible
        // completion with exactly the supplied extrema, median and total.
        static bool Possible(BreakdownGroup row,List<long> prefix)
        {
            long length=row.Count,low=TickValue(row.MinTicks),high=TickValue(row.MaxTicks);
            long median=TickValue(row.MedianTicks),total=TickValue(row.TotalTicks);
            int k=prefix==null?0:prefix.Count;
            if (k==0) { prefix=new List<long> {high}; k=1; }
            long edge=prefix[k-1];
            if (prefix[0]!=high || k>length || (k==length && edge!=low)) return false;
            if (length==1) return low==median && median==high && high==total;
            if (length==2) return low+(decimal)high==total && median==total/2;
            decimal known=0;
            foreach(long v in prefix) known+=v;
            long left=(length-1)/2,right=length/2;
            for (int extra=0;extra<=(left==right?0:1);extra++)
            {
                // With neither middle rank fixed, the closest pair permits
                // the widest range of sums on the two sides.
                decimal a=k>left?prefix[(int)left]:median+(decimal)extra;
                decimal z=2m*median+extra-a;
                if (a<z || a>high || z<low || (left==right && a!=z)) continue;
                if (k>right && z!=prefix[(int)right]) continue;
                if (k<=left && a>edge) continue;
                long upper=Math.Max(0,left-k),lower=Math.Max(0,length-1-Math.Max(k,right+1));
                decimal fixedPart=known+(k<=left?a:0)+(left!=right && k<=right?z:0)+(k<length?low:0);
                if (fixedPart+upper*a+lower*(decimal)low<=total &&
                    fixedPart+upper*(decimal)edge+lower*Math.Min(z,edge)>=total) return true;
            }
            return false;
        }

        static void ValidateFamily(long? count,string ticks,long maximum)
        {
            if (ticks==null) return;
            long total=TickValue(ticks);
            if (count.HasValue) Check(total<=count.Value*(decimal)maximum);
        }

        static string PathText(string value)
        { return value.Replace('/','\\').Trim('\\'); }
        static bool Within(string file,string folder)
        {
            return file.StartsWith(folder,StringComparison.OrdinalIgnoreCase) &&
                (folder.Length==file.Length || file[folder.Length]=='\\');
        }
        static string NextFolder(string previous,string raw,ref long expanded)
        {
            string segment=PathText(raw);
            if (segment.Length==0) return previous;
            if (String.IsNullOrEmpty(previous)) return segment;
            // Windows can return the entire path as the final folder label.
            if (segment.IndexOf('\\')>=0 && Within(segment,previous)) return segment;
            Check(!raw.StartsWith("\\",StringComparison.Ordinal) && !raw.StartsWith("/",StringComparison.Ordinal)
                && !(segment.Length>1 && segment[1]==':'));
            Check(previous.Length+1+segment.Length<=32767);
            // A long prefix can be shared by thousands of small child records.
            // Account for expanded text before allocating any joined names.
            expanded+=previous.Length+1+segment.Length;
            Check(expanded<=16777216L);
            return previous+"\\"+segment;
        }
        static void CheckFile(Owner owner,string file)
        {
            if (String.IsNullOrEmpty(file)) return;
            if (owner.folder!=null) Check(Within(PathText(file),owner.folder));
            if (owner.extension==null) return;
            int first=Math.Max(file.LastIndexOf('/'),file.LastIndexOf('\\'))+1;
            // An alternate data stream or a provider label has ambiguous suffix semantics.
            if (file.IndexOf(':',first)>=0) return;
            int at=file.LastIndexOf('.');
            string suffix=at>=first && at+1<file.Length?file.Substring(at):"";
            Check(String.Equals(suffix,owner.extension,StringComparison.OrdinalIgnoreCase)
                || (at==first && owner.extension.Length==0));
        }

        sealed class ExamplesByFamily
        {
            readonly long[] counts=new long[4];
            readonly decimal[] totals=new decimal[4];
            long skipped;
            internal void Add(BreakdownOverview o,BreakdownScan s,long value,long maximum)
            {
                if (o==null) return;
                if (s.State=="Skipped" && o.SkipScanCount.HasValue) Check(++skipped<=o.SkipScanCount.Value);
                int i;
                long? count;
                string total;
                switch(s.ScanType)
                {
                    case "FileScan":i=0;count=o.FileScans;total=o.FileTicks;break;
                    case "ProcessScan":i=1;count=o.ProcessScans;total=o.ProcessTicks;break;
                    case "OnDemandScan":i=2;count=o.OnDemandScans;total=o.OnDemandTicks;break;
                    case "RealTimeScan":i=3;count=o.RealTimeScans;total=o.RealTimeTicks;break;
                    default:return;
                }
                if (count.HasValue) Check(++counts[i]<=count.Value);
                if (total==null) return;
                totals[i]+=value;
                decimal remaining=TickValue(total)-totals[i];
                Check(remaining>=0 && (!count.HasValue || remaining<=(count.Value-counts[i])*(decimal)maximum));
            }
        }

        // Separate ledgers for each kind of sibling. The same operations can
        // appear in several dimensions and in the example list simultaneously.
        sealed class Slice
        {
            int position;
            long previous=Int64.MaxValue,count;
            decimal duration;
            bool seenMinimum,seenMaximum;
            HashSet<string> labels;

            internal void Add(int rank,int? limit,long units,long total,long low,long high,string label,BreakdownGroup parent)
            {
                Check(rank==++position && (!limit.HasValue || position<=limit.Value) && total<=previous);
                previous=total;
                if (label!=null)
                {
                    if (labels==null) labels=new HashSet<string>(StringComparer.Ordinal);
                    Check(labels.Add(label));
                }
                if (parent==null) return;
                long min=TickValue(parent.MinTicks),max=TickValue(parent.MaxTicks);
                Check(low>=min && high<=max);
                count+=units; duration+=total;
                seenMinimum|=low==min;
                seenMaximum|=high==max;
                if (count==parent.Count) Check(seenMinimum && seenMaximum);
                long remaining=parent.Count-count;
                decimal unreported=TickValue(parent.TotalTicks)-duration;
                Check(remaining>=0 && remaining*(decimal)min<=unreported && unreported<=remaining*(decimal)max);
            }
        }

        sealed class Owner
        {
            internal BreakdownGroup row;
            internal int allowed,depth,folders;
            internal bool pathRoot;
            internal string folder,extension;
            internal List<long> examples;
            readonly Slice[] parts=new Slice[5];
            int category=-1;
            internal Slice Part(int i)
            {
                Check(i>=category && (allowed & (1<<i))!=0);
                category=i;
                return parts[i]??(parts[i]=new Slice());
            }
        }

        void Validate()
        {
            ValidateScope();
            ValidateProvider();
            long start=0,end=2650467743999999999L,maximum=Int64.MaxValue;
            if (Overview!=null)
            {
                var o=Overview;
                Check((o.StartFileTime==null)==(o.EndFileTime==null));
                if (o.StartFileTime!=null)
                {
                    start=TimeValue(o.StartFileTime);
                    end=TimeValue(o.EndFileTime);
                    Check(start<=end);
                }
                if (o.MaxScanTicks!=null) maximum=TickValue(o.MaxScanTicks);
                if (o.MaxScanTicks!=null) Check(maximum<=end-start);
                else maximum=end-start;
                if (o.MedianScanTicks!=null) Check(TickValue(o.MedianScanTicks)<=maximum);
                ValidateFamily(o.RealTimeScans,o.RealTimeTicks,maximum);
                ValidateFamily(o.OnDemandScans,o.OnDemandTicks,maximum);
                ValidateFamily(o.FileScans,o.FileTicks,maximum);
                ValidateFamily(o.ProcessScans,o.ProcessTicks,maximum);
                Check(o.StartFileTime!=null || o.RealTimeScans!=null || o.OnDemandScans!=null || o.FileScans!=null ||
                    o.ProcessScans!=null || o.SkipScanCount!=null || o.MaxScanTicks!=null || o.MedianScanTicks!=null ||
                    o.RealTimeTicks!=null || o.OnDemandTicks!=null || o.FileTicks!=null || o.ProcessTicks!=null ||
                    (Notes.Length>0 && Notes[0].ScanId==0));
            }
            // The provider filters rankings by their total duration. It does
            // not remove short operations from a qualifying group's statistics.
            long threshold=10000L*(Scope.MinDurationMs??0);
            long expanded=0;
            var owners=new Owner[Groups.Length+1];
            owners[0]=new Owner {allowed=Coverage(Scope.Sections)};
            int last=0;
            for (int id=1;id<=Groups.Length;id++)
            {
                var g=Groups[id-1];
                Check(g.Id==id && g.ParentId>=0 && g.ParentId<id && g.Count>0);
                while (last>g.ParentId) last=owners[last].row.ParentId;
                Check(last==g.ParentId);
                last=id;
                var parent=owners[g.ParentId];
                int kind=Array.IndexOf(Kinds,g.Dimension);
                Check(kind>=0 && kind<4 && parent.depth<16);
                ValidateText(g.Label,true);
                int children=Coverage(g.Sections);
                int possible=ScanBit;
                bool pathRoot=kind==3 && (g.ParentId==0 || parent.pathRoot);
                if (pathRoot) possible=Full;
                else if (kind==3) possible|=FolderBit;
                else if (g.ParentId==0)
                {
                    if (kind==0) possible|=ProcessBit;
                    if (kind==1) possible|=FileBit|ExtensionBit|FolderBit;
                    if (kind==2) possible|=FileBit|ProcessBit|FolderBit;
                }
                Check((children & ~possible)==0);
                int folders=kind==3?parent.folders+1:0;
                Check(!Scope.PathDepth.HasValue || folders<=Scope.PathDepth.Value);
                long total=TickValue(g.TotalTicks),low=TickValue(g.MinTicks),high=TickValue(g.MaxTicks);
                long median=TickValue(g.MedianTicks),mean=TickValue(g.MeanTicks);
                Check(total>=threshold && mean==total/g.Count && low<=mean && mean<=high && low<=median && median<=high);
                Check(high<=maximum && high<=end-start);
                Check(high+(g.Count-1)*(decimal)low<=total && total<=low+(g.Count-1)*(decimal)high);
                int? limit=g.ParentId==0 || pathRoot?Scope.TopN:Scope.Nested;
                parent.Part(kind).Add(g.Position,limit,g.Count,total,low,high,g.Label,parent.row);
                if (parent.row!=null && parent.row.Count==g.Count) Check(parent.row.MedianTicks==g.MedianTicks);
                if (kind==0) CheckFile(parent,g.Label);
                owners[id]=new Owner {
                    row=g,depth=parent.depth+1,folders=folders,pathRoot=pathRoot,allowed=children,
                    folder=kind==3?NextFolder(parent.folder,g.Label,ref expanded):parent.folder,
                    extension=kind==2?g.Label:parent.extension};
            }

            last=0;
            var families=new ExamplesByFamily();
            for (int id=1;id<=Scans.Length;id++)
            {
                var s=Scans[id-1];
                Check(s.Id==id && s.GroupId>=last && s.GroupId<=Groups.Length);
                var parent=owners[s.GroupId];
                if (last!=s.GroupId) families=new ExamplesByFamily();
                last=s.GroupId;
                foreach(string text in new[]{s.ScanType,s.Reason,s.SkipReason,s.Path,s.ProcessPath,s.ProcessName,s.Image})
                    ValidateText(text,false);
                Check(s.State==ScanStatus(s.ScanType,s.SkipReason));
                long first=TimeValue(s.StartFileTime),final=TimeValue(s.EndFileTime),ticks=TickValue(s.Ticks);
                Check(first>=start && final<=end && final-first==ticks && ticks<=maximum && ticks>=threshold);
                parent.Part(4).Add(s.Position,s.GroupId==0?Scope.TopN:Scope.ScansPerGroup,1,ticks,ticks,ticks,null,parent.row);
                families.Add(Overview,s,ticks,maximum);
                if (parent.row!=null)
                {
                    CheckFile(parent,s.Path);
                    if (parent.examples==null) parent.examples=new List<long>();
                    parent.examples.Add(ticks);
                }
                for (var context=parent.row;context!=null;context=owners[context.ParentId].row)
                {
                    string value=context.Dimension=="File"?s.Path:context.Dimension=="Process"?s.ProcessPath:null;
                    if (!String.IsNullOrEmpty(value) && context.Label.Length>0) Check(value==context.Label);
                }
            }

            for (int id=1;id<owners.Length;id++) Check(Possible(owners[id].row,owners[id].examples));

            int position=0;
            last=0;
            foreach (var note in Notes)
            {
                Check(note.ScanId>=last && note.ScanId<=Scans.Length && (note.ScanId!=0 || Overview!=null));
                if (last!=note.ScanId) position=0;
                Check(note.Position==++position && position<=1024);
                ValidateText(note.Text,true);
                last=note.ScanId;
            }
        }
    }
}
