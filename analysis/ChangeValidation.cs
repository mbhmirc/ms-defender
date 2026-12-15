namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed partial class ChangeSources
    {
        static void Check(bool value,string issue) { SavedLog.Require(value,"change sources "+issue); }
        static object Get(PSObject item,string key)
        {
            return item!=null && item.Properties[key]!=null?SavedLog.Value(item,key):null;
        }
        static void Shape(PSObject item,int length)
        {
            int fields=0;
            if (item!=null) foreach (var p in item.Properties) {
                Check(p is PSNoteProperty,"field type");
                fields++;
            }
            Check(fields==length,"field count");
        }
        static void Shapes(PSObject root,string key,int length)
        {
            foreach (object row in (object[])SavedLog.Value(root,key)) Shape(row as PSObject,length);
        }
        static void Count(PSObject summary,string key,int expected)
        {
            object v=SavedLog.Value(summary,key);
            Check((v is int || v is long) && Convert.ToInt64(v)==expected,"summary counts");
        }
        // The richer optional reader can encounter the same bytes via a
        // different copy. Match the digest and source line instead of IDs.
        sealed class Pair
        {
            internal string Stamp,Boundary;
            internal int Last,Conflicts,Later,MoreOld,MoreNew;
            internal RecordedChange Row;
        }
        sealed class Index
        {
            internal HashSet<string> Complete=new HashSet<string>();
            internal Dictionary<string,int> Lines=new Dictionary<string,int>();
            internal Dictionary<string,List<int>> Expected=new Dictionary<string,List<int>>();
            internal Dictionary<string,Pair> Pairs=new Dictionary<string,Pair>();
            internal Index(PSObject data)
            {
                if (data==null) return;
                var sources=SavedLog.Rows<LogSource>(data,"Sources",4096);
                foreach (var s in sources) if (s.Verified && s.Status!="Duplicate") {
                    if (s.Status=="Parsed") Complete.Add(s.Sha256);
                    Lines.Add(s.Sha256,s.Lines);
                    Expected.Add(s.Sha256,new List<int>());
                }
                foreach (var row in SavedLog.Rows<RecordedChange>(data,"Changes",50000)) {
                    string digest=sources[row.SourceId-1].Sha256;
                    Expected[digest].Add(row.Line);
                    string key=digest+"/"+row.Line;
                    Pairs.Add(key,new Pair{Row=row});
                }
                foreach (object value in (object[])SavedLog.Value(data,"Events")) {
                    PSObject e=value as PSObject;
                    if (Convert.ToInt32(Get(e,"Id"))!=5007) continue;
                    string key=sources[Convert.ToInt32(Get(e,"SourceId"))-1].Sha256+"/"+Get(e,"Line");
                    var pair=Pairs[key];
                    pair.Stamp=Get(e,"Stamp") as string;
                    pair.Boundary=Get(e,"Boundary") as string;
                    pair.Last=Convert.ToInt32(Get(e,"LastLine"));
                    pair.Conflicts=Convert.ToInt32(Get(e,"Conflicts"));
                    if (pair.Boundary=="Separator" || pair.Boundary=="Broken separator") pair.Last--;
                }
            }
        }
        static void CheckSide(ChangeField row,Pair link)
        {
            if (link.Boundary=="Read limit" && row.Line>link.Last) return;
            var pair=link.Row;
            bool old=row.Field=="Old";
            string path=old?pair.OldPath:pair.NewPath;
            int? line=old?pair.OldLine:pair.NewLine;
            string state=old?pair.OldState:pair.NewState;
            Check(state!="Blank" && row.Line<=link.Last &&
                (line==row.Line || (state=="Repeated" && line<row.Line)),"paired field line");
            if (line!=row.Line) {
                Check(row.Line!=(old?pair.NewLine:pair.OldLine),"occupied field position");
                link.Later++;
                if (old) link.MoreOld++; else link.MoreNew++;
            }
            if (path!=null) {
                string prefix=row.Source=="Policy registry"?@"Policies\":@"Defender\";
                Check(path==prefix+row.Setting,"paired setting");
            }
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            var summary=SavedLog.Value(cab,"PolicySummary") as PSObject;
            var bundle=Get(report,"SupportBundle") as PSObject;
            var manifest=Get(cab,"Manifest") as PSObject;
            Shape(data,3);
            Check(Get(data,"Format") as string=="ChangeSources/1" && (bundle!=null || manifest!=null),"source inventory");
            const string pattern=@"MPOperationalEvents\.txt(?:\.bak)?";
            var sources=SavedLog.Sources(data,PerFile,Total,pattern);
            if (bundle!=null) SavedLog.BindAll(sources,report,"Defender state",pattern);
            else SavedLog.Bind(sources,report);
            var expected=new HashSet<string>(StringComparer.Ordinal);
            if (manifest!=null) foreach (var member in (object[])SavedLog.Value(manifest,"Files")) {
                string file=Get(member as PSObject,"File") as string;
                string parser=Get(member as PSObject,"Parser") as string;
                if ((String.Equals(parser,"MPOperationalEvents",StringComparison.OrdinalIgnoreCase) ||
                        String.Equals(parser,"OperationalHistory",StringComparison.OrdinalIgnoreCase)) &&
                    SavedLog.Matches(file,@"(?:[^\\/]+/)*"+pattern) &&
                    !String.IsNullOrEmpty(Get(member as PSObject,"Sha256") as string)) expected.Add(file);
            }
            var events=SavedLog.Rows<ChangeEvent>(data,"Events",MaxEvents);
            var fields=SavedLog.Rows<ChangeField>(cab,"ChangeHistory",MaxFields);
            Shapes(data,"Sources",typeof(LogSource).GetFields().Length);
            Shapes(data,"Events",6);
            Shapes(cab,"ChangeHistory",10);
            var details=new Index(Get(bundle,"OperationalLog") as PSObject);
            var bytes=ExclusionTrail.MemberBytes(cab,report);
            int i=0,k=0,withheld=0,used=0;
            long capacity=0;
            bool limited=false;
            foreach (var s in sources) {
                if (manifest!=null) Check(expected.Remove(s.File),"missing member");
                if (s.Status=="Failed" || s.Status=="Sampled") limited=true;
                Check(s.Lines<=bytes[s.File],"impossible line count");
                int prior=0,start=i,first=k,linked=0;
                long exclusions=0;
                while (i<events.Length && events[i].SourceId==s.Id) {
                    var e=events[i++];
                    Check(e.Line>prior && e.Line<=s.Lines && e.Fields<=fields.Length-k &&
                        (e.Form=="Provider" || e.Form=="Number" || e.Form=="Label"),"header");
                    string clock=e.Timestamp==null?"Absent":OperationalLog.ReadClock(Stamp(e.Timestamp));
                    Check(clock!=null && e.Clock==clock && (e.Form!="Provider" || e.Timestamp!=null) &&
                        (e.Form!="Number" || e.Timestamp==null),"clock");
                    Pair pair;
                    if (details.Pairs.TryGetValue(s.Sha256+"/"+e.Line,out pair)) {
                        Check(e.Form=="Provider" && pair.Stamp==Stamp(e.Timestamp),"event link");
                        linked++;
                    } else Check(e.Form!="Provider" || !details.Complete.Contains(s.Sha256),"missing pair");
                    prior=e.Line;
                    bool old=false,next=false;
                    for (int j=0;j<e.Fields;j++) {
                        var r=fields[k++];
                        Check(r.EventIndex==i && r.SourceId==s.Id && r.EventLine==e.Line && r.Line>prior &&
                            r.Line<=s.Lines && r.Line-e.Line<511 && r.Timestamp==e.Timestamp &&
                            r.File==s.File && r.Copy==s.Copy,"field location");
                        Check((r.Field=="Old" || r.Field=="New") &&
                            (r.Source=="Policy registry" || r.Source=="Local registry"),"field type");
                        if (r.Setting=="Withheld") withheld++;
                        else Check(Reportable(r.Setting),"setting label");
                        capacity+=r.File.Length+r.Setting.Length;
                        if (category.IsMatch(r.Setting)) {
                            Check(Get(cab,"ExclusionTrail") is PSObject,"missing exclusion observations");
                            exclusions+=8192;
                        }
                        if (pair!=null) CheckSide(r,pair);
                        if (r.Field=="Old") old=true; else next=true;
                        prior=r.Line;
                    }
                    if (pair!=null) {
                        string a=pair.Row.OldPath,b=pair.Row.NewPath;
                        Check((old || a==null || pair.Row.OldLine>s.Lines || a.StartsWith(@"Default\",StringComparison.Ordinal)) &&
                            (next || b==null || pair.Row.NewLine>s.Lines || b.StartsWith(@"Default\",StringComparison.Ordinal)),"missing paired registry field");
                        int pending=(pair.Row.OldState=="Repeated" && pair.MoreOld==0?1:0)+
                            (pair.Row.NewState=="Repeated" && pair.MoreNew==0?1:0);
                        Check(pair.Later+pending<=pair.Conflicts,"repeated field count");
                    }
                }
                // The sum of the hidden entry lengths cannot exceed the
                // bytes available in this export, even for repeated entries.
                capacity+=Math.Min(exclusions,bytes[s.File]);
                used+=s.Lines;
                if (s.Status=="Sampled") {
                    Check((s.Limit=="Member line limit" && s.Lines==PerFile) ||
                        (s.Limit=="Combined line limit" && used==Total) ||
                        (s.Limit=="Index size limit" && (i==MaxEvents || k==MaxFields || capacity>=MaxText)),"read limit");
                } else Check(s.Limit==null,"unexpected read limit");
                if (s.Status!="Duplicate" && details.Expected.ContainsKey(s.Sha256)) {
                    // A header at the event cap can be consumed only to
                    // establish that an additional record existed.
                    int last=s.Lines;
                    if (s.Limit=="Index size limit" && i==MaxEvents && prior<last) last--;
                    int expectedLinks=0;
                    foreach (int line in details.Expected[s.Sha256]) if (line<=last) expectedLinks++;
                    Check(linked==expectedLinks,"paired header total");
                    if (s.Status=="Parsed" && details.Complete.Contains(s.Sha256))
                        Check(details.Lines[s.Sha256]==s.Lines,"paired line count");
                }
                Check(s.Attempts==i-start && k-first+s.Attempts+s.Ignored==s.Lines &&
                    s.LongLines+s.Malformed<=s.Ignored && s.ContextOmitted==0 && s.WarningLines==0,"source totals");
            }
            Check(expected.Count==0 && i==events.Length && k==fields.Length,"field totals");
            Count(summary,"ChangeEvents",i);
            Count(summary,"ChangeFieldsShown",k);
            Count(summary,"ChangeWithheld",withheld);
            Check(Object.Equals(Get(summary,"ChangeLimited"),limited),"coverage");
        }
    }
}
