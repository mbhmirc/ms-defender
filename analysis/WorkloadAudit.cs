// A joined report omits the private path list. Reconcile what was retained
// against the ranked observations and the separate replay timeline. Never
// open an imported path or treat a supplied hash as proof of authenticity.
namespace DefenderEvidence
{
    using System.Management.Automation;
    using IO=DefenderEvidence.FileIoTrace;

    public sealed partial class ScanBreakdown
    {
        static void LoadFields(PSObject item,int count)
        {
            foreach (var member in item.Properties) {
                Check(member is PSNoteProperty && --count>=0);
            }
            Check(count==0);
        }

        static long LoadTicks(PSObject row,string field)
        {
            double value=IO.Real(row,field,false).Value;
            double ticks=Math.Round(10000.0*value);
            Check(ticks<=9007199254740991L && ticks/10000.0==value);
            return (long)ticks;
        }

        static string LoadPath(string path)
        {
            if (String.IsNullOrEmpty(path)) return null;
            path=path.Replace('/','\\');
            if (path.StartsWith(@"\\?\",StringComparison.Ordinal)) path=path.Substring(4);
            if (!System.Text.RegularExpressions.Regex.IsMatch(path,@"\A[A-Za-z]:\\") || path.Substring(2).Contains(":") ||
                path.Contains(@"\\") || path.EndsWith(@"\",StringComparison.Ordinal) || path.Contains(@"\.\") ||
                path.Contains(@"\..\") || path.EndsWith(@"\.",StringComparison.Ordinal) ||
                path.EndsWith(@"\..",StringComparison.Ordinal)) return null;
            return path.ToUpperInvariant();
        }

        static string LoadLeaf(string name)
        {
            if (name==null) return "";
            return name.Substring(1+Math.Max(name.LastIndexOf('/'),name.LastIndexOf('\\')));
        }

        static object[] LoadMatches(PSObject section,int examined)
        {
            var rows=IO.ArrayOf(section,"Matches",examined);
            var rejected=IO.Obj(IO.Get(section,"Rejected"));
            long sum=rows.Length;
            foreach(string k in new[]{"OtherTarget","MissingTime","OutsideWindow","Skipped","Unconfirmed"})
                sum+=IO.Integer(rejected,k,examined);
            LoadFields(rejected,5);
            Check(sum==examined && IO.Integer(section,"Examined",examined)==examined &&
                IO.Integer(section,"MatchedCount",examined)==rows.Length);
            return rows;
        }

        static string LoadDigest(PSObject obj,string name)
        {
            string value=IO.Str(obj,name,64,false).ToUpperInvariant();
            Check(ReplayHash(value));
            return value;
        }

        static void CheckLoadRows(PSObject section,object[] input,string folder,bool helper,bool deep,
            long start,long from,long until,long span,ref string root,HashSet<string> files)
        {
            int prior=0,helpers=0;
            long total=0;
            string marker=@"\"+folder+@"\";
            var matches=LoadMatches(section,input.Length);
            foreach(object item in matches) {
                var hit=IO.Obj(item);
                LoadFields(hit,deep?7:5);
                int rank=(int)IO.Integer(hit,"Rank",input.Length);
                Check(rank>prior);
                prior=rank;
                var row=IO.Obj(input[rank-1]);
                string target=IO.Str(row,deep?"Target":"TargetPath",32767,false);
                string normalized=LoadPath(target);
                int cut=normalized==null?-1:normalized.IndexOf(marker,StringComparison.Ordinal);
                Check(cut>=2 && normalized.LastIndexOf(marker,StringComparison.Ordinal)==cut);
                string parent=normalized.Substring(0,cut+marker.Length-1);
                if (root==null) root=parent;
                Check(parent==root && normalized!=parent+@"\DEFENDER-WORKLOAD-HELPER.EXE" &&
                    IO.Str(hit,"File",32767,false)==LoadLeaf(target));
                string kind=IO.Str(row,deep?"Type":"ScanType",512,true);
                string skip=Convert.ToString(IO.Get(row,deep?"Skip":"SkipReason"),CultureInfo.InvariantCulture);
                Check(ScanStatus(kind,skip)=="Measured" &&
                    (deep?IO.Str(row,"State",16,false)=="Measured":
                        (row.Properties["ScanState"]==null || IO.Str(row,"ScanState",16,false)=="Measured")));
                long at=LoadTicks(hit,"OffsetMs"),time=LoadTicks(hit,"DurationMs");
                Check(at>=from && at<until && at<span && time>0 && time==LoadTicks(row,"DurationMs"));
                string process=IO.Str(row,deep?"Process":"ProcessPath",32767,true);
                bool same=helper && LoadPath(process)==parent+@"\DEFENDER-WORKLOAD-HELPER.EXE";
                if (same) helpers++;
                if (deep) {
                    Check(at==LoadTicks(row,"OffsetMs") && IO.Str(hit,"Type",512,true)==kind &&
                        IO.Str(hit,"Process",32767,false)==LoadLeaf(process) && Object.Equals(IO.Get(hit,"Helper"),same));
                    checked { total+=time; }
                    files.Add(normalized);
                } else {
                    long epoch=IO.Integer(row,"StartUnixMs",253402300799999L);
                    Check(at==(epoch-start)*10000L && IO.Str(hit,"Process",32767,true)==IO.Str(row,"ProcessImage",32767,true));
                }
            }
            if (deep) {
                Check(IO.Integer(section,"DistinctFiles",matches.Length)==files.Count &&
                    IO.Integer(section,"HelperScans",matches.Length)==helpers && LoadTicks(section,"TotalMs")==total);
            } else {
                Check(IO.Str(section,"Verdict",64,false)==(matches.Length==0?"Inconclusive":"Generated files observed"));
                Check(IO.Integer(IO.Obj(IO.Get(section,"Helper")),"MatchedScans",matches.Length)==helpers);
            }
        }

        public static void ValidateWorkloadReport(PSObject report)
        {
            var meta=IO.Obj(IO.Get(report,"ReportMetadata"));
            var link=IO.Obj(IO.Get(report,"TraceLink"));
            var load=IO.Obj(IO.Get(report,"LoadEvidence"));
            var replay=IO.Obj(IO.Get(report,"LoadReplay"));
            var profile=IO.Obj(IO.Get(report,"ScanProfile"));
            LoadFields(replay,9);
            Check(IO.Str(meta,"Kind",32,false)=="Investigation" && Object.Equals(IO.Get(meta,"SyntheticWorkload"),true) &&
                Object.Equals(IO.Get(load,"CleanupVerified"),true) && IO.Get(load,"NativeHelper") is bool &&
                IO.Str(link,"Method",64,false)=="Recording SHA-256" && IO.Str(profile,"Clock",32,false)=="Trace start" &&
                LoadDigest(meta,"RecordingSha256")==LoadDigest(link,"RecordingSha256") &&
                LoadDigest(load,"InventorySha256")==LoadDigest(replay,"InventorySha256") &&
                IO.Str(profile,"Coverage",64,false)==IO.Str(replay,"Coverage",64,false));
            LoadDigest(link,"AuditSha256");
            LoadDigest(link,"ReplaySha256");
            string folder=IO.Str(load,"Folder",64,false).ToUpperInvariant();
            Check(System.Text.RegularExpressions.Regex.IsMatch(folder,@"\ADEFENDERWORKLOAD_[0-9A-F]{32}\z"));
            bool helper=(bool)IO.Get(load,"NativeHelper");
            long count=IO.Integer(load,"Files",Int32.MaxValue);
            long start=IO.Integer(meta,"RecordingStartUnixMs",253402300799999L);
            long duration=IO.Integer(meta,"RecordDuration",86400);
            long origin=IO.Integer(profile,"StartUnixMs",253402300799999L);
            long fraction=IO.Integer(profile,"StartRemainderTicks",9999);
            long span=LoadTicks(profile,"SpanMs");
            long begin=IO.Integer(load,"StartMs",253402300799999L),end=IO.Integer(load,"EndMs",253402300799999L);
            long left=Math.Max(start,begin),right=Math.Min(start+duration*1000L,end);
            Check(start>0 && duration>0 && origin>0 && span>0 && begin>0 && end>begin && count>0 &&
                IO.Integer(load,"OverlapMs",86400000)==Math.Max(0L,right-left) &&
                RecordedNumber(link,"WorkloadStartMs")==begin-origin-fraction/10000.0 &&
                RecordedNumber(link,"WorkloadEndMs")==end-origin-fraction/10000.0 &&
                RecordedNumber(link,"RequestedStartMs")==start-origin-fraction/10000.0 &&
                RecordedNumber(link,"RequestedEndMs")==start-origin-fraction/10000.0+1000*duration &&
                LoadTicks(link,"TraceSpanMs")==span);
            string root=null;
            var files=new HashSet<string>(StringComparer.Ordinal);
            var ranked=IO.ArrayOf(report,"TopScanContexts",100000);
            var rows=IO.ArrayOf(profile,"Rows",100000);
            Check(IO.Integer(profile,"SourceRows",100000)==rows.Length);
            CheckLoadRows(load,ranked,folder,helper,false,start,(left-start)*10000L,(right-start)*10000L,duration*10000000L,ref root,files);
            CheckLoadRows(replay,rows,folder,helper,true,origin,(left-origin)*10000L-fraction,(right-origin)*10000L-fraction,span,ref root,files);
            Check(files.Count<=count);
        }
    }
}
