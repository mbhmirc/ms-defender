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

        // A path seen in either list is established for both. Reopening the
        // projection alone leaves a third possibility: a path in the run
        // directory that was never matched. Only the original inventory can
        // determine whether an untimed or skipped row for that path belonged.
        sealed class WorkloadPaths : IDisposable
        {
            const string HelperName=@"\DEFENDER-WORKLOAD-HELPER.EXE";
            readonly string marker,baseHash,helperHash;
            readonly long count;
            readonly bool helper;
            readonly HashSet<string> known=new HashSet<string>(StringComparer.Ordinal);
            readonly HashSet<string> hashes;
            readonly System.Security.Cryptography.SHA256 sha;
            string root;

            public WorkloadPaths(string folder,long count,bool helper,PSObject inventory)
            {
                marker=@"\"+folder+@"\";
                this.count=count;
                this.helper=helper;
                if (inventory==null) return;
                // The PowerShell join checked the sorted inventory digest.
                // Keep its individual path tokens out of the investigation.
                Check(IO.Integer(inventory,"Version",1)==1);
                baseHash=LoadDigest(inventory,"RootHash");
                helperHash=IO.Str(inventory,"HelperHash",64,false);
                hashes=new HashSet<string>(StringComparer.Ordinal);
                foreach(object item in IO.ArrayOf(inventory,"PathHashes",Int32.MaxValue)) {
                    var value=item as string;
                    Check(value!=null && ReplayHash(value) && hashes.Add(value));
                }
                Check(hashes.Count==count && (helper?ReplayHash(helperHash):helperHash==""));
                sha=System.Security.Cryptography.SHA256.Create();
            }
            public void Dispose() { if (sha!=null) sha.Dispose(); }

            string Digest(string path)
            {
                return BitConverter.ToString(sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes(path))).Replace("-","");
            }

            string Parent(string path)
            {
                int cut=path==null?-1:path.IndexOf(marker,StringComparison.Ordinal);
                if (cut<2 || path.LastIndexOf(marker,StringComparison.Ordinal)!=cut) return null;
                string parent=path.Substring(0,cut+marker.Length-1);
                return path==parent+HelperName?null:parent;
            }

            public int Collect(object[] rows,object[] hits,bool deep)
            {
                var files=new HashSet<string>(StringComparer.Ordinal);
                int prior=0;
                foreach(object item in hits) {
                    var hit=IO.Obj(item);
                    LoadFields(hit,deep?7:5);
                    int rank=(int)IO.Integer(hit,"Rank",rows.Length);
                    Check(rank>prior);
                    prior=rank;
                    var row=IO.Obj(rows[rank-1]);
                    string target=IO.Str(row,deep?"Target":"TargetPath",32767,false);
                    string name=LoadPath(target),parent=Parent(name);
                    Check(parent!=null && IO.Str(hit,"File",32767,false)==LoadLeaf(target));
                    if (root==null) {
                        root=parent;
                        if (sha!=null) Check(Digest(root)==baseHash && (!helper || Digest(root+HelperName)==helperHash));
                    }
                    Check(parent==root && (sha==null || hashes.Contains(Digest(name))));
                    known.Add(name);
                    files.Add(name);
                }
                Check(known.Count<=count);
                return files.Count;
            }

            public bool? Member(string name)
            {
                if (name==null) return false;
                if (known.Contains(name)) return true;
                if (known.Count==count) return false;
                string parent=Parent(name);
                if (parent==null || (root!=null && root!=parent)) return false;
                if (sha==null) return null;
                return Digest(parent)==baseHash && hashes.Contains(Digest(name));
            }

            public bool Helper(string path)
            {
                return helper && path!=null && (root!=null?path==root+HelperName:sha!=null && Digest(path)==helperHash);
            }

            public void CheckHelpers(PSObject report,PSObject evidence)
            {
                LoadFields(evidence,5);
                Check(IO.Str(evidence,"Method",64,false)==(helper?"Recorded path digest":"No helper requested"));
                int same=0,other=0,unresolved=0;
                if (report.Properties["TopProcesses"]!=null && IO.Get(report,"TopProcesses")!=null) {
                    foreach(object item in IO.ArrayOf(report,"TopProcesses",100000)) {
                        var proc=IO.Obj(item);
                        string name=proc.Properties["ProcessPath"]==null?null:IO.Str(proc,"ProcessPath",32767,true);
                        if (String.IsNullOrEmpty(name) && proc.Properties["Process"]!=null) name=IO.Str(proc,"Process",32767,true);
                        if (!String.Equals(LoadLeaf(name),"defender-workload-helper.exe",StringComparison.OrdinalIgnoreCase)) continue;
                        string path=LoadPath(name);
                        if (!helper) other++;
                        else if (path==null) unresolved++;
                        else if (Helper(path)) same++;
                        else other++;
                    }
                }
                long supplied=IO.Integer(evidence,"ThisRun",100000);
                Check(supplied+IO.Integer(evidence,"Other",100000)==same+other &&
                    IO.Integer(evidence,"Unresolved",100000)==unresolved);
                if (root!=null || sha!=null || !helper) Check(supplied==same);
            }
        }

        static Action CheckLoadRows(PSObject section,object[] input,object[] matches,bool deep,
            long start,long from,long until,long span,WorkloadPaths paths,HashSet<string> excluded)
        {
            int index=0,helpers=0;
            long total=0;
            string[] keys={"OtherTarget","MissingTime","OutsideWindow","Skipped","Unconfirmed"};
            int[] certain=new int[keys.Length],possible=new int[keys.Length];
            var pending=new List<KeyValuePair<string,int>>();
            for(int i=0;i<input.Length;i++) {
                var row=IO.Obj(input[i]);
                string target=IO.Str(row,deep?"Target":"TargetPath",32767,true);
                string name=LoadPath(target);
                bool? member=paths.Member(name);
                if (member==false) { certain[0]++; continue; }
                double? offset=RecordedNumber(row,deep?"OffsetMs":"StartUnixMs");
                bool missing=!offset.HasValue || (!deep && offset!=Math.Floor(offset.Value));
                double ms=offset.GetValueOrDefault()-(deep?0:start);
                long at=(long)Math.Round(ms*10000.0);
                string kind=IO.Str(row,deep?"Type":"ScanType",512,true);
                string skip=Convert.ToString(IO.Get(row,deep?"Skip":"SkipReason"),CultureInfo.InvariantCulture);
                string state=ScanStatus(kind,skip);
                double? duration=RecordedNumber(row,"DurationMs");
                int reason=missing?1:ms<0 || at<from || at>=until || at>=span?2:
                    state=="Skipped"?3:state!="Measured" || !(duration>=0.0001)?4:0;
                if (!member.HasValue) {
                    // Unknown membership cannot explain a missing eligible
                    // hit. That row must belong to another target.
                    if (reason==0) { certain[0]++; excluded.Add(name); }
                    else pending.Add(new KeyValuePair<string,int>(name,reason));
                    continue;
                }
                if (reason!=0) { certain[reason]++; continue; }
                Check(index<matches.Length);
                var hit=IO.Obj(matches[index++]);
                Check(IO.Integer(hit,"Rank",input.Length)==i+1 &&
                    (deep?IO.Str(row,"State",16,false)=="Measured":
                        (row.Properties["ScanState"]==null || IO.Str(row,"ScanState",16,false)=="Measured")));
                long time=LoadTicks(hit,"DurationMs");
                Check(LoadTicks(hit,"OffsetMs")==at && time==LoadTicks(row,"DurationMs"));
                string process=IO.Str(row,deep?"Process":"ProcessPath",32767,true);
                bool same=paths.Helper(LoadPath(process));
                if (same) helpers++;
                if (deep) {
                    Check(at==LoadTicks(row,"OffsetMs") && IO.Str(hit,"Type",512,true)==kind &&
                        IO.Str(hit,"Process",32767,false)==LoadLeaf(process) && Object.Equals(IO.Get(hit,"Helper"),same));
                    checked { total+=time; }
                } else {
                    Check(at==(IO.Integer(row,"StartUnixMs",253402300799999L)-start)*10000L &&
                        IO.Str(hit,"Process",32767,true)==IO.Str(row,"ProcessImage",32767,true));
                }
            }
            Check(index==matches.Length);
            if (deep) {
                Check(IO.Integer(section,"HelperScans",matches.Length)==helpers && LoadTicks(section,"TotalMs")==total);
            } else {
                Check(IO.Str(section,"Verdict",64,false)==(matches.Length==0?"Inconclusive":"Generated files observed"));
                Check(IO.Integer(IO.Obj(IO.Get(section,"Helper")),"MatchedScans",matches.Length)==helpers);
            }
            // Wait for both lists. An eligible nonhit in either list rules
            // out membership for all other observations of that path.
            return delegate {
                foreach(var item in pending) {
                    if (excluded.Contains(item.Key)) certain[0]++;
                    else { possible[0]++; possible[item.Value]++; }
                }
                var rejected=IO.Obj(IO.Get(section,"Rejected"));
                for(int i=0;i<keys.Length;i++) {
                    long n=IO.Integer(rejected,keys[i],input.Length);
                    Check(n>=certain[i] && n<=certain[i]+possible[i]);
                }
            };
        }

        // The standard reader may lack overview counts or individual times.
        // Recompute coverage and interval totals with the same missing-value
        // rules as Get-DefenderScanProfile. The platform reader checks its
        // per-family overview, caller IDs and timestamps separately.
        static void NativeLinkedProfile(PSObject p,PSObject link,ReplayProfile result,object[] rows)
        {
            long threshold=IO.Integer(link,"ReplayMinDurationMs",900000);
            bool limited=IO.Get(p,"RequestedLimit")!=null;
            int limit=limited?(int)IO.Integer(p,"RequestedLimit",100000):0;
            Check(!limited || (limit>0 && rows.Length<=limit));
            long? total=IO.Get(p,"ReportedTotal")==null?null:(long?)IO.Integer(p,"ReportedTotal",39999999996L);
            long? skipped=IO.Get(p,"ReportedSkipped")==null?null:(long?)IO.Integer(p,"ReportedSkipped",9999999999L);
            var durations=new List<long>();
            var edges=new Dictionary<long,int>();
            long sum=0;
            result.SourceRows=rows.Length;
            foreach(object item in rows) {
                var row=IO.Obj(item);
                string status=ScanStatus(IO.Str(row,"Type",512,false),IO.Str(row,"Skip",512,false));
                long? length=IO.Get(row,"DurationMs")==null?null:(long?)LoadTicks(row,"DurationMs");
                string state=status=="Skipped"?"Skipped":status=="Measured" && length.HasValue?"Measured":"Unknown";
                Check(IO.Str(row,"State",16,false)==state);
                double? offset=RecordedNumber(row,"OffsetMs");
                Check(offset.HasValue || IO.Get(row,"OffsetMs")==null);
                long at=(long)Math.Round(offset.GetValueOrDefault()*10000.0);
                Check(!offset.HasValue || (Math.Abs(offset.Value)<=900719925474.0991 && at/10000.0==offset));
                if (state=="Skipped") result.Skipped++;
                else if (state=="Unknown") result.Unknown++;
                else {
                    durations.Add(length.Value);
                    sum+=length.Value;
                    Check(sum<=9007199254740991L);
                    if (offset.HasValue) {
                        result.Timed++;
                        long end=at+length.Value;
                        if (!edges.ContainsKey(at)) edges[at]=0;
                        if (!edges.ContainsKey(end)) edges[end]=0;
                        edges[at]++;
                        edges[end]--;
                    }
                }
            }
            result.Measured=durations.Count;
            result.Untimed=result.Measured-result.Timed;
            bool mismatch=total<rows.Length || skipped<result.Skipped || skipped>total-result.Measured;
            result.Coverage=mismatch?"Count mismatch":!total.HasValue?
                (limited && rows.Length>=limit?"Limit reached":"Ranked sample"):
                total!=rows.Length || threshold>0 || (skipped.HasValue && skipped!=result.Skipped)?"Partial":"All reported rows";
            FinishReplay(result,durations,edges,sum);
            CompareProfile(p,result,true);
        }

        // A digest-linked investigation can be an ordinary audit with no
        // generator inventory. Its native profile still has to reconcile.
        public static void ValidateNativeLink(PSObject report)
        {
            var meta=IO.Obj(IO.Get(report,"ReportMetadata"));
            var link=IO.Obj(IO.Get(report,"TraceLink"));
            var profile=IO.Obj(IO.Get(report,"ScanProfile"));
            Check(IO.Str(meta,"Kind",32,false)=="Investigation" && IO.Str(link,"Method",64,false)=="Recording SHA-256" &&
                IO.Str(profile,"Clock",32,false)=="Trace start" && IO.Get(link,"MatchedRanks")==null &&
                LoadDigest(meta,"RecordingSha256")==LoadDigest(link,"RecordingSha256") &&
                Object.Equals(IO.Get(profile,"RequestedLimit"),IO.Get(link,"ReplayScanLimit")) &&
                LoadTicks(profile,"SpanMs")==LoadTicks(link,"TraceSpanMs"));
            LoadDigest(link,"AuditSha256");
            LoadDigest(link,"ReplaySha256");
            var result=new ReplayProfile {
                StartUnixMs=IO.Integer(profile,"StartUnixMs",253402300799999L),
                StartRemainderTicks=profile.Properties["StartRemainderTicks"]==null || IO.Get(profile,"StartRemainderTicks")==null?
                    0:IO.Integer(profile,"StartRemainderTicks",9999),
                SpanMs=IO.Real(profile,"SpanMs",false).Value,Clock="Trace start"
            };
            VerifyLinkClock(report,meta,link,result);
            NativeLinkedProfile(profile,link,result,IO.ArrayOf(profile,"Rows",100000));
        }

        public static void ValidateWorkloadReport(PSObject report)
        {
            ValidateWorkloadReport(report,null);
        }

        public static void ValidateWorkloadReport(PSObject report,PSObject inventory)
        {
            var meta=IO.Obj(IO.Get(report,"ReportMetadata"));
            var link=IO.Obj(IO.Get(report,"TraceLink"));
            var load=IO.Obj(IO.Get(report,"LoadEvidence"));
            var replay=IO.Obj(IO.Get(report,"LoadReplay"));
            var profile=IO.Obj(IO.Get(report,"ScanProfile"));
            LoadFields(load,18);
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
            string mode=IO.Str(load,"Mode",16,false);
            Check((String.Equals(mode,"Mixed",StringComparison.OrdinalIgnoreCase) ||
                String.Equals(mode,helper?"NativeExe":"PowerShell",StringComparison.OrdinalIgnoreCase)) && IO.Get(load,"CustomScan") is bool);
            if (meta.Properties["SyntheticWorkloadMode"]!=null)
                Check(String.Equals(IO.Str(meta,"SyntheticWorkloadMode",16,false),mode,StringComparison.OrdinalIgnoreCase));
            if (meta.Properties["CustomScanRequested"]!=null)
                Check(Object.Equals(IO.Get(meta,"CustomScanRequested"),IO.Get(load,"CustomScan")));
            if (meta.Properties["AttributionStatus"]!=null)
                Check(IO.Str(meta,"AttributionStatus",64,false)==IO.Str(load,"Verdict",64,false));
            IO.Integer(load,"Children",Int32.MaxValue);
            IO.Integer(load,"Bytes",9007199254740991L);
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
                IO.Get(link,"MatchedRanks")==null && LoadTicks(link,"TraceSpanMs")==span &&
                Object.Equals(IO.Get(profile,"RequestedLimit"),IO.Get(link,"ReplayScanLimit")));
            var ranked=IO.ArrayOf(report,"TopScanContexts",100000);
            var rows=IO.ArrayOf(profile,"Rows",100000);
            var result=new ReplayProfile {
                StartUnixMs=origin,StartRemainderTicks=fraction,SpanMs=span/10000.0,Clock="Trace start"
            };
            VerifyLinkClock(report,meta,link,result);
            if (link.Properties["ReplaySource"]==null) NativeLinkedProfile(profile,link,result,rows);
            var initial=LoadMatches(load,ranked.Length);
            var expanded=LoadMatches(replay,rows.Length);
            using(var paths=new WorkloadPaths(folder,count,helper,inventory)) {
                paths.Collect(ranked,initial,false);
                int distinct=paths.Collect(rows,expanded,true);
                Check(IO.Integer(replay,"DistinctFiles",expanded.Length)==distinct);
                paths.CheckHelpers(report,IO.Obj(IO.Get(load,"Helper")));
                var excluded=new HashSet<string>(StringComparer.Ordinal);
                var checkInitial=CheckLoadRows(load,ranked,initial,false,start,(left-start)*10000L,(right-start)*10000L,duration*10000000L,paths,excluded);
                var checkExpanded=CheckLoadRows(replay,rows,expanded,true,origin,(left-origin)*10000L-fraction,(right-origin)*10000L-fraction,span,paths,excluded);
                checkInitial();
                checkExpanded();
            }
        }
    }
}
