// An optional one-query projection for repeated or wide ETL replay.
// Only the signed Windows reader supplies these documents. Keep ranked,
// nested and chronological output separate, without re-reading the trace.
#if DEFENDER_REPLAY
namespace DefenderReplay
#else
namespace DefenderEvidence
#endif
{
    public sealed class ReplaySummary
    {
        public ReplayGroup[] TopFiles,TopProcesses,TopExtensions,TopPaths;
        public ReplayExample[] TopScans;
        public Dictionary<string,object> Overview;
        public ReplayProfile ScanProfile;
    }

    public sealed class ReplayGroup
    {
        public string Path,ProcessPath,Extension;
        public long Count,TotalDuration,AverageDuration,MinDuration,MedianDuration,MaxDuration;
        public ReplayExample[] Scans;
    }

    public sealed class ReplayExample
    {
        public string Path,ProcessPath,Image,ProcessName,ScanType,Reason,SkipReason;
        public long? ProcessId;
        public long StartTime,Duration;
        public string[] Comments;
    }

    public sealed class ReplayPoint
    {
        public double OffsetMs,DurationMs;
        public string State,Type,Skip,Target,Process,Reason,CallerIdToken,PidSource;
        public long? Pid,ScannedProcessId;
        public long ThreadId;
    }

    public sealed class ReplayProfile
    {
        public ReplayPoint[] Rows;
        public int SourceRows,Measured,Timed,Untimed,Unknown,Skipped,RequestedLimit;
        public long ReportedTotal,ReportedSkipped,StartUnixMs,StartRemainderTicks;
        public string Coverage,Clock;
        public double SpanMs;
        public double? TotalMs,BusyMs,OverlapMs,P50Ms,P95Ms,P99Ms;
        public int? PeakParallel;
    }

    public sealed partial class ScanBreakdown
    {
        // Use the same calculations for new and reopened platform replays.
        // Ranked examples nested under an extension are not extra requests.
        static readonly string[] Families={"RealTimeScan","OnDemandScan","FileScan","ProcessScan"};

        static long OverviewNumber(Dictionary<string,object> data,string key,long limit)
        {
            object value;
            Check(data.TryGetValue(key,out value) && value is long && (long)value>=0 && (long)value<=limit);
            return (long)value;
        }

        static long RequestTicks(double ms)
        {
            Check(ms>=0 && ms<=864000000.0);
            long ticks=(long)Math.Round(ms*10000.0);
            Check(ms==ticks/10000.0);
            return ticks;
        }

        static ReplayProfile MeasureReplay(Dictionary<string,object> overview,ReplayPoint[] rows,int limit,int threshold)
        {
            long first=OverviewNumber(overview,"StartTime",2650467743999999999L);
            long last=OverviewNumber(overview,"EndTime",2650467743999999999L);
            Check(last>=first && last-first<=8640000000000L);
            long max=overview.ContainsKey("MaxScanDuration")?OverviewNumber(overview,"MaxScanDuration",last-first):last-first;
            if (overview.ContainsKey("MedianScanDuration")) OverviewNumber(overview,"MedianScanDuration",max);
            Check(rows.Length<=limit && limit>=1 && limit<=100000 && threshold>=0 && threshold<=900000);
            var profile=new ReplayProfile {
                Rows=rows,SourceRows=rows.Length,Clock="Trace start",RequestedLimit=limit,
                StartUnixMs=first/10000L-11644473600000L,StartRemainderTicks=first%10000L,
                SpanMs=(last-first)/10000.0,ReportedSkipped=OverviewNumber(overview,"SkipScanCount",UInt32.MaxValue)
            };
            var ticks=new List<long>();
            var edges=new Dictionary<long,int>();
            var observed=new long[Families.Length];
            var durations=new long[Families.Length];
            bool partial=threshold>0,mismatch=false;
            long previous=max,sum=0;
            foreach(ReplayPoint point in rows)
            {
                long begin=RequestTicks(point.OffsetMs),duration=RequestTicks(point.DurationMs),end=begin+duration;
                Check(end<=last-first && duration<=previous && duration>=threshold*10000L);
                previous=duration;
                int family=Array.IndexOf(Families,point.Type);
                if (family<0) partial=true;
                else
                {
                    observed[family]++;
                    durations[family]+=duration;
                }
                string status=ScanStatus(point.Type,point.Skip);
                Check(point.State==(status=="Unspecified"?"Unknown":status));
                if (point.State=="Skipped") profile.Skipped++;
                else if (point.State!="Measured") profile.Unknown++;
                else
                {
                    sum+=duration;
                    Check(sum<=9007199254740991L);
                    ticks.Add(duration);
                    if (!edges.ContainsKey(begin)) edges.Add(begin,0);
                    if (!edges.ContainsKey(end)) edges.Add(end,0);
                    edges[begin]++;
                    edges[end]--;
                }
            }
            profile.Measured=profile.Timed=ticks.Count;
            for(int i=0;i<Families.Length;i++)
            {
                string key=Families[i]+"s";
                long count=OverviewNumber(overview,key,UInt32.MaxValue);
                profile.ReportedTotal+=count;
                long missing=count-observed[i];
                if (missing<0) mismatch=true;
                if (missing>0) partial=true;
                if (!overview.ContainsKey(key+"Duration"))
                {
                    if (count>0) partial=true;
                    continue;
                }
                long remainder=OverviewNumber(overview,key+"Duration",Int64.MaxValue)-durations[i];
                if (remainder<0 || remainder>missing*(decimal)max) mismatch=true;
            }
            mismatch|=profile.ReportedTotal<rows.Length || profile.ReportedSkipped<profile.Skipped ||
                profile.ReportedSkipped>profile.ReportedTotal-ticks.Count;
            partial|=rows.Length<profile.ReportedTotal || profile.Skipped!=profile.ReportedSkipped;
            profile.Coverage=mismatch?"Count mismatch":partial?"Partial":"All reported rows";
            return FinishReplay(profile,ticks,edges,sum);
        }

        static ReplayProfile FinishReplay(ReplayProfile profile,List<long> ticks,Dictionary<long,int> edges,long sum)
        {
            if (ticks.Count==0) return profile;
            var timeline=new long[edges.Count];
            edges.Keys.CopyTo(timeline,0);
            Array.Sort(timeline);
            long previous=0;
            int active=0,peak=0;
            long busy=0,overlap=0;
            foreach(long at in timeline)
            {
                if (active>0) busy+=at-previous;
                if (active>1) overlap+=at-previous;
                active+=edges[at];
                peak=Math.Max(peak,active);
                previous=at;
            }
            profile.TotalMs=sum/10000.0;
            if (profile.Timed>0)
            {
                profile.BusyMs=busy/10000.0;
                profile.OverlapMs=overlap/10000.0;
                profile.PeakParallel=peak;
            }
            ticks.Sort();
            profile.P50Ms=ticks[(ticks.Count-1)/2]/10000.0;
            profile.P95Ms=ticks[(ticks.Count*95-1)/100]/10000.0;
            profile.P99Ms=ticks[(ticks.Count*99-1)/100]/10000.0;
            return profile;
        }

        sealed class ProfileBuilder
        {
            ReplayPoint[] points;
            readonly int requested,minimumMs;
            internal readonly long First,Last,Max,Threshold;
            readonly int top,nested;
            readonly ReplaySummary result=new ReplaySummary();

            internal ProfileBuilder(JsonFields header,int limit,int ranks,int examples,int minimum)
            {
                top=ranks;
                nested=examples;
                Threshold=10000L*minimum;
                Check(header!=null);
                var overview=new Dictionary<string,object>(StringComparer.Ordinal);
                foreach(string key in header.Keys)
                {
                    Check(Array.IndexOf(SummaryKeys,key)>=0);
                    if (key=="PerfHints")
                    {
                        var hints=header.Array(key);
                        Check(hints!=null && hints.Count<=1024);
                        foreach(object value in hints) ValidateText(value as string,true);
                        overview.Add(key,hints.ToArray());
                    }
                    else overview.Add(key,Number(header,key,Int64.MaxValue));
                }
                result.Overview=overview;
                First=Number(header,"StartTime",2650467743999999999L);
                Last=Number(header,"EndTime",2650467743999999999L);
                Check(Last>=First && Last-First<=8640000000000L);
                Max=header.ContainsKey("MaxScanDuration")?Number(header,"MaxScanDuration",Last-First):Last-First;
                if (header.ContainsKey("MedianScanDuration")) Number(header,"MedianScanDuration",Max);
                requested=limit;
                minimumMs=minimum;
            }

            // Provider text may contain literal commands or file names. It is
            // converted to data only. Do not query or open any referenced path.
            static string FieldText(JsonFields item,string key)
            {
                string text=item.Text(key);
                ValidateText(text,false);
                return text;
            }
            static string ImageLeaf(string path)
            {
                if (String.IsNullOrEmpty(path) || path.StartsWith("pid",StringComparison.Ordinal)) return null;
                return path.Substring(1+Math.Max(path.LastIndexOf('\\'),path.LastIndexOf('/')));
            }
            static void AddLine(List<string> lines,string text)
            {
                ValidateText(text,true);
                Check(lines.Count<4096);
                lines.Add(text);
            }
            static string[] NotesFor(JsonFields item,long first,long last,bool keep)
            {
                var extras=item.Array("Extra");
                Check(extras!=null && extras.Count<=4096);
                if (extras.Count==0) return null;
                var lines=new List<string>();
                // Sort chronologically, preserving source order at equal times.
                var ordered=new SortedDictionary<long,List<JsonFields>>();
                foreach (object value in extras)
                {
                    var r=value as JsonFields;
                    Check(r!=null);
                    long at=Number(r,"StartTime",last);
                    long end=Number(r,"EndTime",last);
                    Check(at>=first && end-at==Number(r,"Duration",last-first));
                    bool scan=r.ContainsKey("ScanType");
                    foreach(string name in r.Keys)
                    {
                        Check(Array.IndexOf(scan?SubScan:SubOperation,name)>=0);
                        if (name!="StartTime" && name!="EndTime" && name!="Duration" && name!="Debug") FieldText(r,name);
                    }
                    if (r.ContainsKey("Debug"))
                    {
                        var notes=r.Array("Debug");
                        Check(notes!=null && notes.Count<=1024);
                        foreach(object entry in notes) ValidateText(entry as string,true);
                    }
                    Check(scan?!String.IsNullOrWhiteSpace(r.Text("ScanType")):r.Text("Message")!=null);
                    if (!keep) continue;
                    List<JsonFields> bucket;
                    if (!ordered.TryGetValue(at,out bucket)) ordered.Add(at,bucket=new List<JsonFields>());
                    bucket.Add(r);
                }
                foreach(var bucket in ordered.Values) foreach(JsonFields r in bucket)
                {
                    string length=NumberText(r,"Duration",false);
                    if (r.ContainsKey("ScanType"))
                    {
                        string detail=r.Text("Path")??r.Text("ProcessPath")??"Internal operation";
                        AddLine(lines,r.Text("ScanType")+" "+detail+" lasted "+length);
                    }
                    else
                    {
                        AddLine(lines,"Expensive operation \""+r.Text("Message")+"\" started at "+
                            NumberText(r,"StartTime",false)+" lasted "+length);
                        var notes=r.Array("Debug");
                        if (notes==null) continue;
                        foreach(string note in notes)
                            if (note.IndexOf("error",StringComparison.OrdinalIgnoreCase)>=0 ||
                                note.EndsWith("is NOT trusted",StringComparison.Ordinal) ||
                                note.StartsWith("Not trusted, ",StringComparison.Ordinal) ||
                                note.Contains("Result of ValidateTrust")) AddLine(lines,note);
                    }
                }
                return keep?lines.ToArray():null;
            }

            // Preserve the original caller token even when the ordinary
            // command would fall back to the scanned process identifier.
            ReplayExample Scan(JsonFields item,int index,long previous,bool root)
            {
                Check(item!=null);
                foreach(string key in item.Keys) Check(Array.IndexOf(ProviderScan,key)>=0);
                string type=FieldText(item,"ScanType");
                string skip=FieldText(item,"SkipReason")??"";
                Check(!String.IsNullOrEmpty(type));
                long begin=Number(item,"StartTime",Last);
                long end=Number(item,"EndTime",Last);
                long duration=Number(item,"Duration",Max);
                Check(begin>=First && end-begin==duration && duration<=previous && (!root || duration>=Threshold));
                long thread=Number(item,"ThreadId",UInt32.MaxValue);
                long? caller=null,target=CountOf(item,"ScannedProcessId");
                string token=null;
                if (item.ContainsKey("ProcessId"))
                {
                    var value=item.Value("ProcessId") as JsonNumber;
                    Check(value!=null);
                    if (value.IsNegativeOne) token="-1";
                    else
                    {
                        caller=value.Unsigned(UInt32.MaxValue);
                        token=caller.Value.ToString(CultureInfo.InvariantCulture);
                        if (caller==0) caller=null;
                    }
                }
                long? pid=caller??(target>0?target:null);
                string reason=FieldText(item,"Reason")??"";
                string file=FieldText(item,"Path"),process=FieldText(item,"ProcessPath");
                string image=FieldText(item,"Image")??ImageLeaf(process);
                string name=!String.IsNullOrEmpty(image) && caller.HasValue?
                    image+" ("+caller.Value.ToString(CultureInfo.InvariantCulture)+")":null;
                ValidateText(name,false);
                var notes=NotesFor(item,begin,end,root && index<top);
                if (root)
                {
                    string state=ScanStatus(type,skip);
                    if (state=="Unspecified") state="Unknown";
                    points[index]=new ReplayPoint {
                        OffsetMs=(begin-First)/10000.0,DurationMs=duration/10000.0,State=state,Type=type,Skip=skip,
                        Target=String.IsNullOrEmpty(file)?null:file,Reason=reason,
                        Process=String.IsNullOrEmpty(process)?(String.IsNullOrEmpty(image)?name:image):process,
                        Pid=pid,PidSource=caller.HasValue?"Caller":pid.HasValue?"Target":"Unavailable",
                        CallerIdToken=token,ThreadId=thread,ScannedProcessId=target};
                }
                return new ReplayExample {ScanType=type,SkipReason=skip,Path=file,ProcessPath=process,
                    ProcessId=caller,Image=image,ProcessName=name,StartTime=begin,Duration=duration,Comments=notes,Reason=reason};
            }

            ReplayGroup[] Groups(List<object> set,int kind)
            {
                Check(set!=null && set.Count<=top);
                string key=kind==1?"Process":Labels[kind];
                var list=new ReplayGroup[set.Count];
                for(int i=0;i<list.Length;i++)
                {
                    var row=set[i] as JsonFields;
                    Check(row!=null);
                    foreach(string part in row.Keys) Check(part==key || Array.IndexOf(Stats,part)>=0 ||
                        (kind==2 && part=="Scans") || (kind==3 && part=="Folder"));
                    if (row.ContainsKey("Folder")) Check(row.Array("Folder")!=null && row.Array("Folder").Count==0);
                    var group=new ReplayGroup();
                    list[i]=group;
                    string value=FieldText(row,key);
                    Check(value!=null);
                    if (kind==2) group.Extension=value;
                    else if (kind==1) group.ProcessPath=value;
                    else group.Path=value;
                    group.Count=Number(row,"Count",UInt32.MaxValue);
                    group.TotalDuration=Number(row,"TotalDuration",Int64.MaxValue);
                    group.MinDuration=Number(row,"MinDuration",Max);
                    group.MaxDuration=Number(row,"MaxDuration",Max);
                    group.AverageDuration=Number(row,"AverageDuration",Max);
                    group.MedianDuration=Number(row,"MedianDuration",Max);
                    Check(group.Count>0 && group.AverageDuration==group.TotalDuration/group.Count &&
                        group.MinDuration<=group.AverageDuration && group.AverageDuration<=group.MaxDuration &&
                        group.MinDuration<=group.MedianDuration && group.MedianDuration<=group.MaxDuration &&
                        group.TotalDuration>=Threshold && (i==0 || list[i-1].TotalDuration>=group.TotalDuration));
                    var prefix=new List<long>();
                    if (kind==2)
                    {
                        var samples=row.Array("Scans");
                        Check(samples!=null && samples.Count<=nested && samples.Count<=group.Count);
                        group.Scans=new ReplayExample[samples.Count];
                        long previous=group.MaxDuration;
                        for(int j=0;j<samples.Count;j++)
                        {
                            var scan=Scan(samples[j] as JsonFields,j,previous,false);
                            Check(scan.Duration>=group.MinDuration);
                            prefix.Add(scan.Duration);
                            previous=scan.Duration;
                            group.Scans[j]=scan;
                        }
                    }
                    var stats=new BreakdownGroup {
                        Count=group.Count,TotalTicks=NumberText(row,"TotalDuration",false),
                        MinTicks=NumberText(row,"MinDuration",false),MaxTicks=NumberText(row,"MaxDuration",false),
                        MedianTicks=NumberText(row,"MedianDuration",false)};
                    Check(Possible(stats,prefix));
                }
                return list;
            }

            internal ReplaySummary Project(JsonFields root,int warnings)
            {
                var set=root.Array("TopScans");
                Check(set!=null && set.Count<=requested && warnings>=0 && (warnings==0 || set.Count>0));
                result.TopScans=new ReplayExample[Math.Min(top,set.Count)];
                points=new ReplayPoint[set.Count];
                long previous=Max;
                for(int i=0;i<set.Count;i++)
                {
                    ReplayExample example=Scan(set[i] as JsonFields,i,previous,true);
                    previous=example.Duration;
                    if (i<top) result.TopScans[i]=example;
                }
                result.ScanProfile=MeasureReplay(result.Overview,points,requested,minimumMs);
                // A browser cannot represent FILETIME as an exact JSON number.
                // Keep both clock boundaries, and any very large total, lossless.
                foreach (string key in SummaryKeys)
                {
                    object value;
                    if (result.Overview.TryGetValue(key,out value) && value is long &&
                        (key=="StartTime" || key=="EndTime" || (long)value>9007199254740991L))
                        result.Overview[key]=((long)value).ToString(CultureInfo.InvariantCulture);
                }
                result.TopFiles=Groups(root.Array("TopFiles"),0);
                result.TopProcesses=Groups(root.Array("TopProcesses"),1);
                result.TopExtensions=Groups(root.Array("TopExtensions"),2);
                result.TopPaths=Groups(root.Array("TopPaths"),3);
                return result;
            }
        }

        public static ReplaySummary ReadReplaySummary(string text,int top,int nested,int limit,int threshold,int warnings)
        {
            Check(!String.IsNullOrEmpty(text) && text.Length<=33554432 && top>=1 && top<=1000 &&
                nested>=1 && nested<=100 && limit>=top && limit<=100000 && threshold>=0 && threshold<=900000);
            var document=new FeedDocument(new StringReader(text));
            JsonFields root=document.NativeSummary();
            Check(root.Count==6);
            foreach(string k in root.Keys) Check(Array.IndexOf(Roots,k)>=0 || k=="Overview");
            var builder=new ProfileBuilder(root.Map("Overview"),limit,top,nested,threshold);
            return builder.Project(root,warnings);
        }
    }

    internal sealed partial class FeedDocument
    {
        internal JsonFields NativeSummary()
        {
            platformKeys=true;
            maxNodes=2200000;
            maxText=16777216;
            return Descriptor();
        }
    }
}
