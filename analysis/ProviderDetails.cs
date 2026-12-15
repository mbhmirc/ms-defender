namespace DefenderEvidence
{
    // Only on explicit platform replay. A row is keyed by a scan appearance.
    // The target PID and the caller PID can refer to different processes.
    public sealed class BreakdownProvider
    {
        public string ReaderVersion,ReaderSha256;
        public BreakdownThread[] Rows;
        public BreakdownActivity[] Activities;
        public BreakdownMessage[] Messages;
    }
    public sealed class BreakdownThread
    {
        public int ScanId;
        public long ThreadId;
        public long? ScannedProcessId;
        public string CallerIdToken,ScannedProcessIdPath,Type,Flags,ResourceType;
    }
    public sealed class BreakdownActivity
    {
        public int Id,ScanId,Position;
        public string Kind,ScanType,Path,ProcessPath,Name,Message;
        public string StartFileTime,EndFileTime,Ticks;
    }
    public sealed class BreakdownMessage
    {
        public int ActivityId,Position;
        public string Text;
    }

    internal sealed partial class FeedDocument
    {
        internal BreakdownProvider ReadProvider()
        {
            Space();
            if (Peek()=='n') {Literal("null");return null;}
            var result=new BreakdownProvider();
            var seen=new HashSet<string>();
            Require('{');
            do
            {
                string key=Field();
                if (!seen.Add(key)) throw Invalid();
                switch (key)
                {
                    case "ReaderVersion":result.ReaderVersion=Quoted(64);break;
                    case "ReaderSha256":result.ReaderSha256=Quoted(64);break;
                    case "Rows":result.Rows=ReviewList<BreakdownThread>(75000,true);break;
                    case "Activities":result.Activities=ReviewList<BreakdownActivity>(100000,true);break;
                    case "Messages":result.Messages=ReviewList<BreakdownMessage>(100000,true);break;
                    default:throw Invalid();
                }
            } while (More('}'));
            if (seen.Count!=5) throw Invalid();
            return result;
        }
    }

    public sealed partial class ScanBreakdown
    {
        public BreakdownProvider Provider;
        static readonly string[] ProviderScan={"ScanType","Reason","SkipReason","Path","ProcessPath","ProcessId","Image",
            "ScannedProcessId","ScannedProcessIdPath","Type","Flags","ResourceType","ThreadId","StartTime","EndTime","Duration","Extra"};
        static readonly string[] SubScan={"ScanType","Path","ProcessPath","StartTime","EndTime","Duration"};
        static readonly string[] SubOperation={"Name","Message","StartTime","EndTime","Duration","Debug"};

        sealed class PlatformData
        {
            readonly List<BreakdownThread> rows=new List<BreakdownThread>();
            readonly List<BreakdownActivity> activities=new List<BreakdownActivity>();
            readonly List<BreakdownMessage> messages=new List<BreakdownMessage>();

            internal long? Add(int scanId,JsonFields item)
            {
                // -1 appeared on real recordings with a process path but no usable PID.
                // Keep the native integer spelling distinct from an absent field.
                long? caller=null;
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
                rows.Add(new BreakdownThread {
                    ScanId=scanId,ThreadId=Number(item,"ThreadId",UInt32.MaxValue),CallerIdToken=token,
                    ScannedProcessId=CountOf(item,"ScannedProcessId"),ScannedProcessIdPath=item.Text("ScannedProcessIdPath"),
                    Type=item.Text("Type"),Flags=item.Text("Flags"),ResourceType=item.Text("ResourceType")});
                var extra=item.Array("Extra");
                Check(extra!=null && extra.Count<=4096);
                int position=0;
                foreach(object obj in extra)
                {
                    var r=obj as JsonFields;
                    Check(r!=null && activities.Count<100000);
                    bool scan=r.ContainsKey("ScanType");
                    foreach(string name in r.Keys) Check(Array.IndexOf(scan?SubScan:SubOperation,name)>=0);
                    var part=new BreakdownActivity {
                        Id=activities.Count+1,ScanId=scanId,Position=++position,Kind=scan?"Scan":"Operation",
                        ScanType=r.Text("ScanType"),Path=r.Text("Path"),ProcessPath=r.Text("ProcessPath"),
                        Message=r.Text("Message"),Name=r.Text("Name"),StartFileTime=NumberText(r,"StartTime",false),
                        EndFileTime=NumberText(r,"EndTime",false),Ticks=NumberText(r,"Duration",false)};
                    activities.Add(part);
                    if (r.ContainsKey("Debug"))
                    {
                        var details=r.Array("Debug");
                        Check(details!=null && details.Count<=1024);
                        int i=0;
                        foreach(object line in details)
                        {
                            Check(line is string && messages.Count<100000);
                            messages.Add(new BreakdownMessage {ActivityId=part.Id,Position=++i,Text=(string)line});
                        }
                    }
                }
                return caller;
            }
            internal BreakdownProvider Finish(string version,string hash)
            {
                return new BreakdownProvider {ReaderVersion=version,ReaderSha256=hash,Rows=rows.ToArray(),
                    Activities=activities.ToArray(),Messages=messages.ToArray()};
            }
        }

        void ValidateProvider()
        {
            if (Scope.Format!="Platform") {Check(Provider==null);return;}
            var p=Provider;
            Check(p!=null && p.Rows.Length==Scans.Length);
            Check(p.ReaderSha256!=null && p.ReaderSha256.Length==64);
            foreach(char ch in p.ReaderSha256) Check((ch>='0'&&ch<='9')||(ch>='A'&&ch<='F'));
            Version version;
            Check(Version.TryParse(p.ReaderVersion,out version) && version.Revision>=0 && version.ToString()==p.ReaderVersion);
            for (int i=0;i<p.Rows.Length;i++)
            {
                var r=p.Rows[i];
                Check(r.ScanId==i+1 && Scans[i].ProcessName==null);
                var caller=Scans[i].ProcessId;
                if (caller==null) Check(r.CallerIdToken==null || r.CallerIdToken=="-1" || r.CallerIdToken=="0");
                else Check(caller>0 && r.CallerIdToken==caller.Value.ToString(CultureInfo.InvariantCulture));
                ValidateText(r.ScannedProcessIdPath,false);
                ValidateText(r.Type,false);ValidateText(r.Flags,false);ValidateText(r.ResourceType,false);
            }
            foreach (var note in Notes) Check(note.ScanId==0);
            int last=0,position=0;
            for (int i=0;i<p.Activities.Length;i++)
            {
                var a=p.Activities[i];
                Check(a.Id==i+1 && a.ScanId>0 && a.ScanId>=last && a.ScanId<=Scans.Length);
                if (a.ScanId!=last) position=0;
                Check(a.Position==++position && position<=4096);
                last=a.ScanId;
                var parent=Scans[last-1];
                long start=TimeValue(a.StartFileTime),end=TimeValue(a.EndFileTime);
                Check(end-start==TickValue(a.Ticks) && start>=TimeValue(parent.StartFileTime) && end<=TimeValue(parent.EndFileTime));
                if (a.Kind=="Scan")
                {
                    Check(a.Name==null && a.Message==null && !String.IsNullOrEmpty(a.ScanType));
                    ValidateText(a.ScanType,true);ValidateText(a.Path,false);ValidateText(a.ProcessPath,false);
                }
                else
                {
                    Check(a.Kind=="Operation" && a.ScanType==null && a.Path==null && a.ProcessPath==null);
                    ValidateText(a.Name,false);ValidateText(a.Message,true);
                }
            }
            last=position=0;
            foreach(var m in p.Messages)
            {
                Check(m.ActivityId>0 && m.ActivityId>=last && m.ActivityId<=p.Activities.Length &&
                    p.Activities[m.ActivityId-1].Kind=="Operation");
                if (last!=m.ActivityId) position=0;
                Check(m.Position==++position && position<=1024);
                last=m.ActivityId;
                ValidateText(m.Text,true);
            }
        }
    }
}
