// Private workstation exports. The collected values are separate from calculated
// columns. Wall labels have no time zone. Never merge devices or interpolate gaps.
namespace DefenderEvidence
{
    internal sealed partial class FeedDocument
    {
        internal List<string> WorkstationRow() { return AssessmentCsvRow(); }

        internal JsonFields WorkstationReport()
        {
            maxNodes=3300000;
            maxText=67108864;
            return Descriptor();
        }
    }

    public sealed class StationFile
    {
        public int Id,Bytes,Records,Segments,Flagged,Missing;
        public string FileName,Sha256,Format;
        public string[] Columns;
    }

    public sealed class StationReading
    {
        public int SourceId,Record,Segment,Width;
        public string Marker,Review;
        public string[] Values;
    }

    public sealed class StationWindow
    {
        public int SourceId,Segment,FirstRecord,LastRecord,Flagged;
        public string Boundary,FirstLabel,LastLabel;
    }

    public sealed class StationTrend
    {
        public int SourceId,Segment,Count,Missing,FirstRecord,LastRecord,MinimumRecord,MaximumRecord;
        public string Identity,Metric,Unit,First,Last,Minimum,Maximum,Mean,Change;
        decimal total,first,minimum,maximum,last;

        internal void Add(int row,decimal? value)
        {
            if (!value.HasValue) { Missing++; return; }
            decimal n=value.Value;
            if (Count==0) { first=n; FirstRecord=row; }
            if (Count==0 || n<minimum) { minimum=n; MinimumRecord=row; }
            if (Count==0 || n>maximum) { maximum=n; MaximumRecord=row; }
            last=n; LastRecord=row; Count++; total+=n;
        }

        internal void Finish(bool timed)
        {
            if (Count==0) return;
            First=WorkstationStudy.Show(first);
            Last=WorkstationStudy.Show(last);
            Minimum=WorkstationStudy.Show(minimum);
            Maximum=WorkstationStudy.Show(maximum);
            Mean=WorkstationStudy.Show(total/Count);
            if (timed && Count>1) Change=WorkstationStudy.Show(last-first);
        }
    }

    public sealed class StationGroup
    {
        public int SourceId,Segment,Count,Measured,FirstRecord,LastRecord;
        public string Kind,Identity,Detail,Total,Peak,Unit;
        decimal sum,max;

        internal void Add(int row,decimal? value)
        {
            if (Count++==0) FirstRecord=row;
            LastRecord=row;
            if (!value.HasValue) return;
            decimal n=value.Value;
            if (Measured++==0 || n>max) { max=n; Peak=WorkstationStudy.Show(n); }
            sum+=n;
            Total=WorkstationStudy.Show(sum);
        }
    }

    public sealed partial class WorkstationStudy
    {
        public int Version=1,LogicalProcessors,AvailableWarningMiB,CommitWarningPercent;
        public StationFile[] Sources;
        public StationReading[] Readings;
        public StationWindow[] Windows;
        public StationTrend[] Trends;
        public StationGroup[] Groups;

        internal static readonly CultureInfo Culture=CultureInfo.InvariantCulture;
        static readonly System.Text.RegularExpressions.Regex NumberPattern=Pattern(@"-?[0-9]{1,14}(?:\.[0-9]{1,6})?");
        static readonly System.Text.RegularExpressions.Regex StartPattern=Pattern(@"# start ([0-9-]{10}T[0-9:]{8})  interval [1-9][0-9]{0,5}s");
        static System.Text.RegularExpressions.Regex Pattern(string expression)
        {
            return new System.Text.RegularExpressions.Regex(@"\A"+expression+@"\z",
                System.Text.RegularExpressions.RegexOptions.CultureInvariant);
        }

        internal static string Show(decimal n)
        {
            return Math.Round(n,6,MidpointRounding.AwayFromZero).ToString("0.######",Culture);
        }

        static InvalidDataException Bad(string reason)
        {
            return new InvalidDataException("Invalid workstation data. "+reason);
        }

        sealed class Layout
        {
            internal string Name;
            internal string[] Columns,Units;
            internal int Width;
            internal Layout(string name,int raw,string columns,string units)
            {
                Name=name; Width=raw; Columns=columns.Split(' '); Units=units.Split(' ');
            }
            internal bool Timed { get {return Name!="Events" && Name!="Processes";} }
            // Both upstream writers added trailing fields to existing time series.
            internal bool WidthOk(int width)
            {
                return width==Width || (Name=="Desktop" && width==20) || (Name=="Response" && width==11);
            }
            internal bool Matches(List<string> row)
            {
                if (!WidthOk(row.Count)) return false;
                for (int i=0;i<row.Count;i++) if (row[i]!=Columns[i]) return false;
                return true;
            }
        }

        static readonly Layout[] Layouts={
            new Layout("Memory",26,
                "time os_up_h boot os_build np_mb pp_bytes_mb pp_resident_mb stby_core_mb stby_norm_mb stby_res_mb freezero_mb avail_mb commit_mb commit_limit_mb modified_mb cache_resident_mb drv_resident_mb code_resident_mb ws_total_mb ws_priv_mb handles threads procs pgin_s pgout_s pagefiles commit_pct headroom_mb page_balance_mb",
                "- h - - MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB count count count pages/s pages/s - % MiB MiB"),
            new Layout("Response",14,
                "time probes hung nofg p50_ms p90_ms p99_ms max_ms fg_proc fg_procs_seen cpu_pct pgread_s availmb fgfault hung_pct",
                "- count count count ms ms ms ms - count % reads/s MiB count %"),
            new Layout("Desktop",22,
                "time dwm_pid dwm_up_h os_up_h cpu_pct hot_tid hot_pct pass_per_s p50_ms p90_ms ms_per_pass ms_per_pass_hot private_mb gpu_local_mb gpu_pct handles threads top_windows vis_windows crd_capturing gdi_objects user_objects cpu_cores",
                "- - h h %/core - %/core passes/s ms ms ms ms MiB MiB % count count count count flag count count cores"),
            new Layout("Cpu",24,
                "time machine_pct busy_cores acct_cores proc_total idle_proc dpc isr n_new n_gone n_proc enum_ms top1 top1_pct top2 top2_pct top3 top3_pct top4 top4_pct top5 top5_pct top6 top6_pct host_busy_cores host_gap_cores source_gap_cores host_dpc_cores host_isr_cores",
                "- % cores cores cores cores cores cores count count count ms - %/core - %/core - %/core - %/core - %/core - %/core cores cores cores cores cores"),
            new Layout("Pool",16,
                "time os_up_h os_build tag tag_hex paged_kb np_kb paged_allocs np_allocs sum_paged_mb sum_np_mb pdh_paged_mb pdh_np_mb pdh_paged_resident_mb avail_mb vmmem_mb tag_kb paged_allocs_u32 np_allocs_u32",
                "- h - - - KiB KiB - - MiB MiB MiB MiB MiB MiB MiB KiB count count"),
            new Layout("Processes",7,
                "Name ProcId CpuPct PrivMB WsMB Handles Threads cpu_cores",
                "- - %/core MiB MiB count count cores"),
            new Layout("Events",5,
                "TimeCreated Id ProviderName LevelDisplayName Message",
                "- - - - -")
        };

        public static string Header(string format)
        {
            Layout layout=Array.Find(Layouts,l=>l.Name==format);
            if (layout==null) throw Bad("Unknown format.");
            return String.Join(",",layout.Columns,0,layout.Width);
        }

        // Parsed as wall-clock labels, never converted through the reader's zone.
        static string FixedTime(string label) { return label.Length==19?label+".000":label; }
        static void Clock(string label,bool allowMilliseconds=false)
        {
            DateTime stamp;
            string pattern=allowMilliseconds && label.Length==23?"yyyy-MM-dd HH:mm:ss.fff":"yyyy-MM-dd HH:mm:ss";
            if (!DateTime.TryParseExact(label,pattern,Culture,DateTimeStyles.None,out stamp))
                throw Bad("Invalid local time label.");
        }

        static void Text(string s,int max,bool lines=false)
        {
            if (s==null || s.Length>max) throw Bad("Field exceeds the text limit.");
            for (int i=0;i<s.Length;i++) {
                char c=s[i];
                if (Char.IsControl(c) && !(lines && (c=='\n' || c=='\r' || c=='\t')))
                    throw Bad("Unexpected control character.");
                if (Char.IsSurrogate(c) && (!Char.IsSurrogatePair(s,i) || ++i>=s.Length))
                    throw Bad("Invalid Unicode text.");
            }
        }

        static bool Missing(string s) {return s=="" || s=="na";}
        static decimal? ReadNumber(string s,bool signed=false)
        {
            if (Missing(s)) return null;
            decimal n;
            if (!NumberPattern.IsMatch(s) || (!signed && s[0]=='-') ||
                !Decimal.TryParse(s,NumberStyles.AllowDecimalPoint|NumberStyles.AllowLeadingSign,Culture,out n))
                throw Bad("Expected a decimal reading, na or an empty cell.");
            return n;
        }

        static decimal Required(decimal? n,decimal max=4294967295m)
        {
            if (!n.HasValue || n<0 || n>max || Decimal.Truncate(n.Value)!=n.Value)
                throw Bad("Expected an unsigned count.");
            return n.Value;
        }

        // The source reads the 32-bit allocation fields through signed Int32.
        static decimal? Allocations(string s)
        {
            decimal? n=ReadNumber(s,true);
            if (n==null) return null;
            if (n<Int32.MinValue || n>UInt32.MaxValue || Decimal.Truncate(n.Value)!=n.Value)
                throw Bad("Expected a 32-bit allocation count.");
            return n<0?n+4294967296m:n;
        }

        static string Tag(string hex)
        {
            uint n;
            if (hex.Length!=8 || !UInt32.TryParse(hex,NumberStyles.AllowHexSpecifier,Culture,out n))
                throw Bad("Expected an eight-digit tag.");
            var a=new char[4];
            for (int i=0;i<4;i++,n>>=8) {
                uint b=n&255;
                a[i]=b>=32 && b<=126?(char)b:'.';
            }
            return new string(a);
        }

        readonly List<StationFile> sources=new List<StationFile>();
        readonly List<StationWindow> windows=new List<StationWindow>();
        readonly List<StationReading> rows=new List<StationReading>();
        readonly List<StationTrend> trends=new List<StationTrend>();
        readonly List<StationGroup> groups=new List<StationGroup>();
        readonly HashSet<string> hashes=new HashSet<string>(StringComparer.Ordinal);
        readonly HashSet<string> parallel=new HashSet<string>(StringComparer.Ordinal);
        readonly HashSet<decimal> processes=new HashSet<decimal>();
        readonly Dictionary<string,StationTrend[]> series=new Dictionary<string,StationTrend[]>(StringComparer.Ordinal);
        readonly Dictionary<string,StationGroup> summaries=new Dictionary<string,StationGroup>(StringComparer.Ordinal);
        int cells,bytes,chars;
        Layout form;
        StationFile source;
        StationWindow window;
        StationReading previous;
        decimal? lastOsHours,lastDesktopHours;

        WorkstationStudy(int logical,int low,int high)
        {
            if (logical<0 || logical>4096 || low<1 || low>16777216 || high<1 || high>100)
                throw Bad("Check the processor count and review thresholds.");
            LogicalProcessors=logical;
            AvailableWarningMiB=low;
            CommitWarningPercent=high;
        }

        void Begin(Layout layout,string name,string hash,int length)
        {
            Text(name,255);
            if (name.Length<5 || !name.EndsWith(".csv",StringComparison.OrdinalIgnoreCase) ||
                name.IndexOfAny("\\/:*?\"<>|".ToCharArray())!=-1)
                throw Bad("Expected a CSV basename.");
            if (hash==null || hash.Length!=64) throw Bad("Missing source digest.");
            foreach (char c in hash) if ((c<'0'||c>'9')&&(c<'A'||c>'F')) throw Bad("Invalid digest.");
            if (!hashes.Add(hash)) throw Bad("Repeated CSV content.");
            if (sources.Count>=32 || length<1 || length>8388608 || (bytes+=length)>16777216)
                throw Bad("Input exceeds the size or file limit.");
            form=layout;
            source=new StationFile {Id=sources.Count+1,Bytes=length,FileName=name,Sha256=hash,
                Format=form.Name,Columns=(string[])form.Columns.Clone()};
            sources.Add(source);
            previous=null;
            lastOsHours=lastDesktopHours=null;
            processes.Clear();
        }

        string Boundary(StationReading row,decimal?[] n)
        {
            if (previous==null) return "First record";
            if (row.Marker!=null) return "Session marker";
            if (!form.Timed) return null;
            string[] old=previous.Values,v=row.Values;
            if (form.Name=="Memory" && old[2]!=v[2]) return "Boot changed";
            if (form.Name=="Memory" && old[3]!=v[3] || form.Name=="Pool" && old[2]!=v[2])
                return "Build changed";
            if (form.Name=="Desktop" && (v[1]!=old[1] || n[2]<lastDesktopHours)) return "Desktop process changed";
            if ((form.Name=="Desktop" && n[3]<lastOsHours) ||
                ((form.Name=="Pool" || form.Name=="Memory") && n[1]<lastOsHours)) return "Uptime decreased";
            int time=String.CompareOrdinal(FixedTime(v[0]),FixedTime(old[0]));
            if (time<0 || time==0 && form.Name!="Pool") return "Clock did not advance";
            return null;
        }

        void Group(StationReading row,string kind,string identity,string detail,decimal? value,string unit)
        {
            string key=kind+"\0"+identity+"\0"+detail;
            StationGroup g;
            if (!summaries.TryGetValue(key,out g)) {
                if (groups.Count>=50000) throw Bad("Too many groups.");
                g=new StationGroup {SourceId=source.Id,Segment=source.Segments,Kind=kind,Identity=identity,Detail=detail,Unit=unit};
                summaries.Add(key,g);
                groups.Add(g);
            }
            g.Add(row.Record,value);
        }

        // Do not infer the original machine capacity from the analysis host.
        // The upstream logger converts three system rates on a 16-logical-CPU basis.
        void Calculate(StationReading row,decimal?[] n)
        {
            string[] v=row.Values;
            var flags=new List<string>();
            int processors=LogicalProcessors;
            switch (form.Name)
            {
                case "Memory":
                    if (!Missing(v[2])) Clock(v[2]);
                    if (n[13]>0) n[26]=100m*n[12]/n[13];
                    n[27]=n[13]-n[12];
                    n[28]=n[7]+n[8]+n[9]+n[10]-n[11];
                    if (n[11]<AvailableWarningMiB) flags.Add("Low available memory");
                    if (n[13]>0 && n[12]*100>=n[13]*CommitWarningPercent) flags.Add("High commit");
                    if (n[28]<-3 || n[28]>3) flags.Add("Page state mismatch");
                    if (!n[28].HasValue || !n[26].HasValue) flags.Add("Incomplete memory readings");
                    if (previous!=null && previous.Segment==row.Segment && !Missing(v[25]) &&
                        !Missing(previous.Values[25]) && v[25]!=previous.Values[25])
                        flags.Add("Page file list changed");
                    break;
                case "Response":
                    decimal probes=Required(n[1]);
                    Required(n[2],probes); Required(n[3]);
                    if (n[10]>100) throw Bad("Machine utilization exceeds 100 percent.");
                    decimal? last=null;
                    for (int i=4;i<=7;i++) {
                        if (n[i]<last || (probes==0 && n[i]>0)) throw Bad("Invalid probe percentiles.");
                        if (n[i].HasValue) last=n[i];
                        if (probes==0) n[i]=null;
                    }
                    if (probes==0) flags.Add("No foreground probes");
                    else {
                        n[14]=100m*n[2]/probes;
                        if (n[2]>0) flags.Add("Unanswered probes");
                        // The most frequent name does not identify a failed probe.
                        if (n[9]==1 && !Missing(v[8]) && v[8]!="-" && v[8]!="?")
                            Group(row,"Foreground windows",v[8],"Single foreground name",n[2],"unanswered probes");
                        else Group(row,"Foreground windows","Unattributed",
                            n[9]>1?"Multiple foreground names":"Unknown foreground",n[2],"unanswered probes");
                    }
                    if (n[12]<AvailableWarningMiB) flags.Add("Low available memory");
                    break;
                case "Desktop":
                    Required(ReadNumber(v[1]));
                    if (!Missing(v[5])) Required(ReadNumber(v[5]));
                    if (n[19].HasValue) Required(n[19],1);
                    if (n[8]>n[9]) throw Bad("Invalid pass percentiles.");
                    n[22]=n[4]/100;
                    break;
                case "Cpu":
                    if (n[1]>100) throw Bad("Machine utilization exceeds 100 percent.");
                    if (n[4]==-1) n[4]=null;
                    else if (n[4]<0) throw Bad("Invalid process total.");
                    bool ended=false;
                    var top=new HashSet<string>(StringComparer.Ordinal);
                    for (int i=12;i<24;i+=2) {
                        if (v[i]=="" && v[i+1]=="") { ended=true; continue; }
                        if (ended || v[i]=="" || !n[i+1].HasValue || !top.Add(v[i]))
                            throw Bad("Incomplete or repeated top process.");
                        Group(row,"Top process observations",v[i],null,n[i+1],"%/core");
                    }
                    if (processors>0) {
                        n[24]=n[1]*processors/100;
                        n[25]=n[24]-n[3];
                        n[27]=n[6]*processors/16;
                        n[28]=n[7]*processors/16;
                    }
                    n[26]=n[2]-n[3];
                    if (n[3]<0) flags.Add("Negative accounted CPU");
                    break;
                case "Pool":
                    if (v[3]!=Tag(v[4])) throw Bad("Pool tag bytes disagree with the label.");
                    if (previous==null || FixedTime(v[0])!=FixedTime(previous.Values[0]) || previous.Segment!=row.Segment) parallel.Clear();
                    if (!parallel.Add(v[4].ToUpperInvariant())) throw Bad("Duplicate pool tag at a single time.");
                    n[16]=n[5]+n[6];
                    n[17]=Allocations(v[7]);
                    n[18]=Allocations(v[8]);
                    if (n[17]==null) source.Missing++;
                    if (n[18]==null) source.Missing++;
                    if (n[14]<AvailableWarningMiB) flags.Add("Low available memory");
                    break;
                case "Processes":
                    if (String.IsNullOrWhiteSpace(v[0]) || !processes.Add(Required(ReadNumber(v[1]))))
                        throw Bad("Expected a process name and unique PID.");
                    n[7]=n[2]/100;
                    Group(row,"Process private memory",v[0],null,n[3],"MiB");
                    break;
                case "Events":
                    if (String.IsNullOrWhiteSpace(v[2])) throw Bad("Missing event provider.");
                    decimal id=Required(ReadNumber(v[1]),65535);
                    Group(row,"Event provider and ID",v[2],id.ToString("0",Culture),1,"events");
                    break;
            }
            row.Review=String.Join(", ",flags.ToArray());
            if (flags.Count>0) { source.Flagged++; window.Flagged++; }
            for (int i=form.Width;i<v.Length;i++) {
                if (n[i].HasValue) {
                    n[i]=Math.Round(n[i].Value,6,MidpointRounding.AwayFromZero);
                    v[i]=Show(n[i].Value);
                } else v[i]="";
            }
        }

        void Summarize(StationReading row,decimal?[] n)
        {
            string tag=form.Name=="Pool"?row.Values[4].ToUpperInvariant():"";
            StationTrend[] counters;
            if (!series.TryGetValue(tag,out counters)) {
                counters=new StationTrend[n.Length];
                for (int i=0;i<n.Length;i++) {
                    if (form.Units[i]=="-") continue;
                    if (trends.Count>=65536) throw Bad("Too many distinct trends.");
                    counters[i]=new StationTrend { SourceId=source.Id,Segment=source.Segments,
                        Identity=tag.Length==0?null:tag,Metric=form.Columns[i],Unit=form.Units[i] };
                    trends.Add(counters[i]);
                }
                series.Add(tag,counters);
            }
            for (int i=0;i<n.Length;i++) {
                if (counters[i]==null) continue;
                counters[i].Add(row.Record,n[i]);
                if (!n[i].HasValue && i<form.Width) source.Missing++;
            }
        }

        // Shortest CSV allowed by the grammar. Each additional record needs
        // a line break. Quoted cells may require escaped interior quotes. A
        // Unicode source can be shorter as BOM-prefixed UTF-16 than UTF-8.
        int csvUtf8,csvChars;
        void RequireSourceSize(string[] v,int width,string marker)
        {
            if (source.Records==0) {
                int header=form.Name=="Desktop"?20:form.Name=="Response"?11:form.Width;
                csvUtf8=csvChars=String.Join(",",form.Columns,0,header).Length;
            }
            int punctuation=width+(marker==null?0:marker.Length+1);
            for (int i=0;i<width;i++) {
                string s=v[i];
                csvUtf8+=Encoding.UTF8.GetByteCount(s);
                csvChars+=s.Length;
                bool quote=false;
                foreach (char c in s) {
                    if (c=='"') punctuation++;
                    if (c=='"' || c==',' || c=='\n' || c=='\r') quote=true;
                }
                if (quote) punctuation+=2;
            }
            csvUtf8+=punctuation;
            csvChars+=punctuation;
            if (source.Bytes<csvUtf8 && ((source.Bytes&1)!=0 || source.Bytes<2+2*csvChars))
                throw Bad("Records exceed declared file size.");
        }

        void Record(IList<string> raw,string marker)
        {
            if (!form.WidthOk(raw.Count)) throw Bad("CSV column count mismatch.");
            if (rows.Count>=50000 || (cells+=form.Columns.Length)>750000)
                throw Bad("Too many readings or cells.");
            if (marker!=null) {
                var match=StartPattern.Match(marker);
                if (form.Name!="Cpu" || !match.Success) throw Bad("Invalid session marker.");
                Clock(match.Groups[1].Value.Replace('T',' '));
            }
            var v=new string[form.Columns.Length];
            var n=new decimal?[v.Length];
            for (int i=0;i<form.Width;i++) {
                string s=v[i]=i<raw.Count?raw[i]:"";
                bool message=form.Name=="Events" && i==4;
                Text(s,message?32767:1024,message);
                if ((chars+=s.Length)>16777216) throw Bad("Too much source text.");
                if (form.Units[i]=="-") continue;
                n[i]=ReadNumber(s,form.Name=="Cpu" && (i==3 || i==4 || i>=13));
                if (form.Units[i]=="count" && n[i].HasValue) Required(n[i],99999999999999m);
            }
            RequireSourceSize(v,raw.Count,marker);
            if (form.Timed) Clock(v[0],true);
            var row=new StationReading {SourceId=source.Id,Record=++source.Records,Values=v,Width=raw.Count,Marker=marker};
            string boundary=Boundary(row,n);
            if (boundary!=null) {
                if (windows.Count>=1024) throw Bad("Too many segments.");
                window=new StationWindow {SourceId=source.Id,Segment=++source.Segments,
                    Boundary=boundary,FirstRecord=row.Record,FirstLabel=form.Timed?v[0]:null};
                windows.Add(window);
                series.Clear();
                summaries.Clear();
                lastOsHours=lastDesktopHours=null;
            }
            window.LastRecord=row.Record;
            if (form.Timed) window.LastLabel=v[0];
            row.Segment=source.Segments;
            Calculate(row,n);
            Summarize(row,n);
            rows.Add(row);
            previous=row;
            if (form.Name=="Desktop") {
                lastOsHours=n[3]??lastOsHours;
                lastDesktopHours=n[2]??lastDesktopHours;
            } else if (form.Name=="Memory" || form.Name=="Pool") lastOsHours=n[1]??lastOsHours;
        }

        WorkstationStudy Finish()
        {
            if (sources.Count==0 || sources.Exists(s=>s.Records==0)) throw Bad("Expected at least one reading per CSV.");
            Sources=sources.ToArray(); Readings=rows.ToArray(); Windows=windows.ToArray();
            Trends=trends.ToArray(); Groups=groups.ToArray();
            foreach (var t in Trends) t.Finish(Sources[t.SourceId-1].Format!="Processes");
            return this;
        }
    }
}
