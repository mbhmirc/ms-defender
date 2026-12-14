// File operations measure end-to-end I/O latency. Keep the two clocks,
// raw measurements and reference comparisons separate from scan reports.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.Globalization;
    using System.Text;
    using System.Collections.Generic;

    internal sealed partial class FeedDocument
    {
        static readonly string[] EventFields={"TimestampUtc","ProcessId","ProcessName","Operation","Path","DurationMicroseconds","NtStatus"};

        // Compare the usual unescaped field directly in the current block.
        // Fall back to the full decoder for escapes and split field names.
        int EventKey(out string other)
        {
            other=null;
            if (offset+2<end && block[offset]=='"')
            {
                int slot=-1;
                switch (block[offset+1])
                {
                    case 'T':slot=0;break;
                    case 'P':slot=block[offset+2]=='a'?4:offset+8<end&&block[offset+8]=='I'?1:2;break;
                    case 'O':slot=3;break;
                    case 'D':slot=5;break;
                    case 'N':slot=6;break;
                }
                if (slot>=0)
                {
                    string name=EventFields[slot];
                    int p=offset+1;
                    if (p+name.Length<end && block[p+name.Length]=='"')
                    {
                        int i=0;
                        while (i<name.Length && block[p+i]==name[i]) i++;
                        if (i==name.Length) {offset=p+i+1;Require(':');return slot;}
                    }
                }
            }
            string key=Field();
            for (int i=0;i<EventFields.Length;i++)
                if (String.Equals(EventFields[i],key,StringComparison.OrdinalIgnoreCase)) return i;
            other=key;
            return -1;
        }
        long EventInteger(long max)
        {
            int c=Next();
            if (!Digit(c)) throw Invalid();
            if (c=='0') return 0;
            long value=c-'0';
            while (Digit(Peek()))
            {
                value=value*10+Next()-'0';
                if (value>max) throw Invalid();
            }
            return value;
        }
        static int Pair(string text,int offset)
        {
            int a=text[offset]-'0',b=text[offset+1]-'0';
            if ((uint)a>9 || (uint)b>9) throw Invalid();
            return a*10+b;
        }
        internal static string EventClock(string text)
        {
            // The producer uses UTC with zero through seven fractional digits.
            // Normalize to 100 ns precision without a locale-dependent conversion.
            int n=text.Length;
            if (n<20 || n==21 || n>28 || text[n-1]!='Z' || text[4]!='-' || text[7]!='-' ||
                text[10]!='T' || text[13]!=':' || text[16]!=':' || (n>20 && text[19]!='.')) throw Invalid();
            int y=Pair(text,0)*100+Pair(text,2),m=Pair(text,5),d=Pair(text,8);
            if (y<1 || m<1 || m>12 || d<1 || d>DateTime.DaysInMonth(y,m) ||
                Pair(text,11)>23 || Pair(text,14)>59 || Pair(text,17)>59) throw Invalid();
            for (int i=20;i<n-1;i++) if (!Digit(text[i])) throw Invalid();
            if (n==28) return text;
            return text.Substring(0,n-1)+(n==20?".0000000":"0000000".Substring(0,28-n))+"Z";
        }
        string EventLabel(int limit)
        {
            string s=Quoted(limit);
            foreach (char c in s) if (c<32) throw Invalid();
            return s;
        }

        // Raw events dominate a capture. Decode directly into the typed row
        // instead of building and discarding a dictionary for each operation.
        internal IoRow ReadOperation(out uint status)
        {
            var row=new IoRow();
            status=0;
            int fields=0;
            HashSet<string> unknown=null;
            Require('{');
            do
            {
                string key;
                int index=EventKey(out key);
                if (index<0)
                {
                    if (unknown==null) unknown=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    if (!unknown.Add(key)) throw Invalid();
                    ReadValue(4);
                    continue;
                }
                int bit=1<<index;
                if ((fields&bit)!=0) throw Invalid();
                fields|=bit;
                switch (index)
                {
                    case 0:row.Utc=EventClock(Quoted(28));break;
                    case 1:row.ProcessId=(int)EventInteger(Int32.MaxValue);break;
                    case 2:row.ProcessName=EventLabel(2048);break;
                    case 3:row.Operation=EventLabel(16);break;
                    case 4:row.Path=EventLabel(32768);break;
                    case 5:row.DurationUs=EventInteger(86400000000L);break;
                    case 6:status=(uint)EventInteger(UInt32.MaxValue);break;
                }
            } while (More('}'));
            if (fields!=127) throw Invalid();
            return row;
        }
    }

    public sealed class IoRow
    {
        public int Ordinal;
        public int? ProcessId;
        public string Utc,ProcessName,Path,Directory,Extension,Operation,StatusCode,Status;
        public long DurationUs;
        public long? OffsetTicks,DurationTicks;
        internal int Op;
    }

    public sealed class IoFilter
    {
        public string DriverName,VendorProduct;
        public int Instances;
        public double Altitude;
    }

    public class IoStats
    {
        public int Requests,Errors,Warnings,Informational,Success;
        public long TotalUs;
        public long? MinUs,MaxUs,P50Us,P95Us,P99Us,LegacyMeanUs,BaselineUs,AboveBaselineUs;
        public double? MeanUs,Ratio,LegacyRatio;
        internal void Compute(List<IoRow> rows,int[] baseline)
        {
            Requests=rows.Count;
            if (Requests==0) return;
            long expected=0,above=0;
            var durations=new long[Requests];
            int i=0;
            foreach (var e in rows)
            {
                durations[i++]=e.DurationUs;
                TotalUs+=e.DurationUs;
                switch(e.Status)
                {
                    case "Error": Errors++; break;
                    case "Warning": Warnings++; break;
                    case "Information": Informational++; break;
                    default: Success++; break;
                }
                if (baseline!=null)
                {
                    int reference=baseline[e.Op];
                    expected+=reference;
                    if (e.DurationUs>reference) above+=e.DurationUs-reference;
                }
            }
            Array.Sort(durations);
            MinUs=durations[0];
            MaxUs=durations[Requests-1];
            P50Us=durations[(50*Requests-1)/100];
            P95Us=durations[(95*Requests-1)/100];
            P99Us=durations[(99*Requests-1)/100];
            LegacyMeanUs=TotalUs/Requests;
            MeanUs=(double)TotalUs/Requests;
            if (baseline!=null)
            {
                BaselineUs=expected;
                AboveBaselineUs=above;
                if (expected>0)
                {
                    Ratio=(double)TotalUs/expected;
                    LegacyRatio=LegacyMeanUs.Value/((double)expected/Requests);
                }
            }
        }
    }

    public sealed class IoGroup : IoStats
    {
        public string Dimension,Key;
        public int Rank;
        public double? SourceRatio;
    }

    public sealed class IoSummary : IoStats
    {
        public string Origin,Clock,SourceHash,CapturedUtc,Description,ProcessFilter;
        public int Retained,MissingPaths,MissingNames,AvailableGroups,ImportedGroups,ImportedDirectories,ImportedProcesses,ImportedExtensions;
        public double? ReportedFraction;
        public int? CreateUs,ReadUs,WriteUs,DeleteUs;
        public string BaselineSource;
    }

    public sealed partial class FileIoTrace
    {
        static readonly string[] Ops={"Create","Read","Write","Cleanup","Close","Other"};
        static readonly string[] Classes={"Success","Information","Warning","Error"};
        const long MaxUs=86400000000L;
        readonly int limit;
        readonly int[] baseline;
        readonly List<IoRow> rows=new List<IoRow>();
        readonly Dictionary<string,int> groupCounts=new Dictionary<string,int>();
        public IoSummary Summary=new IoSummary();
        public IoRow[] Rows;
        public List<IoGroup> Groups=new List<IoGroup>();
        public List<IoFilter> Filters=new List<IoFilter>();

        public FileIoTrace(int topN,int[] reference)
        {
            if (topN<1 || topN>10000) throw new ArgumentOutOfRangeException("topN");
            limit=topN;
            if (reference!=null)
            {
                if (reference.Length!=4) throw new ArgumentException("Expected four baseline entries.");
                foreach (int us in reference) if (us<0) throw new ArgumentException("Negative baseline.");
                Summary.CreateUs=reference[0]; Summary.ReadUs=reference[1];
                Summary.WriteUs=reference[2]; Summary.DeleteUs=reference[3];
                Summary.BaselineSource="Supplied";
                // The portable reference treats cleanup and close as delete-class
                // operations and uses read time for an unknown operation.
                baseline=new int[]{reference[0],reference[1],reference[2],reference[3],reference[3],reference[1]};
            }
        }
        static InvalidDataException Bad(string field)
        {
            return new InvalidDataException("Invalid or inconsistent file operation field: "+field);
        }
        static string Label(JsonFields f,string key,int max,bool optional)
        {
            string s=f.Text(key);
            if (s==null && optional) return null;
            if (s==null || s.Length>max) throw Bad(key);
            foreach (char c in s)
                if (c<32 && (key!="Description" || (c!='\n' && c!='\r' && c!='\t'))) throw Bad(key);
            return s;
        }
        static JsonNumber Numeric(JsonFields f,string key)
        {
            var n=f.Value(key) as JsonNumber;
            if (n==null) throw Bad(key);
            return n;
        }
        void Append(IoRow row,uint status)
        {
            row.Ordinal=rows.Count+1;
            if (row.Ordinal>100000) throw Bad("RawEvents");
            row.Op=Array.IndexOf(Ops,row.Operation);
            if (row.Op<0) throw Bad("Operation");
            row.StatusCode="0x"+status.ToString("X8",CultureInfo.InvariantCulture);
            row.Status=Classes[status>>30];
            row.Directory=DirectoryKey(row.Path);
            row.Extension=ExtensionKey(row.Path);
            if (String.IsNullOrEmpty(row.Path)) Summary.MissingPaths++;
            if (String.IsNullOrEmpty(row.ProcessName)) Summary.MissingNames++;
            rows.Add(row);
        }
        void Accept(FeedDocument doc)
        {
            uint status;
            IoRow row=doc.ReadOperation(out status);
            Append(row,status);
        }
        void ReadFilters(List<object> list)
        {
            if (list==null) return;
            if (list.Count>1024) throw Bad("Minifilters");
            foreach (object value in list)
            {
                var f=value as JsonFields;
                if (f==null) throw Bad("Minifilters");
                Filters.Add(new IoFilter {
                    DriverName=Label(f,"DriverName",256,false),VendorProduct=Label(f,"VendorProduct",512,false),
                    Altitude=Numeric(f,"Altitude").Real(1000000000),Instances=(int)Numeric(f,"Instances").Unsigned(Int32.MaxValue)
                });
            }
        }
        // Use Windows path syntax even when replaying on another platform.
        // Never resolve or open a path taken from an event.
        static string DirectoryKey(string input)
        {
            if (input.Length==0) return null;
            string path=input.Replace('/','\\');
            if (path.IndexOf("\\\\",1,StringComparison.Ordinal)>=0)
            {
                string prefix=path.StartsWith("\\\\",StringComparison.Ordinal)?"\\\\":"";
                string tail=path.Substring(prefix.Length);
                while (tail.Contains("\\\\")) tail=tail.Replace("\\\\","\\");
                path=prefix+tail;
            }
            int root=0;
            if (path.StartsWith("\\\\",StringComparison.Ordinal))
            {
                // A UNC server and share, or the device prefix and volume.
                int off=path.StartsWith("\\\\?\\UNC\\",StringComparison.OrdinalIgnoreCase)?8:2;
                int server=path.IndexOf('\\',off);
                int volume=server<0?-1:path.IndexOf('\\',server+1);
                if (volume<0) return input;
                root=volume;
                if (server==3 && volume==6 && path[5]==':') root++;
            }
            else if (path[0]=='\\') root=1;
            else if (path.Length>=2 && path[1]==':' && ((path[0]>='A'&&path[0]<='Z') || (path[0]>='a'&&path[0]<='z')))
                root=path.Length>2 && path[2]=='\\'?3:2;
            if (path.Length<=root) return input;
            int slash=path.LastIndexOf('\\');
            int size=Math.Max(root,slash);
            return size==0?input:path.Substring(0,size);
        }
        // .NET Framework on Windows leaves some case pairs unchanged.
        // Match the invariant single-code-point mapping of the .NET reader
        // used by the source exporter. The delta contains just 419 letters.
        // Each entry is {first, last, step, distance to lowercase}.
        static readonly Dictionary<int,int> LegacyPairs=BuildLegacyPairs();
        static Dictionary<int,int> BuildLegacyPairs()
        {
            if ("\u212a".ToLowerInvariant()=="k") return null;
            int[,] ranges={
                {0x1c5,0x1c5,1,1}, {0x1c8,0x1c8,1,1}, {0x1cb,0x1cb,1,1},
                {0x1f2,0x1f2,1,1}, {0x37f,0x37f,1,116}, {0x3f4,0x3f4,1,-60},
                {0x524,0x52e,2,1}, {0x10c7,0x10c7,1,7264}, {0x10cd,0x10cd,1,7264},
                {0x13a0,0x13ef,1,38864}, {0x13f0,0x13f5,1,8}, {0x1c90,0x1cba,1,-3008},
                {0x1cbd,0x1cbf,1,-3008}, {0x1e9e,0x1e9e,1,-7615}, {0x2126,0x2126,1,-7517},
                {0x212a,0x212a,1,-8383}, {0x212b,0x212b,1,-8262}, {0x2c2f,0x2c2f,1,48},
                {0x2c70,0x2c70,1,-10782}, {0x2c7e,0x2c7f,1,-10815}, {0x2ceb,0x2ced,2,1},
                {0x2cf2,0x2cf2,1,1}, {0xa660,0xa660,1,1}, {0xa698,0xa69a,2,1},
                {0xa78d,0xa78d,1,-42280}, {0xa790,0xa792,2,1}, {0xa796,0xa7a8,2,1},
                {0xa7aa,0xa7aa,1,-42308}, {0xa7ab,0xa7ab,1,-42319}, {0xa7ac,0xa7ac,1,-42315},
                {0xa7ad,0xa7ad,1,-42305}, {0xa7ae,0xa7ae,1,-42308}, {0xa7b0,0xa7b0,1,-42258},
                {0xa7b1,0xa7b1,1,-42282}, {0xa7b2,0xa7b2,1,-42261}, {0xa7b3,0xa7b3,1,928},
                {0xa7b4,0xa7c2,2,1}, {0xa7c4,0xa7c4,1,-48}, {0xa7c5,0xa7c5,1,-42307},
                {0xa7c6,0xa7c6,1,-35384}, {0xa7c7,0xa7c9,2,1}, {0xa7d0,0xa7d0,1,1},
                {0xa7d6,0xa7d8,2,1}, {0xa7f5,0xa7f5,1,1}, {0x104b0,0x104d3,1,40},
                {0x10570,0x1057a,1,39}, {0x1057c,0x1058a,1,39}, {0x1058c,0x10592,1,39},
                {0x10594,0x10595,1,39}, {0x10c80,0x10cb2,1,64}, {0x118a0,0x118bf,1,32},
                {0x16e40,0x16e5f,1,32}, {0x1e900,0x1e921,1,34},
            };
            var map=new Dictionary<int,int>();
            for (int i=0;i<ranges.GetLength(0);i++)
                for (int c=ranges[i,0];c<=ranges[i,1];c+=ranges[i,2])
                    map.Add(c,c+ranges[i,3]);
            return map;
        }
        internal static string FoldSuffix(string value)
        {
            string folded=value.ToLowerInvariant();
            if (LegacyPairs==null) return folded;
            char[] chars=null;
            for (int i=0;i<folded.Length;i++)
            {
                if (folded[i]<128) continue;
                int scalar=Char.ConvertToUtf32(folded,i),mapped;
                if (LegacyPairs.TryGetValue(scalar,out mapped))
                {
                    if (chars==null) chars=folded.ToCharArray();
                    string s=Char.ConvertFromUtf32(mapped);
                    s.CopyTo(0,chars,i,s.Length);
                }
                if (scalar>65535) i++;
            }
            return chars==null?folded:new string(chars);
        }
        static string ExtensionKey(string path)
        {
            int slash=Math.Max(path.LastIndexOf('\\'),path.LastIndexOf('/'));
            int dot=path.LastIndexOf('.');
            return dot<=slash || dot+1>=path.Length ? "(no extension)" : FoldSuffix(path.Substring(dot));
        }
        static string GroupKey(IoRow e,string dimension)
        {
            switch (dimension)
            {
                case "Process":return e.ProcessName;
                case "Operation":return e.Operation;
                case "File":return e.Path;
                case "Extension":return e.Extension;
                default:return e.Directory;
            }
        }
        // Most files in large captures occur only once. Keep the first
        // observation inline, then allocate a list only when the key repeats.
        sealed class Bucket : IComparable<Bucket>
        {
            public string Key;
            public IoRow First;
            public long Total;
            public List<IoRow> Items;
            public Bucket(string key,IoRow e) { Key=key; First=e; Total=e.DurationUs; }
            public void Add(IoRow e)
            {
                if (Items==null) Items=new List<IoRow>{First};
                Items.Add(e);
                Total+=e.DurationUs;
            }
            public int CompareTo(Bucket other)
            {
                int cmp=other.Total.CompareTo(Total);
                return cmp!=0?cmp:First.Ordinal.CompareTo(other.First.Ordinal);
            }
        }

        void Summarize(string dimension,List<object> imported)
        {
            var buckets=new Dictionary<string,Bucket>(StringComparer.Ordinal);
            foreach (var e in rows)
            {
                string key=GroupKey(e,dimension);
                if (String.IsNullOrEmpty(key)) continue;
                Bucket bucket;
                if (buckets.TryGetValue(key,out bucket)) bucket.Add(e);
                else buckets.Add(key,new Bucket(key,e));
            }
            Summary.AvailableGroups+=buckets.Count;
            groupCounts[dimension]=buckets.Count;
            // Keep at least the source table's length so that corrupt rows
            // beyond the requested TopN still fail validation.
            int wanted=Math.Max(limit,imported==null?0:imported.Count);
            var winners=new SortedSet<Bucket>();
            Bucket last=null;
            foreach (var entry in buckets.Values)
            {
                if (winners.Count<wanted) winners.Add(entry);
                else
                {
                    if (last==null) last=winners.Max;
                    if (entry.CompareTo(last)>=0) continue;
                    winners.Remove(last);
                    winners.Add(entry);
                    last=null;
                }
            }
            var output=new List<IoGroup>(winners.Count);
            foreach (var item in winners)
            {
                var g=new IoGroup { Dimension=dimension, Key=item.Key };
                g.Compute(item.Items??new List<IoRow>{item.First},baseline);
                output.Add(g);
            }
            if (imported!=null)
            {
                if (imported.Count>output.Count) throw Bad(dimension);
                if (dimension=="Directory") Summary.ImportedDirectories=imported.Count;
                if (dimension=="Process") Summary.ImportedProcesses=imported.Count;
                if (dimension=="Extension") Summary.ImportedExtensions=imported.Count;
                for (int i=0;i<imported.Count;i++)
                {
                    IoGroup g=output[i];
                    var src=imported[i] as JsonFields;
                    if (src==null || src.Text("Key")!=g.Key || src.CountOf("EventCount")!=g.Requests ||
                        Numeric(src,"TotalLatencyMicroseconds").Unsigned(Int64.MaxValue)!=g.TotalUs ||
                        Numeric(src,"MeanLatencyMicroseconds").Unsigned(MaxUs)!=g.LegacyMeanUs.Value ||
                        Numeric(src,"P95LatencyMicroseconds").Unsigned(MaxUs)!=g.P95Us.Value)
                        throw Bad(dimension+" summary");
                    // The export omits the original calibration measurements.
                    // Preserve its reported ratio but never use it as our baseline.
                    g.SourceRatio=Numeric(src,"BaselineMultiplier").Real(Double.MaxValue);
                    Summary.ImportedGroups++;
                }
            }
            for (int i=0;i<output.Count && i<limit;i++)
            {
                output[i].Rank=i+1;
                Groups.Add(output[i]);
            }
        }
        void Finish(JsonFields source)
        {
            Rows=rows.ToArray();
            Summary.Retained=Rows.Length;
            Summary.Compute(rows,baseline);
            if (source!=null && (source.CountOf("EventsCaptured")!=Rows.Length ||
                Numeric(source,"TotalLatencyMicroseconds").Unsigned(Int64.MaxValue)!=Summary.TotalUs)) throw Bad("RawEvents totals");
            Summarize("Directory",source==null?null:source.Array("HotPaths"));
            Summarize("Process",source==null?null:source.Array("HotProcesses"));
            Summarize("Extension",source==null?null:source.Array("HotExtensions"));
            Summarize("File",null);
            Summarize("Operation",null);
        }
        public void Read(Stream input,bool includeContext)
        {
            if (Rows!=null || rows.Count!=0) throw new InvalidOperationException();
            Summary.Origin="AvProfiler 1";
            Summary.Clock="Observer time";
            using (var reader=new StreamReader(new FeedStream(input,268435456),new UTF8Encoding(false,true),false,32768))
            {
                var doc=new FeedDocument(reader);
                JsonFields source=doc.ReadCapture(Accept);
                Summary.CapturedUtc=FeedDocument.EventClock(Label(source,"CapturedUtc",28,false));
                if (source.ContainsKey("EstimatedAvTaxFraction"))
                    Summary.ReportedFraction=Numeric(source,"EstimatedAvTaxFraction").Real(1);
                if (includeContext)
                {
                    Summary.Description=Label(source,"Description",2048,true);
                    Summary.ProcessFilter=Label(source,"ProcessFilter",2048,true);
                }
                ReadFilters(source.Array("Minifilters"));
                Finish(source);
            }
        }
    }
}
