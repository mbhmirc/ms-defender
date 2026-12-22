// Validate saved reports before they can become a baseline, a redacted
// projection or a workbook. Check the same PowerShell objects being exported.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.Management.Automation;
    using System.Globalization;
    using System.Collections.Generic;

    public sealed partial class FileIoTrace
    {
        internal static object Get(PSObject row,string field)
        {
            var p=row==null?null:row.Properties[field];
            if (p==null || p.Name!=field || !(p is PSNoteProperty)) throw Bad(field);
            return p.Value;
        }
        internal static PSObject Obj(object value)
        {
            var o=value as PSObject;
            if (o==null) throw Bad("object");
            return o;
        }
        internal static object[] ArrayOf(PSObject obj,string key,int max)
        {
            var a=Get(obj,key) as object[];
            if (a==null || a.Length>max) throw Bad(key);
            return a;
        }
        internal static long Integer(PSObject obj,string key,long limit)
        {
            object v=Get(obj,key);
            if (!(v is long || v is int)) throw Bad(key);
            long n=Convert.ToInt64(v);
            if (n<0 || n>limit) throw Bad(key);
            return n;
        }
        internal static double? Real(PSObject obj,string key,bool optional)
        {
            object v=Get(obj,key);
            if (v==null && optional) return null;
            if (!(v is double || v is long || v is int || v is decimal)) throw Bad(key);
            double x=Convert.ToDouble(v);
            if (Double.IsNaN(x) || Double.IsInfinity(x) || x<0) throw Bad(key);
            return x;
        }
        internal static string Str(PSObject obj,string key,int max,bool optional)
        {
            object v=Get(obj,key);
            if (v==null && optional) return null;
            string s=v as string;
            if (s==null || s.Length>max) throw Bad(key);
            foreach (char c in s)
                if (c<32 && (key!="Description" || (c!='\n' && c!='\r' && c!='\t'))) throw Bad(key);
            return s;
        }
        internal static string Utc(PSObject obj,string key)
        {
            object x=Get(obj,key);
            if (x is DateTime && ((DateTime)x).Kind==DateTimeKind.Utc)
                return ((DateTime)x).ToString("o",CultureInfo.InvariantCulture);
            if (!(x is string)) throw Bad(key);
            return FeedDocument.EventClock((string)x);
        }
        static void ValidateStats(PSObject saved,IoStats measured)
        {
            foreach (var f in typeof(IoStats).GetFields())
            {
                object value=f.GetValue(measured);
                if (value==null)
                {
                    if (Get(saved,f.Name)!=null) throw Bad(f.Name);
                }
                else if (value is double)
                {
                    double a=(double)value,b=Real(saved,f.Name,false).Value;
                    if (Math.Abs(a-b)>1e-12*Math.Max(1,a)) throw Bad(f.Name);
                }
                else if (Integer(saved,f.Name,Int64.MaxValue)!=Convert.ToInt64(value)) throw Bad(f.Name);
            }
        }
        // Keep exact, ordinal keys, including whitespace. Never copy a
        // dynamic property or a free-form name into this projection.
        public sealed class AliasedOperation
        {
            public int Ordinal;
            public string Path,ProcessName,Directory,Extension,Operation,Status;
            public long DurationUs;
            public long? OffsetTicks,DurationTicks;
        }
        public static string Alias(System.Collections.Hashtable keys,string kind,string value)
        {
            if (String.IsNullOrEmpty(value)) return null;
            var map=(System.Collections.Hashtable)keys[kind];
            string id=(string)map[value];
            if (id==null)
            {
                id=kind+" "+(map.Count+1).ToString("00",CultureInfo.InvariantCulture);
                map.Add(value,id);
            }
            return id;
        }
        static System.Collections.Hashtable AliasMap(System.Collections.Hashtable aliases,string name,StringComparer comparer)
        {
            var map=(System.Collections.Hashtable)aliases[name];
            if (map==null) { map=new System.Collections.Hashtable(comparer); aliases.Add(name,map); }
            return map;
        }
        // One numbering per kind for the whole export, shared with the
        // case-insensitive Get-ReportAlias. A folder can be case-sensitive,
        // so a second exact spelling stays separate as a numbered variant.
        public static string SharedAlias(System.Collections.Hashtable aliases,string kind,string value)
        {
            if (String.IsNullOrEmpty(value)) return null;
            string key=value;
            if (kind=="Extension" && key.Length>1 && key[0]=='.') key=key.Substring(1);
            if (kind=="Folder")
            {
                string cut=key.TrimEnd('\\','/');
                if (cut.Length>0 && !cut.EndsWith(":",StringComparison.Ordinal)) key=cut;
            }
            var exact=AliasMap(aliases,kind+"/exact",StringComparer.Ordinal);
            string id=(string)exact[key];
            if (id!=null) return id;
            string folded=kind=="Extension"?key.Trim().TrimStart('.').ToLowerInvariant():key;
            var map=AliasMap(aliases,kind,StringComparer.OrdinalIgnoreCase);
            id=(string)map[folded];
            if (id==null)
            {
                id=kind+" "+(map.Count+1).ToString("00",CultureInfo.InvariantCulture);
                map.Add(folded,id);
            }
            var spellings=AliasMap(aliases,kind+"/spellings",StringComparer.OrdinalIgnoreCase);
            int n=spellings[folded]==null?1:(int)spellings[folded]+1;
            spellings[folded]=n;
            if (n>1) id+=" (variant "+n.ToString(CultureInfo.InvariantCulture)+")";
            exact.Add(key,id);
            return id;
        }
        public static AliasedOperation[] AliasRows(object[] values,System.Collections.Hashtable keys)
        {
            if (values==null || values.Length>100000) throw Bad("Rows");
            var list=new AliasedOperation[values.Length];
            for (int i=0;i<values.Length;i++)
            {
                var x=Obj(values[i]);
                string op=Str(x,"Operation",16,false),state=Str(x,"Status",24,false);
                if (Array.IndexOf(Ops,op)<0 || Array.IndexOf(Classes,state)<0) throw Bad("operation");
                var output=new AliasedOperation {
                    Ordinal=(int)Integer(x,"Ordinal",100000),
                    Path=SharedAlias(keys,"File",Str(x,"Path",32768,false)),
                    ProcessName=SharedAlias(keys,"Process",Str(x,"ProcessName",2048,false)),
                    Directory=SharedAlias(keys,"Folder",Str(x,"Directory",32768,true)),
                    Extension=SharedAlias(keys,"Extension",Str(x,"Extension",32768,false)),
                    Operation=op,Status=state,DurationUs=Integer(x,"DurationUs",MaxUs)
                };
                if (Get(x,"OffsetTicks")!=null) output.OffsetTicks=Integer(x,"OffsetTicks",TimeSpan.TicksPerDay);
                if (Get(x,"DurationTicks")!=null) output.DurationTicks=Integer(x,"DurationTicks",TimeSpan.TicksPerDay);
                list[i]=output;
            }
            return list;
        }
        public static void ValidateReport(PSObject report)
        {
            var metadata=Obj(Get(report,"ReportMetadata"));
            var io=Obj(Get(report,"IoTrace"));
            var sum=Obj(Get(io,"Summary"));
            if (Str(metadata,"Kind",24,false)!="FileIo") throw Bad("Kind");
            int top=(int)Integer(metadata,"TopN",10000);
            if (top<1) throw Bad("TopN");
            var list=ArrayOf(io,"Rows",100000);
            var groups=ArrayOf(io,"Groups",50000);
            var filters=ArrayOf(io,"Filters",1024);
            var origin=Str(sum,"Origin",32,false);
            bool native=origin=="Windows ETW";
            if ((!native && origin!="AvProfiler 1") || Str(sum,"Clock",32,false)!=(native?"Request start":"Observer time")) throw Bad("Clock");
            Utc(sum,"CapturedUtc");
            if (!native)
            {
                string digest=Str(sum,"SourceHash",64,false);
                if (digest.Length!=64 || io.Properties["Capture"]!=null || Get(metadata,"RecordDuration")!=null) throw Bad("SourceHash");
                foreach (char c in digest) if (!Uri.IsHexDigit(c) || Char.IsLower(c)) throw Bad("SourceHash");
            }
            Str(sum,"Description",2048,true);
            Str(sum,"ProcessFilter",2048,true);
            if (Real(sum,"ReportedFraction",true)>1) throw Bad("ReportedFraction");
            int[] calibration=null;
            string source=Str(sum,"BaselineSource",32,true);
            if (source!=null)
            {
                if (source!="Supplied" && (!native || source!="Local probe")) throw Bad("BaselineSource");
                calibration=new int[4];
            }
            int at=0;
            foreach (var k in new[]{"CreateUs","ReadUs","WriteUs","DeleteUs"})
            {
                if (calibration!=null) calibration[at++]=(int)Integer(sum,k,Int32.MaxValue);
                else if (Get(sum,k)!=null) throw Bad(k);
            }
            if (source=="Local probe") ValidateProbe(io,calibration);
            else if (io.Properties["Calibration"]!=null) throw Bad("Calibration");
            var trace=new FileIoTrace(top,calibration);
            foreach (object value in list)
            {
                var item=Obj(value);
                var row=new IoRow {
                    ProcessId=native && Get(item,"ProcessId")==null?(int?)null:(int)Integer(item,"ProcessId",Int32.MaxValue),
                    Utc=Utc(item,"Utc"),
                    Operation=Str(item,"Operation",16,false),Path=Str(item,"Path",32768,false),
                    ProcessName=Str(item,"ProcessName",2048,false),DurationUs=Integer(item,"DurationUs",MaxUs)
                };
                uint status;
                string statusCode=Str(item,"StatusCode",10,false);
                if (statusCode.Length!=10 || !UInt32.TryParse(statusCode.Substring(2),NumberStyles.HexNumber,CultureInfo.InvariantCulture,out status)) throw Bad("StatusCode");
                trace.Append(row,status);
                if (row.Ordinal!=Integer(item,"Ordinal",100000) || row.StatusCode!=statusCode ||
                    row.Status!=Str(item,"Status",24,false) || Str(item,"Directory",32768,true)!=row.Directory ||
                    Str(item,"Extension",32768,false)!=row.Extension) throw Bad("operation");
                if (native)
                {
                    row.OffsetTicks=Integer(item,"OffsetTicks",TimeSpan.TicksPerDay);
                    row.DurationTicks=Integer(item,"DurationTicks",TimeSpan.TicksPerDay);
                }
                else if (Get(item,"OffsetTicks")!=null || Get(item,"DurationTicks")!=null) throw Bad("operation");
            }
            trace.Finish(null);
            if (native) ValidateCapture(io,metadata,sum,trace.Rows,filters.Length);
            trace.ValidateRelated(io,native);
            var s=trace.Summary;
            ValidateStats(sum,s);
            if (Integer(sum,"Retained",100000)!=s.Retained || Integer(sum,"MissingPaths",100000)!=s.MissingPaths ||
                Integer(sum,"MissingNames",100000)!=s.MissingNames || Integer(sum,"AvailableGroups",500000)!=s.AvailableGroups ||
                groups.Length!=trace.Groups.Count) throw Bad("group coverage");
            var supplied=new Dictionary<string,long> {
                {"Directory",Integer(sum,"ImportedDirectories",10000)},
                {"Process",Integer(sum,"ImportedProcesses",10000)},
                {"Extension",Integer(sum,"ImportedExtensions",10000)},
                {"File",0},{"Operation",0}
            };
            long total=0;
            foreach (var item in supplied)
            {
                if (item.Value>trace.groupCounts[item.Key]) throw Bad("supplied counts");
                total+=item.Value;
            }
            if (Integer(sum,"ImportedGroups",30000)!=total) throw Bad("ImportedGroups");
            for (int i=0;i<groups.Length;i++)
            {
                var entry=Obj(groups[i]);
                var g=trace.Groups[i];
                ValidateStats(entry,g);
                if (Str(entry,"Dimension",24,false)!=g.Dimension || Str(entry,"Key",32768,false)!=g.Key ||
                    Integer(entry,"Rank",top)!=g.Rank || Real(entry,"SourceRatio",true).HasValue!=(g.Rank<=supplied[g.Dimension]))
                    throw Bad("group identity");
            }
            var drivers=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object v in filters)
            {
                var filter=Obj(v);
                string driver=Str(filter,"DriverName",256,false);
                string vendor=Str(filter,"VendorProduct",512,false);
                if (native && (driver.Length==0 || driver.Trim()!=driver || vendor.Length!=0 || !drivers.Add(driver))) throw Bad("filter inventory");
                Integer(filter,"Instances",Int32.MaxValue);
                if (Real(filter,"Altitude",false)>1000000000) throw Bad("Altitude");
            }
        }
    }
}
