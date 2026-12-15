// Derive every adjacent comparison from the saved evidence. This verifies
// internal consistency, not authenticity or the origin of a policy change.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Management.Automation;
    using System.Text.RegularExpressions;
    using Entry=System.Collections.Generic.Dictionary<string,object>;
    using FieldMap=System.Collections.Generic.SortedDictionary<string,PreferenceField>;

    public sealed partial class Preferences
    {
        public readonly List<Entry> Samples=new List<Entry>();
        public readonly List<Entry> Fields=new List<Entry>();
        public readonly List<Entry> Changes=new List<Entry>();

        static readonly string[] flags={"Antivirus","Service","RealTime","OnAccess","Behavior","Ioav","Tamper"};
        static readonly string[] registry={"Enabled","Disabled","Absent","Unsupported","Unavailable","Not recorded"};
        static readonly Regex host=new Regex(@"\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z");
        static readonly Regex version=new Regex(@"\A[0-9]{1,10}(?:\.[0-9]{1,10}){1,5}\z");
        static readonly Regex mode=new Regex(@"\A[A-Za-z][A-Za-z0-9 .()_-]{0,63}\z");
        static void Check(bool ok,string field)
        {
            if (!ok) throw new InvalidDataException("Invalid preference history "+field+".");
        }
        static object Get(PSObject row,string field) {return SavedLog.Value(row,field);}
        static void Shape(PSObject row,int size)
        {
            int n=0;
            Check(row!=null,"object");
            foreach (var p in row.Properties) if (p is PSNoteProperty) n++;
            Check(n==size,"field count");
        }
        static long Time(PSObject item,string key)
        {
            var n=Get(item,key);
            Check((n is long || n is int) && Convert.ToInt64(n)>=0 && Convert.ToInt64(n)<=253402300799999L,key);
            return Convert.ToInt64(n);
        }
        static string Utc(long ms)
        {
            return DateTimeOffset.FromUnixTimeMilliseconds(ms).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff",CultureInfo.InvariantCulture);
        }
        static object Optional(PSObject row,string field,Regex rule)
        {
            object obj=Get(row,field);
            Check(obj==null || obj is string && rule.IsMatch((string)obj),field);
            return obj;
        }
        static string Id(PSObject row,string field,long max)
        {
            object obj=Get(row,field);
            long n;
            Check(obj==null || obj is string && ((string)obj).Length>0 && ((string)obj)[0]!='0' &&
                Int64.TryParse((string)obj,NumberStyles.None,CultureInfo.InvariantCulture,out n) && n>0 && n<=max &&
                n.ToString(CultureInfo.InvariantCulture)==(string)obj,field);
            return (string)obj;
        }
        static string Observed(FieldMap index,string name)
        {
            PreferenceField f;
            if (!index.TryGetValue(name,out f)) return "Not listed";
            return f.Value.HasValue?(f.Value.Value?"Enabled":"Disabled"):"Unavailable";
        }
        static bool Known(string value) { return value=="Enabled" || value=="Disabled"; }
        public static string Assess(string observed,string policy,string product)
        {
            if (Known(policy) && Known(product) && policy!=product) return "Registry conflict";
            if (!Known(policy) && !Known(product)) return Known(observed)?"Preference only":"Unavailable";
            if (!Known(observed)) return "Registry only";
            return (Known(policy)?policy:product)==observed?"Matches preference":"Differs from preference";
        }
        static string Difference(PreferenceField a,PreferenceField b)
        {
            if (a==null) return "Added";
            if (b==null) return "Removed";
            if (a.Shape=="Unsupported" || b.Shape=="Unsupported") return "Unobserved";
            if (a.Type!=b.Type) return "Type changed";
            if (a.Digest==b.Digest)
            {
                Check(a.Shape==b.Shape && a.Count==b.Count && a.ContentDigest==b.ContentDigest,"same digest");
                return "Unchanged";
            }
            if (a.ContentDigest!=null && a.ContentDigest==b.ContentDigest)
            {
                Check(a.Count==b.Count && a.Count>1,"list count");
                return "Order changed";
            }
            return "Changed";
        }
        void Compare(int i,FieldMap before,FieldMap after)
        {
            var names=new SortedSet<string>(before.Keys,StringComparer.OrdinalIgnoreCase);
            names.UnionWith(after.Keys);
            foreach (string key in names)
            {
                PreferenceField a,b;
                before.TryGetValue(key,out a);
                after.TryGetValue(key,out b);
                var row=new Entry{{"From",i},{"To",i+1},{"Name",key},{"Change",Difference(a,b)}};
                foreach (string side in new[]{"Before","After"})
                {
                    var f=side=="Before"?a:b;
                    row.Add(side+"Type",f==null?null:f.Type);
                    row.Add(side+"Shape",f==null?null:f.Shape);
                    row.Add(side+"Count",f==null?null:f.Count);
                    row.Add(side+"Value",f==null?null:f.Value);
                    row.Add(side+"Digest",f==null?null:f.Digest);
                }
                Changes.Add(row);
            }
        }
        static void AddVersions(Entry row,PSObject sample,bool typed)
        {
            foreach (string key in new[]{"Platform","Engine","Signature"})
            {
                object v=Optional(sample,key,version);
                Check(typed || v==null,"legacy version");
                row.Add(key,v);
            }
            row.Add("Mode",Optional(sample,"Mode",mode));
            foreach (string flag in flags)
            {
                object v=Get(sample,flag);
                Check(v==null || v is bool,flag);
                row.Add(flag,v);
            }
        }
        static void AddHashStatus(Entry row,PSObject sample,FieldMap index,bool typed)
        {
            string policy=Get(sample,"HashPolicy") as string;
            string product=Get(sample,"HashProduct") as string;
            foreach (string s in new[]{policy,product}) Check(Array.IndexOf(registry,s)>=0 && (s=="Not recorded")==!typed,"registry observation");
            string observed=Observed(index,"EnableFileHashComputation");
            row.Add("HashObserved",observed);
            row.Add("HashPolicy",policy);
            row.Add("HashProduct",product);
            row.Add("HashComparison",Assess(observed,policy,product));
            row.Add("PromptEvidence",Observed(index,"PromptEvidenceCollection"));
        }
        FieldMap Index(PSObject sample,string format,int number)
        {
            var list=SavedLog.Rows<PreferenceField>(sample,"Fields",512);
            Check(list.Length>0,"empty preferences");
            var originals=(object[])Get(sample,"Fields");
            var index=new FieldMap(StringComparer.OrdinalIgnoreCase);
            int i=0;
            foreach (var f in list)
            {
                Shape(originals[i++] as PSObject,7);
                f.Validate(format);
                Check(!index.ContainsKey(f.Name),"duplicate name");
                index.Add(f.Name,f);
            }
            foreach (var f in index.Values)
                Fields.Add(new Entry{{"Sample",number},{"Name",f.Name},{"Type",f.Type},{"Shape",f.Shape},{"Count",f.Count},
                    {"Value",f.Value},{"Digest",f.Digest},{"ContentDigest",f.ContentDigest}});
            return index;
        }
        public static Preferences Read(PSObject report)
        {
            var meta=Get(report,"ReportMetadata") as PSObject;
            var section=Get(report,"PreferenceHistory") as PSObject;
            Check((Get(meta,"Kind") as string)=="Preferences","kind");
            string device=Get(meta,"ComputerName") as string;
            Check(device!=null && host.IsMatch(device),"device");
            var impacts=Get(report,"PerformanceImpactTable") as object[];
            Check(impacts!=null && impacts.Length==0,"scope");
            bool hasEvents=section!=null && section.Properties["LocalEvents"]!=null;
            Shape(section,hasEvents?5:4);
            var v=Get(section,"Version");
            Check((v is int || v is long) && Convert.ToInt64(v)==1,"version");
            string format=Get(section,"Format") as string;
            bool typed=format=="Snapshot";
            Check(typed || format=="WindowsPowerShellGuard" || format=="PowerShell7Guard","format");
            string identity=Get(section,"Identity") as string;
            Check(identity==(typed?"Recorded":"Supplied"),"identity");
            var samples=Get(section,"Samples") as object[];
            Check(samples!=null && samples.Length>=(typed?1:2) && samples.Length<=32,"sample count");
            var result=new Preferences();
            FieldMap prior=null;
            var maps=new List<FieldMap>();
            long previousStart=-1,previousEnd=-1;
            var sources=new HashSet<string>();
            for (int i=0;i<samples.Length;i++)
            {
                var s=samples[i] as PSObject;
                Shape(s,20);
                Check((Get(s,"ComputerName") as string)==device,"mixed device");
                long start=Time(s,"StartedMs"),end=Time(s,"FinishedMs");
                Check(start>previousStart && start>=previousEnd && end>=start && (typed?end-start<=3600000:end==start),"chronology");
                previousStart=start;previousEnd=end;
                string id=Id(s,"MarkerId",long.MaxValue);
                string ticks=Id(s,"MarkerTicks",DateTime.MaxValue.Ticks);
                Check(typed?(id==null)==(ticks==null):id!=null && ticks==null,"bookmark");
                var hash=Get(s,"SourceSha256");
                Check(samples.Length==1?hash==null:PreferenceField.IsHash(hash as string) && sources.Add((string)hash),"source digest");
                var index=result.Index(s,format,i+1);
                maps.Add(index);
                var row=new Entry{{"Sample",i+1},{"ComputerName",device},{"ObservedUtc",Utc(start)},{"FinishedUtc",typed?Utc(end):null},
                    {"Format",format},{"Identity",identity},{"Settings",index.Count}};
                AddVersions(row,s,typed);
                AddHashStatus(row,s,index,typed);
                row.Add("MarkerId",id);
                row.Add("MarkerTicks",ticks);
                row.Add("SourceSha256",hash);
                result.Samples.Add(row);
                if (prior!=null) result.Compare(i,prior,index);
                prior=index;
            }
            if (hasEvents) result.CheckEvents(section,samples,typed,maps);
            return result;
        }
    }
}
