// Validate saved diagnostic evidence before a dashboard or workbook can
// present it as internally consistent. Reopening does not authenticate a log.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.Management.Automation;
    using System.Collections.Generic;
    using System.Text.RegularExpressions;

    internal static class SavedLog
    {
        internal static void Require(bool ok,string field)
        {
            if (!ok) throw new InvalidDataException("Check "+field+".");
        }
        internal static object Value(PSObject row,string key)
        {
            var p=row==null?null:row.Properties[key];
            Require(p!=null && p.Name==key && p is PSNoteProperty,key);
            return p.Value;
        }
        internal static T[] Rows<T>(PSObject root,string key,int max) where T:new()
        {
            var data=Value(root,key) as object[];
            Require(data!=null && data.Length<=max,key);
            var fields=typeof(T).GetFields();
            var results=new T[data.Length];
            for (int i=0;i<results.Length;i++)
            {
                var obj=data[i] as PSObject;
                T model=new T();
                foreach (var f in fields)
                {
                    object v=Value(obj,f.Name);
                    var inner=Nullable.GetUnderlyingType(f.FieldType);
                    var type=inner??f.FieldType;
                    if (v==null) Require(inner!=null || type==typeof(string),f.Name);
                    else if (type==typeof(bool)) Require(v is bool,f.Name);
                    else if (type==typeof(string))
                    {
                        string s=v as string;
                        Require(s!=null && s.Length<=(f.Name=="Text"?4096:f.Name=="Measurements"?2048:(f.Name=="File" || f.Name=="SourceFile" || f.Name=="IndexFile")?1024:256) &&
                            s.IndexOfAny(new char[]{'\r','\n','\0'})<0,f.Name);
                    }
                    else
                    {
                        Require((v is int || v is long) && Convert.ToInt64(v)>=0,f.Name);
                        if (type==typeof(int)) v=Convert.ToInt32(v);
                        else v=Convert.ToInt64(v);
                    }
                    f.SetValue(model,v);
                }
                results[i]=model;
            }
            return results;
        }
        internal static bool Matches(string value,string pattern)
        {
            return value!=null && Regex.IsMatch(value,@"\A(?:"+pattern+@")\z",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase,TimeSpan.FromSeconds(1));
        }
        static void CompareFiles(LogSource[] rows,PSObject manifest)
        {
            if (manifest==null) return;
            var files=Value(manifest,"Files") as object[];
            Require(files!=null && files.Length<=4096,"manifest");
            var expected=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach (object record in files)
            {
                var item=record as PSObject;
                string file=Value(item,"File") as string;
                Require(file!=null && !expected.ContainsKey(file),"member identity");
                expected.Add(file,Value(item,"Sha256") as string);
            }
            foreach (var row in rows)
            {
                string hash;
                Require(expected.TryGetValue(row.File,out hash) && row.Sha256==hash,"manifest digest");
            }
        }
        internal static void Bind(LogSource[] rows,PSObject report)
        {
            var cab=Value(report,"CABIntelligence") as PSObject;
            var metadata=Value(report,"ReportMetadata") as PSObject;
            Require(cab!=null && metadata!=null,"log metadata");
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in rows) Require(names.Add(row.File),"repeated member");
            if (cab.Properties["Manifest"]!=null) CompareFiles(rows,Value(cab,"Manifest") as PSObject);
            if (report.Properties["SupportBundle"]!=null) CompareFiles(rows,Value(report,"SupportBundle") as PSObject);
            if (metadata.Properties["BundleType"]!=null && String.Equals(Value(metadata,"BundleType") as string,"Log",StringComparison.OrdinalIgnoreCase))
                Require(rows.Length==1 && rows[0].Sha256==(Value(metadata,"SourceSha256") as string),"single log digest");
        }
        internal static Dictionary<string,string> Members(PSObject table,string parser,string pattern)
        {
            var files=Value(table,"Files") as object[];
            Require(files!=null && files.Length<=4096,"staged files");
            var eligible=new Dictionary<string,string>(StringComparer.Ordinal);
            foreach (var item in files)
            {
                var member=item as PSObject;
                if (!String.Equals(Value(member,"Parser") as string,parser,StringComparison.OrdinalIgnoreCase)) continue;
                string file=Value(member,"File") as string;
                string hash=Value(member,"Sha256") as string;
                if (!String.IsNullOrEmpty(hash) && Matches(file,@"(?:[^\\/]+/)*"+pattern)) eligible.Add(file,hash);
            }
            return eligible;
        }
        internal static void BindAll(LogSource[] rows,PSObject report,string parser,string pattern)
        {
            Bind(rows,report);
            var eligible=Members(Value(report,"SupportBundle") as PSObject,parser,pattern);
            Require(eligible.Count==rows.Length,"all staged members");
            foreach (var row in rows) Require(eligible.ContainsKey(row.File),"eligible member");
        }
        internal static LogSource[] Sources(PSObject root,int maxLines,int total,string file)
        {
            var sources=Rows<LogSource>(root,"Sources",4096);
            Require(sources.Length>0,"source list");
            var seen=new Dictionary<string,int>(StringComparer.Ordinal);
            for (int i=0;i<sources.Length;i++)
            {
                var x=sources[i];
                Require(x.Id==i+1 && Matches(x.Sha256,"[a-f0-9]{64}") && x.Sha256==x.Sha256.ToUpperInvariant() &&
                    Matches(x.File,@"(?:[^\\/]+/)*"+file) && x.Copy==(x.File.EndsWith(".bak",StringComparison.OrdinalIgnoreCase)?"Backup":"Current") &&
                    x.Lines<=maxLines && (total-=x.Lines)>=0 && (long)x.LongLines+x.Malformed<=x.Lines &&
                    x.Ignored<=x.Lines && x.WarningLines<=x.Lines && x.FirstWarning<=x.Lines &&
                    (x.WarningLines>0)==(x.FirstWarning>0) && x.ContextOmitted<=x.Lines,"source bounds");
                if (!x.Verified) { Require(x.Status=="Failed" && x.Lines==0 && !x.DuplicateOf.HasValue && x.Attempts==0,"unverified source");continue; }
                int prior;
                if (seen.TryGetValue(x.Sha256,out prior))
                    Require(x.Status=="Duplicate" && x.DuplicateOf==prior && x.Lines==0 && x.Attempts==0,"duplicate source");
                else
                {
                    Require(!x.DuplicateOf.HasValue && (x.Status=="Parsed" || x.Status=="Sampled" || x.Status=="Failed") &&
                        (x.Status=="Sampled")==!String.IsNullOrEmpty(x.Limit),"source status");
                    seen.Add(x.Sha256,x.Id);
                }
            }
            return sources;
        }
    }
}
