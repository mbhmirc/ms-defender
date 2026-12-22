// Rebuild the model from primitive observations, then compare every derived
// field. Share this path with the allowlisted redaction projection.
namespace DefenderEvidence
{
    using System;
    using System.Collections;
    using System.Management.Automation;
    using System.Globalization;
    using Fields=DefenderEvidence.FileIoTrace;

    public sealed partial class WatchHistory
    {
        static int Number(PSObject row,string key) { return (int)Fields.Integer(row,key,Int32.MaxValue); }
        static long[] Values(PSObject row,string key,int size)
        {
            var a=Fields.ArrayOf(row,key,size);
            if (a.Length!=size) throw Bad(key);
            var result=new long[size];
            for (int i=0;i<size;i++)
            {
                if (!(a[i] is int || a[i] is long)) throw Bad(key);
                result[i]=Convert.ToInt64(a[i]);
            }
            return result;
        }
        static void Compare(PSObject saved,object model)
        {
            foreach (var f in model.GetType().GetFields())
            {
                if (f.FieldType.IsArray) continue;
                string key=f.Name;
                object expected=f.GetValue(model);
                if (model is WatchWindow && (key=="TraceHash" || key=="TraceBytes" || key=="DuplicateStartWarnings" ||
                    key=="CpuStatus" || key=="CpuDrops" || key=="CpuTailTicks") &&
                    expected==null && saved.Properties[key]==null) continue;
                if (expected==null)
                {
                    if (Fields.Get(saved,key)!=null) throw Bad(key);
                }
                else if (expected is double)
                {
                    double n=(double)expected;
                    if (Math.Abs(n-Fields.Real(saved,key,false).Value)>Math.Max(1,n)*1e-12) throw Bad(key);
                }
                else if (expected is string)
                {
                    string value=key.EndsWith("Utc",StringComparison.Ordinal)?Fields.Utc(saved,key):Fields.Str(saved,key,32768,false);
                    if (value!=(string)expected) throw Bad(key);
                }
                else if (Fields.Integer(saved,key,MaxNumber)!=Convert.ToInt64(expected)) throw Bad(key);
            }
        }
        public static WatchHistory ValidateReport(PSObject report)
        {
            var metadata=Fields.Obj(Fields.Get(report,"ReportMetadata"));
            var data=Fields.Obj(Fields.Get(report,"WatchHistory"));
            var summary=Fields.Obj(Fields.Get(data,"Summary"));
            if (data.Properties["FoldedNames"]!=null && Fields.Get(data,"FoldedNames")!=null) throw Bad("supplied aliases");
            if (Fields.Str(metadata,"Kind",24,false)!="WatchHistory" || Number(metadata,"SchemaVersion")!=1 ||
                Fields.ArrayOf(report,"PerformanceImpactTable",0).Length!=0) throw Bad("metadata");
            var sources=Fields.ArrayOf(data,"Sources",MaxSources);
            var windows=Fields.ArrayOf(data,"Windows",MaxWindows);
            var series=Fields.ArrayOf(data,"Series",MaxSeries);
            var samples=Fields.ArrayOf(data,"Samples",MaxSamples);
            var model=new WatchHistory {
                Sources=new WatchSource[sources.Length],Samples=new WatchSample[samples.Length],
                Series=new WatchSeries[series.Length],Windows=new WatchWindow[windows.Length],
                Summary=new WatchSummary { BaseUtc=Fields.Utc(summary,"BaseUtc"),
                    AverageMinutes=Number(summary,"AverageMinutes"),ThresholdPct=Number(summary,"ThresholdPct"),
                    CadenceSeconds=Number(summary,"CadenceSeconds") }
            };
            for (int i=0;i<sources.Length;i++)
            {
                var r=Fields.Obj(sources[i]);
                model.Sources[i]=new WatchSource {Id=i+1,Kind=Fields.Str(r,"Kind",16,false),Sha256=Fields.Str(r,"Sha256",64,false),
                    Copies=Number(r,"Copies"),Bytes=Fields.Integer(r,"Bytes",MaxBytes),Rows=Number(r,"Rows")};
            }
            for (int i=0;i<windows.Length;i++)
            {
                var r=Fields.Obj(windows[i]);
                model.Windows[i]=new WatchWindow {Id=i+1,SourceId=Number(r,"SourceId"),
                    StartUtc=Fields.Utc(r,"StartUtc"),EndUtc=Fields.Utc(r,"EndUtc"),RecordSeconds=Number(r,"RecordSeconds"),
                    ScanTicks=Fields.Integer(r,"ScanTicks",MaxNumber),CollectorTicks=Fields.Integer(r,"CollectorTicks",TimeSpan.TicksPerDay)};
                if (r.Properties["TraceHash"]!=null && Fields.Get(r,"TraceHash")!=null)
                {
                    var w=model.Windows[i];
                    w.TraceHash=Fields.Str(r,"TraceHash",64,false);
                    w.TraceBytes=Fields.Integer(r,"TraceBytes",2147483648L);
                    w.DuplicateStartWarnings=Number(r,"DuplicateStartWarnings");
                    if (r.Properties["CpuStatus"]!=null && Fields.Get(r,"CpuStatus")!=null)
                    {
                        w.CpuStatus=Fields.Str(r,"CpuStatus",32,false);
                        w.CpuDrops=Number(r,"CpuDrops");
                    }
                }
            }
            int budget=MaxMeasures;
            for (int i=0;i<series.Length;i++)
            {
                var r=Fields.Obj(series[i]);
                var ids=Fields.ArrayOf(r,"WindowIds",budget);
                int n=ids.Length;
                budget-=n;
                var list=new int[n];
                for (int k=0;k<n;k++)
                {
                    if (!(ids[k] is int || ids[k] is long)) throw Bad("window id");
                    list[k]=Convert.ToInt32(ids[k]);
                }
                model.Series[i]=new WatchSeries { Id=i+1,Category=Fields.Str(r,"Category",16,false),
                    Item=Fields.Str(r,"Item",32768,false),WindowIds=list,Counts=Values(r,"Counts",n),
                    Totals=Values(r,"Totals",n),Peaks=Values(r,"Peaks",n) };
            }
            for (int i=0;i<samples.Length;i++)
            {
                var r=Fields.Obj(samples[i]);
                model.Samples[i]=new WatchSample {OffsetTicks=Fields.Integer(r,"OffsetTicks",MaxTime),
                    CpuPct=Fields.Real(r,"CpuPct",false).Value};
            }
            model.Analyze();
            if (Number(metadata,"RecordDuration")!=model.Summary.RecordSeconds) throw Bad("duration");
            Compare(summary,model.Summary);
            for (int i=0;i<sources.Length;i++) Compare(Fields.Obj(sources[i]),model.Sources[i]);
            for (int i=0;i<windows.Length;i++) Compare(Fields.Obj(windows[i]),model.Windows[i]);
            for (int i=0;i<series.Length;i++) Compare(Fields.Obj(series[i]),model.Series[i]);
            for (int i=0;i<samples.Length;i++) Compare(Fields.Obj(samples[i]),model.Samples[i]);
            return model;
        }

        static string EncodePart(Hashtable aliases,string kind,string part,out string folded)
        {
            if (part.Length==0) { folded=""; return ""; }
            var map=(Hashtable)aliases["Folded"+kind];
            string id=Fields.Alias(aliases,kind,part),key=Fields.FoldSuffix(part);
            folded=(string)map[key];
            if (folded==null) { map.Add(key,id); folded=id; }
            return id;
        }
        public void Redact(Hashtable aliases)
        {
            Summary.BaseUtc=null;
            foreach (var w in Windows) w.StartUtc=w.EndUtc=w.TraceHash=null;
            foreach (var s in Sources) s.Sha256=null;
            FoldedNames=new string[Series.Length];
            foreach (var s in Series)
            {
                int i=s.Id-1;
                string name=TrimItem(s.Item);
                if (name.Length==0) { FoldedNames[i]=s.Item=""; continue; }
                if (s.Category=="Path" && String.Equals(name,"AMSI memory scans",StringComparison.OrdinalIgnoreCase))
                { FoldedNames[i]=s.Item="AMSI memory scans"; continue; }
                if (s.Category=="Extension")
                {
                    s.Item=EncodePart(aliases,"Suffix",name,out FoldedNames[i]);
                    continue;
                }
                string path=name.Replace('/','\\');
                if (path.Length>1 && path[1]==':' && path[0]>='a' && path[0]<='z')
                    path=Char.ToUpperInvariant(path[0])+path.Substring(1);
                if (path.Length>3) path=path.TrimEnd('\\');
                if (s.Category=="Path" && path.Length==3 && path[1]==':' && path[2]=='\\') path=path.Substring(0,2);
                var exact=path.Split('\\');
                var folded=new string[exact.Length];
                for (int k=0;k<exact.Length;k++) exact[k]=EncodePart(aliases,"Segment",exact[k],out folded[k]);
                s.Item=String.Join("\\",exact);
                FoldedNames[i]=String.Join("\\",folded);
            }
        }
    }
}
