namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed partial class SensorIdentity
    {
        static void Check(bool ok,string part) { SavedLog.Require(ok,"sensor "+part); }
        static void Shape(PSObject row,int count)
        {
            Check(row!=null,"object");
            foreach (var p in row.Properties) { Check(p is PSNoteProperty,"field");count--; }
            Check(count==0,"fields");
        }
        static T[] Rows<T>(PSObject table,string key,int max) where T:new()
        {
            T[] result=SavedLog.Rows<T>(table,key,max);
            int length=typeof(T).GetFields().Length;
            foreach (object row in (object[])SavedLog.Value(table,key)) Shape(row as PSObject,length);
            return result;
        }
        static bool Equal(object value,int n)
        {
            return (value is int || value is long) && Convert.ToInt64(value)==n;
        }

        static void VerifyMapping(PSObject cab,SensorSource mapping,bool organisation,bool directory)
        {
            object obj=cab.Properties["MDEOnboarding"]==null?null:SavedLog.Value(cab,"MDEOnboarding");
            if (mapping==null) { Check(obj==null,"unexpected tenant mapping");return; }
            var meta=obj as PSObject;
            Shape(meta,5);
            Check(Object.Equals(SavedLog.Value(meta,"SourceFile"),mapping.File) &&
                Object.Equals(SavedLog.Value(meta,"MappingPresent"),true) &&
                Object.Equals(SavedLog.Value(meta,"HasOrganisation"),organisation) &&
                Object.Equals(SavedLog.Value(meta,"HasTenant"),directory) &&
                SavedLog.Value(meta,"Onboarded")==null,"tenant mapping");
        }

        // Reconcile XML observations with the withheld component records.
        // Component names and first occurrence are public. Values stay private.
        static Dictionary<string,List<int>> ComponentIndex(PSObject bundle)
        {
            var index=new Dictionary<string,List<int>>(StringComparer.Ordinal);
            var rows=SavedLog.Rows<AnalyzerComponent>(bundle,"Components",5000);
            if (rows.Length!=0) {
                string version=SavedLog.Value(bundle,"ComponentSchema") as string;
                Check(version=="AnalyzerComponents/1" || version=="AnalyzerComponents/2","component format");
            }
            foreach (var row in rows) {
                if (!row.Withheld) continue;
                string key=row.SourceFile+"/"+row.Section+"/"+row.Field;
                List<int> positions;
                if (!index.TryGetValue(key,out positions)) index.Add(key,positions=new List<int>());
                positions.Add(row.Observation);
            }
            return index;
        }

        static void CheckSamples(SensorSource src,Rule rule,SensorReading row,Dictionary<string,List<int>> index,
            Dictionary<string,int> seen,bool readable)
        {
            Check(row.SourceId==src.Id && row.Field==rule.Field && row.Side==rule.Side,"field identity");
            if (readable) {
                if (rule.Section!=null) {
                    List<int> positions;
                    bool found=index.TryGetValue(src.File+"/"+rule.Section+"/"+rule.Key,out positions);
                    Check(row.Occurrences==(found?positions.Count:0) &&
                        row.Observation==(found?(int?)positions[0]:null),"component link");
                } else Check(row.Occurrences<=1 && row.Observation==null,"document link");
                Check(row.Occurrences==0 ? row.State=="Missing" :
                    row.State=="Invalid" || row.State=="Reported" || (row.State=="Conflict" && row.Occurrences>1),"reading state");
            } else {
                string state=src.Status=="Additional snapshot"?"Duplicate":src.Status=="Conflicting snapshots"?"Conflict":"Unavailable";
                Check(row.State==state && row.Occurrences==0 && row.Observation==null,"limited source");
            }
            Check(row.Group.HasValue==(row.State=="Reported"),"group presence");
            if (row.Group.HasValue) {
                int last;
                seen.TryGetValue(rule.Field,out last);
                int number=row.Group.Value;
                Check(number>0 && number<=last+1,"group order");
                if (number>last) seen[rule.Field]=number;
            }
        }

        static void CheckMappingCopies(List<SensorSource> copies)
        {
            var hashes=new HashSet<string>();
            foreach (var row in copies) if (row.Sha256!=null) hashes.Add(row.Sha256);
            int n=0;
            foreach (var row in copies) {
                if (row.Sha256==null) continue;
                if (hashes.Count>1) Check(row.Status=="Conflicting snapshots","conflicting copies");
                else if (n++>0) Check(row.Status=="Additional snapshot","repeated copy");
                else Check(row.Status=="CAB parser" || row.Status=="Unreadable or malformed","primary copy");
            }
        }

        public void ValidateAbsence(PSObject bundle)
        {
            foreach (PSObject item in (object[])SavedLog.Value(bundle,"Files")) {
                Check(item.Properties["SensorSourceId"]==null && item.Properties["ComponentLimited"]==null &&
                    Role((string)SavedLog.Value(item,"File"),(string)SavedLog.Value(item,"Parser"))==null,"missing comparison");
            }
        }

        public void ValidateReport(PSObject report)
        {
            var inventory=new AnalyzerInventory(report,true);
            var bundle=(PSObject)SavedLog.Value(report,"SupportBundle");
            var data=SavedLog.Value(bundle,"SensorIdentity") as PSObject;
            Shape(data,4);
            Check(SavedLog.Value(data,"Format") as string=="SensorIdentity/1","format");
            var sources=Rows<SensorSource>(data,"Sources",4096);
            var values=Rows<SensorReading>(data,"Readings",12288);
            var checks=Rows<SensorCheck>(data,"Checks",15);
            var seen=new Dictionary<string,int>();
            var components=ComponentIndex(bundle);
            var same=new Dictionary<string,SensorReading>(StringComparer.OrdinalIgnoreCase);
            bool original=bundle.Properties["ComponentSchema"]!=null && SavedLog.Value(bundle,"ComponentSchema") as string=="AnalyzerComponents/1";
            int componentCount=((object[])SavedLog.Value(bundle,"Components")).Length;
            int findingCount=((object[])SavedLog.Value(bundle,"Findings")).Length;
            // A findings-only archive predates the separate limit marker.
            // It had no component schema, even when the XML hit its limit.
            bool oldEvents=bundle.Properties["ComponentSchema"]==null && componentCount==0 && findingCount==5000;
            var mappings=new List<SensorSource>();
            SensorSource mapping=null;
            bool org=false,tenant=false;
            int n=0,j=0;
            foreach (PSObject item in (object[])SavedLog.Value(bundle,"Files")) {
                string file=(string)SavedLog.Value(item,"File");
                string parser=SavedLog.Value(item,"Parser") as string;
                string role=Role(file,parser);
                if (role==null) {
                    Check(item.Properties["SensorSourceId"]==null && item.Properties["ComponentLimited"]==null,"unexpected member");
                    continue;
                }
                var src=sources[n++];
                Check(src.Id==n && Equal(SavedLog.Value(item,"SensorSourceId"),n) && src.Role==role &&
                    src.File==file && src.Status==inventory.Verify(file,src.Sha256,parser),"inventory");
                if (role=="Tenant mapping") {
                    mappings.Add(src);
                    if (src.Status=="CAB parser") mapping=src;
                } else Check(src.Status=="Empty" || src.Status=="Unreadable or malformed" || src.Status=="Analysed" ||
                    src.Status==(role=="Analyzer"?"Truncated":"Unknown schema"),"file status");
                bool readable=Readable(src.Status);
                if (src.Status=="Truncated" && role=="Analyzer") {
                    if (item.Properties["ComponentLimited"]==null) Check(original || oldEvents,"coverage");
                    else {
                        object marker=SavedLog.Value(item,"ComponentLimited");
                        Check(marker is bool && ((bool)marker?componentCount:findingCount)==5000,"component limit");
                        readable=!(bool)marker;
                    }
                } else Check(item.Properties["ComponentLimited"]==null,"unexpected component limit");
                foreach (var rule in rules) {
                    if (rule.Role!=role) continue;
                    var row=values[j++];
                    CheckSamples(src,rule,row,components,seen,readable);
                    if (readable) {
                        // Compare only like fields read from identical content.
                        // A component's ordinal belongs to its own file position.
                        string key=src.Sha256+"/"+parser+"/"+rule.Section+"/"+rule.Key;
                        SensorReading first;
                        if (same.TryGetValue(key,out first))
                            Check(first.State==row.State && first.Group==row.Group && first.Occurrences==row.Occurrences,"identical content");
                        else same.Add(key,row);
                    }
                    if (src==mapping) {
                        if (rule.Field=="Organisation") org=row.Group.HasValue;
                        if (rule.Field=="Directory") tenant=row.Group.HasValue;
                    }
                    if (parser=="Onboarding" && Readable(src.Status) && rule.Field=="Organisation")
                        Check(row.Group.HasValue==(src.Status=="Analysed"),"organisation status");
                }
            }
            Check(sources.Length>0 && n==sources.Length && j==values.Length,"source count");
            CheckMappingCopies(mappings);
            VerifyMapping((PSObject)SavedLog.Value(report,"CABIntelligence"),mapping,org,tenant);
            var expected=Compare(values);
            Check(expected.Length==checks.Length && Object.Equals(SavedLog.Value(bundle,"OnboardingOrgMatches"),CurrentMatchesPolicy),"summary");
            for (int i=0;i<checks.Length;i++) {
                SensorCheck a=checks[i],b=expected[i];
                Check(a.Field==b.Field && a.Left==b.Left && a.Right==b.Right && a.Outcome==b.Outcome &&
                    a.LeftSources==b.LeftSources && a.RightSources==b.RightSources,"comparison");
            }
        }
    }
}
