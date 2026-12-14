// Narrow projection of local event fields. The report never holds raw update
// titles, registry paths or arbitrary values. Do not query the registry here.
namespace DefenderEvidence
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Management.Automation;
    using System.Text.RegularExpressions;
    using Entry=System.Collections.Generic.Dictionary<string,object>;
    using FieldMap=System.Collections.Generic.SortedDictionary<string,PreferenceField>;

    public sealed class PreferenceEvent
    {
        public string RecordId,Ticks,Update,Version,PriorVersion,Platform;
        public int Id;
        public string BeforeArea,BeforeSource,BeforeName,AfterArea,AfterSource,AfterName;
        public int? BeforeCode,AfterCode;

        static readonly CultureInfo inv=CultureInfo.InvariantCulture;
        static readonly Dictionary<int,string> defender=new Dictionary<int,string>{
            {2000,"Intelligence updated"},{2001,"Intelligence update failed"},{2002,"Engine updated"},{2003,"Engine update failed"},
            {2006,"Platform update failed"},{2014,"Platform updated"},{5000,"Real-time protection enabled"},
            {5001,"Real-time protection disabled"},{5004,"Protection configuration"},{5007,"Configuration changed"},
            {5008,"Engine failure"},{5009,"Spyware scanning enabled"},{5010,"Spyware scanning disabled"},
            {5011,"Virus scanning enabled"},{5012,"Virus scanning disabled"},{5013,"Change blocked"}};
        static readonly Dictionary<int,string> windows=new Dictionary<int,string>{
            {19,"Installation succeeded"},{20,"Installation failed"},{43,"Installation started"}};
        static readonly Regex updateId=new Regex(@"\bKB[0-9]{6,8}\b",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase);
        static readonly Regex release=new Regex(@"(?<![0-9.])(?:[0-9]{1,9}\.){3}[0-9]{1,9}(?![0-9.])");
        static readonly Regex context=new Regex(@"\bVersion(?:\s*[:=]\s*|\s+)(?<v>(?:[0-9]{1,9}\.){3}[0-9]{1,9})(?=$|[\s,)])|\(\s*(?<v>(?:[0-9]{1,9}\.){3}[0-9]{1,9})\s*\)",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase);
        static readonly Regex address=new Regex(@"\A(?:(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(?:(Policies)\\)?Microsoft\\Windows Defender\\|(Default)\\)([^\r\n\0]+?)\s*=\s*(.*)\z",RegexOptions.CultureInvariant|RegexOptions.IgnoreCase);
        static readonly Regex guid=new Regex(@"\A[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\z");
        static readonly Regex flag=new Regex(@"\A(?:0[xX]0{0,7})?([0126])\z");
        static readonly string[] kb={"KB2267602","KB4052623","KB5007651"};
        static readonly string[] boolean={"EnableFileHashComputation","PromptEvidenceCollection","DisableRealtimeMonitoring",
            "DisableBehaviorMonitoring","DisableIOAVProtection","DisableOnAccessProtection","DisableScriptScanning","DisableArchiveScanning"};
        static readonly string[] roots={@"MpEngine\",@"Configuration\",@"Real-Time Protection\",@"Real-Time Protection\",
            @"Real-Time Protection\",@"Real-Time Protection\",@"Real-Time Protection\",@"Scan\"};
        static readonly string[] areas={"File hashing","Prompt evidence","Real-time protection","Real-time protection",
            "Real-time protection","Real-time protection","Real-time protection","Scan"};
        const string rulePath=@"Windows Defender Exploit Guard\ASR\Rules\";
        static string Number(string s)
        {
            return s!=null && s.Length<=39 && release.Match(s).Value==s && s.Length>0?s:null;
        }
        // An update title can also contain a URL, address or machine name.
        // Keep only an explicit release for this family. Withhold all values
        // that could be IPv4 addresses, even if a title says "Version".
        static bool UpdateVersion(string update,string value)
        {
            if (value==null) return true;
            string prefix=update=="KB2267602"?"1.":update=="KB4052623"?"4.18.":"10.0.";
            if (!value.StartsWith(prefix,StringComparison.Ordinal)) return false;
            foreach (string part in value.Split('.')) if (Int32.Parse(part,inv)>255) return true;
            return false;
        }
        static string Category(string key)
        {
            if (Starts(key,@"Features\")) return "Features";
            if (Starts(key,@"Diagnostics\")) return "Diagnostics";
            if (Starts(key,@"SpyNet\")) return "Reporting";
            if (key.Equals("ServiceStartStates",StringComparison.OrdinalIgnoreCase)) return "Service";
            if (key.Equals("InstallLocation",StringComparison.OrdinalIgnoreCase) ||
                key.Equals("ProductAppDataPath",StringComparison.OrdinalIgnoreCase)) return "Installation";
            if (Starts(key,@"Exclusions\")) return "Exclusions";
            if (Starts(key,@"Real-Time Protection\")) return "Real-time protection";
            if (Starts(key,@"Windows Defender Exploit Guard\ASR\")) return "ASR";
            if (Starts(key,@"Signature Updates\")) return "Intelligence";
            if (Starts(key,@"Scan\")) return "Scan";
            if (Starts(key,@"Platform\")) return "Platform";
            return "Other";
        }
        static bool Starts(string s,string prefix) { return s.StartsWith(prefix,StringComparison.OrdinalIgnoreCase); }
        static void ParseSide(string text,out string area,out string source,out string name,out int? code)
        {
            name=null;source=null;code=null;area=null;
            if (String.IsNullOrEmpty(text)) return;
            area="Other";
            if (text.Length>8192) return;
            var m=address.Match(text);
            if (!m.Success) return;
            source=m.Groups[1].Success?"Policy":m.Groups[2].Success?"Default":"Product";
            string path=m.Groups[3].Value;
            var raw=flag.Match(m.Groups[4].Value);
            int? value=raw.Success?(int?)(raw.Groups[1].Value[0]-'0'):null;
            area=Category(path);
            if (Starts(path,rulePath))
            {
                string key=path.Substring(rulePath.Length).ToLowerInvariant();
                if (guid.IsMatch(key) && key!=Guid.Empty.ToString("D")) { area="ASR rule";name=key;code=value; }
                return;
            }
            for (int i=0;i<boolean.Length;i++)
                if (String.Equals(path,roots[i]+boolean[i],StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(path,boolean[i],StringComparison.OrdinalIgnoreCase) && source=="Default")
                {
                    name=boolean[i];area=areas[i];code=value==0||value==1?value:null;return;
                }
        }
        public static string Label(bool system,int id)
        {
            string label;
            return (system?windows:defender).TryGetValue(id,out label)?label:null;
        }
        public static PreferenceEvent Project(bool system,int id,long record,long ticks,IDictionary fields)
        {
            if (Label(system,id)==null) return null;
            var row=new PreferenceEvent{Id=id,RecordId=record.ToString(inv),Ticks=ticks.ToString(inv)};
            if (system)
            {
                string title=fields["updateTitle"] as string;
                if (String.IsNullOrEmpty(title) || title.Length>8192) return null;
                var ids=updateId.Matches(title);
                if (ids.Count!=1 || Array.IndexOf(kb,ids[0].Value.ToUpperInvariant())<0) return null;
                row.Update=ids[0].Value.ToUpperInvariant();
                var versions=release.Matches(title);
                if (versions.Count==1 && context.Match(title).Groups["v"].Value==versions[0].Value &&
                    UpdateVersion(row.Update,versions[0].Value)) row.Version=versions[0].Value;
                return row;
            }
            row.Platform=Number(fields["ProductVersion"] as string);
            if (id==2000 || id==2002)
            {
                string category=id==2000?"SecurityIntelligenceVersion":"EngineVersion";
                row.Version=Number(fields["Current"+category] as string);
                row.PriorVersion=Number(fields["Previous"+category] as string);
            }
            if (id==5007)
            {
                ParseSide(fields["OldValue"] as string,out row.BeforeArea,out row.BeforeSource,out row.BeforeName,out row.BeforeCode);
                ParseSide(fields["NewValue"] as string,out row.AfterArea,out row.AfterSource,out row.AfterName,out row.AfterCode);
            }
            return row;
        }
        static bool Side(string area,string source,string name,int? code)
        {
            if (area==null) return source==null && name==null && code==null;
            if (source==null) return area=="Other" && name==null && code==null;
            if (source!="Product" && source!="Policy" && source!="Default") return false;
            if (name==null) return code==null && (area=="Exclusions" || area=="Real-time protection" || area=="ASR" ||
                area=="Features" || area=="Diagnostics" || area=="Reporting" || area=="Service" || area=="Installation" ||
                area=="Scan" || area=="Intelligence" || area=="Platform" || area=="Other");
            if (area=="ASR rule") return guid.IsMatch(name) && name!=Guid.Empty.ToString("D") &&
                (code==null || code==0 || code==1 || code==2 || code==6);
            int i=Array.IndexOf(boolean,name);
            return i>=0 && areas[i]==area && (code==null || code==0 || code==1);
        }
        internal bool Valid(bool system)
        {
            if (Label(system,Id)==null || !Side(BeforeArea,BeforeSource,BeforeName,BeforeCode) ||
                !Side(AfterArea,AfterSource,AfterName,AfterCode) || Id!=5007 && (BeforeArea!=null || AfterArea!=null)) return false;
            if (Number(Version)!=Version || Number(PriorVersion)!=PriorVersion || Number(Platform)!=Platform) return false;
            if (system) return Array.IndexOf(kb,Update)>=0 && PriorVersion==null && Platform==null && UpdateVersion(Update,Version);
            return Update==null && (Id==2000 || Id==2002 || Version==null && PriorVersion==null);
        }
        internal string Relation(FieldMap prior,FieldMap next)
        {
            if (Id!=5007) return null;
            if (BeforeName==null || AfterName==null || BeforeName!=AfterName || BeforeCode==null || AfterCode==null)
                return "No comparable pair";
            PreferenceField a,b;
            if (BeforeArea=="ASR rule" || !prior.TryGetValue(BeforeName,out a) || !next.TryGetValue(AfterName,out b) ||
                !a.Value.HasValue || !b.Value.HasValue) return "No scalar observations";
            return (BeforeCode==1)==a.Value.Value && (AfterCode==1)==b.Value.Value?"Matches observations":"Differs from observations";
        }
    }
}
