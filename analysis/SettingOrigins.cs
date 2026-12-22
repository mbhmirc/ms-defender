// Field-by-field observations in MPSupportEffectiveConfig.json. No attempt
// to interpret undocumented trace labels or infer a winning assignment.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class OriginSetting
    {
        public int SettingIndex,Record,PolicyCount,TraceCount,Compared,Different;
        public string Origin,OriginMatch,Impact,ImpactState,MdmFlip,PoliciesState,TraceState;
        public int? ImpactIndex;
    }

    public sealed class OriginPolicy
    {
        public int SettingIndex,Position;
        public string Origin,Kind,Value,Comparison;
        public bool ProcessField;
    }

    public sealed class OriginToken
    {
        public int SettingIndex,Position;
        public string Token;
    }

    public sealed partial class SettingOrigins
    {
        public string Format="SettingOrigins/1",File,Sha256;
        public bool Limited;
        public int InputCount;
        public OriginSetting[] Rows=new OriginSetting[0];
        public OriginPolicy[] Policies=new OriginPolicy[0];
        public OriginToken[] Trace=new OriginToken[0];

        const int MaxSettings=4096,MaxPolicies=12000,MaxTrace=24000;
        const string Unavailable="Unavailable",Hidden="Withheld",NotComparable="Not comparable";
        const string Integer=@"(?:0|-?[1-9][0-9]{0,15})";
        const string Literal=@"(?:[Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]|-?[0-9]{1,14}|0[xX][0-9a-fA-F]{1,16})";
        const long Safe=9007199254740991L;
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        static bool Match(string value,string pattern)
        {
            return value!=null && value.Length<=128 &&
                Regex.IsMatch(value,@"\A(?:"+pattern+@")\z",RegexOptions.CultureInvariant,TimeSpan.FromSeconds(1));
        }
        static string Label(object value,bool trace)
        {
            string s=value as string;
            return Match(s,(trace?@"(?:Origin|Flag|Info)":@"Origin")+@"_[A-Za-z0-9_]{1,80}") ? s : Hidden;
        }
        static string Origin(object source)
        {
            object value;
            return Read(source,"org",out value)?Label(value,false):null;
        }
        static bool Read(object obj,string name,out object result)
        {
            result=null;
            PSObject source=obj as PSObject;
            if (source==null) return false;
            PSPropertyInfo p=source.Properties[name];
            if (!(p is PSNoteProperty) || p.Name!=name) return false;
            result=p.Value;
            return true;
        }
        static object Get(object obj,string name)
        {
            object result;
            return Read(obj,name,out result)?result:null;
        }

        // Keep only the same safe scalar types as the main settings table.
        // Do not retain process strings, private text or list entries.
        static string Scalar(object value,out string text)
        {
            text=null;
            if (value==null) return Unavailable;
            if (value is bool) {text=(bool)value?"true":"false";return "Boolean";}
            if (value is int || value is long || (value is decimal && (decimal)value>= -Safe &&
                (decimal)value<=Safe && Decimal.Truncate((decimal)value)==(decimal)value) ||
                (value is double && Math.Abs((double)value)<=Safe &&
                Math.Truncate((double)value)==(double)value)) {
                long n=Convert.ToInt64(value,Inv);
                if (n>Safe || n< -Safe) return "Unsupported";
                text=n.ToString(Inv);return "Integer";
            }
            if (value is string) {
                if (!Match((string)value,Literal)) return "Text omitted";
                text=(string)value;return "Literal";
            }
            if (value is DateTime) return "Text omitted";
            return value is Array?"Array":"Unsupported";
        }
        static string Comparison(object setting,OriginPolicy policy)
        {
            // The child and value belong to this same record. A comparison
            // never promotes a scoped or disputed value to the summary.
            string projection=Get(setting,"Projection") as string;
            if (policy.Value==null || (projection!="Scalar" && projection!="Multiple scopes" && projection!="Conflict"))
                return NotComparable;
            string effective;
            if (Scalar(Get(setting,"Value"),out effective)!=policy.Kind || effective==null) return NotComparable;
            return policy.Value==effective?"Same":"Different";
        }
        static string CompareLabels(object setting,string origin)
        {
            string source=Get(setting,"Source") as string;
            if (origin==null || origin==Hidden || String.IsNullOrWhiteSpace(source) || source=="Unknown") return Unavailable;
            return origin==source?"Same":"Different";
        }
        static Dictionary<string,int> Names(object[] settings)
        {
            var names=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            for (int i=0;i<settings.Length;i++) {
                foreach (string field in new string[]{"Setting","CSP"}) {
                    string label=Get(settings[i],field) as string;
                    if (!Match(label,@"[A-Za-z][A-Za-z0-9_.-]{0,127}")) continue;
                    int prior;
                    if (names.TryGetValue(label,out prior)) {
                        if (prior!=i+1) names[label]=0;
                    } else names.Add(label,i+1);
                }
            }
            return names;
        }
        static void SetImpact(OriginSetting row,Dictionary<string,int> names,bool present,object value)
        {
            string label=value as string;
            int id;
            if (!present) {row.ImpactState="Absent";return;}
            if (!Match(label,@"[A-Za-z][A-Za-z0-9_.-]{0,127}") || !names.TryGetValue(label,out id)) {
                row.ImpactState="Unresolved";return;
            }
            row.Impact=label;
            if (id==0) {row.ImpactState="Ambiguous";return;}
            row.ImpactIndex=id;
            row.ImpactState=id==row.SettingIndex?"Self reference":"Linked";
        }
        static object[] ListField(object item,string name,out string state)
        {
            object raw;
            bool present=Read(item,name,out raw);
            object[] items=raw as object[];
            state=!present?"Absent":items==null?"Invalid":"List";
            return items??new object[0];
        }
        public static SettingOrigins Build(object[] original,int[] records,object[] settings,int inputCount,string file,string sha)
        {
            var result=new SettingOrigins{File=file,Sha256=sha,InputCount=inputCount};
            if (inputCount>MaxSettings) {result.Limited=true;return result;}
            SavedLog.Require(original.Length==settings.Length && records.Length==original.Length,"setting positions");
            var names=Names(settings);
            var rows=new OriginSetting[settings.Length];
            var policies=new List<OriginPolicy>();
            var trace=new List<OriginToken>();
            for (int i=0;i<rows.Length;i++) {
                var raw=original[i];
                var setting=settings[i];
                var row=new OriginSetting{SettingIndex=i+1,Record=records[i],Origin=Origin(raw)};
                rows[i]=row;
                row.OriginMatch=CompareLabels(setting,row.Origin);
                object value;
                bool present=Read(raw,"impactedBy",out value);
                SetImpact(row,names,present,value);
                row.MdmFlip=!Read(raw,"mdmFlipValue",out value)?"Absent":value is bool?value.ToString():"Invalid";
                var entries=ListField(raw,"pol",out row.PoliciesState);
                var tokens=ListField(raw,"tr",out row.TraceState);
                if (entries.Length>MaxPolicies-policies.Count || tokens.Length>MaxTrace-trace.Count) {
                    result.Limited=true;return result;
                }
                foreach (object entry in entries) {
                    var item=new OriginPolicy{SettingIndex=i+1,Position=++row.PolicyCount,Origin=Origin(entry),
                        ProcessField=Read(entry,"proc",out value)};
                    item.Kind=entry is PSObject?Scalar(Get(entry,"val"),out item.Value):"Unsupported";
                    // A malformed list must never be shown as an unrelated scalar.
                    if (item.Kind!="Array" && item.Kind!=Unavailable && ExclusionTrail.Category(setting as PSObject)!=null) {
                        item.Kind="Unsupported";item.Value=null;
                    }
                    item.Comparison=Comparison(setting,item);
                    if (item.Comparison!=NotComparable) row.Compared++;
                    if (item.Comparison=="Different") row.Different++;
                    policies.Add(item);
                }
                foreach (object token in tokens) {
                    trace.Add(new OriginToken{SettingIndex=i+1,Position=++row.TraceCount,Token=Label(token,true)});
                }
            }
            result.Rows=rows;
            result.Policies=policies.ToArray();
            result.Trace=trace.ToArray();
            return result;
        }
    }
}
