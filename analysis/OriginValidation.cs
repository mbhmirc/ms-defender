namespace DefenderEvidence
{
    using System;
    using System.Globalization;
    using System.Management.Automation;

    public sealed partial class SettingOrigins
    {
        static void Check(bool ok,string field)
        {
            SavedLog.Require(ok,"setting origins "+field);
        }
        static bool ListState(string state,int count)
        {
            return state=="List" || (state=="Absent" || state=="Invalid") && count==0;
        }
        static bool PolicyShape(OriginPolicy entry)
        {
            if (entry.Origin!=null && Label(entry.Origin,false)!=entry.Origin) return false;
            switch(entry.Kind) {
                case "Integer":
                    long n;
                    return Match(entry.Value,Integer) &&
                        Int64.TryParse(entry.Value,NumberStyles.AllowLeadingSign,Inv,out n) && n>= -Safe && n<=Safe;
                case "Literal":return Match(entry.Value,Literal);
                case "Boolean":return entry.Value=="true" || entry.Value=="false";
                case "Text omitted":case "Array":case "Unsupported":case Unavailable:return entry.Value==null;
                default:return false;
            }
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            var settings=SavedLog.Value(cab,"Settings") as object[];
            string file=SavedLog.Value(data,"File") as string;
            string sha=SavedLog.Value(data,"Sha256") as string;
            object count=SavedLog.Value(data,"InputCount"),limited=SavedLog.Value(data,"Limited");
            Check((SavedLog.Value(data,"Format") as string)=="SettingOrigins/1" &&
                (count is int || count is long) && limited is bool && settings!=null,"structure");
            int input=Convert.ToInt32(count);
            Check(settings.Length>0 && input>=settings.Length && file!=null && file.Length<=1024 &&
                SavedLog.Matches(file,@"(?:[^\\/\x00-\x1f]+/)*MPSupportEffectiveConfig\.json") &&
                Match(sha,@"[a-fA-F0-9]{64}"),"source");
            Check(cab.Properties["Manifest"]!=null || report.Properties["SupportBundle"]!=null,"source inventory");
            SavedLog.Bind(new LogSource[]{new LogSource{File=file,Sha256=sha}},report);
            var rows=SavedLog.Rows<OriginSetting>(data,"Rows",MaxSettings);
            var policies=SavedLog.Rows<OriginPolicy>(data,"Policies",MaxPolicies);
            var trace=SavedLog.Rows<OriginToken>(data,"Trace",MaxTrace);
            if ((bool)limited) {
                Check(rows.Length==0 && policies.Length==0 && trace.Length==0,"withheld details");
                return;
            }
            Check(input<=MaxSettings && rows.Length==settings.Length,"setting count");
            var names=Names(settings);
            int record=0,pi=0,ti=0;
            foreach (var row in rows) {
                int i=row.SettingIndex;
                Check(i>=1 && i<=rows.Length && Object.ReferenceEquals(rows[i-1],row) &&
                    row.Record>record && row.Record<=input,"row position");
                record=row.Record;
                object setting=settings[i-1];
                Check((Get(setting,"File") as string)==file && (Get(setting,"SourceHash") as string)==sha &&
                    Get(setting,"Setting") is string && Get(setting,"Source") is string,"linked evidence");
                Check((row.Origin==null || Label(row.Origin,false)==row.Origin) &&
                    row.OriginMatch==CompareLabels(setting,row.Origin),"source label");
                Check(row.MdmFlip=="True" || row.MdmFlip=="False" || row.MdmFlip=="Absent" ||
                    row.MdmFlip=="Invalid","MDM flip marker");
                var reference=new OriginSetting{SettingIndex=i};
                SetImpact(reference,names,row.ImpactState!="Absent",row.Impact);
                Check(reference.Impact==row.Impact && reference.ImpactState==row.ImpactState &&
                    reference.ImpactIndex==row.ImpactIndex,"impact reference");
                Check(ListState(row.PoliciesState,row.PolicyCount) && ListState(row.TraceState,row.TraceCount) &&
                    row.PolicyCount<=policies.Length-pi && row.TraceCount<=trace.Length-ti,"slot count");
                int compared=0,different=0;
                for (int j=1;j<=row.PolicyCount;j++) {
                    var p=policies[pi++];
                    Check(p.SettingIndex==i && p.Position==j && PolicyShape(p) &&
                        p.Comparison==Comparison(setting,p),"policy value");
                    if (p.Comparison!=NotComparable) compared++;
                    if (p.Comparison=="Different") different++;
                }
                Check(row.Compared==compared && row.Different==different,"comparison counts");
                for (int j=1;j<=row.TraceCount;j++) {
                    var t=trace[ti++];
                    Check(t.SettingIndex==i && t.Position==j && t.Token!=null &&
                        Label(t.Token,true)==t.Token,"trace position or label");
                }
            }
            Check(pi==policies.Length && ti==trace.Length,"unassigned details");
        }
    }
}
