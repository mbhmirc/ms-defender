namespace DefenderEvidence
{
    using System;
    using System.Management.Automation;
    using System.Collections.Generic;

    public sealed partial class SignatureHistory
    {
        static void Check(bool ok,string field) { SavedLog.Require(ok,field); }
        static bool OptionalField(string value,string pattern) {return value==null || SavedLog.Matches(value,pattern);}
        static bool Inside(SignatureAttempt a,int? line)
        {
            return line.HasValue && line.Value>a.StartLine && line.Value<(a.EndLine??(a.LastLine+1));
        }
        static SignatureAttempt Link(SignatureAttempt[] rows,int id)
        {
            Check(id>=1 && id<=rows.Length,"attempt id");
            return rows[id-1];
        }
        static bool Agree(string a,string b) {return a==null || b==null || Same(a,b);}
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var include=SavedLog.Value(data,"IncludesContext");
            Check(include is bool,"private context setting");
            var sources=SavedLog.Sources(data,100000,250000,@"MpSigStub\.log(?:\.bak)?");
            SavedLog.Bind(sources,report);
            var rows=SavedLog.Rows<SignatureAttempt>(data,"Attempts",4000);
            var anchors=new HashSet<long>();
            int[] used=new int[sources.Length],last=new int[sources.Length];
            for (int i=0;i<rows.Length;i++)
            {
                var a=rows[i];
                int n=a.SourceId-1;
                Check(a.Id==i+1 && n>=0 && n<sources.Length && a.StartLine>last[n] && a.LastLine>=a.StartLine &&
                    a.LastLine<=sources[n].Lines && (!a.EndLine.HasValue || (a.EndLine==a.LastLine && a.EndLine>a.StartLine)) &&
                    (!a.SuccessLine.HasValue || Inside(a,a.SuccessLine)) && (!a.FailureLine.HasValue || Inside(a,a.FailureLine)) &&
                    (!a.SuccessLine.HasValue || a.SuccessLine!=a.FailureLine) && a.PhaseCount<=a.LastLine-a.StartLine &&
                    a.Warnings<=a.LastLine-a.StartLine && (!a.FailureLine.HasValue || a.Warnings>0),"attempt lines");
                if (a.SuccessLine.HasValue)
                    Check(a.SuccessLine>a.StartLine+1 && anchors.Add(100001L*a.Id+a.SuccessLine.Value),"success evidence");
                if (a.FailureLine.HasValue) anchors.Add(100001L*a.Id+a.FailureLine.Value);
                used[n]++; last[n]=a.LastLine;
                var begin=Time(a.StartUtc);
                var finish=Time(a.EndUtc);
                bool clockIssue=!begin.HasValue || (a.EndLine.HasValue && (!finish.HasValue || begin>finish));
                long? seconds=(!clockIssue && finish.HasValue)?(long?)((finish.Value-begin.Value).Ticks/TimeSpan.TicksPerSecond):null;
                Check(a.StartUtc==Utc(begin) && a.EndUtc==Utc(finish) && (a.EndLine.HasValue || a.EndUtc==null) &&
                    clockIssue==a.ClockIssue && seconds==a.Seconds && (a.Partial || (a.EndLine.HasValue && !clockIssue)),"recorded clock");
                Check(OptionalField(a.Product,Product) && OptionalField(a.UpdateProduct,Product) && OptionalField(a.ResultProduct,Product) &&
                    OptionalField(a.ProductId,Id) && OptionalField(a.PackageId,Id) && OptionalField(a.UpdateId,Id) &&
                    OptionalField(a.Package,Package) && OptionalField(a.ResultPackage,Package) &&
                    OptionalField(a.StubVersion,V) && OptionalField(a.EngineVersion,V) && OptionalField(a.PayloadVersion,V) &&
                    OptionalField(a.CommandStub,V) && OptionalField(a.ErrorCode,"0x[89A-F][0-9A-F]{7}") &&
                    OptionalField(a.Administrator,"Yes|No") && OptionalField(a.ProductStatus,"Active|Inactive|Passive|Disabled|Enabled|Not installed|Unknown") &&
                    (a.ResultProduct!=null)==a.SuccessLine.HasValue && (a.ResultPackage!=null)==a.SuccessLine.HasValue &&
                    (!a.SuccessLine.HasValue || a.PhaseCount>0),"update labels");
                var conflict=!Agree(a.Product,a.UpdateProduct) || !Agree(a.Product,a.ResultProduct) || !Agree(a.UpdateProduct,a.ResultProduct) ||
                    !Agree(a.Package,a.ResultPackage) || !Agree(a.PackageId,a.UpdateId) ||
                    (a.SuccessLine.HasValue && (a.FailureLine.HasValue || a.DeltaFailure>0 || a.BddFailure>0 || a.Mismatches>0));
                var expected=a.Conflict?"Conflict":a.Partial?"Incomplete":a.FailureLine.HasValue?"Failed":a.SuccessLine.HasValue?"Updated":"Unconfirmed";
                Check((!conflict || a.Conflict) && a.Outcome==expected,"recorded result");
            }
            for (int i=0;i<sources.Length;i++)
                Check(sources[i].Attempts==used[i] && ((bool)include || sources[i].ContextOmitted==0),"attempt count");
            var named=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var engines=new string[rows.Length];
            var pairs=new int[rows.Length]; var down=new int[rows.Length];var bad=new int[rows.Length];
            foreach (var c in SavedLog.Rows<SignatureComponent>(data,"Components",36000))
            {
                var a=Link(rows,c.AttemptId);
                int i=a.Id-1;
                Check(SavedLog.Matches(c.Component+":",Component) && named.Add(i+"|"+c.Component) &&
                    (c.InventoryLine.HasValue || c.TargetLine.HasValue || c.ValidationLine.HasValue),"component name");
                foreach (var line in new int?[]{c.InventoryLine,c.TargetLine,c.ValidationLine})
                    if (line.HasValue) Check(Inside(a,line) && anchors.Add(100001L*a.Id+line.Value),"component bounds");
                Check((c.Installed!=null)==(c.Sha256!=null) && (c.Installed==null || c.InventoryLine.HasValue) &&
                    OptionalField(c.Installed,V) && OptionalField(c.Sha256,"[0-9a-f]{64}") &&
                    (c.Target!=null)==c.TargetLine.HasValue && OptionalField(c.Target,V+"|Not included") &&
                    (c.Original!=null)==c.ValidationLine.HasValue && (c.Updated!=null)==c.ValidationLine.HasValue &&
                    OptionalField(c.Original,V) && OptionalField(c.Updated,V),"component versions");
                if (Same(c.Component,"Engine")) engines[i]=c.Installed;
                if (c.ValidationLine.HasValue)
                {
                    int cmp=new Version(c.Updated).CompareTo(new Version(c.Original));
                    Check(c.Change==(cmp>0?"Upgrade":cmp==0?"Same":"Downgrade") && c.Mismatch==Mismatch(c),"version change");
                    pairs[i]++; if (cmp<0) down[i]++; if (c.Mismatch) bad[i]++;
                }
                else Check(c.Change==null && !c.Mismatch,"unpaired versions");
            }
            for (int i=0;i<rows.Length;i++)
                Check(rows[i].EngineVersion==engines[i] && rows[i].Validated==pairs[i] &&
                    rows[i].Downgrades==down[i] && rows[i].Mismatches==bad[i],"component totals");
            foreach (var f in SavedLog.Rows<SignatureFile>(data,"Files",50000))
            {
                var a=Link(rows,f.AttemptId);
                Check(Inside(a,f.Line) && anchors.Add(100001L*a.Id+f.Line) &&
                    OptionalField(f.Version,V) && OptionalField(f.FromVersion,V) && OptionalField(f.ToVersion,V) &&
                    (f.FromVersion==null)==(f.ToVersion==null),"package file bounds");
                if (f.Stage=="PatchApplication")
                    Check(f.FromVersion==null && f.Sha256==null && f.Version!=null && SavedLog.Matches(f.Name,FileName),"patch");
                else
                {
                    string prefix=f.FromVersion==null?"":f.FromVersion+"_to_"+f.ToVersion+"_";
                    Check((f.Stage=="PackageDiscovery" || f.Stage=="Update") && SavedLog.Matches(f.Sha256,"[0-9a-f]{64}") &&
                        f.Name!=null && f.Name.StartsWith(prefix,StringComparison.OrdinalIgnoreCase) &&
                        SavedLog.Matches(f.Name.Substring(prefix.Length),FileName+@"(?:\._p)?"),"package name");
                }
            }
            int chars=0;
            foreach (var c in SavedLog.Rows<LogContext>(data,"Context",(bool)include?20000:0))
            {
                var a=Link(rows,c.AttemptId);
                Check(Inside(a,c.Line) && (anchors.Add(100001L*a.Id+c.Line) || (a.FailureLine==c.Line && c.Stage=="AccumulatePackages" && failure.IsMatch(c.Text))) &&
                    Array.IndexOf(stages,c.Stage)>=0 &&
                    !String.IsNullOrEmpty(c.Text) && (chars+=c.Text.Length)<=8388608,"context bounds");
            }
        }
    }
}
