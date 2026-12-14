// Read recorded MpSigStub transactions. Do not execute recorded commands,
// resolve package paths or infer an update from an exit flag or timestamp.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text.RegularExpressions;

    public sealed class SignatureAttempt
    {
        public int Id,SourceId,StartLine,LastLine,PhaseCount,Validated,Downgrades,Mismatches,Warnings;
        public int? EndLine,SuccessLine,FailureLine,DeltaFailure,BddFailure;
        public long? Seconds;
        public string StartUtc,EndUtc,Outcome,StubVersion,PayloadVersion,CommandStub,Administrator;
        public string Product,UpdateProduct,ResultProduct,ProductId,ProductStatus,EngineVersion,Package,PackageId,UpdateId,ResultPackage,ErrorCode;
        public bool WindowsUpdateStub,LocationChanged,SignaturesUpdated,ClockIssue,Partial,Conflict;
    }
    public sealed class SignatureComponent
    {
        public int AttemptId;
        public int? InventoryLine,TargetLine,ValidationLine;
        public string Component,Installed,Sha256,Target,Original,Updated,Change;
        public bool Mismatch;
    }
    public sealed class SignatureFile
    {
        public int AttemptId,Line;
        public string Stage,Name,Sha256,Version,FromVersion,ToVersion;
    }
    public sealed partial class SignatureHistory : DiagnosticLog
    {
        public readonly List<SignatureAttempt> Attempts=new List<SignatureAttempt>();
        public readonly List<SignatureComponent> Components=new List<SignatureComponent>();
        public readonly List<SignatureFile> Files=new List<SignatureFile>();
        const string V=@"[0-9]{1,9}(?:\.[0-9]{1,9}){3}";
        const string Id=@"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}";
        const string Product=@"Microsoft (?:Windows )?Defender(?: Antivirus)?(?: \((?:RS[0-9]|W[0-9]{1,2}|Win[0-9]{1,2})\+?\))?";
        const string Package=@"(?:AM|NIS) (?:BDD|BDE|Delta|Full|Base|Engine)";
        const string Component=@"(Engine|(?:AS|AV) (?:base|delta) VDM|NIS (?:engine|base VDM|full VDM)|Platform):\s*";
        const string FileName=@"(?:mp(?:as|av)(?:base|dlta)\.vdm|mpengine\.dll|nis(?:base|full|dlta)\.vdm|nis(?:drv|engine)\.dll)";
        static readonly string[] stages={"Header","ProductSearch","AccumulatePackages","PackageDiscovery","PatchApplication","Update","ValidateUpdate"};
        static readonly Regex phase=Pattern(@"^={3,}\s+([A-Za-z]{1,40})\s+={3,}$");
        static readonly Regex warning=Pattern(@"\b(?:warning|failed|failure)\b|\b0x[89a-f][0-9a-f]{7}\b");
        static readonly Regex failure=Pattern(@"^(?:MpSigStub\s+(?:failed|could not|was unable)\b|(?:ERROR|FAILURE)\s*:)");
        static readonly Regex clock=Pattern(@"^(Start|End) time:\s*(.*)$");
        static readonly Regex admin=Pattern(@"^Administrator:\s*(yes|no)$");
        static readonly Regex stub=Pattern(@"^Version:\s*("+V+")$");
        static readonly Regex command=Pattern(@"^Command:\s*/stub\s+("+V+@")\s+/payload\s+("+V+@")(?:\s+(/MpWUStub))?(?:\s|$)");
        static readonly Regex product=Pattern("^("+Product+"):$");
        static readonly Regex updateProduct=Pattern(@"^Product name:\s*("+Product+")$");
        static readonly Regex productId=Pattern(@"^ProductGUID:\s*("+Id+")$");
        static readonly Regex status=Pattern(@"^Status:\s*(Active|Inactive|Passive|Disabled|Enabled|Not installed|Unknown)$");
        static readonly Regex inventory=Pattern("^"+Component+@"(?:([0-9a-f]{64})\s+("+V+"))?$");
        static readonly Regex target=Pattern("^"+Component+"("+V+"|Not included)$");
        static readonly Regex validation=Pattern("^"+Component+"("+V+@")\s+("+V+")$");
        static readonly Regex package=Pattern("^("+Package+"):$");
        static readonly Regex packageId=Pattern("^("+Id+"):$");
        static readonly Regex file=Pattern("^((?:("+V+")_to_("+V+")_)?"+FileName+@"(?:\._p)?):\s*([0-9a-f]{64})(?:\s+("+V+"))?$");
        static readonly Regex patch=Pattern(@"^Patched\s+("+FileName+@")\s+to\s+("+V+")$");
        static readonly Regex result=Pattern("^MpSigStub successfully updated ("+Product+") using (?:the )?("+Package+@") package\.$");
        static readonly Regex flags=Pattern(@"^(Delta|Bdd)UpdateFailure set to ([0-9]{1,9})$");
        static readonly Regex context=Pattern("^(?:Process:|Command:|Directory:|SignatureLocation changed from |Signatures updated from )");
        static readonly Regex location=Pattern(@"^SignatureLocation changed from .+? to .+$");
        readonly Dictionary<string,SignatureComponent> byName=new Dictionary<string,SignatureComponent>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> supplied=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        SignatureAttempt current;
        int stage;
        DateTime? start;
        public SignatureHistory(bool context) : base(context,100000,250000) {}
        static bool Same(string a,string b) { return String.Equals(a,b,StringComparison.OrdinalIgnoreCase); }
        static string Upper(string s) { return s.Length==0?null:s.ToUpperInvariant(); }
        static string Optional(string s) { return s.Length==0?null:s; }
        static DateTime? Time(string text)
        {
            DateTime t;
            if (DateTime.TryParseExact(text,"yyyy-MM-dd HH:mm:ss'Z'",CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out t)) return t;
            return null;
        }
        static string Utc(DateTime? t) { return t.HasValue?t.Value.ToString("u",CultureInfo.InvariantCulture):null; }
        bool Once(string name)
        {
            if (supplied.Add(name)) return true;
            current.Conflict=true;
            return false;
        }
        void Start(string value)
        {
            End();
            if (Attempts.Count>=4000) { Limit("Attempt limit");return; }
            start=Time(value);
            current=new SignatureAttempt { SourceId=source.Id,Id=Attempts.Count+1,StartLine=Line,
                LastLine=Line,StartUtc=Utc(start),ClockIssue=!start.HasValue };
            source.Attempts++;
            Attempts.Add(current);
            stage=0;
        }
        void Finish(string value)
        {
            DateTime? end=Time(value);
            current.EndLine=Line;
            current.EndUtc=Utc(end);
            if (start.HasValue && end.HasValue && end.Value>=start.Value)
                current.Seconds=(end.Value-start.Value).Ticks/TimeSpan.TicksPerSecond;
            else current.ClockIssue=true;
            End();
        }
        static bool Mismatch(SignatureComponent c)
        {
            if (c.Installed!=null && new Version(c.Installed)!=new Version(c.Original)) return true;
            if (c.Target==null) return false;
            if (Same(c.Target,"Not included")) return new Version(c.Original)!=new Version(c.Updated);
            return new Version(c.Target)!=new Version(c.Updated);
        }
        protected override void End()
        {
            var a=current;
            if (a==null) return;
            foreach (var c in byName.Values)
            {
                if (!c.ValidationLine.HasValue) continue;
                a.Validated++;
                int cmp=new Version(c.Updated).CompareTo(new Version(c.Original));
                c.Change=cmp>0?"Upgrade":cmp==0?"Same":"Downgrade";
                if (cmp<0) a.Downgrades++;
                c.Mismatch=Mismatch(c);
                if (c.Mismatch) a.Mismatches++;
            }
            if ((a.Product!=null && a.UpdateProduct!=null && !Same(a.Product,a.UpdateProduct)) ||
                (a.Product!=null && a.ResultProduct!=null && !Same(a.Product,a.ResultProduct)) ||
                (a.UpdateProduct!=null && a.ResultProduct!=null && !Same(a.UpdateProduct,a.ResultProduct))) a.Conflict=true;
            if (a.Package!=null && a.ResultPackage!=null && !Same(a.Package,a.ResultPackage)) a.Conflict=true;
            if (a.PackageId!=null && a.UpdateId!=null && !Same(a.PackageId,a.UpdateId)) a.Conflict=true;
            if (a.SuccessLine.HasValue && (a.FailureLine.HasValue || a.DeltaFailure>0 || a.BddFailure>0 || a.Mismatches>0))
                a.Conflict=true;
            a.Partial|=!a.EndLine.HasValue || a.ClockIssue;
            a.Outcome=a.Conflict?"Conflict":a.Partial?"Incomplete":a.FailureLine.HasValue?"Failed":
                a.SuccessLine.HasValue?"Updated":"Unconfirmed";
            current=null;
            supplied.Clear(); byName.Clear();
        }
        SignatureComponent Get(string label)
        {
            SignatureComponent row;
            if (!byName.TryGetValue(label,out row))
            {
                row=new SignatureComponent {AttemptId=current.Id,Component=label};
                byName.Add(label,row); Components.Add(row);
            }
            return row;
        }
        void Add(SignatureFile row)
        {
            if (Files.Count>=50000) {Limit("Package file limit");return;}
            row.AttemptId=current.Id;
            row.Stage=stages[stage]; row.Line=Line;
            Files.Add(row);
        }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged)
            {
                if (current!=null) current.Partial=true;
                if (CorruptBoundary(text) || clock.IsMatch(text)) End();
                return;
            }
            if (text.Length>=20 && text.Trim('-').Length==0) { End();return; }
            Match m=clock.Match(text);
            if (m.Success && Same(m.Groups[1].Value,"Start")) { Start(m.Groups[2].Value);return; }
            bool failed=failure.IsMatch(text);
            bool opaque=context.IsMatch(text) || (current!=null && stage==2 && !failed);
            string visible=opaque?null:DiagnosticText(text);
            bool flagged=!opaque && (failed || warning.IsMatch(visible));
            if (flagged) Warning();
            var a=current;
            if (a==null) { source.Ignored++; return; }
            a.LastLine=Line;
            if (m.Success) { Finish(m.Groups[2].Value); return; }
            if (flagged)
            {
                a.Warnings++;
                if (failed && !a.FailureLine.HasValue) a.FailureLine=Line;
                if (a.ErrorCode==null && (failed || text.StartsWith("Warning",StringComparison.OrdinalIgnoreCase))) a.ErrorCode=FailureStatus(visible);
            }
            if (text.StartsWith("==",StringComparison.Ordinal))
            {
                m=phase.Match(text);
                int next=m.Success?Array.FindIndex(stages,s=>Same(s,m.Groups[1].Value)):-1;
                if (next<=0) { a.Partial=true;stage=-1;return; }
                if (!Once("Phase "+next) || next<=stage) a.Conflict=true;
                a.PhaseCount++; stage=next;
                return;
            }
            if (stage<0) { source.Ignored++;return; }
            if (stage==2 || context.IsMatch(text)) SaveContext(a.Id,stages[stage],text);
            if ((stage==3 || stage==5) && (m=file.Match(text)).Success)
            {
                Add(new SignatureFile { Name=m.Groups[1].Value,FromVersion=Optional(m.Groups[2].Value),
                    ToVersion=Optional(m.Groups[3].Value),Sha256=Upper(m.Groups[4].Value),Version=Optional(m.Groups[5].Value) });
                return;
            }
            if ((stage==3 || stage==5) && (m=packageId.Match(text)).Success)
            {
                if (stage==3 && Once("Package id")) a.PackageId=m.Groups[1].Value;
                if (stage==5 && Once("Update id")) a.UpdateId=m.Groups[1].Value;
                return;
            }
            switch (stage)
            {
                case 0:
                    if ((m=admin.Match(text)).Success && Once("Admin")) a.Administrator=Same(m.Groups[1].Value,"yes")?"Yes":"No";
                    else if ((m=stub.Match(text)).Success && Once("Stub")) a.StubVersion=m.Groups[1].Value;
                    else if ((m=command.Match(text)).Success && Once("Command"))
                    {
                        a.CommandStub=m.Groups[1].Value; a.PayloadVersion=m.Groups[2].Value;
                        a.WindowsUpdateStub=m.Groups[3].Success;
                    }
                    else if (!context.IsMatch(text)) source.Ignored++;
                    break;
                case 1:
                    if ((m=product.Match(text)).Success && Once("Product")) a.Product=m.Groups[1].Value;
                    else if ((m=productId.Match(text)).Success && Once("Product id")) a.ProductId=m.Groups[1].Value;
                    else if ((m=status.Match(text)).Success && Once("Status")) a.ProductStatus=m.Groups[1].Value;
                    else if ((m=inventory.Match(text)).Success && Once("Installed "+m.Groups[1].Value))
                    {
                        var c=Get(m.Groups[1].Value);
                        c.InventoryLine=Line; c.Sha256=Upper(m.Groups[2].Value); c.Installed=Optional(m.Groups[3].Value);
                        if (Same(c.Component,"Engine")) a.EngineVersion=c.Installed;
                    }
                    else source.Ignored++;
                    break;
                case 2:
                    break;
                case 3:
                    if ((m=package.Match(text)).Success && Once("Package")) a.Package=m.Groups[1].Value;
                    else if ((m=target.Match(text)).Success && Once("Target "+m.Groups[1].Value))
                    {
                        var c=Get(m.Groups[1].Value);
                        c.TargetLine=Line; c.Target=m.Groups[2].Value;
                    }
                    else if (!context.IsMatch(text) && !Same(text,"Package files discovered:")) source.Ignored++;
                    break;
                case 4:
                    if ((m=patch.Match(text)).Success) Add(new SignatureFile {Name=m.Groups[1].Value,Version=m.Groups[2].Value});
                    else source.Ignored++;
                    break;
                case 5:
                    if (location.IsMatch(text)) a.LocationChanged=true;
                    else if (text.StartsWith("Signatures updated from ",StringComparison.OrdinalIgnoreCase)) a.SignaturesUpdated=true;
                    else if (text.StartsWith("Product name:",StringComparison.OrdinalIgnoreCase))
                    {
                        m=updateProduct.Match(text);
                        if (!m.Success) a.Partial=true;
                        else if (Once("Update product")) a.UpdateProduct=m.Groups[1].Value;
                    }
                    else if (!Same(text,"Package files:") && !context.IsMatch(text)) source.Ignored++;
                    break;
                case 6:
                    if ((m=result.Match(text)).Success && Once("Result"))
                    {
                        a.SuccessLine=Line; a.ResultPackage=m.Groups[2].Value;
                        a.ResultProduct=m.Groups[1].Value;
                    }
                    else if ((m=validation.Match(text)).Success && Once("Validated "+m.Groups[1].Value))
                    {
                        var c=Get(m.Groups[1].Value);
                        c.ValidationLine=Line; c.Original=m.Groups[2].Value; c.Updated=m.Groups[3].Value;
                    }
                    else if ((m=flags.Match(text)).Success && Once("Flag "+m.Groups[1].Value))
                    {
                        int n=Int32.Parse(m.Groups[2].Value,CultureInfo.InvariantCulture);
                        if (Same(m.Groups[1].Value,"Delta")) a.DeltaFailure=n; else a.BddFailure=n;
                    }
                    else if (!text.StartsWith("Original:",StringComparison.OrdinalIgnoreCase) && !flagged) source.Ignored++;
                    break;
            }
        }
    }
}
