// Field references from the regular Operational export and earlier support
// formats. Values stay in the separately validated operational index.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Text.RegularExpressions;

    public sealed class ChangeEvent
    {
        public int SourceId,Line,Fields;
        public string Timestamp,Clock,Form;
    }
    public sealed class ChangeField
    {
        public int SourceId,Line,EventLine,EventIndex;
        public string Timestamp,Setting,Source,Field,File,Copy;
    }
    public sealed class ChangeMention
    {
        public int ChangeIndex;
        public string Category,Entry;
    }
    public sealed partial class ChangeSources : DiagnosticLog
    {
        const int PerFile=250000,Total=500000,MaxEvents=20000,MaxFields=20000,MaxText=8000000;
        public readonly List<ChangeEvent> Events=new List<ChangeEvent>();
        public readonly List<ChangeField> Fields=new List<ChangeField>();
        // Temporary links only. The report stores entry values once in the
        // exclusion table and keeps file positions in its source rows.
        public readonly List<ChangeMention> Mentions=new List<ChangeMention>();
        public int Withheld;
        int characters;
        public ChangeSources() : base(false,PerFile,Total) {}
        protected override bool KeepEmpty {get{return true;}}
        protected override bool IsFull {get{return (Events.Count>=MaxEvents && current==null) ||
            Fields.Count>=MaxFields || characters>=MaxText;}}
        static readonly Regex legacy=Pattern(@"\A(?:(?<stamp>[0-9]{1,4}[-/][0-9]{1,2}[-/][0-9]{1,4}[ T][0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?: [AP]M|Z|[+-][0-9]{2}:[0-9]{2})?) +)?Event *ID *[:=] *5007(?: .*)?\z");
        static readonly Regex broken=Pattern(@"\A(?:Event\s*ID|[0-9]{1,10}\b)");
        static readonly Regex field=Pattern(@"\A(Old|New) Value\s*:\s*(?:HKLM|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(Policies\\)?Microsoft\\Windows Defender\\(.+)\z");
        static readonly Regex assignmentValue=Pattern(@"\A(?:0x[0-9a-f]{1,8}|[0-9]{1,10})\z");
        static readonly Regex exclusion=Pattern(@"\AExclusions\\(Paths|Extensions|Processes|IpAddresses)\\(.+)\z");
        static readonly Regex category=Pattern(@"\AExclusions\\(?:Paths|Extensions|Processes|IpAddresses)\z");
        ChangeEvent current;
        protected override void End() { current=null; }
        static string Stamp(string time) {return time.ToUpperInvariant().Replace('T',' ');}
        static bool Reportable(string name)
        {
            return name!=null && (category.IsMatch(name) || OperationalLog.ValidPath(@"Defender\"+name));
        }
        void Start(string time,string form)
        {
            string clock=time==null?"Absent":OperationalLog.ReadClock(Stamp(time));
            if (clock==null) {source.Ignored++;return;}
            if (Events.Count>=MaxEvents) {source.Ignored++;Limit("Index size limit");return;}
            current=new ChangeEvent{SourceId=source.Id,Line=Line,Timestamp=time,Clock=clock,Form=form};
            source.Attempts++;
            Events.Add(current);
        }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged || text.StartsWith("***",StringComparison.Ordinal) ||
                (text.Length>0 && text.Trim('*').Length==0)) {
                current=null;source.Ignored++;return;
            }
            if (OperationalLog.LooksLikeHeader(text) || broken.IsMatch(text)) {
                current=null;
                if (text.IndexOf('\t')>=0) {
                    var header=OperationalLog.Header(text,source.Id,Line);
                    if (header!=null && header.Id==5007) Start(text.Substring(0,text.IndexOf('\t')),"Provider");
                    else source.Ignored++;
                } else if (text=="5007") Start(null,"Number");
                else {
                    var m=legacy.Match(text);
                    if (m.Success) Start(m.Groups["stamp"].Success?m.Groups["stamp"].Value:null,"Label");
                    else source.Ignored++;
                }
                return;
            }
            if (current==null || Line-current.Line>=511) {current=null;source.Ignored++;return;}
            var side=field.Match(text);
            if (!side.Success) {source.Ignored++;return;}
            string name=side.Groups[3].Value;
            int assignment=name.IndexOf(" = ",StringComparison.Ordinal);
            if (assignment>=0) name=name.Substring(0,assignment).TrimEnd();
            var item=exclusion.Match(name);
            if (item.Success) {
                string type=item.Groups[1].Value.ToLowerInvariant();
                string value=item.Groups[2].Value.Trim();
                if (assignment>0 && assignmentValue.IsMatch(side.Groups[3].Value.Substring(assignment+3).Trim()) &&
                    value.Length>0 && (type!="extensions" || value.TrimStart('.').Length>0)) {
                    string slot=type=="paths"?"Paths":type=="extensions"?"Extensions":type=="processes"?"Processes":"IpAddresses";
                    Mentions.Add(new ChangeMention { ChangeIndex=Fields.Count+1,Category=slot,Entry=value });
                    name=@"Exclusions\"+slot;
                    characters+=value.Length;
                } else name=null;
            } else if (category.IsMatch(name)) name=null;
            if (name=="Withheld" || !Reportable(name)) {name="Withheld";Withheld++;}
            Fields.Add(new ChangeField{
                SourceId=source.Id,Line=Line,EventLine=current.Line,EventIndex=Events.Count,Timestamp=current.Timestamp,
                Setting=name,Source=side.Groups[2].Success?"Policy registry":"Local registry",
                Field=side.Groups[1].Value.StartsWith("N",StringComparison.OrdinalIgnoreCase)?"New":"Old",
                File=source.File,Copy=source.Copy
            });
            characters+=name.Length+source.File.Length;
            current.Fields++;
        }
    }
}
