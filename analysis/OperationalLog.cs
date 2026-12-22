// Read tab-separated Defender Operational exports. The recorded pid/tid
// describe execution context. They do not identify a configuration writer.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text.RegularExpressions;

    public sealed class OperationalEntry
    {
        public int SourceId,Line,LastLine,Id,Conflicts;
        public long? Pid,Tid;
        public string Stamp,Clock,Level,Execution,Boundary,Measurements;
    }
    public sealed class RecordedChange
    {
        public int SourceId,Line;
        public int? OldLine,NewLine;
        public string OldPath,OldValue,NewPath,NewValue,Result;
        public string OldState="Missing",NewState="Missing";
    }
    public sealed partial class OperationalLog : DiagnosticLog
    {
        public readonly List<OperationalEntry> Events=new List<OperationalEntry>();
        public readonly List<RecordedChange> Changes=new List<RecordedChange>();
        const int PerFile=250000,Total=500000,Maximum=50000,MaxBlock=512,MaxText=12000000;
        const string Provider="Microsoft-Windows-Windows Defender";
        static readonly CultureInfo Culture=CultureInfo.InvariantCulture;
        static readonly Regex stamp=Pattern(@"^([0-9]{1,4})([-/.])([0-9]{1,2})\2([0-9]{1,4}) ([0-9]{1,2})([:.])([0-9]{2})\6([0-9]{2})(?:\.[0-9]{1,7})?( AM| PM|Z|[+-][0-9]{2}:[0-9]{2})?$");
        static readonly Regex possibleDate=Pattern(@"^[0-9]{1,4}[-/.][0-9]{1,2}[-/.][0-9]{1,4}(?:[ T\t]|$)");
        static readonly Regex legacyHeader=Pattern(@"\A(?:Event\s*ID|[0-9]{1,5}\z)");
        static readonly Regex execution=Pattern(@"^\(pid:[ ]*([0-9]{1,10})[ ]*-[ ]*tid:[ ]*([0-9]{1,10})\)$");
        static readonly Regex id=Pattern(@"^[0-9]{1,5}$");
        static readonly string[] levels={"Information","Warning","Error","Critical","Verbose","Other"};
        OperationalEntry current;
        RecordedChange change;
        int characters;
        public OperationalLog() : base(false,PerFile,Total) {}
        protected override bool KeepEmpty {get{return true;}}
        protected override bool IsFull {get{return Events.Count>=Maximum || characters>=MaxText;}}
        static int Int(string digits) {return Int32.Parse(digits,NumberStyles.None,Culture);}
        static bool Date(int y,int m,int d)
        {
            return y>=1 && y<=9999 && m>=1 && m<=12 && d>=1 && d<=DateTime.DaysInMonth(y,m);
        }
        // Keep local clocks local. A slash-separated date can have two
        // interpretations even when another line uses an unambiguous date.
        // Dotted dates are written day first, never month first.
        internal static string ReadClock(string text)
        {
            if (String.IsNullOrEmpty(text)) return null;
            var m=stamp.Match(text);
            if (!m.Success) return null;
            string suffix=m.Groups[9].Value;
            int a=Int(m.Groups[1].Value),b=Int(m.Groups[3].Value),c=Int(m.Groups[4].Value),h=Int(m.Groups[5].Value);
            if ((suffix.StartsWith(" ",StringComparison.Ordinal)?h<1 || h>12:h>23) ||
                Int(m.Groups[7].Value)>59 || Int(m.Groups[8].Value)>59) return "Invalid";
            if (suffix.Length==6)
            {
                int zone=Int(suffix.Substring(1,2)),minute=Int(suffix.Substring(4));
                if (zone>14 || minute>59 || (zone==14 && minute>0)) return "Invalid";
            }
            if (m.Groups[1].Value.Length==4)
            {
                if (m.Groups[4].Value.Length>2 || !Date(a,b,c)) return "Invalid";
                return suffix=="Z"?"UTC":suffix.Length==6?"Offset":"ISO";
            }
            if (m.Groups[1].Value.Length>2 || m.Groups[4].Value.Length!=4) return "Invalid";
            bool md=m.Groups[2].Value!="." && Date(c,a,b),dm=Date(c,b,a);
            return md && dm && a!=b?"Ambiguous":md && dm?"Same day":md?"Month first":dm?"Day first":"Invalid";
        }
        static bool Issue(OperationalEntry row,RecordedChange pair)
        {
            return row.Boundary!="Separator" || row.Clock=="Invalid" || row.Execution=="Malformed" || row.Conflicts>0 ||
                (pair!=null && (pair.Result=="Conflict" || pair.Result=="Incomplete"));
        }
        static int Size(OperationalEntry row,RecordedChange pair)
        {
            return row.Measurements.Length+(pair==null?0:((pair.OldPath??"").Length+(pair.NewPath??"").Length));
        }
        void Close(int last,string boundary)
        {
            if (current==null) return;
            current.LastLine=last;
            current.Boundary=boundary;
            FinishFields();
            if (change!=null)
            {
                change.Result=Result(change);
                Changes.Add(change);
            }
            if (Issue(current,change))
            {
                if (source.FirstWarning==0) source.FirstWarning=current.Line;
                source.WarningLines++;
            }
            characters+=Size(current,change);
            Events.Add(current);
            source.Attempts++;
            current=null;change=null;
        }
        protected override void End() {Close(Line,source.Status=="Parsed"?"File end":"Read limit");}
        internal static OperationalEntry Header(string text,int sourceId,int line)
        {
            string[] parts=text.Split('\t');
            if (parts.Length<7 || parts.Length>8 || !String.Equals(parts[1],Provider,StringComparison.OrdinalIgnoreCase) ||
                !id.IsMatch(parts[5]) || Int(parts[5])>65535 || parts[6].Length==0) return null;
            string time=parts[0].ToUpperInvariant().Replace('T',' ');
            string clock=ReadClock(time);
            if (clock==null) return null;
            string level="Other";
            foreach (string known in levels)
                if (String.Equals(parts[2],known,StringComparison.OrdinalIgnoreCase)) level=known;
            if (String.Equals(parts[2],"Info",StringComparison.OrdinalIgnoreCase)) level="Information";
            var current=new OperationalEntry { Line=line,SourceId=sourceId,Id=Int(parts[5]),Stamp=time,Clock=clock,Level=level,
                Execution=parts.Length==8?"Malformed":"Absent" };
            if (parts.Length==8)
            {
                var m=execution.Match(parts[7]);
                uint p,t;
                if (m.Success && UInt32.TryParse(m.Groups[1].Value,NumberStyles.None,Culture,out p) &&
                    UInt32.TryParse(m.Groups[2].Value,NumberStyles.None,Culture,out t))
                { current.Pid=p;current.Tid=t;current.Execution="Recorded"; }
            }
            return current;
        }
        internal static bool LooksLikeHeader(string text)
        {
            return text.StartsWith(Provider+"\t",StringComparison.OrdinalIgnoreCase) || String.Equals(text,Provider,StringComparison.OrdinalIgnoreCase) ||
                possibleDate.IsMatch(text) || legacyHeader.IsMatch(text) || text.IndexOf("\t"+Provider,StringComparison.OrdinalIgnoreCase)>=0 ||
                (text.IndexOf('\t')>=0 && text.Split('\t').Length>=6);
        }
        bool Open(string text)
        {
            current=Header(text,source.Id,Line);
            if (current==null) return false;
            if (current.Id==5007) change=new RecordedChange { SourceId=source.Id,Line=Line };
            return true;
        }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged) { Close(Line-1,"Interrupted");source.Ignored++;return; }
            if (text.StartsWith("***",StringComparison.Ordinal) || (text.Length>0 && text.Trim('*').Length==0))
            {
                if (current==null) source.Ignored++;
                else Close(Line,text.Length>=12 && text.Trim('*').Length==0?"Separator":"Broken separator");
                return;
            }
            if (LooksLikeHeader(text))
            {
                Close(Line-1,"Next header");
                if (IsFull)
                {
                    if (Events.Count>0 && Events[Events.Count-1].SourceId==source.Id) Events[Events.Count-1].Boundary="Read limit";
                    source.Ignored++;Limit("Index size limit");return;
                }
                if (!Open(text))
                {
                    if (Events.Count>0 && Events[Events.Count-1].SourceId==source.Id &&
                        Events[Events.Count-1].LastLine==Line-1 && Events[Events.Count-1].Boundary=="Next header")
                        Events[Events.Count-1].Boundary="Interrupted";
                    source.Ignored++;
                }
                return;
            }
            if (current==null) {source.Ignored++;return;}
            if (Line-current.Line>=MaxBlock-1)
            { Close(Line-1,"Block limit");source.Ignored++;return; }
            if (current.Id==2014 && Line==current.Line+1)
            {
                var m=platform.Match(text);
                if (m.Success) {Field("Platform Version",m.Groups[1].Value);return;}
            }
            int colon=text.IndexOf(':');
            if (colon<1 || colon>80) return;
            string name=text.Substring(0,colon).TrimEnd(),raw=text.Substring(colon+1).Trim();
            if (change!=null) Side(name,raw);
            else Field(name,raw);
        }
    }
}
