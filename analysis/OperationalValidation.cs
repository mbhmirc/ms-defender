namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed partial class OperationalLog
    {
        static void Check(bool ok,string field) {SavedLog.Require(ok,field);}
        static void CheckSide(int? line,string state,string path,string value,int start,int last)
        {
            if (state=="Missing") Check(!line.HasValue,"missing change");
            else Check(line.HasValue && line>start && line<=last,"change line");
            if (state=="Number" || state=="Version" || state=="Omitted")
            {
                Check(ValidPath(path),"setting path");
                if (state=="Number") Check(value!=null && value==Number(value),"change number");
                if (state=="Version") Check(value!=null && versionField.IsMatch(path) && release.IsMatch(value),"change version");
                if (state=="Omitted") Check(value==null,"omitted payload");
            }
            else Check((state=="Missing" || state=="Blank" || state=="Withheld" || state=="Repeated") &&
                value==null && path==null,"withheld change");
        }
        static void CheckChange(OperationalEntry row,RecordedChange pair,int last)
        {
            Check(pair.SourceId==row.SourceId && pair.Line==row.Line && row.Measurements=="","change identity");
            CheckSide(pair.OldLine,pair.OldState,pair.OldPath,pair.OldValue,row.Line,last);
            CheckSide(pair.NewLine,pair.NewState,pair.NewPath,pair.NewValue,row.Line,last);
            int repeated=(pair.OldState=="Repeated"?1:0)+(pair.NewState=="Repeated"?1:0);
            int used=(pair.OldLine.HasValue?1:0)+(pair.NewLine.HasValue?1:0);
            if (repeated>0)
            {
                int first=pair.OldState!="Repeated"?pair.NewLine.Value:pair.NewState!="Repeated"?pair.OldLine.Value:
                    Math.Min(pair.OldLine.Value,pair.NewLine.Value);
                int occupied=pair.OldLine>first || pair.NewLine>first?1:0;
                Check(row.Conflicts<=last-first-occupied,"repetition order");
            }
            Check((!pair.OldLine.HasValue || pair.OldLine!=pair.NewLine) && row.Conflicts>=repeated &&
                (repeated>0)==(row.Conflicts>0) && row.Conflicts<=last-row.Line-used &&
                (pair.OldState!="Repeated" || pair.OldLine<last) && (pair.NewState!="Repeated" || pair.NewLine<last) &&
                pair.Result==Result(pair),"change comparison");
        }
        static void CheckFields(OperationalEntry row,int last)
        {
            HashSet<string> permitted;
            bool typed=allowed.TryGetValue(row.Id,out permitted);
            int offset=0;
            var found=new HashSet<string>(StringComparer.Ordinal);
            Check(row.Measurements!=null,"event fields");
            if (row.Measurements!="")
            {
                foreach (string part in row.Measurements.Split(' '))
                {
                    int start=part.IndexOf(':'),end=part.IndexOf('=');
                    Check(start>=1 && start<=3 && end>start+1 && end<part.Length-1 && typed,"field");
                    string digits=part.Substring(0,start);
                    Check(unsigned.IsMatch(digits) && digits[0]!='0' && Int(digits)>offset && Int(digits)<=last-row.Line,"field position");
                    offset=Int(digits);
                    string name=part.Substring(start+1,end-start-1),value=part.Substring(end+1);
                    Check(permitted.Contains(name) && found.Add(name) && Typed(types[name],value)==value,"event value");
                }
            }
            if (row.Conflicts!=0)
                Check(typed && found.Count<permitted.Count && row.Conflicts<last-row.Line-found.Count,"duplicate fields");
        }
        static int CheckHeader(OperationalEntry x,LogSource file,OperationalEntry next)
        {
            Check(x.Id<=65535 && x.Line>0 && x.LastLine>=x.Line && x.LastLine<=file.Lines &&
                x.LastLine-x.Line<MaxBlock && Array.IndexOf(levels,x.Level)>=0,"header");
            Check(x.Stamp!=null && x.Stamp==x.Stamp.ToUpperInvariant() && x.Clock!=null && x.Clock==ReadClock(x.Stamp),"clock");
            Check(x.Execution=="Recorded"?x.Pid.HasValue && x.Tid.HasValue && x.Pid<=UInt32.MaxValue && x.Tid<=UInt32.MaxValue:
                (x.Execution=="Malformed" || x.Execution=="Absent") && !x.Pid.HasValue && !x.Tid.HasValue,"execution");
            int following=next!=null && next.SourceId==x.SourceId?next.Line:file.Lines+1;
            Check(following>x.LastLine,"event order");
            if (x.Boundary=="Separator" || x.Boundary=="Broken separator")
            { Check(x.LastLine>x.Line,"separator");return x.LastLine-1; }
            Check(x.LastLine-x.Line<MaxBlock-1,"unterminated span");
            if (x.Boundary=="Next header") Check(following<=file.Lines && following==x.LastLine+1,"next header");
            else if (x.Boundary=="Interrupted") Check(following>x.LastLine+1,"interruption");
            else if (x.Boundary=="Block limit") Check(following>x.LastLine+1 && x.LastLine-x.Line==MaxBlock-2,"long record");
            else if (x.Boundary=="File end") Check(x.LastLine==file.Lines && file.Status=="Parsed","end of file");
            else Check(x.Boundary=="Read limit" && (file.Status=="Sampled" || file.Status=="Failed") &&
                (x.LastLine==file.Lines || (file.Limit=="Index size limit" && x.LastLine+1==file.Lines)),"read limit");
            return x.LastLine;
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            Check(SavedLog.Value(data,"Format") as string=="OperationalIndex/1","format");
            const string pattern=@"MPOperationalEvents\.txt(?:\.bak)?";
            var sources=SavedLog.Sources(data,PerFile,Total,pattern);
            SavedLog.BindAll(sources,report,"Defender state",pattern);
            var events=SavedLog.Rows<OperationalEntry>(data,"Events",Maximum);
            var pairs=SavedLog.Rows<RecordedChange>(data,"Changes",events.Length);
            int i=0,p=0,chars=0,lines=0;
            foreach (var file in sources)
            {
                int first=0,warnings=0,covered=0,used=0;
                lines+=file.Lines;
                while (i<events.Length && events[i].SourceId==file.Id)
                {
                    Check(chars<MaxText,"text budget");
                    var row=events[i++];
                    int last=CheckHeader(row,file,i<events.Length?events[i]:null);
                    RecordedChange pair=null;
                    if (row.Id==5007)
                    {
                        Check(p<pairs.Length,"change");
                        pair=pairs[p++];
                        CheckChange(row,pair,last);
                    }
                    else CheckFields(row,last);
                    if (Issue(row,pair) && warnings++==0) first=row.Line;
                    covered+=row.LastLine-row.Line+1;used++;
                    chars+=Size(row,pair);
                }
                Check(used==file.Attempts && warnings==file.WarningLines && first==file.FirstWarning &&
                    file.LongLines+file.Malformed<=file.Ignored && file.ContextOmitted==0 &&
                    covered+file.Ignored==file.Lines,"source totals");
                Check(file.Status!="Sampled"?file.Limit==null:
                    (file.Limit=="Member line limit" && file.Lines==PerFile ||
                     file.Limit=="Combined line limit" && lines==Total ||
                     file.Limit=="Index size limit" && (i==Maximum || chars>=MaxText)),"sampling");
            }
            Check(i==events.Length && p==pairs.Length,"source order");
        }
    }
}
