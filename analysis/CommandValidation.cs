namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed partial class CommandHistory
    {
        static void Check(bool state,string field) {SavedLog.Require(state,field);}
        static bool ValidOptions(string value)
        {
            if (value==null) return true;
            if (value.Length>252) return false;
            var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach (string part in value.Split(new string[]{", "},StringSplitOptions.None))
                if (Lookup(flags,part)!=part || !seen.Add(part) || seen.Count>14) return false;
            return true;
        }
        static void CompareSummary(CommandSummary model,PSObject value)
        {
            foreach (var f in typeof(CommandSummary).GetFields())
            {
                if (f.Name=="Operations") continue;
                object v=SavedLog.Value(value,f.Name);
                Check((v is int || v is long) && Convert.ToInt32(v)==(int)f.GetValue(model),"summary "+f.Name);
            }
            var saved=SavedLog.Rows<CommandGroup>(value,"Operations",50000);
            Check(saved.Length==model.Operations.Count,"operation count");
            var fields=typeof(CommandGroup).GetFields();
            for (int i=0;i<saved.Length;i++)
                foreach (var f in fields)
                    Check(Object.Equals(f.GetValue(saved[i]),f.GetValue(model.Operations[i])),"operation "+f.Name);
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            var sources=SavedLog.Sources(data,250000,1000000,@"MpCmdRun(?:-[\w-]+)?\.log(?:\.bak)?");
            SavedLog.Bind(sources,report);
            var rows=SavedLog.Rows<CommandAttempt>(data,"Attempts",50000);
            var signals=SavedLog.Rows<CommandSignal>(data,"Signals",50000);
            int[] used=new int[sources.Length],last=new int[sources.Length],warningLines=new int[sources.Length],first=new int[sources.Length];
            var expected=new CommandAttempt[rows.Length];
            var ordered=new List<CommandAttempt>[sources.Length];
            for (int i=0;i<sources.Length;i++) ordered[i]=new List<CommandAttempt>();
            for (int i=0;i<rows.Length;i++)
            {
                var a=rows[i];
                int n=a.SourceId-1;
                Check(a.Id==i+1 && n>=0 && n<sources.Length && a.HeaderLine>last[n] && a.LastLine>=a.HeaderLine &&
                    a.LastLine<=sources[n].Lines && a.DetailLines<=a.LastLine-a.HeaderLine-(a.StartLine.HasValue?1:0)-(a.RepeatedStart?1:0)-(a.EndLine.HasValue && a.End==null?1:0) &&
                    (!a.EndLine.HasValue || (a.EndLine==a.LastLine && a.EndLine>a.HeaderLine)) &&
                    (!a.StartLine.HasValue || (a.StartLine>a.HeaderLine && a.StartLine<(a.EndLine??(a.LastLine+1)))) &&
                    (!a.RepeatedStart || (a.StartLine.HasValue && a.StartLine+1<(a.EndLine??(a.LastLine+1)))),"command boundaries");
                Check(a.Command!=null && (a.Command=="Other" || Lookup(commands,a.Command)==a.Command) &&
                    Describe(a.Command)==a.Operation && ValidOptions(a.Options) && a.UnknownOptions<=4096 &&
                    (a.Command!="Other" || (a.Options==null && a.UnknownOptions==0)),"command labels");
                Check((a.Start==null || (a.StartLine.HasValue && ReadTime(a.Start)==a.Start)) &&
                    (a.End==null || (a.EndLine.HasValue && ReadTime(a.End)==a.End)),"recorded clock");
                long? seconds;
                Check(ClockType(a,out seconds)==a.Clock && a.Seconds==seconds,"elapsed time");
                used[n]++; last[n]=a.LastLine;
                ordered[n].Add(a); expected[i]=new CommandAttempt();
            }
            Array.Clear(last,0,last.Length);
            int[] cursor=new int[sources.Length],afterStart=new int[rows.Length];
            foreach (var m in signals)
            {
                int n=m.SourceId-1;
                Check(n>=0 && n<sources.Length && m.Line>last[n] && m.Line<=sources[n].Lines &&
                    (m.Level=="Error" || m.Level=="Warning" || (m.Level=="Return" && m.ReturnValue)) &&
                    (m.Code==null || (SavedLog.Matches(m.Code,"0x[0-9a-f]{8}") && m.Code=="0x"+m.Code.Substring(2).ToUpperInvariant())) &&
                    (m.ReturnValue ? m.Code!=null && m.Level==(high.IsMatch(m.Code)?"Error":"Return") :
                        m.Code==null || (m.Level=="Error" && high.IsMatch(m.Code))),"signal");
                last[n]=m.Line;
                if (m.Level!="Return")
                {
                    if (first[n]==0) first[n]=m.Line;
                    warningLines[n]++;
                }
                var list=ordered[n];
                while (cursor[n]<list.Count && list[cursor[n]].LastLine<m.Line) cursor[n]++;
                var block=cursor[n]<list.Count?list[cursor[n]]:null;
                if (block==null || block.HeaderLine>m.Line)
                {
                    Check(!m.AttemptId.HasValue,"unassigned line");
                    continue;
                }
                Check(m.AttemptId==block.Id && m.Line>block.HeaderLine && m.Line!=block.StartLine,"signal attribution");
                var exp=expected[block.Id-1];
                Check(++exp.DetailLines<=block.DetailLines && (m.Line!=block.EndLine || block.End!=null),"signal capacity");
                if (block.RepeatedStart && m.Line>block.StartLine && m.Line!=block.EndLine)
                    Check(++afterStart[block.Id-1]<(block.EndLine??(block.LastLine+1))-block.StartLine-1,"second start");
                if (m.ReturnValue) SetReturn(exp,m.Code);
                if (m.Level=="Error") { exp.ErrorLines++;if (exp.FirstCode==null) exp.FirstCode=m.Code; }
                else if (m.Level=="Warning") exp.WarningLines++;
            }
            for (int i=0;i<sources.Length;i++)
                Check(used[i]==sources[i].Attempts && warningLines[i]==sources[i].WarningLines && first[i]==sources[i].FirstWarning &&
                    sources[i].ContextOmitted==0,"source counts");
            for (int i=0;i<rows.Length;i++)
            {
                var a=rows[i];var exp=expected[i];
                Check(a.ErrorLines==exp.ErrorLines && a.WarningLines==exp.WarningLines && a.FirstCode==exp.FirstCode &&
                    a.ReturnCode==exp.ReturnCode && a.ReturnConflict==exp.ReturnConflict &&
                    a.Level==(a.ErrorLines>0?"Error":a.WarningLines>0?"Warning":"Information"),"command totals");
            }
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            CompareSummary(Totals(sources,rows,signals),SavedLog.Value(cab,"MpCmdRunLogs") as PSObject);
        }
    }
}
