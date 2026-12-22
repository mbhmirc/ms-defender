// Read archived MpCmdRun transactions. Command lines are data, never input to
// a shell. Only known verb and switch names survive the parser.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text;
    using System.Text.RegularExpressions;

    public sealed class CommandAttempt
    {
        public int Id,SourceId,HeaderLine,LastLine,DetailLines,WarningLines,ErrorLines,UnknownOptions;
        public int? StartLine,EndLine;
        public long? Seconds;
        public bool Damaged,ReturnConflict,RepeatedStart;
        public string Command,Operation,Options,Start,End,Clock,Level,ReturnCode,FirstCode;
    }
    public sealed class CommandSignal
    {
        public int SourceId,Line;
        public int? AttemptId;
        public string Level,Code;
        public bool ReturnValue;
    }
    public sealed class CommandGroup
    {
        public int Commands,Ended,WithMarkers,FailureLines,FirstLine,LastLine;
        public int? FirstMarker;
        public string SourceFile,SourceHash,Copy,Operation;
        public bool Limited;
    }
    public sealed class CommandSummary
    {
        public int Commands,Ended,WithMarkers,FailureEventCount,UnscopedMarkers;
        public readonly List<CommandGroup> Operations=new List<CommandGroup>();
    }
    public sealed partial class CommandHistory : DiagnosticLog
    {
        public readonly List<CommandAttempt> Attempts=new List<CommandAttempt>();
        public readonly List<CommandSignal> Signals=new List<CommandSignal>();
        static readonly string[] commands={
            "Scan","SignatureUpdate","GetFiles","GetFilesDiagTrack","ValidateMapsConnection","CheckExclusion",
            "WdEnable","WdDisable","Trace","GetDeviceTicket","SignaturesUpdateService","IdleTask","DownloadAiModels",
            "RegisterWmiSchema","RestartService","PerformanceReport","EnableService","SampleHeaderService",
            "RemoveDefinitions","AddDynamicSignature","RemoveDynamicSignature","ResetPlatform","RevertPlatform","Restore","TrustCheck","GetEngineVersion","DisplayEppStatus",
            "ValidateService","TPMManagement","GetNetworkProtectionStatus","CaptureNetworkTrace","ListAllDynamicSignatures",
            "CheckPlatform","CheckFile","HeapSnapshot","DeviceControl","DownloadFile","ListAllDynamicSignaturesBySource"
        };
        static readonly string[] flags={
            "AccessKey","ScheduleJob","RestrictPrivileges","UnmanagedUpdate","TaskName","ScanTrigger",
            "DailyScan","Reinvoke","ISU","Root","RecordingPath","TopScans","TopProcesses","TopScansPerProcess",
            "TopFiles","TopScansPerFile","TopExtensions","TopScansPerExtension","TopProcessesPerFile",
            "TopFilesPerPath","TopPaths","Overview","HttpDownload","HighPriority","File","ScanType","Path","BootSectorScan",
            "DisableRemediation","TraceLevel","WPR","Seconds","SupportLogLocation","NoWindowsUpdate","UNC",
            "Timeout","CpuThrottling","ReturnHR","Name","All","ListAll","DynamicSignatures","Cancel","Raw","DisableCpuThrottle"
        };
        static string Lookup(string[] names,string value)
        {
            foreach (string name in names) if (String.Equals(name,value,StringComparison.OrdinalIgnoreCase)) return name;
            return null;
        }
        internal static bool IsVerb(string token) { return Lookup(commands,token)!=null; }
        internal static string Describe(string token)
        {
            switch (token)
            {
                case "Scan":return "Scan";
                case "SignatureUpdate":return "Intelligence update";
                case "SignaturesUpdateService":return "Intelligence service";
                case "GetFiles":case "GetFilesDiagTrack":return "Support collection";
                case "ValidateMapsConnection":return "Cloud connectivity check";
                case "CheckExclusion":return "Exclusion check";
                case "WdEnable":case "WdDisable":case "RestartService":case "EnableService":return "Antivirus service request";
                case "Trace":case "CaptureNetworkTrace":return "Trace request";
                case "GetDeviceTicket":return "Device ticket";
                case "SampleHeaderService":return "Sample header";
                case "PerformanceReport":return "Performance report";
                case "RegisterWmiSchema":return "WMI registration";
                case "DownloadAiModels":return "Model download";
                case "IdleTask":return "Idle task";
                default:return token;
            }
        }
        static readonly Regex header=Pattern(@"^MpCmdRun:\s*Command Line:\s*(.*)$");
        // cmd.exe records the name as typed, so the extension is optional. An
        // unquoted path may contain spaces, but it must be rooted and may not
        // run past a switch, another program name or a second drive.
        static readonly Regex executable=Pattern(@"^(?:""(?:[^""]*[\\/])?MpCmdRun(?:\.exe)?""|"+
            @"(?:[^\s""]*[\\/]|(?:[A-Za-z]:[\\/]|\\\\)(?:(?!\s[-/]|\.(?:exe|com|cmd|bat)\s)[^"":])*[\\/])?MpCmdRun(?:\.exe)?)"+
            @"\s+[-/]?([A-Za-z]+)(?:\s|$)");
        static readonly Regex start=Pattern(@"^(?:MpCmdRun:\s*)?Start Time:\s*(.*)$");
        static readonly Regex finish=Pattern(@"(?:(?:^|(?<=[\s.]))MpCmdRun:\s*|^)End Time:\s*(.*)$");
        static readonly Regex high=Pattern(@"\b0x[8-9a-f][0-9a-f]{7}\b");
        static readonly Regex returned=Pattern(@"^MpCmdRun\.exe:\s*hr\s*=\s*(0x[0-9a-f]{8})\.?$");
        static readonly Regex diagnostic=Pattern(@"\b(?:failed|failure|error)\b|\b(?:hr|hresult|errorcode)\s*[:=]\s*0x[8-9a-f][0-9a-f]{7}\b");
        static readonly Regex benign=Pattern(@"\b(?:no (?:error|failure)|(?:error|failure|failed)(?: code)?\s*[:=]\s*(?:0x)?0+\b|(?:hr|hresult)\s*[:=]\s*(?:0x)?0+\b)");
        static readonly Regex warning=Pattern(@"\bwarning\b");
        static readonly Regex local=Pattern(@"^(?:([A-Za-z.]{2,10})\s+)?([A-Za-zä.]{3,10})\s+([0-9]{1,2})\s+([0-9]{4})\s+([0-9]{1,2}:[0-9]{2}:[0-9]{2})$");
        static readonly string[] weekdays={"Sun|So|Sunday","Mon|Mo|Monday","Tue|Di|Tuesday","Wed|Mi|Wednesday","Thu|Do|Thursday","Fri|Fr|Friday","Sat|Sa|Saturday"};
        static readonly string[] months={"Jan|January","Feb|February","Mar|Mrz|Mär|März|March","Apr|April","May|Mai","Jun|June","Jul|July","Aug|August","Sep|Sept|September","Oct|Okt|October","Nov|November","Dec|Dez|December"};
        static readonly string[] dateFormats={"yyyy-MM-dd HH:mm:ss","yyyy-MM-dd'T'HH:mm:ss"};
        static int MatchName(string[] names,string value)
        {
            string item=value.TrimEnd('.');
            for (int i=0;i<names.Length;i++)
                if (("|"+names[i]+"|").IndexOf("|"+item+"|",StringComparison.OrdinalIgnoreCase)>=0) return i;
            return -1;
        }
        // Unzoned clocks remain civil times. Never apply the reviewing
        // machine's offset to a timestamp from a different host.
        static string ReadTime(string text)
        {
            text=text.Replace("\u200e","").Replace("\u200f","").Trim();
            var m=local.Match(text);
            DateTime d;
            if (m.Success)
            {
                int month=MatchName(months,m.Groups[2].Value)+1;
                string stamp=m.Groups[4].Value+"-"+month.ToString("00",CultureInfo.InvariantCulture)+"-"+m.Groups[3].Value.PadLeft(2,'0')+" "+m.Groups[5].Value.PadLeft(8,'0');
                if (!DateTime.TryParseExact(stamp,dateFormats[0],CultureInfo.InvariantCulture,DateTimeStyles.None,out d) ||
                    (m.Groups[1].Success && MatchName(weekdays,m.Groups[1].Value)!=(int)d.DayOfWeek)) return null;
                return d.ToString(dateFormats[0],CultureInfo.InvariantCulture);
            }
            bool utc=text.EndsWith("Z",StringComparison.Ordinal);
            if (utc) text=text.Substring(0,text.Length-1);
            if (!DateTime.TryParseExact(text,dateFormats,CultureInfo.InvariantCulture,DateTimeStyles.None,out d)) return null;
            return d.ToString(dateFormats[0],CultureInfo.InvariantCulture)+(utc?"Z":"");
        }
        static string ClockType(CommandAttempt a,out long? seconds)
        {
            seconds=null;
            if (a.RepeatedStart) return "Conflict";
            if (!a.StartLine.HasValue || !a.EndLine.HasValue) return "Missing";
            if (a.Start==null || a.End==null) return "Invalid";
            bool utc=a.Start.EndsWith("Z",StringComparison.Ordinal);
            if (utc!=a.End.EndsWith("Z",StringComparison.Ordinal)) return "Mixed";
            var t=DateTime.ParseExact(a.Start.TrimEnd('Z'),dateFormats[0],CultureInfo.InvariantCulture);
            var e=DateTime.ParseExact(a.End.TrimEnd('Z'),dateFormats[0],CultureInfo.InvariantCulture);
            if (t>e) return "Reversed";
            seconds=(e-t).Ticks/TimeSpan.TicksPerSecond;
            return utc?"UTC":"Local";
        }
        static void ParseCommand(CommandAttempt row,string line)
        {
            var m=executable.Match(line);
            row.Command=m.Success?Lookup(commands,m.Groups[1].Value)??"Other":"Other";
            row.Operation=Describe(row.Command);
            if (!m.Success || row.Command=="Other") return;
            var options=new List<string>();
            bool quoted=false,escaped=false;
            int token=-1;
            for (int i=m.Length;i<=line.Length;i++)
            {
                char c=i==line.Length?' ':line[i];
                if (!quoted && Char.IsWhiteSpace(c))
                {
                    if (token>=0 && i-token>=2 && (line[token]=='-' || line[token]=='/'))
                    {
                        string flag=Lookup(flags,line.Substring(token+1,i-token-1));
                        if (flag==null || options.Count>=14 || String.Join(", ",options.ToArray()).Length+flag.Length>250) row.UnknownOptions++;
                        else if (!options.Contains(flag)) options.Add(flag);
                    }
                    token=-1;
                }
                else
                {
                    if (token<0) token=i;
                    if (c=='"' && !escaped) quoted=!quoted;
                }
                escaped=c=='\\' && !escaped;
            }
            if (quoted) row.Damaged=true;
            if (options.Count>0) row.Options=String.Join(", ",options.ToArray());
        }
        CommandAttempt current;
        readonly bool includeExcerpt;
        int lastExcerpt;
        string excerpt;
        public CommandHistory(bool includeExcerpt) : base(false,250000,1000000) { this.includeExcerpt=includeExcerpt; }
        public string Excerpt(int id) { return id==lastExcerpt?excerpt:null; }
        protected override void End()
        {
            if (current==null) return;
            current.Clock=ClockType(current,out current.Seconds);
            current.Level=current.ErrorLines>0?"Error":current.WarningLines>0?"Warning":"Information";
            current=null;
        }
        static void SetReturn(CommandAttempt a,string code)
        {
            if (a.ReturnConflict) return;
            if (a.ReturnCode!=null && a.ReturnCode!=code) { a.ReturnCode=null; a.ReturnConflict=true; }
            else a.ReturnCode=code;
        }
        void Signal(string text)
        {
            var ret=returned.Match(text);
            string visible=DiagnosticText(text);
            bool error=diagnostic.IsMatch(visible);
            bool warn=warning.IsMatch(visible);
            if (!error && !warn && !ret.Success) return;
            string code=ret.Success?"0x"+ret.Groups[1].Value.Substring(2).ToUpperInvariant():error?FailureStatus(visible):null;
            if (error && code==null && benign.IsMatch(visible)) error=diagnostic.IsMatch(benign.Replace(visible," "));
            if (!error && !warn && !ret.Success) return;
            if (Signals.Count>=50000) {Limit("Signal limit");if (current!=null) current.Damaged=true;return;}
            var marker=new CommandSignal {SourceId=source.Id,Line=Line,Code=code,ReturnValue=ret.Success,
                Level=error?"Error":warn?"Warning":"Return"};
            Signals.Add(marker);
            if (error && includeExcerpt && lastExcerpt!=source.Id)
            {
                lastExcerpt=source.Id;
                excerpt=text.Substring(0,Math.Min(text.Length,300));
            }
            if (error || warn) Warning();
            if (current==null) return;
            marker.AttemptId=current.Id;
            if (ret.Success) SetReturn(current,code);
            if (error)
            {
                if (current.FirstCode==null) current.FirstCode=code;
                current.ErrorLines++;
            }
            else if (warn) current.WarningLines++;
        }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged)
            {
                if (current!=null) current.Damaged=true;
                if (CorruptBoundary(text) || header.IsMatch(text) || finish.IsMatch(text)) End();
                return;
            }
            if (text.Length>=20 && text.Trim('-').Length==0) { End();return; }
            var m=header.Match(text);
            if (m.Success)
            {
                End();
                if (Attempts.Count>=50000) { Limit("Command limit");return; }
                current=new CommandAttempt {Id=Attempts.Count+1,SourceId=source.Id,HeaderLine=Line,LastLine=Line};
                ParseCommand(current,m.Groups[1].Value);
                Attempts.Add(current); source.Attempts++;
                return;
            }
            if (current==null) { source.Ignored++;Signal(text);return; }
            current.LastLine=Line;
            m=start.Match(text);
            if (m.Success)
            {
                if (current.StartLine.HasValue) current.RepeatedStart=true;
                else { current.StartLine=Line;current.Start=ReadTime(m.Groups[1].Value); }
                return;
            }
            m=finish.Match(text);
            if (m.Success)
            {
                string end=ReadTime(m.Groups[1].Value);
                // Some footers are appended directly to the last detail.
                // Only an exact, parseable clock may close an inline record.
                if (m.Index==0 || end!=null)
                {
                    if (m.Index>0) { current.DetailLines++;Signal(text.Substring(0,m.Index).TrimEnd()); }
                    current.EndLine=Line; current.End=end;
                    End();return;
                }
            }
            current.DetailLines++;
            Signal(text);
        }
        internal static CommandSummary Totals(IList<LogSource> sources,IList<CommandAttempt> attempts,IList<CommandSignal> markers)
        {
            var summary=new CommandSummary {Commands=attempts.Count};
            var groups=new Dictionary<string,CommandGroup>(StringComparer.Ordinal);
            var byId=new CommandGroup[attempts.Count];
            foreach (var a in attempts)
            {
                var s=sources[a.SourceId-1];
                string key=a.SourceId+"|"+a.Operation;
                CommandGroup g;
                if (!groups.TryGetValue(key,out g))
                {
                    g=new CommandGroup {SourceFile=s.File,SourceHash=s.Sha256,Operation=a.Operation,
                        Copy=s.Copy=="Current"?"Primary":"Backup",FirstLine=a.HeaderLine,
                        Limited=s.Status=="Sampled" || s.Status=="Failed" || s.Malformed+s.LongLines>0 };
                    groups.Add(key,g); summary.Operations.Add(g);
                }
                byId[a.Id-1]=g;
                g.Commands++;g.LastLine=a.HeaderLine;
                if (a.EndLine.HasValue) {g.Ended++;summary.Ended++;}
                if (a.ErrorLines>0) {g.WithMarkers++;summary.WithMarkers++;}
            }
            foreach (var marker in markers)
            {
                if (marker.Level!="Error") continue;
                summary.FailureEventCount++;
                if (!marker.AttemptId.HasValue) {summary.UnscopedMarkers++;continue;}
                var g=byId[marker.AttemptId.Value-1];
                g.FailureLines++;
                if (!g.FirstMarker.HasValue) g.FirstMarker=marker.Line;
            }
            return summary;
        }
        public CommandSummary Summarize() {return Totals(Sources,Attempts,Signals);}
    }
}
