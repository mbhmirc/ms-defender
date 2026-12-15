// Read archived service diagnostics. Keep locations and numeric measurements.
// No file names from the message, process arguments, or raw text are retained.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text;
    using System.Text.RegularExpressions;

    public sealed class ServiceGroup
    {
        public int SourceId,Records,Lines,Timed,Zoned,Issues,FirstLine,LastLine;
        public string Kind;
    }

    public sealed partial class ServiceHistory : DiagnosticLog
    {
        const int PerFile=500000,Total=1000000,MaxBlock=1024,MaxIndex=24000000;
        internal const string Unknown="Other",Fragment="Unclassified line";
        static readonly CultureInfo Culture=CultureInfo.InvariantCulture;
        public readonly List<string> Entries=new List<string>();
        public readonly List<ServiceGroup> Groups=new List<ServiceGroup>();
        readonly Dictionary<string,ServiceGroup> categories=new Dictionary<string,ServiceGroup>(StringComparer.Ordinal);
        protected override bool IsFull {get{return used>=MaxIndex;}}
        protected override bool KeepEmpty {get{return true;}}
        public ServiceHistory() : base(false,PerFile,Total) {}
        static readonly Dictionary<string,string> keys=new Dictionary<string,string>(StringComparer.Ordinal) {
            {"Header","BootMs"},
            {"Service start",""},
            {"Versions","Product Service Engine AS AV"},
            {"Process impact","Pid Total Count Max Impact"},
            {"Process counts","Pid Total Count Max Impact"},
            {"Cloud query",""},
            {"Query result","Result"},
            {"Detection added",""},
            {"Detection event",""},
            {"Detection action","Hr"},
            {"Low fidelity command",""},
            {"Threat command",""},
            {"Memory scan","Pid Sequence Report Source"},
            {"Memory detection",""},
            {"Original name","Hr"},
            {"Blocked file","Status State Request Reason Access Attributes"},
            {"Unsuccessful scan","Status State Request Reason Access Attributes"},
            {"Filter cache",""},
            {"Exclusion",""},
            {"Process exclusion",""},
            {"Real-time configuration","Type"},
            {"Resource scan","Duration Count Result Source Severity Id Resources"},
            {"Threat actions","Duration Count Result ThreatId ThreatResult"},
            {"Behavior telemetry","Pid Created SignatureID Level Session"},
            {"Real-time performance","Duration Count Result AM Async RTP Hits Misses Scans Pending RegSize AsyncQNotif AsyncQMissed AsyncQTotalSent AsyncQCurrent BMFlags ServiceMaj ServiceMin NumInstance TotalStreamCon NTFSTotalMisses NTFSTotalHits NTFSInstanceCacheInserts NTFSInstanceCacheUpdates NTFSInstanceCacheDeletes NTFSInstanceCacheHits NTFSInstanceCacheMisses NTFSInstanceCacheOverflows CSVFSTotalMisses CSVFSTotalHits CSVFSInstanceCacheInserts CSVFSInstanceCacheUpdates CSVFSInstanceCacheDeletes CSVFSInstanceCacheHits CSVFSInstanceCacheMisses CSVFSInstanceCacheOverflows REFSTotalMisses REFSTotalHits REFSInstanceCacheInserts REFSInstanceCacheUpdates REFSInstanceCacheDeletes REFSInstanceCacheHits REFSInstanceCacheMisses REFSInstanceCacheOverflows"},
            {"Service stop","Exit"},
            {"Detection",""},
            {"Cloud","Hr"},
            {"Device control","Hr IsE3 IsE5 IsServerSKU IsAvailableOnServer IsMinimumSupportedClient IsAvailable fDeviceControlAvailable fDeviceControlEnabled configOriginDeviceControlEnabled configOrigin fDeviceControlPolicyPresent fForceDeviceControlEnabled Type WddServiceExists WddActive DeviceControlState"},
            {"Skipped scan","Reason Error"},
            {"Real-time protection","Hr"},
            {"Dynamic signature","Remaining"},
            {"Signature match",""},
            {"AMSI",""},
            {"Configuration","Hr"},
            {"Network inspection",""},
            {"Windows Security Center",""},
            {"Emergency intelligence",""},
            {"ESU",""},
            {"Job notification",""},
            {"Attack surface reduction",""},
            {"Engine",""},
            {"Behavior monitoring",""},
            {"Security component",""},
            {"Database",""},
            {"Platform",""},
            {"Maintenance",""},
            {"Recorded remediation","Duration Count Result"},
            {"Activity detail",""},
            {"Other",""},
            {"Unclassified line",""},
            {"Blank",""},
            {"Long line",""},
            {"Malformed",""},
            {"Scan task",""},
            {"Scan lifecycle",""},
            {"Signature activity",""},
            {"File verification",""},
            {"Configuration change",""},
            {"Trust and policy",""},
            {"Low fidelity report",""},
            {"Engine cache",""},
            {"Remediation detail",""},
            {"Separator",""},
            {"Trace activity",""},
            {"Telemetry",""},
            {"Protection state",""},
            {"Service maintenance",""}
        };
        static readonly Dictionary<string,string> endings=new Dictionary<string,string>(StringComparer.Ordinal) {
            {"Header","Current time:"},
            {"Resource scan","End Scan"},
            {"Threat actions","Finished threat actions"},
            {"Behavior telemetry","END BM telemetry"},
            {"Real-time performance","END RTP Perf Log"},
            {"Recorded remediation","Finished quarantine recovery"}
        };
        static bool Begins(string s,string marker) {return s.StartsWith(marker,StringComparison.Ordinal);}
        static bool Contains(string s,string marker) {return s.IndexOf(marker,StringComparison.Ordinal)>=0;}
        static string Number(int n) {return n.ToString(Culture);}
        static bool Digit(char c) {return c>='0' && c<='9';}
        static int Pair(string s,int i)
        {
            return Digit(s[i]) && Digit(s[i+1])?(s[i]-'0')*10+s[i+1]-'0':-1;
        }
        // Keep the entire fraction as text, even when it exceeds DateTime's
        // seven digits. Normalize the separator only. Never assume a zone.
        static bool ValidTime(string s)
        {
            if (s.Length<19 || s.Length>35 || s[4]!='-' || s[7]!='-' || s[10]!=' ' || s[13]!=':' || s[16]!=':') return false;
            int century=Pair(s,0),yr=Pair(s,2),year=century*100+yr,month=Pair(s,5),day=Pair(s,8);
            int hour=Pair(s,11),minute=Pair(s,14),second=Pair(s,17);
            if (yr<0 || year<1601 || month<1 || month>12 || day<1 || day>DateTime.DaysInMonth(year,month) ||
                hour<0 || hour>23 || minute<0 || minute>59 || second<0 || second>59) return false;
            int i=19;
            if (i<s.Length && s[i]=='.')
            {
                i++;
                while (i<s.Length && Digit(s[i])) i++;
                if (i==20 || i>29) return false;
            }
            if (i==s.Length) return true;
            if (i==s.Length-1 && s[i]=='Z') return true;
            if (i+6!=s.Length || (s[i]!='-' && s[i]!='+') || s[i+3]!=':') return false;
            int h=Pair(s,i+1),m=Pair(s,i+4);
            return h>=0 && h<=14 && m>=0 && m<60 && (h!=14 || m==0);
        }
        static bool Zoned(string stamp)
        {
            return stamp.Length>0 && (stamp[stamp.Length-1]=='Z' ||
                (stamp.Length>=25 && (stamp[stamp.Length-6]=='+' || stamp[stamp.Length-6]=='-')));
        }
        static readonly Regex us=Pattern(@"^([0-9]{1,2})[-/]([0-9]{1,2})[-/]([0-9]{4})\s+([0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?)(?:\s+(UTC)(?:\s+.*)?)?$");
        static string BlockTime(string s)
        {
            s=s.Trim();
            var m=us.Match(s);
            if (m.Success)
            {
                string clock=m.Groups[4].Value;
                s=m.Groups[3].Value+"-"+m.Groups[1].Value.PadLeft(2,'0')+"-"+m.Groups[2].Value.PadLeft(2,'0')+" "+
                    (clock[1]==':'?"0":"")+clock+(m.Groups[5].Success?"Z":"");
            }
            else if (s.Length>10 && s[10]=='T') s=s.Replace('T',' ');
            return ValidTime(s)?s:"";
        }
        static int TimeEnd(string s)
        {
            if (s.Length<19 || !Digit(s[0]) || s[4]!='-' || s[7]!='-' || s[10]!='T') return -1;
            int i=11;
            while (i<s.Length && !Char.IsWhiteSpace(s[i])) i++;
            return i;
        }
        static readonly Regex banner=Pattern(@"^(?:Microsoft (?:Windows )?Defender(?: Antivirus)?|Windows Defender(?: Antivirus)?|Microsoft Antimalware)(?: \([A-Za-z0-9._{}-]{1,80}\))? Service Log$");
        static string Block(string line)
        {
            if (Begins(line,"Begin Resource Scan")) return "Resource scan";
            if (Begins(line,"Beginning threat actions")) return "Threat actions";
            if (Begins(line,"BEGIN BM telemetry")) return "Behavior telemetry";
            if (Begins(line,"Beginning quarantine recovery")) return "Recorded remediation";
            if (line.EndsWith(" Service Log",StringComparison.Ordinal) && banner.IsMatch(line)) return "Header";
            if (line.Length>0 && (line[0]=='*' || line[0]=='=' || line[0]=='-' || line[0]=='R'))
            {
                string bare=line.TrimStart('*','=','-',' ');
                if (Begins(bare,"RTP Perf Log")) return "Real-time performance";
            }
            return null;
        }
        // Classify by the emitting component and marker at the beginning of
        // the message. Paths and unrestricted arguments cannot act as headers.
        static string Classify(string body,bool timed)
        {
            if (body.Length==0) return timed?Unknown:"Blank";
            if (Begins(body,"[DC] ")) return "Device control";
            if ((Begins(body,"OnDemandScan skipped ") || Begins(body,"Engine skipped ")) && Contains(body,"scan for [") && (Contains(body,"]. Reason [") || Contains(body,"]. Reason["))) return "Skipped scan";
            if (Begins(body,"[Cloud] ")) return "Cloud";
            if (Begins(body,"ProcessImageName:")) return "Process impact";
            if (Begins(body,"Per-process counts:")) return "Process counts";
            if (Begins(body,"[Mini-filter] "))
            {
                if (Begins(body,"[Mini-filter] Blocked file")) return "Blocked file";
                if (Begins(body,"[Mini-filter] Unsuccessful scan status")) return "Unsuccessful scan";
                return "Real-time protection";
            }
            if (Begins(body,"[ProcessExclusion] ")) return "Process exclusion";
            if (Begins(body,"[Exclusion] ")) return "Exclusion";
            if (Begins(body,"[RtpConfig] Config change detected, type: ")) return "Real-time configuration";
            if (Begins(body,"DETECTION_ADD ") || Begins(body,"DETECTION_ADD#")) return "Detection added";
            if (Begins(body,"DETECTIONEVENT MPSOURCE_")) return "Detection event";
            if (Begins(body,"DETECTION_CLEANEVENT MPSOURCE_")) return "Detection action";
            if (Begins(body,"DETECTION ")) return "Detection";
            if (Begins(body,"Lua SetAttribute:Filter caching disabled for ") || Begins(body,"Filter caching disabled for ")) return "Filter cache";
            if (Begins(body,"SDN:Issuing SDN query for ") || Begins(body,"Issuing SDN query for ")) return "Cloud query";
            if (Begins(body,"SDN:SDN query completed: ") || Begins(body,"SDN query completed: ")) return "Query result";
            if (Begins(body,"Service started - ")) return "Service start";
            if (Begins(body,"Service stopped with exit code ")) return "Service stop";
            if (Begins(body,"Version: ")) return "Versions";
            if (Begins(body,"Job Notification: ")) return "Job notification";
            if (Begins(body,"Dynamic signature ") || Begins(body,"Dynamic Signature ") || Begins(body,"Persistence Type:") ||
                Begins(body,"Time remaining:") || Begins(body,"Signature Path:")) return "Dynamic signature";
            if (Begins(body,"[NRI] ")) return "Network inspection";
            if (Begins(body,"[WSC] ") || Begins(body,"IWscASStatus:")) return "Windows Security Center";
            if (Begins(body,"[EmergencySigManager] ")) return "Emergency intelligence";
            if (Begins(body,"[ESU] ")) return "ESU";
            if (Begins(body,"Internal signature match:")) return "Signature match";
            if (Begins(body,"AMSI ")) return "AMSI";
            if (Begins(body,"IDynamicConfig::") || Begins(body,"Failed to retrieve config value ") ||
                Begins(body,"Hybrid mode change ") || Begins(body,"[HybridMode] ")) return "Configuration";
            if (Begins(body,"Bm signature ") || Begins(body,"BmLoggingDisabled:")) return "Behavior monitoring";
            if (Begins(body,"Engine-HIPS:Loaded ASR ")) return "Attack surface reduction";
            if (Begins(body,"Database:")) return "Database";
            if (Begins(body,"[PlatUpd] ") || Begins(body,"MpPlatformKillbitsFromEngine")) return "Platform";
            if (Begins(body,"[SCC] ") || Begins(body,"[Plugin] ") || Begins(body,"[TP] ") ||
                Begins(body,"[ManagedAgent] ") || Begins(body,"[KSL] ") || Begins(body,"MdCoreSvc ")) return "Security component";
            if (Begins(body,"[AutoPurge] ") || Begins(body,"MpCacheManagerIsTrustedFile ")) return "Maintenance";
            if (Begins(body,"[Engine] ") || Begins(body,"EngineInit:") || Begins(body,"UpdateEngine ")) return "Engine";
            if (Begins(body,"Product Version:") || Begins(body,"Service Version:") || Begins(body,"Engine Version:") ||
                Begins(body,"AS Signature Version:") || Begins(body,"AV Signature Version:") || Begins(body,"MpLog-Throttle:")) return "Activity detail";
            bool engine=Begins(body,"Engine:");
            if (engine) body=body.Substring(7).TrimStart();
            if (Begins(body,"Setting original file name \"") || Begins(body,"original file name \"")) return "Original name";
            if (Begins(body,"EMS scan for process: ")) return "Memory scan";
            if (Begins(body,"EMS detection: ")) return "Memory detection";
            if (Begins(body,"command line reported as lowfi: ") || Begins(body,"lowfi: ")) return "Low fidelity command";
            if (Begins(body,"command line reported as threat: ") || Begins(body,"threat: ")) return "Threat command";
            if (engine) return "Engine";
            if (Begins(body,"Task(")) return "Scan task";
            if (Begins(body,"QuickScan:ScanID:") || Begins(body,"FullScan:ScanID:") || Begins(body,"Process scan ") ||
                Begins(body,"Created on demand scan ") || Begins(body,"Scheduled scan with Id ") ||
                Begins(body,"ExpensiveContainer:Scan time for ") || Begins(body,"RTSD:RTSD ")) return "Scan lifecycle";
            if (Begins(body,"Using signature default action ") || Begins(body,"Using SDA action ") ||
                Begins(body,"Signature updated on ") || Begins(body,"Signature updated via ") ||
                Begins(body,"MpWriteUupSignatureVersion") || Begins(body,"[Update] Performing ScanOnUpdate")) return "Signature activity";
            if (Begins(body,"Verified [") || Begins(body,"Skipped verification of [") ||
                Begins(body,"Verifying engine and signature")) return "File verification";
            if (Begins(body,"ForceSyncMoacInsertion ") || Begins(body,"MpUpdateUpdateResiliencyConfiguration ") ||
                Begins(body,"ServerMpRpcPublishModularConfig:") || Begins(body,"[RbM] ")) return "Configuration change";
            if (Begins(body,"[AutoExclusion] ") || Begins(body,"No trust anchors were ") ||
                Begins(body,"MpEnsureProcessMitigationPolicy") || Begins(body,"ReinforceServiceAcls:") ||
                Begins(body,"EnsureProtectedFolderAcls") || Begins(body,"MpReinforceExclusionsAcls ")) return "Trust and policy";
            if (Begins(body,"ReportLowfi(")) return "Low fidelity report";
            if (Begins(body,"[SCC][CID") || Begins(body,"[KSL]KSL") || Begins(body,"[TS] Troubleshooting mode ") ||
                Begins(body,"CheckProductDisabled") || Begins(body,"[RTP]")) return "Protection state";
            if (Begins(body,"[WPP] ")) return "Trace activity";
            if (Begins(body,"UnknownTelemetryScan ") || Begins(body,"MAPS Report Send")) return "Telemetry";
            if (Begins(body,"Refreshing current environment ") || Begins(body,"Loaded module") ||
                Begins(body,"MpWriteUupPlatformVersion") || Begins(body,"Geo ID Found in ")) return "Service maintenance";
            if (Begins(body,"Detection State: ")) return "Detection";
            if (Begins(body,"Quarantine ID:") || Begins(body,"Finished quarantine recovery")) return "Remediation detail";
            if (Begins(body,"Result:") || Begins(body,"End time:") || Begins(body,"ProductId:")) return "Activity detail";
            if (Begins(body,"[SFC] ") || Begins(body,"OriginalFileName Maintenance::") || Begins(body,"No. Of buckets") ||
                Begins(body,"Each Bucket has max ") || Begins(body,"number of Entries is ") ||
                Begins(body,"Number of lookups ") || Begins(body,"Number of lookup ") || Begins(body,"Number of invalid") ||
                Begins(body,"Number of insert") || Begins(body,"Number of replaces ") || Begins(body,"Number of fast ") ||
                Begins(body,"Number of false fast ") || Begins(body,"Number of maintenance invalidations ") ||
                Begins(body,"Current File Size is ") || Begins(body,"Journal ID") || Begins(body,"Trusted image state") ||
                Begins(body,"Setup boot count")) return "Engine cache";
            if (body.Length>=8 && ((body[0]=='*' && body.Trim('*').Length==0) ||
                (body[0]=='-' && body.Trim('-').Length==0))) return "Separator";
            if (Begins(body,"[Service] ") || Begins(body,"[init]") || Begins(body,"[DLP] ") || Begins(body,"OS boot count") ||
                Begins(body,"OS Install") || Begins(body,"COM server initialized ") || Begins(body,"RegisterHybridModeChangeListener:") ||
                Begins(body,"RegisterSModeChangeListener:") || Begins(body,"Timer callback: Initializating") ||
                Begins(body,"Timer is triggered for ") || Begins(body,"Trying to initialize resource ") ||
                Begins(body,"Resource usage Monitoring is ")) return "Service maintenance";
            if (Begins(body,"[TaskUpdate] ") || Begins(body,"[SigStatUpd] ") || Begins(body,"[SigReleaseHb] ") ||
                Begins(body,"SharedSignatureRoot ")) return "Signature activity";
            if (Begins(body,"MpRefreshDefenderCoreConfigs:") || Begins(body,"Ci Endpoint Security Policy ")) return "Configuration";
            if (Begins(body,"Cache ") || Begins(body,"Matched bloom filter ")) return "Engine cache";
            if (Begins(body,"Verifying license file") || Begins(body,"FP supression checks:")) return "Trust and policy";
            if (Begins(body,"Loading engine") || Begins(body,"Engine loaded") || Begins(body,"Calling engine with ")) return "Engine";
            if (Begins(body,"Flushing RTP log ")) return "Real-time protection";
            if (Begins(body,"DefenderApiLoggerLowPriv ")) return "Trace activity";
            return timed?Unknown:Fragment;
        }
        // Published fields have closed names and scalar formats. Only numbers
        // next to known labels are eligible. Text stays in the source member.
        static readonly Regex scalar=Pattern(@"^(?:[0-9]{1,20}|0x[0-9a-f]{1,8})$");
        static readonly Regex version=Pattern(@"^[0-9]{1,9}(?:\.[0-9]{1,9}){3}$");
        static readonly Regex bareCode=Pattern(@"^(?:0x)?[0-9a-f]{1,16}$");
        static readonly string[] deviceLabels={"IsE3","IsE5","IsServerSKU","IsAvailableOnServer","IsMinimumSupportedClient","IsAvailable","fDeviceControlAvailable","fDeviceControlEnabled","configOriginDeviceControlEnabled","configOrigin","fDeviceControlPolicyPresent","fForceDeviceControlEnabled","Type","WddServiceExists","WddActive","DeviceControlState"};
        static bool ValidMetric(string key,string value)
        {
            switch (key)
            {
                case "Product":case "Service":case "Engine":case "AS":case "AV":return version.IsMatch(value);
                case "Error":return bareCode.IsMatch(value);
                case "Reason":
                    return value=="OnOpen" || value=="OnClose" || value=="ScanError" || value=="PasswordProtected" ||
                        value=="UserLimit" || value=="NotSupported" || scalar.IsMatch(value);
                case "Impact":
                    int n;return value.Length<=3 && Int32.TryParse(value,NumberStyles.None,Culture,out n) && n<=100;
                case "Hr":case "Status":case "Result":case "Sequence":case "ThreatResult":case "State":case "Access":case "Attributes":case "Exit":
                    return scalar.IsMatch(value);
                default:
                    if (value.Length<1 || value.Length>20) return false;
                    foreach (char c in value) if (!Digit(c)) return false;
                    return true;
            }
        }
        static void Take(ref string fields,string key,string text,string label)
        {
            int p=text.LastIndexOf(label,StringComparison.Ordinal);
            if (p<0) return;
            p+=label.Length;
            while (p<text.Length && text[p]==' ') p++;
            int q=p;
            while (q<text.Length && !Char.IsWhiteSpace(text[q]) && text[q]!=',' && text[q]!=']' && text[q]!=')' && text[q]!='%') q++;
            if (q-p>41 || p==q) return;
            string value=text.Substring(p,q-p).TrimEnd('.');
            if (key=="Reason" && value!="OnOpen" && value!="OnClose" && !scalar.IsMatch(value)) return;
            if (ValidMetric(key,value)) fields+=(fields.Length>0?" ":"")+key+"="+value;
        }
        static string Metrics(string kind,string body)
        {
            string fields="";
            switch (kind)
            {
                case "Service stop":Take(ref fields,"Exit",body,"exit code ");break;
                case "Versions":
                    Take(ref fields,"Product",body,Contains(body," Product:")?" Product:":" Product ");Take(ref fields,"Service",body,Contains(body," Service:")?" Service:":" Service ");
                    Take(ref fields,"Engine",body,Contains(body," Engine:")?" Engine:":" Engine ");Take(ref fields,"AS",body,Contains(body," AS:")?" AS:":" AS ");Take(ref fields,"AV",body,Contains(body," AV:")?" AV:":" AV ");break;
                case "Process counts":case "Process impact":
                    Take(ref fields,"Pid",body,", Pid:");Take(ref fields,"Total",body,", TotalTime:");
                    Take(ref fields,"Count",body," Count:");Take(ref fields,"Max",body,", MaxTime:");
                    Take(ref fields,"Impact",body,", EstimatedImpact:");break;
                case "Query result":Take(ref fields,"Result",body,"query completed:");break;
                case "Detection action":
                    string[] parts=body.Split(new char[]{' ','\t'},5,StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length==5 && ValidMetric("Hr",parts[3])) fields="Hr="+parts[3];
                    break;
                case "Memory scan":
                    Take(ref fields,"Pid",body," pid:");Take(ref fields,"Sequence",body," sigseq:");
                    Take(ref fields,"Report",body," sendMemoryScanReport:");Take(ref fields,"Source",body," source:");break;
                case "Original name":Take(ref fields,"Hr",body,"\", hr=");break;
                case "Blocked file":case "Unsuccessful scan":
                    Take(ref fields,"Status",body," Status:");Take(ref fields,"State",body," State:");
                    Take(ref fields,"Request",body," ScanRequest #");Take(ref fields,"Reason",body," Reason:");Take(ref fields,"Access",body," DesiredAccess:");
                    Take(ref fields,"Attributes",body," FileAttributes:");break;
                case "Real-time configuration":Take(ref fields,"Type",body,"type:");break;
                case "Device control":
                    if (Contains(body,": "))
                    {
                        Take(ref fields,"Hr",body," hr=[");
                        foreach (string key in deviceLabels)
                            Take(ref fields,key,body," "+key+(Contains(body,key+"=[")?"=[":"["));
                    }
                    break;
                case "Cloud":case "Configuration":case "Real-time protection":
                    Take(ref fields,"Hr",body,Contains(body," hr=")?" hr=":" hr = ");break;
                case "Skipped scan":
                    int reason=Begins(body,"Reason")?0:body.LastIndexOf("]. Reason",StringComparison.Ordinal);
                    if (reason>=0)
                    {
                        string rest=body.Substring(reason==0?6:reason+9).TrimStart();
                        if (rest.StartsWith("[Scan Error]",StringComparison.OrdinalIgnoreCase)) fields="Reason=ScanError";
                        else if (rest.StartsWith("[Password Protected]",StringComparison.OrdinalIgnoreCase)) fields="Reason=PasswordProtected";
                        else if (rest.StartsWith("[User defined limit reached]",StringComparison.OrdinalIgnoreCase)) fields="Reason=UserLimit";
                        else if (rest.StartsWith("[Not Supported]",StringComparison.OrdinalIgnoreCase)) fields="Reason=NotSupported";
                        Take(ref fields,"Error",rest,Contains(rest,"]. Error Code [")?"]. Error Code [":"]. Error Code[");
                    }
                    break;
                case "Dynamic signature":if (Begins(body,"Time remaining:")) Take(ref fields,"Remaining",body,"Time remaining:");break;
            }
            return fields;
        }
        int blockStart,blockLast,used;
        string active,stamp,state,measurements;
        static void Count(List<ServiceGroup> groups,Dictionary<string,ServiceGroup> categories,LogSource log,
            int line,int span,string kind,string time,string status)
        {
            if (log.Attempts==0) categories.Clear();
            ServiceGroup g;
            if (!categories.TryGetValue(kind,out g))
            {
                g=new ServiceGroup {SourceId=log.Id,Kind=kind,FirstLine=line};
                groups.Add(g); categories.Add(kind,g);
            }
            int last=line+span-1;
            g.Records++;g.Lines+=span;g.LastLine=last;
            if (time.Length>0) {g.Timed++;if (Zoned(time)) g.Zoned++;}
            if (kind==Unknown || kind==Fragment) log.Ignored++;
            if (status!="Complete")
            {
                g.Issues++;log.WarningLines++;
                if (log.FirstWarning==0) log.FirstWarning=line;
            }
            log.Attempts++;
        }
        void Add(int first,int span,string kind,string time,string status,string fields)
        {
            string row=String.Concat(Number(source.Id),"|",Number(first),"|",Number(span),"|",kind,"|",time,"|",status,"|",fields);
            Entries.Add(row);
            Count(Groups,categories,source,first,span,kind,time,status);
            used+=row.Length;
        }
        void Close(bool complete)
        {
            if (active==null) return;
            Add(blockStart,blockLast-blockStart+1,active,stamp,complete?state:"Incomplete",measurements);
            active=null;
        }
        protected override void End() {Close(false);}
        static bool Ends(string line,string ending)
        {
            return Begins(line,ending) || (ending=="END RTP Perf Log" && Begins(line.TrimStart('*','=','-',' '),ending));
        }
        static readonly HashSet<string> rtp=new HashSet<string>(StringComparer.Ordinal) {"AM","Async","RTP","Hits","Misses","Scans","Pending","RegSize","AsyncQNotif","AsyncQMissed","AsyncQTotalSent","AsyncQCurrent","BMFlags","ServiceMaj","ServiceMin","NumInstance","TotalStreamCon"};
        static readonly HashSet<string> counters=new HashSet<string>(StringComparer.Ordinal) {"TotalMisses","TotalHits","InstanceCacheInserts","InstanceCacheUpdates","InstanceCacheDeletes","InstanceCacheHits","InstanceCacheMisses","InstanceCacheOverflows"};
        string family;
        void Record(string line)
        {
            int separator=line.IndexOf(':');
            if (separator<1 || separator>64) return;
            string label=line.Substring(0,separator).Trim(),name=null;
            switch (label)
            {
                case "Duration":case "Count":case "Result":if (active!="Behavior telemetry") name=label;break;
            }
            switch (active)
            {
                case "Behavior telemetry":
                    switch (label)
                    {
                        case "SignatureID":name="SignatureID";break;
                        case "ProcessID":case "ProcessId":name="Pid";break;
                        case "ProcessCreationTime":name="Created";break;
                        case "ThreatLevel":name="Level";break;
                        case "SessionID":name="Session";break;
                    }
                    break;
                case "Resource scan":
                    switch (label)
                    {
                        case "Scan Source":name="Source";break;
                        case "Result Count":name="Count";break;
                        case "ID":name="Id";break;
                        case "Severity":name=label;break;
                        case "Number of Resources":name="Resources";break;
                    }
                    break;
                case "Threat actions":
                    if (label=="Threat ID") name="ThreatId";
                    if (label=="Threat result") name="ThreatResult";
                    break;
                case "Real-time performance":
                    if (rtp.Contains(label)) name=label;
                    else if (family!=null && counters.Contains(label)) name=family+label;
                    break;
            }
            if (name==null || Begins(measurements,name+"=") || Contains(measurements," "+name+"=")) return;
            Take(ref measurements,name,line,label+":");
        }
        void Field(string line)
        {
            if (line.IndexOf('\u200e')>=0 || line.IndexOf('\u200f')>=0) line=line.Replace("\u200e","").Replace("\u200f","").Trim();
            string time=null;
            if (active=="Header" && Begins(line,"Current time:"))
            {
                time=line.Substring(13);
                if (line.EndsWith(" ms since boot)",StringComparison.Ordinal)) Take(ref measurements,"BootMs",line,"(");
            }
            else if (active!="Header")
            {
                if (Begins(line,"Start Time:") || Begins(line,"Start time:")) time=line.Substring(11);
                if (active=="Real-time performance" && Begins(line,"RTP Start:")) time=line.Substring(10);
                if (active=="Behavior telemetry" && Begins(line,"CreationTime:")) time=line.Substring(13);
                if (active=="Real-time performance" && Contains(line," Cache Statistics"))
                    family=Begins(line,"NTFS ")?"NTFS":Begins(line,"CSVFS ")?"CSVFS":Begins(line,"REFS ")?"REFS":null;
                Record(line);
            }
            if (time==null || time.Trim()=="N/A") return;
            string read=BlockTime(time);
            if (read.Length==0 || (stamp.Length>0 && stamp!=read)) state="Invalid clock";
            stamp=state=="Invalid clock"?"":read;
        }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged)
            {
                Close(false);
                Add(Line,1,Overlong?"Long line":"Malformed","","Damaged","");
                return;
            }
            int split=TimeEnd(text);
            string block=split<0?Block(text):null;
            if (active!=null)
            {
                if (split>=0 || block!=null || Line-blockStart>=(active=="Header"?9:MaxBlock))
                    Close(false);
                else
                {
                    blockLast=Line;
                    string visible=text.Replace("\u200e","").Replace("\u200f","").Trim();
                    Field(visible);
                    if (Ends(visible,endings[active])) Close(true);
                    return;
                }
            }
            if (block!=null)
            {
                active=block;family=null;blockStart=Line;blockLast=Line;stamp="";state="Complete";measurements="";
                return;
            }
            string time="",body=text,condition="Complete";
            if (split>=0)
            {
                if (split<=35) time=text.Substring(0,split).Replace('T',' ');
                if (!ValidTime(time)) {time="";condition="Invalid clock";}
                body=text.Substring(split).TrimStart();
            }
            bool realtime=Begins(body,"[RTP] ");
            if (realtime) body=body.Substring(6).TrimStart();
            string kind=Classify(body,split>=0);
            if (kind==Fragment && (Begins(body,"Reason[") || Begins(body,"Reason [")) && Contains(body,"]") &&
                source.File.Substring(source.File.LastIndexOf('/')+1).StartsWith("MPScanSkip",StringComparison.OrdinalIgnoreCase)) kind="Skipped scan";
            if (realtime && (kind==Unknown || kind==Fragment)) kind="Real-time protection";
            Add(Line,1,kind,time,condition,Metrics(kind,body));
        }
    }
}
