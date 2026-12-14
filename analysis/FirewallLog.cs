// Read the named columns of saved Windows Firewall logs. All address
// handling is local syntax validation. No DNS or connection lookups.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.Net;
    using System.Net.Sockets;
    using System.Text;
    using System.Text.RegularExpressions;
    using System.Collections.Generic;
    using System.Globalization;

    public sealed class FirewallInput
    {
        public int SourceId, Lines, Comments, BlankLines, Records, Rejected, LossMarkers;
        public int? DuplicateOf;
        public long? Bytes;
        public string File, Profiles, Status, Sha256;
    }
    public sealed class FirewallHeader
    {
        public int SourceId, Line;
        public string Kind, Value;
    }
    public sealed class FirewallIssue
    {
        public int SourceId, Line;
        public string Kind, Timestamp, Clock;
        public long? Reported;
    }
    public sealed class FirewallRow
    {
        public int SourceId, Line, LayoutLine;
        public string Timestamp, Clock, Action, Protocol, SourceIp, DestinationIp;
        public long? SourcePort, DestinationPort, PacketBytes;
        public string TcpFlags;
        public long? TcpSyn, TcpAck, TcpWin, IcmpType, IcmpCode;
        public string Info, Direction;
        public long? Pid;
    }
    public sealed class FirewallGroup
    {
        public string Action, Protocol, Direction;
        public int Records;
    }

    public sealed partial class FirewallLog
    {
        public readonly List<FirewallInput> Sources=new List<FirewallInput>();
        public readonly List<FirewallHeader> Headers=new List<FirewallHeader>();
        public readonly List<FirewallRow> Rows=new List<FirewallRow>();
        public readonly List<FirewallIssue> Issues=new List<FirewallIssue>();
        public readonly List<FirewallGroup> Groups=new List<FirewallGroup>();

        const int maxRows=100000;
        static readonly string[] columns=("date time action protocol src-ip dst-ip src-port dst-port size "+
            "tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid").Split(' ');
        static readonly char[] spaces={' ','\t'};
        static readonly string[] actions={"ALLOW","DROP","OPEN","CLOSE","OPEN-INBOUND"};
        static readonly string[] directions={"RECEIVE","SEND","FORWARD","UNKNOWN"};
        static readonly Regex protocol=new Regex(@"^[A-Z][A-Z0-9_.-]{0,15}$",RegexOptions.CultureInvariant);
        static readonly Regex flag=new Regex(@"^[A-Za-z0-9.]{1,16}$",RegexOptions.CultureInvariant);
        static readonly Regex token=new Regex(@"\A[\x21-\x7e]{1,128}\z",RegexOptions.CultureInvariant);
        static readonly Regex address=new Regex(@"\A[0-9a-fA-F:.]{2,45}(?:%[0-9]{1,10})?\z",RegexOptions.CultureInvariant);
        static readonly Regex decimalNumber=new Regex(@"\A(?:0|[1-9][0-9]{0,9})\z",RegexOptions.CultureInvariant);
        readonly Dictionary<string,int> seen=new Dictionary<string,int>(StringComparer.Ordinal);
        readonly Dictionary<string,FirewallGroup> aggregates=new Dictionary<string,FirewallGroup>(StringComparer.Ordinal);
        long totalBytes;

        static void Check(bool good,string field)
        {
            if (!good) throw new InvalidDataException("Invalid firewall log "+field+".");
        }
        static bool Numeric(string part,long max,out long n)
        {
            n=0;
            return decimalNumber.IsMatch(part) && Int64.TryParse(part,NumberStyles.None,CultureInfo.InvariantCulture,out n) && n<=max;
        }
        static bool ValidAddress(string value)
        {
            if (value==null || !address.IsMatch(value)) return false;
            int zone=value.IndexOf('%');
            long n;
            if (zone>=0 && (!Numeric(value.Substring(zone+1),UInt32.MaxValue,out n) || value.IndexOf(':')<0)) return false;
            string core=zone>=0?value.Substring(0,zone):value;
            if (core.IndexOf('.')>=0)
            {
                string[] fields=core.Substring(core.LastIndexOf(':')+1).Split('.');
                if (fields.Length!=4) return false;
                foreach (string part in fields) if (!Numeric(part,255,out n)) return false;
            }
            else if (core.IndexOf(':')<0) return false;
            IPAddress ip;
            return IPAddress.TryParse(core,out ip) &&
                ip.AddressFamily==(core.IndexOf(':')<0?AddressFamily.InterNetwork:AddressFamily.InterNetworkV6);
        }
        static bool ValidTime(string value)
        {
            DateTime stamp;
            return DateTime.TryParseExact(value,"yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture,DateTimeStyles.None,out stamp);
        }
        static bool ValidProtocol(string value)
        {
            long n;
            return value!=null && (protocol.IsMatch(value) || Numeric(value,255,out n));
        }
        static bool ValidText(string value) { return value!=null && value!="-" && token.IsMatch(value); }
        static bool Fits(long? value,long max) {return !value.HasValue || (value>=0 && value<=max);}
        static bool ValidRecord(FirewallRow row)
        {
            return ValidTime(row.Timestamp) && Array.IndexOf(actions,row.Action)>=0 && ValidProtocol(row.Protocol) &&
                ValidAddress(row.SourceIp) && ValidAddress(row.DestinationIp) &&
                Fits(row.SourcePort,65535) && Fits(row.DestinationPort,65535) && Fits(row.PacketBytes,UInt32.MaxValue) &&
                (row.TcpFlags==null || flag.IsMatch(row.TcpFlags)) && Fits(row.TcpSyn,UInt32.MaxValue) &&
                Fits(row.TcpAck,UInt32.MaxValue) && Fits(row.TcpWin,UInt32.MaxValue) &&
                Fits(row.IcmpType,255) && Fits(row.IcmpCode,255) && (row.Info==null || ValidText(row.Info)) &&
                (row.Direction==null || Array.IndexOf(directions,row.Direction)>=0) && Fits(row.Pid,UInt32.MaxValue);
        }
        static int[] Layout(string fields)
        {
            if (fields==null) return null;
            string[] names=fields.Split(' ');
            if (names.Length<16 || names.Length>18) return null;
            int[] indices=new int[18];
            for (int i=0;i<columns.Length;i++)
            {
                indices[i]=Array.IndexOf(names,columns[i]);
                if (indices[i]<0 && i<16) return null;
            }
            if (16+(indices[16]<0?0:1)+(indices[17]<0?0:1)!=names.Length) return null;
            return indices;
        }
        static string GroupKey(FirewallRow row)
        {
            return row.Action+"|"+row.Protocol+"|"+row.Direction;
        }
        void AddGroup(FirewallRow row)
        {
            string key=GroupKey(row);
            FirewallGroup group;
            if (!aggregates.TryGetValue(key,out group))
            {
                group=new FirewallGroup { Action=row.Action,Protocol=row.Protocol,Direction=row.Direction };
                aggregates.Add(key,group);
                Groups.Add(group);
            }
            group.Records++;
        }
        public void Unavailable(string profiles)
        {
            Check(Sources.Count<32,"source count");
            Sources.Add(new FirewallInput { SourceId=Sources.Count+1,Profiles=profiles,Status="Unavailable" });
        }
        static string Optional(string field) {return field=="-"?null:field;}
        static long? Number(string part)
        {
            if (part=="-") return null;
            long n;
            return Numeric(part,UInt32.MaxValue,out n)?n:-1L;
        }
        static readonly Regex directive=new Regex(@"\A(?:version|time[\s_-]*format|fields)\b",
            RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
        static FirewallHeader ReadHeader(string text,int id,int line)
        {
            string key=text.Substring(1);
            int separator=key.IndexOf(':');
            string label=(separator<0?key:key.Substring(0,separator)).Trim();
            string value=separator<0?"":key.Substring(separator+1).Trim();
            string kind=null,result=null;
            if (label.Equals("Version",StringComparison.OrdinalIgnoreCase)) kind=value.Length>0?"Version":"Invalid version";
            else if (label.Equals("Time Format",StringComparison.OrdinalIgnoreCase))
            {
                kind="Clock";
                if (value.Equals("Local",StringComparison.OrdinalIgnoreCase)) result="Local";
                else if (value.Equals("UTC",StringComparison.OrdinalIgnoreCase)) result="UTC";
                else if (value.Equals("GMT",StringComparison.OrdinalIgnoreCase)) result="GMT";
            }
            else if (label.Equals("Fields",StringComparison.OrdinalIgnoreCase))
            {
                kind="Fields";
                string names=String.Join(" ",value.ToLowerInvariant().Split(spaces,StringSplitOptions.RemoveEmptyEntries));
                if (Layout(names)!=null) result=names;
            }
            if (kind==null)
            {
                // A missing colon must not let an old layout or time basis
                // survive a new, unrecognized declaration.
                Match found=directive.Match(key.TrimStart());
                if (!found.Success) return null;
                char initial=Char.ToUpperInvariant(found.Value[0]);
                kind=initial=='F'?"Fields":initial=='T'?"Clock":"Invalid version";
            }
            return new FirewallHeader { SourceId=id,Line=line,Kind=kind,Value=result };
        }
        void Reject(FirewallInput input,string clock,string reason)
        {
            input.Rejected++;
            Issues.Add(new FirewallIssue {SourceId=input.SourceId,Line=input.Lines,Clock=clock,Kind=reason});
        }
        void ReadData(FirewallInput input,string line,string clock,int layoutLine,int[] indices,bool group=true)
        {
            if (indices==null) {Reject(input,clock,"No supported fields");return;}
            if (line.Length>4096) {Reject(input,clock,"Oversized record");return;}
            string[] parts=line.Split(spaces,StringSplitOptions.RemoveEmptyEntries);
            int width=16+(indices[16]<0?0:1)+(indices[17]<0?0:1);
            // Windows can omit a trailing PID from a loss marker even if the
            // preceding field list includes it. Do not repair traffic records.
            bool lost=indices[2]<parts.Length && parts[indices[2]]=="INFO-EVENTS-LOST";
            if (parts.Length!=width && !(lost && indices[17]==width-1 && parts.Length==width-1))
            {
                Reject(input,clock,"Column count");return;
            }
            string[] v=new string[18];
            for (int i=0;i<18;i++) v[i]=indices[i]>=0 && indices[i]<parts.Length?parts[indices[i]]:"-";
            string stamp=v[0]+" "+v[1];
            if (lost)
            {
                long n;
                bool ok=true;
                for (int j=3;j<18;j++) if (j!=15 && v[j]!="-") ok=false;
                if (!ok || !ValidTime(stamp) || !Numeric(v[15],UInt32.MaxValue,out n) || n<1)
                {
                    Reject(input,clock,"Invalid loss marker");return;
                }
                input.LossMarkers++;
                Issues.Add(new FirewallIssue {SourceId=input.SourceId,Line=input.Lines,Kind="INFO-EVENTS-LOST",
                    Timestamp=stamp,Clock=clock,Reported=n});
                return;
            }
            var row=new FirewallRow {
                SourceId=input.SourceId,Line=input.Lines,LayoutLine=layoutLine,Timestamp=stamp,Clock=clock,
                Action=v[2].ToUpperInvariant(),Protocol=v[3].ToUpperInvariant(),SourceIp=v[4],DestinationIp=v[5],
                SourcePort=Number(v[6]),DestinationPort=Number(v[7]),PacketBytes=Number(v[8]),TcpFlags=Optional(v[9]),
                TcpSyn=Number(v[10]),TcpAck=Number(v[11]),TcpWin=Number(v[12]),IcmpType=Number(v[13]),IcmpCode=Number(v[14]),
                Info=Optional(v[15]),Direction=Optional(v[16].ToUpperInvariant()),Pid=Number(v[17])
            };
            if (!ValidRecord(row)) {Reject(input,clock,"Invalid record");return;}
            Rows.Add(row);
            input.Records++;
            if (group) AddGroup(row);
        }
        public void Limited(string profiles)
        {
            Unavailable(profiles);
            Sources[Sources.Count-1].Status="Limit reached";
        }
        // Keep each live source isolated. A parser limit must not discard
        // earlier sources, commit a partial one or suppress later profiles.
        public void AddActive(string name,string profiles,string hash,long bytes,string text)
        {
            Check(!String.IsNullOrEmpty(profiles) && Sources.Count<32,"active profile");
            if (seen.ContainsKey(hash)) { Add(name,profiles,hash,bytes,text);return; }
            var part=new FirewallLog();
            try
            {
                part.Add(name,profiles,hash,bytes,text);
                Check(Rows.Count+Issues.Count+part.Rows.Count+part.Issues.Count<=maxRows &&
                    Headers.Count+part.Headers.Count<=4096 && totalBytes+bytes<=67108864L,"combined limits");
            }
            catch (InvalidDataException) { Limited(profiles);return; }
            int id=Sources.Count+1;
            var input=part.Sources[0];
            input.SourceId=id;
            Sources.Add(input);
            seen.Add(hash,id);
            totalBytes+=bytes;
            foreach (var h in part.Headers) { h.SourceId=id;Headers.Add(h); }
            foreach (var issue in part.Issues) { issue.SourceId=id;Issues.Add(issue); }
            foreach (var r in part.Rows) { r.SourceId=id;Rows.Add(r);AddGroup(r); }
        }
        public void Add(string name,string profiles,string hash,long bytes,string text)
        {
            Check(Sources.Count<32 && bytes>=0 && bytes<=67108864L && totalBytes+bytes<=67108864L,"input size or count");
            totalBytes+=bytes;
            var input=new FirewallInput { SourceId=Sources.Count+1,File=name,Profiles=String.IsNullOrEmpty(profiles)?null:profiles,
                Sha256=hash,Bytes=bytes };
            Sources.Add(input);
            int earlier;
            if (seen.TryGetValue(hash,out earlier))
            {
                input.Status="Duplicate";
                input.DuplicateOf=earlier;
                return;
            }
            seen.Add(hash,input.SourceId);
            int[] indices=null;
            int layoutLine=0;
            string clock="Unspecified";
            bool invalid=false;
            bool incomplete=input.Profiles!=null && text.Length!=0 && text[text.Length-1]!='\n' && text[text.Length-1]!='\r';
            using (var reader=new StringReader(text))
            {
                string raw;
                while ((raw=reader.ReadLine())!=null)
                {
                    input.Lines++;
                    Check(input.Lines<=250000,"line count");
                    if (incomplete && reader.Peek()<0)
                    {
                        Check(Rows.Count+Issues.Count<maxRows,"record count");
                        Reject(input,clock,"Incomplete live line");
                        break;
                    }
                    string line=raw.Trim(' ','\t');
                    if (line.Length==0) {input.BlankLines++;continue;}
                    if (line[0]=='#')
                    {
                        input.Comments++;
                        Check(line.Length<=4096,"header length");
                        FirewallHeader header=ReadHeader(line,input.SourceId,input.Lines);
                        if (header==null) continue;
                        Check(Headers.Count<4096,"header count");
                        Headers.Add(header);
                        if (header.Kind=="Version" || header.Kind=="Invalid version") {indices=null;layoutLine=0;clock="Unspecified";}
                        else if (header.Kind=="Fields") { indices=Layout(header.Value);layoutLine=header.Line; }
                        else clock=header.Value??"Unspecified";
                        if (header.Kind!="Version" && header.Value==null) invalid=true;
                        continue;
                    }
                    Check(Rows.Count+Issues.Count<maxRows,"record count");
                    ReadData(input,line,clock,layoutLine,indices);
                }
            }
            input.Status=invalid || input.Rejected>0 || input.LossMarkers>0?"Gaps":input.Records>0?"Parsed":"Empty";
        }
    }
}
