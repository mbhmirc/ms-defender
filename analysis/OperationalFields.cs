namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text.RegularExpressions;

    public sealed partial class OperationalLog
    {
        static readonly Dictionary<int,Dictionary<string,string>> aliases=new Dictionary<int,Dictionary<string,string>>();
        static readonly Dictionary<string,string> types=new Dictionary<string,string>(StringComparer.Ordinal);
        static readonly Dictionary<int,HashSet<string>> allowed=new Dictionary<int,HashSet<string>>();
        static readonly Regex platform=Pattern(@"^Microsoft Defender Antivirus platform update to ([0-9]{1,10}(?:\.[0-9]{1,10}){3}) has succeeded\.$");
        static readonly Regex dotted=Pattern(@"^([0-9]{2})\.([0-9]{2})\.([0-9]{4})[ T]([0-9]{2}):([0-9]{2}):([0-9]{2})$");
        static readonly Regex release=Pattern(@"^[0-9]{1,10}(?:\.[0-9]{1,10}){1,4}$");
        static readonly Regex span=Pattern(@"^[0-9]{1,6}:[0-5][0-9]:[0-5][0-9]$");
        static readonly Regex instant=Pattern(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z$");
        static readonly Regex status=Pattern(@"^0x[0-9a-f]{1,8}$");
        static readonly Regex test=Pattern(@"^(?:[a-z0-9._-]{1,32}:[a-z0-9._-]{1,32}/)?EICAR(?:[._!:/-][a-z0-9.!:_/-]{1,60})?$");
        static readonly Regex unsigned=Pattern(@"^[0-9]{1,10}$");
        static void Add(string ids,string name,string type,params string[] labels)
        {
            types.Add(name,type);
            foreach (string text in ids.Split(' '))
            {
                int n=Int(text);
                if (!aliases.ContainsKey(n))
                {
                    aliases.Add(n,new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase));
                    allowed.Add(n,new HashSet<string>(StringComparer.Ordinal));
                }
                allowed[n].Add(name);
                foreach (string label in labels) aliases[n].Add(label,name);
            }
        }
        static OperationalLog()
        {
            Add("1000 1001 1002","ScanId","guid","Scan ID");
            Add("1000","Idle","flag","Scan Only If Idle");
            Add("1000","LowCpu","flag","Low CPU Priority for Scans");
            Add("1000","Priority","uint","Thread Priority");
            Add("1001 1002","Duration","duration","Scan Time");
            Add("1116 1117 1118 1119","Test","eicar","Name");
            Add("1116 1117 1118 1119","ThreatId","uint","ID");
            Add("1116 1117 1118 1119 2000 2001 2002 2003 2004 2005 2006 2010 2011 2012 2013 2014 5008","Error","code","Error Code");
            Add("1150 1151 1152 2014","Platform","version","Platform Version","Product Version");
            Add("1150 1151 1116 1117 1118 1119","Engine","version","Engine Version");
            Add("1150 1116 1117 1118 1119","Intelligence","version","Security intelligence Version","Signature version");
            Add("1151","NisEngine","version","Network Realtime Inspection engine version");
            Add("1151","Antivirus","version","Antivirus security intelligence version","Antivirus signature version");
            Add("1151","Antispyware","version","Antispyware security intelligence version","Antispyware signature version");
            Add("1151","Nis","version","Network Realtime Inspection security intelligence version","Network Realtime Inspection signature version");
            Add("1151","Rtp","flag","RTP state");
            Add("1151","OnAccess","flag","OA state");
            Add("1151","Ioav","flag","IOAV state");
            Add("1151","Behavior","flag","BM state");
            Add("1151","AvAge","uint","Antivirus security intelligence age","Antivirus signature age");
            Add("1151","AsAge","uint","Antispyware security intelligence age","Antispyware signature age");
            Add("1151","QuickAge","uint","Last quick scan age");
            Add("1151","FullAge","uint","Last full scan age");
            Add("1151","AvCreated","instant","Antivirus security intelligence creation time","Antivirus signature creation time");
            Add("1151","AsCreated","instant","Antispyware security intelligence creation time","Antispyware signature creation time");
            Add("1151","QuickStart","instant","Last quick scan start time");
            Add("1151","QuickEnd","instant","Last quick scan end time");
            Add("1151","QuickSource","uint","Last quick scan source");
            Add("1151","FullStart","instant","Last full scan start time");
            Add("1151","FullEnd","instant","Last full scan end time");
            Add("1151","FullSource","uint","Last full scan source");
            Add("1151","ProductStatus","code","Product status");
            Add("1152","ProcessId","uint","Process ID");
            Add("1152","DirtyShutdown","flag","Startup After Dirty Shutdown");
            Add("1152","InitMs","uint","Initialization Duration (ms)");
            Add("2000 2001 2002 2003 2004 2010 2011 2012 2013","CurrentEngine","version","Current Engine Version");
            Add("2000 2001 2002 2003 2004","PreviousEngine","version","Previous Engine Version");
            Add("2000 2001 2004 2010 2011 2012 2013","CurrentIntelligence","version","Current security intelligence Version","Current Signature Version");
            Add("2000 2001 2004","PreviousIntelligence","version","Previous security intelligence Version","Previous Signature Version");
            Add("2001 2004","NewIntelligence","version","New security intelligence Version","New Signature Version");
            Add("2000 2001 2004 2010 2011 2012","Family","family","Security intelligence Type","Signature Type");
            Add("2000 2001 2004","Update","update","Update Type");
            Add("2001 2004","Stage","stage","Update Stage");
            Add("2010 2011 2012","CloudVersion","version","Cloud protection intelligence Version");
            Add("2010 2011 2012","LimitKind","units","Persistence Limit Type");
            Add("2010 2011 2012","Limit","numberOrVersion","Persistence Limit");
            Add("5004","Configuration","uint","Configuration");
            Add("1013","HistoryTime","instant","Time");
            Add("2010 2011 2012","Compiled","dotted","Cloud protection intelligence Compilation Timestamp");
        }
        static string Choice(string value,string options)
        {
            foreach (string name in options.Split('|'))
                if (String.Equals(name,value,StringComparison.OrdinalIgnoreCase)) return name;
            return null;
        }
        static string Number(string value)
        {
            uint n;
            if (value==null) return null;
            if (status.IsMatch(value) && UInt32.TryParse(value.Substring(2),NumberStyles.AllowHexSpecifier,Culture,out n))
                return n.ToString(Culture);
            if (unsigned.IsMatch(value) && UInt32.TryParse(value,NumberStyles.None,Culture,out n)) return n.ToString(Culture);
            return null;
        }
        static string Typed(string type,string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length>160) return null;
            switch (type)
            {
                case "numberOrVersion": return release.IsMatch(value)?value:unsigned.IsMatch(value)?Number(value):null;
                case "dotted":
                    var m=dotted.Match(value);
                    if (!m.Success || !Date(Int(m.Groups[3].Value),Int(m.Groups[2].Value),Int(m.Groups[1].Value)) ||
                        Int(m.Groups[4].Value)>23 || Int(m.Groups[5].Value)>59 || Int(m.Groups[6].Value)>59) return null;
                    return value.ToUpperInvariant().Replace(' ','T');
                case "version": return release.IsMatch(value)?value:null;
                case "duration": return span.IsMatch(value)?value:null;
                case "uint": return unsigned.IsMatch(value)?Number(value):null;
                case "code": return status.IsMatch(value)?"0x"+value.Substring(2).ToUpperInvariant():Number(value);
                case "guid":
                    Guid g;
                    return (Guid.TryParseExact(value,"D",out g) || Guid.TryParseExact(value,"B",out g)) && g!=Guid.Empty?g.ToString("D"):null;
                case "instant":
                    return instant.IsMatch(value) && ReadClock(value.ToUpperInvariant().Replace('T',' '))=="UTC"?value.ToUpperInvariant():null;
                case "eicar": return test.IsMatch(value)?"EICAR":null;
                case "flag": return Choice(value,"Enabled|Disabled|True|False|Aktiviert|Deaktiviert|Yes|No|On|Off|0|1");
                case "update": return Choice(value,"Full|Delta|Voll");
                case "stage": return Choice(value,"Search|Download|Install");
                case "family": return Choice(value,"AntiVirus|AntiSpyware|Antimalware|NIS|AV|AS");
                case "units": return Choice(value,"Dauer|Duration|VDM-Version|Version");
            }
            return null;
        }
        readonly HashSet<string> seen=new HashSet<string>(StringComparer.Ordinal);
        readonly List<string> order=new List<string>();
        readonly Dictionary<string,string> values=new Dictionary<string,string>(StringComparer.Ordinal);
        void Field(string name,string raw)
        {
            string key;
            Dictionary<string,string> map;
            if (!aliases.TryGetValue(current.Id,out map) || !map.TryGetValue(name,out key)) return;
            if (!seen.Add(key))
            {
                values.Remove(key);current.Conflicts++;return;
            }
            string value=Typed(types[key],raw);
            if (value==null) return;
            order.Add(key);
            values.Add(key,(Line-current.Line).ToString(Culture)+":"+key+"="+value);
        }
        void FinishFields()
        {
            var cells=new List<string>();
            foreach (string name in order) if (values.ContainsKey(name)) cells.Add(values[name]);
            current.Measurements=String.Join(" ",cells.ToArray());
            order.Clear();seen.Clear();values.Clear();
        }
    }
}
