// Read MPRegistry.txt as saved evidence only. Keep the line address and
// type even for sensitive labels, omitted payloads and invalid integers.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Text.RegularExpressions;

    public sealed class RegistryEntry
    {
        public int SourceId,Line,StoreLine,KeyLine;
        public string Store,Key,Name,Type,Value,State;
        public int? SettingIndex;
        public string Comparison,Effective;
    }

    public sealed partial class RegistryHistory : DiagnosticLog
    {
        public readonly List<RegistryEntry> Values=new List<RegistryEntry>();
        const int PerFile=125000,Total=250000,Maximum=50000;
        const string Outside="Additional";
        static readonly string[] stores={"Effective policy","System policy","MDM policy","Preferences","SCC"};
        static readonly Regex location=Pattern(@"^Current configuration options for location ""([^""]{1,32})""$");
        static readonly Regex label=Pattern(@"^(?:[a-z][a-z0-9 _.-]{0,90}|[0-9]{1,8}|\(default\))$");
        static readonly Regex segment=Pattern(@"^[a-z][a-z0-9 _.-]{0,90}$");
        static readonly Regex sensitive=Pattern(@"password|secret|token|keymaterial|credential|tenantid|deviceid|userid|username|(?:^|\\)(?:exclusions?|paths|processes|extensions|ipaddresses|users|allowedapplications|protectedfolders|attacksurfacereductiononlyexclusions)(?:\\|$)");
        // Names below an ASR-only list are the exclusions themselves. New imports
        // withhold them, while saved reports that already hold them stay readable.
        static readonly Regex asrList=Pattern(@"(?:^|\\)(?:asr|attacksurfacereduction)only(?:perrule)?exclusions\\");
        internal static bool AsrEntry(string path) {return asrList.IsMatch(path);}
        static readonly Regex value=Pattern(@"^(.+?)[ \t]+\[(REG_[A-Z0-9_]{1,28})\][ \t]*:[ \t]*(.*)$");
        static readonly Regex decimalValue=Pattern(@"^([0-9]{1,20})(?:[ \t]*\(0x([0-9a-f]{1,16})\))?$");
        static readonly Regex hexValue=Pattern(@"^0x([0-9a-f]{1,16})$");
        static readonly CultureInfo culture=CultureInfo.InvariantCulture;
        string store,key;
        int storeLine,keyLine;
        public RegistryHistory() : base(false,PerFile,Total) {}
        protected override bool IsFull {get{return Values.Count>=Maximum;}}
        static bool Ascii(string text)
        {
            if (String.IsNullOrEmpty(text) || text.Length>256 || text!=text.Trim()) return false;
            foreach (char c in text) if (c<32 || c>126) return false;
            return true;
        }
        static readonly Regex absolute=Pattern(@"^(?:HKEY_|HK(?:LM|CU|CR|CC|U|PD|DD)(?:$|\\|:)|\\)");
        static bool Hive(string path) {return absolute.IsMatch(path);}
        internal static bool KeyAllowed(string path,bool outside)
        {
            if (!Ascii(path) || Hive(path)!=outside) return false;
            if (String.Equals(path,"Exclusions",StringComparison.OrdinalIgnoreCase)) return true;
            if (sensitive.IsMatch(path)) return false;
            if (path==".") return true;
            foreach (string part in path.Split('\\'))
                if (part!=part.Trim() || !segment.IsMatch(part)) return false;
            return true;
        }
        internal static bool NameAllowed(string name,string key)
        {
            if (!Ascii(name) || !label.IsMatch(name)) return false;
            if (String.Equals(key,"Exclusions",StringComparison.OrdinalIgnoreCase))
                return String.Equals(name,"DisableAutoExclusions",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(name,"ExclusionsDisruptionMode",StringComparison.OrdinalIgnoreCase);
            return !sensitive.IsMatch(name) ||
                (key=="." && String.Equals(name,"DisableTokenRecovery",StringComparison.OrdinalIgnoreCase));
        }
        static bool Numeric(string type) {return type=="REG_DWORD" || type=="REG_QWORD";}
        static bool Textual(string type)
        {
            return type=="REG_SZ" || type=="REG_EXPAND_SZ" || type=="REG_MULTI_SZ" || type=="REG_BINARY";
        }
        static string Number(string digits,bool hex,bool wide)
        {
            ulong n;
            if (!UInt64.TryParse(digits,hex?NumberStyles.AllowHexSpecifier:NumberStyles.None,culture,out n) ||
                (!wide && n>UInt32.MaxValue)) return null;
            return n.ToString(culture);
        }
        static string ReadNumber(RegistryEntry row,string raw)
        {
            bool wide=row.Type=="REG_QWORD";
            var m=decimalValue.Match(raw);
            if (m.Success)
            {
                string number=Number(m.Groups[1].Value,false,wide);
                if (number==null) return "Invalid";
                if (m.Groups[2].Success)
                {
                    string alternate=Number(m.Groups[2].Value,true,wide);
                    if (alternate==null) return "Invalid";
                    if (number!=alternate) return "Conflict";
                }
                row.Value=number;
            }
            else
            {
                m=hexValue.Match(raw);
                if (!m.Success || (row.Value=Number(m.Groups[1].Value,true,wide))==null) return "Invalid";
            }
            return "Read";
        }
        static string State(RegistryEntry row,string raw,bool over)
        {
            if (over) return "Clipped";
            if (row.Name==null) return "Withheld";
            if (!Numeric(row.Type) && !Textual(row.Type)) return "Unsupported";
            if (raw=="") return "Empty";
            if (String.Equals(raw,"<NO VALUE>",StringComparison.OrdinalIgnoreCase) ||
                String.Equals(raw,"(null)",StringComparison.OrdinalIgnoreCase)) return "Unset";
            return Numeric(row.Type)?ReadNumber(row,raw):"Withheld";
        }
        protected override void End() { store=key=null;storeLine=keyLine=0; }
        protected override void Consume(string text,bool damaged)
        {
            if (damaged && (!Overlong || text.IndexOf('\u0000')>=0 || text.IndexOf('\ufffd')>=0))
            {
                End();source.Ignored++;return;
            }
            // A damaged or indented heading must never let a sensitive
            // value inherit a previous, less restrictive scope.
            if (Indented && (text.StartsWith("Current configuration",StringComparison.OrdinalIgnoreCase) ||
                text.StartsWith("Windows Setup keys from ",StringComparison.OrdinalIgnoreCase)))
            { End();source.Ignored++;return; }
            if (!Indented && text.StartsWith("Current configuration",StringComparison.OrdinalIgnoreCase))
            {
                End();
                var header=location.Match(text);
                if (!damaged && header.Success)
                    foreach (var known in stores)
                        if (String.Equals(known,header.Groups[1].Value,StringComparison.OrdinalIgnoreCase))
                        { store=known;storeLine=Line;return; }
                source.Ignored++;return;
            }
            if (!Indented && text.StartsWith("Windows Setup keys from ",StringComparison.OrdinalIgnoreCase))
            {
                End();store=Outside;storeLine=Line;return;
            }
            bool inline=false;
            if (!Indented && text.StartsWith("[",StringComparison.Ordinal))
            {
                key=null;keyLine=0;
                int close=text.IndexOf(']');
                if (close<2 || (close+1<text.Length && !Char.IsWhiteSpace(text[close+1]))) {source.Ignored++;return;}
                string path=text.Substring(1,close-1);
                if (Hive(path) && store!=Outside) {store=Outside;storeLine=Line;}
                if (store==null || Hive(path)!=(store==Outside)) {source.Ignored++;return;}
                key=KeyAllowed(path,store==Outside) && !AsrEntry(path+@"\")?path:null;
                keyLine=Line;
                text=text.Substring(close+1).TrimStart();
                if (text=="") return;
                inline=true;
            }
            if (keyLine==0 || (!inline && !Indented)) {keyLine=0;source.Ignored++;return;}
            var field=value.Match(text);
            bool bracket=Indented && text.StartsWith("[",StringComparison.Ordinal);
            if (!field.Success || (bracket && key!=null))
            {
                if (inline || bracket)
                {
                    key=null;keyLine=0;
                    if (storeLine==Line) End();
                }
                source.Ignored++;return;
            }
            var name=field.Groups[1].Value.Trim();
            var row=new RegistryEntry { SourceId=source.Id,Line=Line,Store=store,Key=key,StoreLine=storeLine,KeyLine=keyLine,
                Name=key!=null && NameAllowed(name,key)?name:null,Type=field.Groups[2].Value.ToUpperInvariant() };
            row.State=State(row,field.Groups[3].Value,Overlong);
            if (row.State=="Invalid" || row.State=="Conflict" || row.State=="Clipped" || row.State=="Unsupported") Warning();
            Values.Add(row);
            source.Attempts++;
        }
    }
}
