// Client Analyzer XML contains free text as well as health readings. Keep a
// bounded projection of recognized fields. Unknown structures fail closed.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;
    using System.Xml;

    public sealed class AnalyzerComponent
    {
        public int Observation;
        public string Section,Field,Setting,Value,Alert,SourceFile,SourceHash;
        public bool Withheld;
    }

    public sealed class AnalyzerComponents
    {
        sealed class Area
        {
            internal string Name;
            internal readonly Dictionary<string,string> Fields=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
            internal readonly HashSet<string> Private=new HashSet<string>(StringComparer.Ordinal);
        }
        readonly Dictionary<string,Area> areas=new Dictionary<string,Area>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,string> alerts=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,string> registration=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase);

        public AnalyzerComponents(PSObject policy)
        {
            var sections=(PSObject)SavedLog.Value(policy,"Sections");
            foreach (var group in sections.Properties)
            {
                var area=new Area {Name=group.Name};
                foreach (string key in new string[]{"Fields","Withheld"})
                    foreach (string name in (object[])SavedLog.Value((PSObject)group.Value,key))
                    {
                        area.Fields.Add(name,name);
                        if (key=="Withheld") area.Private.Add(name);
                    }
                areas.Add(area.Name,area);
            }
            foreach (string label in (object[])SavedLog.Value(policy,"Alerts")) alerts.Add(label,label);
            foreach (string label in (object[])SavedLog.Value(policy,"RegistrationValues")) registration.Add(label,label);
        }

        static bool Text(string value)
        {
            return value!=null && value.Length<=256 && value.IndexOfAny(new char[]{'\r','\n','\0'})<0;
        }
        static bool Scalar(XmlNode node)
        {
            foreach (XmlNode child in node.ChildNodes)
                if (child.NodeType!=XmlNodeType.Text && child.NodeType!=XmlNodeType.CDATA) return false;
            return true;
        }

        static bool Blank(string value)
        {
            foreach (char c in value) if (!Char.IsWhiteSpace(c) && c!='\uFEFF' && c!='\u200B') return false;
            return true;
        }

        // A single unadorned string is used by some earlier exports. Keep
        // a unique, direct scalar alert even when the value is malformed.
        internal static bool Content(XmlElement item,out string value,out string alert)
        {
            value=alert=null;
            if (item.NamespaceURI.Length!=0) return false;
            if (Scalar(item)) { value=item.InnerText;return true; }
            bool valid=true,seenAlert=false,seenValue=false;
            foreach (XmlNode child in item.ChildNodes)
            {
                if (child.NodeType!=XmlNodeType.Element) { valid=false;continue; }
                bool direct=child.NamespaceURI.Length==0 && Scalar(child);
                if (child.LocalName=="alert")
                {
                    if (seenAlert || !direct) { valid=false;alert=null; }
                    else if (!Blank(child.InnerText)) alert=child.InnerText.Trim();
                    seenAlert=true;
                }
                else if (child.Name=="value" && direct && !seenValue) { value=child.InnerText;seenValue=true; }
                else valid=false;
            }
            return valid && seenValue;
        }
        public AnalyzerComponent[] Read(XmlElement root,int limit,SensorIdentity sensor,int offset)
        {
            var rows=new List<AnalyzerComponent>();
            foreach (XmlNode node in root.ChildNodes)
            {
                Area area;
                if (!(node is XmlElement) || node.NamespaceURI.Length!=0 ||
                    !areas.TryGetValue(node.Name,out area) || area.Name=="Registration") continue;
                foreach (XmlNode child in node.ChildNodes)
                {
                    var item=child as XmlElement;
                    if (item==null) continue;
                    if (rows.Count==limit) return rows.ToArray();
                    string field,value,alert,known;
                    bool recognized=area.Fields.TryGetValue(item.Name,out field);
                    if (!recognized) field="Other";
                    string label=item.GetAttribute("displayName");
                    if (Blank(label)) label=field;
                    bool valid=Content(item,out value,out alert);
                    if (sensor!=null) sensor.Component(area.Name,field,valid?value:null,offset+rows.Count+1);
                    if (alert==null || !alerts.TryGetValue(alert,out known)) known=null;
                    bool hide=!recognized || area.Private.Contains(field) || !valid || !Text(label) ||
                        !Text(value) || (alert!=null && known==null) || value=="Withheld";
                    rows.Add(new AnalyzerComponent { Section=area.Name,Field=field,Withheld=hide,Alert=known,
                        Setting=hide?field:label,Value=hide?"Withheld":value });
                }
            }
            return rows.ToArray();
        }
        static readonly Regex RegistrationLine=new Regex(@"\A\s*([A-Za-z]+)\s*:\s*(.*?)\s*\z",
            RegexOptions.CultureInvariant,TimeSpan.FromSeconds(1));
        public AnalyzerComponent Registration(string line)
        {
            if (line.Length>4096) return null;
            var match=RegistrationLine.Match(line);
            string field,value;
            if (!match.Success || !areas["Registration"].Fields.TryGetValue(match.Groups[1].Value,out field)) return null;
            bool hide=!registration.TryGetValue(match.Groups[2].Value,out value);
            return new AnalyzerComponent { Section="Registration",Field=field,Setting=field,Withheld=hide,Value=hide?"Withheld":value };
        }

        public void ValidateReport(PSObject report)
        {
            var bundle=SavedLog.Value(report,"SupportBundle") as PSObject;
            string version=SavedLog.Value(bundle,"ComponentSchema") as string;
            SavedLog.Require(version=="AnalyzerComponents/1" || version=="AnalyzerComponents/2","format");
            var rows=SavedLog.Rows<AnalyzerComponent>(bundle,"Components",5000);
            var records=(object[])SavedLog.Value(bundle,"Components");
            var inventory=new AnalyzerInventory(report);
            var counts=new Dictionary<string,int>(StringComparer.Ordinal);
            foreach (var item in inventory.Members) if (item.Value.Properties["ComponentCount"]!=null) {
                object total=SavedLog.Value(item.Value,"ComponentCount");
                SavedLog.Require((total is int || total is long) && Convert.ToInt64(total)>0 &&
                    Convert.ToInt64(total)<=5000,"component total");
                counts.Add(item.Key,Convert.ToInt32(total));
            }
            // The first /1 reports predate member counts. Later /1 files
            // already carried counts. Never treat a partial set as legacy.
            bool legacy=version=="AnalyzerComponents/1" && counts.Count==0 && bundle.Properties["SensorIdentity"]==null;
            SavedLog.Require(rows.Length>0,"component rows");
            for (int i=0;i<rows.Length;i++)
            {
                int count=0;
                foreach (var p in ((PSObject)records[i]).Properties) count++;
                var row=rows[i];
                bool auth=row.Section=="Registration";
                string field,canonical;
                SavedLog.Require(count==9 && row.Observation==i+1 && row.SourceFile!=null &&
                    SavedLog.Matches(row.SourceFile,@"(?:[^\\/]+/)*"+(auth?@"dsregcmd\.txt":@"MDEClientAnalyzer(?:Result)?\.xml")),
                    "component source");
                string state=inventory.Verify(row.SourceFile,row.SourceHash,auth?"Device registration":"Client Analyzer");
                SavedLog.Require((state=="Analysed" || state=="Truncated") && (legacy || --counts[row.SourceFile]>=0),"member count");
                var area=areas[row.Section];
                bool recognized=area.Fields.TryGetValue(row.Field,out field);
                SavedLog.Require(area.Name==row.Section && (recognized?field==row.Field:!auth && row.Field=="Other") &&
                    (row.Alert==null || (!auth && alerts.TryGetValue(row.Alert,out canonical) && canonical==row.Alert)),"component field");
                if (row.Withheld)
                    SavedLog.Require(row.Value=="Withheld" && row.Setting==row.Field,"withheld details");
                else
                    SavedLog.Require(recognized && !area.Private.Contains(field) && row.Setting!=null && !Blank(row.Setting) &&
                        row.Value!=null && row.Value!="Withheld" && (!auth || (row.Setting==field &&
                        registration.TryGetValue(row.Value,out canonical) && canonical==row.Value)),"visible details");
            }
            foreach (int left in counts.Values) SavedLog.Require(left==0,"missing component reading");
        }
    }
}
