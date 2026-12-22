// Tie the projected rows to individual support files and, when retained,
// to the second index in the cabinet report. No saved path is opened.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Management.Automation;

    internal sealed class AnalyzerInventory
    {
        internal readonly Dictionary<string,PSObject> Members;
        readonly Dictionary<string,PSObject> manifest;

        static Dictionary<string,PSObject> Index(PSObject data)
        {
            var members=SavedLog.Value(data,"Files") as object[];
            SavedLog.Require(members!=null && members.Length<=4096,"inventory");
            var index=new Dictionary<string,PSObject>(StringComparer.Ordinal);
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var record in members) {
                var item=record as PSObject;
                string file=SavedLog.Value(item,"File") as string;
                SavedLog.Require(!String.IsNullOrEmpty(file) && names.Add(file),"member name");
                index.Add(file,item);
            }
            return index;
        }

        internal AnalyzerInventory(PSObject report,bool sensor=false)
        {
            Members=Index(SavedLog.Value(report,"SupportBundle") as PSObject);
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            SavedLog.Require(cab!=null,"archive");
            if (cab.Properties["Manifest"]!=null) {
                manifest=Index(SavedLog.Value(cab,"Manifest") as PSObject);
                SavedLog.Require(Members.Count==manifest.Count,"archive membership");
                foreach (var pair in manifest) {
                    var item=Members[pair.Key];
                    string parser=SavedLog.Value(pair.Value,"Parser") as string;
                    if (parser=="Client Analyzer" || parser=="Device registration" || (sensor && (parser=="Onboarding" || parser=="MDE")))
                        SavedLog.Require(SavedLog.Value(item,"Parser") as string==(parser=="MDE"?"Defender state":parser),"archive reader");
                }
            }
        }
        static long Size(PSObject item)
        {
            object bytes=SavedLog.Value(item,"Bytes");
            SavedLog.Require(bytes is int || bytes is long,"byte count");
            return Convert.ToInt64(bytes);
        }
        internal string Verify(string file,string hash,string parser,bool option=false)
        {
            var item=Members[file];
            string state=SavedLog.Value(item,"Status") as string;
            long bytes=Size(item);
            string modified=SavedLog.Value(item,"ModifiedUtc") as string;
            DateTime stamp;
            SavedLog.Require(DateTime.TryParseExact(modified,"yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
                CultureInfo.InvariantCulture,DateTimeStyles.None,out stamp),"member time");
            if (parser=="Device registration") SavedLog.Require(bytes<=16777216,"registration size");
            if (parser=="Onboarding" || parser=="Defender state")
                SavedLog.Require(!SensorIdentity.Readable(state) || bytes<=4194304,"document size");
            SavedLog.Require(state!=null && SavedLog.Value(item,"Parser") as string==parser &&
                Object.Equals(SavedLog.Value(item,"Sha256"),hash) &&
                (state=="Empty" ? bytes==0 && hash==null :
                    option && state=="Over limit" ? bytes>0 && hash==null :
                    option && state=="Inventory only" ? bytes>=0 && hash==null :
                    bytes>0 && SavedLog.Matches(hash,"[a-f0-9]{64}")),"member evidence");
            if (manifest!=null)
            {
                var other=manifest[file];
                string expected=state=="Analysed" || state=="CAB parser" || state=="Expanded"?"Parsed":
                    state=="Inventory only"?"Unsupported":
                    state=="Conflicting snapshots"?"Conflict":state=="Unreadable or malformed"?"Failed":state;
                string kind=parser=="Defender state"?"MDE":parser;
                SavedLog.Require(Size(other)==bytes && SavedLog.Value(other,"ModifiedUtc") as string==modified &&
                    Object.Equals(SavedLog.Value(other,"Sha256"),hash) &&
                    SavedLog.Value(other,"Parser") as string==kind && SavedLog.Value(other,"ParserStatus") as string==expected,
                    "archive member evidence");
            }
            return state;
        }
    }
}
