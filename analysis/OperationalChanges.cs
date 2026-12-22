namespace DefenderEvidence
{
    using System;
    using System.Globalization;

    public sealed partial class OperationalLog
    {
        static readonly string[] roots={
            @"HKLM\SOFTWARE\Microsoft\Windows Defender\",
            @"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\",
            @"Default\"
        };
        static readonly string[] labels={@"Defender\",@"Policies\",@"Default\"};
        // Dotted strings on arbitrary fields can be network addresses.
        static readonly System.Text.RegularExpressions.Regex versionField=Pattern(@"^(?:Defender|Default|Policies)\\(?:EngineVersion|PlatformVersion|ProductVersion|Features\\SenseVersion|Signature Updates\\(?:MpAiModelsVersion|AVSignatureVersion|ASSignatureVersion|NISSignatureVersion))$");
        internal static bool ValidPath(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length>256) return false;
            foreach (string prefix in labels)
            {
                if (!path.StartsWith(prefix,StringComparison.Ordinal)) continue;
                string leaf=path.Substring(prefix.Length);
                int i=leaf.LastIndexOf('\\');
                string key=i<0?".":leaf.Substring(0,i);
                return RegistryHistory.KeyAllowed(key,false) && RegistryHistory.NameAllowed(leaf.Substring(i+1),key);
            }
            return false;
        }
        static string ParseSide(string text,out string path,out string value)
        {
            path=value=null;
            if (text.Length==0) return "Blank";
            int assignment=text.IndexOf(" = ",StringComparison.Ordinal);
            if (assignment<1 || assignment>340) return "Withheld";
            string left=text.Substring(0,assignment);
            for (int i=0;i<roots.Length;i++)
                if (left.StartsWith(roots[i],StringComparison.OrdinalIgnoreCase))
                {
                    string normalized=labels[i]+left.Substring(roots[i].Length);
                    if (ValidPath(normalized) && !RegistryHistory.AsrEntry(normalized)) path=normalized;
                    break;
                }
            if (path==null) return "Withheld";
            string raw=text.Substring(assignment+3);
            value=Number(raw);
            if (value!=null) return "Number";
            if (versionField.IsMatch(path) && release.IsMatch(raw)) {value=raw;return "Version";}
            return "Omitted";
        }
        void Side(string name,string raw)
        {
            if (String.Equals(name,"Old value",StringComparison.OrdinalIgnoreCase))
            {
                if (change.OldLine.HasValue)
                {
                    change.OldPath=change.OldValue=null;change.OldState="Repeated";current.Conflicts++;
                }
                else
                {
                    change.OldLine=Line;
                    change.OldState=ParseSide(raw,out change.OldPath,out change.OldValue);
                }
            }
            if (String.Equals(name,"New value",StringComparison.OrdinalIgnoreCase))
            {
                if (change.NewLine.HasValue)
                {
                    change.NewPath=change.NewValue=null;change.NewState="Repeated";current.Conflicts++;
                }
                else
                {
                    change.NewLine=Line;
                    change.NewState=ParseSide(raw,out change.NewPath,out change.NewValue);
                }
            }
        }
        static string Result(RecordedChange pair)
        {
            string a=pair.OldState,b=pair.NewState;
            if (a=="Repeated" || b=="Repeated") return "Conflict";
            if (a=="Missing" || b=="Missing") return "Incomplete";
            if (a=="Withheld" || b=="Withheld") return "Withheld";
            if (a=="Blank" && b=="Blank") return "Both blank";
            if (a=="Blank") return "Only new";
            if (b=="Blank") return "Only old";
            if (!String.Equals(pair.OldPath,pair.NewPath,StringComparison.OrdinalIgnoreCase)) return "Different keys";
            if (a!=b || a=="Omitted") return "Same key";
            return (pair.OldValue==pair.NewValue?"Same ":"Changed ")+a.ToLowerInvariant();
        }
    }
}
