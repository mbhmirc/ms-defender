namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed partial class RegistryHistory
    {
        static void Check(bool ok,string field) {SavedLog.Require(ok,field);}

        // Leave an unset or absent key unscoped. Only an explicit "." is
        // the root of a Defender policy in the export.
        static string Scope(string key,string name) {return key+"\n"+name;}
        static string ConfigValue(object v)
        {
            if (!(v is long || v is int || v is double || v is decimal)) return null;
            double n=Convert.ToDouble(v,culture);
            if (!(n>=0 && n<=9007199254740991 && n==Math.Truncate(n))) return null;
            return ((long)n).ToString(culture);
        }
        static void Compare(RegistryEntry[] rows,LogSource[] sources,PSObject cab,PSObject bundle,bool validate)
        {
            var names=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            var duplicate=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var observed=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var hashes=new HashSet<string>(StringComparer.Ordinal);
            bool multiple=false,current=false;
            foreach (var s in sources)
            {
                if (s.Verified && s.Copy=="Current") current=true;
                if (s.Status=="Duplicate") continue;
                if (s.Status!="Parsed" || !hashes.Add(s.Sha256)) multiple=true;
            }
            if (!current || hashes.Count!=1) multiple=true;
            var files=SavedLog.Members(bundle,"Defender state",@"MPSupportEffectiveConfig\.json");
            if (new HashSet<string>(files.Values,StringComparer.Ordinal).Count>1) multiple=true;
            object[] settings=new object[0];
            Check(cab!=null,"configuration data");
            if (cab.Properties["Settings"]!=null)
            {
                settings=SavedLog.Value(cab,"Settings") as object[];
                Check(settings!=null && settings.Length<=100000,"settings");
            }
            Dictionary<string,string> manifest=null;
            if (settings.Length>0)
                manifest=SavedLog.Members(SavedLog.Value(cab,"Manifest") as PSObject,"EffectiveConfig",@"MPSupportEffectiveConfig\.json");
            string origin=null;
            for (int i=0;i<settings.Length;i++)
            {
                var field=settings[i] as PSObject;
                string file=SavedLog.Value(field,"File") as string;
                string hash=SavedLog.Value(field,"SourceHash") as string;
                string digest;
                Check(file!=null && (origin==null || file==origin) && files.TryGetValue(file,out digest) &&
                    digest==hash && SavedLog.Matches(hash,"[a-f0-9]{64}") && manifest.TryGetValue(file,out digest) && hash==digest,"effective source");
                origin=file;
                string key=SavedLog.Value(field,"Key") as string;
                string name=SavedLog.Value(field,"Setting") as string;
                if (!KeyAllowed(key,false) || !NameAllowed(name,key)) continue;
                string scope=Scope(key,name);
                names[scope]=names.ContainsKey(scope)?0:i+1;
            }
            foreach (var row in rows)
            {
                if (row.Name==null) continue;
                string id=row.Store+"\n"+Scope(row.Key,row.Name);
                if (!observed.Add(id)) duplicate.Add(id);
            }
            foreach (var row in rows)
            {
                string comparison,effective=null;
                int? index=null;
                string scope=Scope(row.Key,row.Name);
                int n;
                if (row.Store==Outside) comparison="Outside policy";
                else if (row.Name==null) comparison="Hidden";
                else if (multiple) comparison="Multiple logs";
                else if (duplicate.Contains(row.Store+"\n"+scope)) comparison="Ambiguous";
                else if (!names.TryGetValue(scope,out n)) comparison="No match";
                else if (n==0) comparison="Ambiguous";
                else
                {
                    index=n;
                    effective=ConfigValue(SavedLog.Value(settings[n-1] as PSObject,"Value"));
                    comparison=row.Value==null || effective==null?"Label only":row.Value==effective?"Agrees":"Differs";
                }
                if (validate) Check(row.SettingIndex==index && row.Effective==effective && row.Comparison==comparison,"comparison");
                else {row.SettingIndex=index;row.Effective=effective;row.Comparison=comparison;}
            }
        }
        public void Link(PSObject cab,PSObject bundle) {Compare(Values.ToArray(),Sources.ToArray(),cab,bundle,false);}

        static void VerifyState(RegistryEntry row)
        {
            bool numeric=Numeric(row.Type);
            Check(Ascii(row.Type) && row.Type==row.Type.ToUpperInvariant() && SavedLog.Matches(row.Type,"REG_[A-Z0-9_]{1,28}"),"type");
            if (row.State=="Read")
            {
                Check(numeric && row.Name!=null && row.Value!=null && row.Value==Number(row.Value,false,row.Type=="REG_QWORD"),"integer");
                return;
            }
            Check(row.Value==null,"omitted value");
            if (row.State=="Clipped") return;
            if (row.Name==null) Check(row.State=="Withheld","hidden");
            else if (!numeric && !Textual(row.Type)) Check(row.State=="Unsupported","unknown type");
            else Check(row.State=="Empty" || row.State=="Unset" ||
                (numeric?row.State=="Invalid" || row.State=="Conflict":row.State=="Withheld"),"state");
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            Check(SavedLog.Value(data,"Format") as string=="RegistryIndex/1","format");
            const string pattern=@"MPRegistry\.txt(?:\.bak)?";
            var sources=SavedLog.Sources(data,PerFile,Total,pattern);
            SavedLog.BindAll(sources,report,"Defender state",pattern);
            var rows=SavedLog.Rows<RegistryEntry>(data,"Values",Maximum);
            var used=new int[sources.Length];
            var markers=new int[sources.Length];
            var clipped=new int[sources.Length];
            var warnings=new int[sources.Length];
            var first=new int[sources.Length];
            RegistryEntry prev=null;
            foreach (var row in rows)
            {
                int i=row.SourceId-1;
                Check(i>=0 && i<sources.Length && row.Line<=sources[i].Lines &&
                    row.StoreLine>0 && row.KeyLine>=row.StoreLine && row.Line>=row.KeyLine &&
                    (row.Store==Outside || (Array.IndexOf(stores,row.Store)>=0 && row.KeyLine>row.StoreLine)),"position");
                if (prev!=null)
                {
                    Check(row.SourceId>=prev.SourceId,"order");
                    if (row.SourceId==prev.SourceId)
                    {
                        Check(row.Line>prev.Line && (row.KeyLine>prev.Line ||
                            (row.KeyLine==prev.KeyLine && row.Key==prev.Key && row.StoreLine==prev.StoreLine)) &&
                            (row.StoreLine>prev.Line || (row.StoreLine==prev.StoreLine && row.Store==prev.Store)),"header");
                    }
                }
                Check((row.Key==null || KeyAllowed(row.Key,row.Store==Outside)) &&
                    (row.Name==null || (row.Key!=null && NameAllowed(row.Name,row.Key))),"label");
                VerifyState(row);
                if ((prev==null || prev.SourceId!=row.SourceId || row.StoreLine!=prev.StoreLine) &&
                    row.StoreLine!=row.KeyLine) markers[i]++;
                if ((prev==null || prev.SourceId!=row.SourceId || row.KeyLine!=prev.KeyLine) &&
                    row.KeyLine!=row.Line) markers[i]++;
                used[i]++;
                if (row.State=="Clipped") clipped[i]++;
                if (row.State=="Invalid" || row.State=="Conflict" || row.State=="Clipped" || row.State=="Unsupported")
                {
                    if (warnings[i]++==0) first[i]=row.Line;
                }
                prev=row;
            }
            int prefix=0,lines=0;
            for (int i=0;i<sources.Length;i++)
            {
                var s=sources[i];
                lines+=s.Lines;prefix+=used[i];
                Check(s.Attempts==used[i] && clipped[i]<=s.LongLines && s.Malformed<=s.Ignored &&
                    s.Lines>=used[i]+s.Ignored+markers[i] && s.ContextOmitted==0 &&
                    s.LongLines+s.Malformed+used[i]-clipped[i]<=s.Lines &&
                    s.WarningLines==warnings[i] && s.FirstWarning==first[i],"counts");
                Check(s.Status!="Sampled"?s.Limit==null:
                    (s.Limit=="Member line limit" && s.Lines==PerFile ||
                     s.Limit=="Combined line limit" && lines==Total ||
                     s.Limit=="Index size limit" && prefix==Maximum),"sampling");
            }
            Compare(rows,sources,SavedLog.Value(report,"CABIntelligence") as PSObject,SavedLog.Value(report,"SupportBundle") as PSObject,true);
        }
    }
}
