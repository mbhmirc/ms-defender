namespace DefenderEvidence
{
    // Day precision is intentional. A timestamp with an explicit zone is
    // normalized to UTC. A date or a clock without a zone retains its civil day.
    internal struct AssessmentDate
    {
        internal readonly int Day;
        readonly long ticks;
        readonly byte kind;
        const long Unit=TimeSpan.TicksPerDay;
        static readonly CultureInfo Culture=CultureInfo.InvariantCulture;
        static readonly string[] Times={"yyyy-MM-dd'T'HH:mm:ss","yyyy-MM-dd'T'HH:mm:ss.FFFFFFF"};
        static readonly string[] Zoned={"yyyy-MM-dd'T'HH:mm:sszzz","yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz"};
        AssessmentDate(long ticks,byte kind)
        { this.ticks=ticks; this.kind=kind; Day=(int)(ticks/Unit); }

        internal static string Label(int day)
        { return day==0?null:new DateTime(day*Unit).ToString("yyyy-MM-dd",Culture); }

        internal static AssessmentDate Read(string value,bool plain)
        {
            if (value==null || value.Length<10 || value.Length>33 || value[0]=='0')
                throw new InvalidDataException("Expected an ISO assessment date.");
            DateTime d;
            if (value.Length==10 && DateTime.TryParseExact(value,"yyyy-MM-dd",Culture,DateTimeStyles.None,out d))
                return new AssessmentDate(d.Ticks,1);
            if (!plain && value.Length>=19 && (value[10]=='T' || value[10]==' '))
            {
                if (value[10]==' ') value=value.Substring(0,10)+"T"+value.Substring(11);
                if (value.EndsWith("Z",StringComparison.Ordinal)) value=value.Substring(0,value.Length-1)+"+00:00";
                bool zoned=value.Length>=25 && (value[value.Length-6]=='+' || value[value.Length-6]=='-');
                int length=value.Length-(zoned?6:0);
                if (length==19 || (length>=21 && length<=27 && value[19]=='.'))
                {
                    if (zoned)
                    {
                        DateTimeOffset dto;
                        if (DateTimeOffset.TryParseExact(value,Zoned,Culture,DateTimeStyles.None,out dto))
                            return new AssessmentDate(dto.UtcDateTime.Ticks,3);
                    }
                    else if (DateTime.TryParseExact(value,Times,Culture,DateTimeStyles.None,out d))
                        return new AssessmentDate(d.Ticks,2);
                }
            }
            throw new InvalidDataException("Invalid ISO assessment date or timestamp.");
        }

        internal bool After(AssessmentDate end)
        { return Day>end.Day || (kind==end.kind && ticks>end.ticks); }
    }

    internal sealed class ReviewProduct
    {
        internal string Vendor,Software,Version;
        internal int Index;
    }

    internal sealed class ReviewSupport
    {
        internal string Status;
        internal int End,First;
        internal bool Conflict;
        internal static string StatusKey(string value)
        { return (value??"").Replace(" ","").Replace("-","").Replace("_","").ToLowerInvariant(); }

        // Combine independent status and end-date evidence without allowing
        // blank records to erase a known value. Never mutate a shared entry.
        internal static ReviewSupport Merge(ReviewSupport a,ReviewSupport b)
        {
            if (a==null) return b;
            if (b==null) return a;
            if (a.Conflict || b.Conflict || (a.End!=0 && b.End!=0 && a.End!=b.End) ||
                (a.Status!=null && b.Status!=null &&
                StatusKey(a.Status)!=StatusKey(b.Status)))
                return new ReviewSupport { Conflict=true };
            return new ReviewSupport {
                End=Math.Max(a.End,b.End),
                First=a.First==0 || b.First==0?Math.Max(a.First,b.First):Math.Min(a.First,b.First),
                Status=a.Status==null || b.Status==null?a.Status??b.Status:
                    String.CompareOrdinal(a.Status,b.Status)<=0?a.Status:b.Status
            };
        }
    }

    internal sealed class ReviewAsset
    {
        internal string Identity,Id,Name,Platform,Group;
        internal string[] Tags=new string[0];
        internal bool Machine,Conflict;
        internal int Activity,MetadataDay,Index,Before,Now,Records,Installed,Ended,Carried;
    }

    internal sealed class ReviewObservation
    {
        internal ReviewAsset Device;
        internal ReviewProduct App;
        internal string CVE,Severity,Update,UpdateId;
        internal int First,Last,Kev,Source,Row;
        internal bool? Available,Exploit;
        internal ReviewSupport Support;
        internal bool Conflict;
    }

    public sealed partial class RemediationReview
    {
        readonly Dictionary<string,ReviewAsset> assets=new Dictionary<string,ReviewAsset>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,ReviewProduct> apps=new Dictionary<string,ReviewProduct>(StringComparer.Ordinal);
        readonly Dictionary<long,ReviewSupport> inventory=new Dictionary<long,ReviewSupport>();
        readonly List<ReviewObservation> readings=new List<ReviewObservation>();
        readonly Dictionary<string,string> words=new Dictionary<string,string>(StringComparer.Ordinal);
        readonly Dictionary<string,int> kev=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,double> epss=new Dictionary<string,double>(StringComparer.OrdinalIgnoreCase);
        readonly HashSet<string> ids=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly int baseline,today,window;
        long bytes;
        int sourceRows,ordinal;
        bool finished;
        const int MaxRows=2000000;
        static readonly string[] Levels={"Unknown","Low","Medium","High","Critical"};
        static readonly System.Text.RegularExpressions.Regex CvePattern=
            new System.Text.RegularExpressions.Regex(@"\ACVE-[0-9]{4}-[0-9]{4,24}\z");

        public RemediationReview(string from,string to,int days)
        {
            baseline=AssessmentDate.Read(from,true).Day;
            today=AssessmentDate.Read(to,true).Day;
            if (baseline>=today || today-baseline>3660)
                throw new InvalidDataException("Baseline must precede AsOf by 1 to 3,660 days.");
            if (days<0 || days>365) throw new InvalidDataException("Invalid inactivity window.");
            window=days;
        }

        // Hold one copy of repeated labels per import. Do not retain arbitrary
        // text indefinitely in the global string pool on long-running consoles.
        string Word(string value)
        {
            if (value==null) return null;
            string canonical;
            if (words.TryGetValue(value,out canonical)) return canonical;
            if (words.Count<131072) words.Add(value,value);
            return value;
        }

        static string Clean(string value,int limit)
        {
            if (value==null) return null;
            value=value.Trim();
            if (value.Length==0) return null;
            if (value.Length>limit) throw new InvalidDataException("Assessment field exceeds its text limit.");
            foreach (char c in value) if (Char.IsControl(c))
                throw new InvalidDataException("Control character in assessment field.");
            return value;
        }

        string Field(JsonFields row,string key,int limit=512)
        { return Word(Clean(row.Text(key),limit)); }

        string Alias(JsonFields row,string key,string alternate)
        {
            string a=Field(row,key),b=Field(row,alternate);
            if (a!=null && b!=null && !String.Equals(a,b,StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Conflicting aliases for "+key+".");
            return a??b;
        }

        static int OptionalDate(JsonFields row,string key)
        {
            string s=Clean(row.Text(key),64);
            return s==null?0:AssessmentDate.Read(s,false).Day;
        }

        static bool? Flag(JsonFields row,string key)
        {
            object obj=row.Value(key);
            if (obj==null || obj is bool) return (bool?)obj;
            string s=Clean(row.Text(key),10);
            if (s==null) return null;
            bool flag;
            if (Boolean.TryParse(s,out flag)) return flag;
            throw new InvalidDataException("Invalid boolean for "+key+".");
        }

        string[] Tags(JsonFields row)
        {
            object raw=row.Value("machineTags");
            if (raw==null) return new string[0];
            var values=raw as List<object>;
            if (values==null)
            {
                string s=Field(row,"machineTags",8192);
                if (s==null) return new string[0];
                values=new List<object>(s.Split(';'));
            }
            if (values.Count>128) throw new InvalidDataException("Too many machine tags.");
            var tags=new SortedSet<string>(StringComparer.Ordinal);
            int size=0;
            foreach (object value in values)
            {
                if (!(value is string)) throw new InvalidDataException("Invalid machine tag.");
                string tag=Word(Clean((string)value,256));
                if (tag==null) continue;
                size+=tag.Length;
                if (size>8192) throw new InvalidDataException("Machine tag list exceeds the limit.");
                tags.Add(tag);
            }
            var result=new string[tags.Count];
            tags.CopyTo(result);
            return result;
        }

        // A name fallback never aliases a supplied ID, even if the spelling
        // is identical. In particular a recycled hostname cannot establish
        // a follow-up for a differently identified machine.
        ReviewAsset Asset(JsonFields row,int day,bool machine)
        {
            string id=machine?Alias(row,"id","DeviceId"):Field(row,"DeviceId");
            string label=machine?Alias(row,"computerDnsName","DeviceName"):Field(row,"DeviceName");
            if (id==null && label==null) throw new InvalidDataException("Expected a device ID or device name.");
            string key=id==null?"N"+label:"I"+id;
            ReviewAsset asset;
            if (!assets.TryGetValue(key,out asset))
            {
                asset=new ReviewAsset { Id=id??label, Identity=id==null?"DeviceName":"DeviceId", Index=assets.Count };
                assets.Add(key,asset);
            }
            else if (String.CompareOrdinal(id??label,asset.Id)<0) asset.Id=id??label;
            if (asset.Machine && !machine) return asset;
            if (asset.Machine==machine && asset.MetadataDay>day) return asset;
            string platform=Field(row,"OSPlatform"),group=Field(row,"RbacGroupName");
            string[] tags=machine?Tags(row):null;
            bool fresh=(machine && !asset.Machine) || day>asset.MetadataDay;
            if (fresh)
            {
                asset.Name=label; asset.Group=group; asset.Platform=platform;
                asset.Conflict=false;
                if (machine) asset.Tags=tags;
            }
            else
            {
                asset.Name=Unique(asset.Name,label,ref asset.Conflict);
                asset.Platform=Unique(asset.Platform,platform,ref asset.Conflict);
                asset.Group=Unique(asset.Group,group,ref asset.Conflict);
                if (machine && String.Join("\u001f",asset.Tags)!=String.Join("\u001f",tags))
                    asset.Conflict=true;
            }
            asset.MetadataDay=day;
            if (machine) { asset.Machine=true; asset.Activity=day; }
            return asset;
        }

        static string Unique(string a,string b,ref bool conflict)
        {
            if (a==null || b==null || a==b) return a??b;
            conflict=true;
            return String.CompareOrdinal(a,b)<=0?a:b;
        }

        ReviewProduct Product(JsonFields row)
        {
            string vendor=Field(row,"SoftwareVendor"),software=Field(row,"SoftwareName"),version=Field(row,"SoftwareVersion");
            if (software==null) throw new InvalidDataException("Expected a software name.");
            string key=vendor+"\u001f"+software+"\u001f"+version;
            ReviewProduct p;
            if (!apps.TryGetValue(key,out p))
            {
                p=new ReviewProduct { Vendor=vendor, Software=software, Version=version, Index=apps.Count };
                apps.Add(key,p);
            }
            return p;
        }

        static long InstallKey(ReviewAsset device,ReviewProduct product)
        { return ((long)device.Index<<32)+product.Index; }

        ReviewSupport Support(JsonFields row,bool software)
        {
            string status=Field(row,"EndOfSupportStatus",100);
            int end=OptionalDate(row,"EndOfSupportDate");
            if (!software && status==null && end==0) return null;
            return new ReviewSupport { Status=status, End=end, First=software?OptionalDate(row,"SoftwareFirstSeenTimestamp"):0 };
        }

        void Add(JsonFields row,string kind,int source,int number)
        {
            if (++sourceRows>MaxRows) throw new InvalidDataException("Review exceeds the combined record limit.");
            if (row.ContainsKey("EventTimestamp") || row.ContainsKey("EventType"))
                throw new InvalidDataException("A delta export cannot establish assessment coverage.");
            if (kind=="Machines")
            {
                totals.MachineRows++;
                string a=Clean(row.Text("firstSeen"),64),b=Clean(row.Text("lastSeen"),64);
                var from=a==null?new AssessmentDate():AssessmentDate.Read(a,false);
                var to=b==null?new AssessmentDate():AssessmentDate.Read(b,false);
                if (a!=null && b!=null && from.After(to)) throw new InvalidDataException("Reversed machine dates.");
                int last=to.Day,first=from.Day;
                if (last>today || first>today) { totals.FutureMachines++; return; }
                Asset(row,last,true);
                return;
            }
            if (kind=="Software")
            {
                totals.SoftwareRows++;
                var support=Support(row,true);
                if (support.First>today) { totals.FutureSoftware++; return; }
                var asset=Asset(row,0,false);
                long key=InstallKey(asset,Product(row));
                AddInventory(key,support);
                return;
            }
            totals.AssessmentRows++;
            var start=AssessmentDate.Read(Clean(row.Text("FirstSeenTimestamp"),64),false);
            var end=AssessmentDate.Read(Clean(row.Text("LastSeenTimestamp"),64),false);
            if (start.After(end)) throw new InvalidDataException("Reversed assessment dates.");
            string cve=Alias(row,"CveId","Cve");
            if (cve==null || !CvePattern.IsMatch(cve=cve.ToUpperInvariant()))
                throw new InvalidDataException("Expected a CVE identifier.");
            if (start.Day>today) { totals.FutureRows++; return; }
            if (end.Day>today) totals.SpanningRows++;
            string severity=Alias(row,"VulnerabilitySeverityLevel","Severity");
            int rank=0;
            for (int i=1;i<Levels.Length;i++)
                if (String.Equals(severity,Levels[i],StringComparison.OrdinalIgnoreCase)) rank=i;
            bool? exploit=Flag(row,"IsExploitAvailable");
            string evidence=Field(row,"ExploitabilityLevel");
            bool signal=evidence=="ExploitIsVerified" || evidence=="ExploitIsPublic" || evidence=="ExploitIsInKit";
            var observation=new ReviewObservation {
                First=start.Day, Last=end.Day, CVE=Word(cve), Severity=Levels[rank],
                Device=Asset(row,Math.Min(end.Day,today),false), App=Product(row),
                Available=Flag(row,"SecurityUpdateAvailable"), Update=Field(row,"RecommendedSecurityUpdate",2048),
                UpdateId=Field(row,"RecommendedSecurityUpdateId"), Support=Support(row,false),
                Exploit=signal?true:exploit, Kev=OptionalDate(row,"NvdKevDate"),
                Conflict=signal && exploit==false, Source=source, Row=number
            };
            ids.Add(observation.CVE);
            observation.Device.Records++;
            readings.Add(observation);
        }

        public int Ingest(Stream stream,string extension,string kind)
        {
            if (finished) throw new InvalidOperationException("Review is complete.");
            bool hunting=kind=="Hunting";
            if (!hunting && kind!="Assessments" && kind!="Machines" && kind!="Software")
                throw new ArgumentException("Expected a supported review export.");
            if (hunting) {
                if (extension==".csv") throw new InvalidDataException("Use JSON rows for saved hunting data.");
                PrepareHunting();
            } else if (assessedKeys!=null) throw new InvalidOperationException("Read assessment rows before hunting records.");
            if (extension!=".json" && extension!=".csv" && extension!=".ndjson" && extension!=".jsonl")
                throw new InvalidDataException("Expected JSON, CSV, NDJSON or JSONL.");
            if (++ordinal>256) throw new InvalidDataException("Too many review files.");
            var reader=new AssessmentText(stream,Math.Min(536870912L,2147483648L-bytes));
            int count=0;
            new FeedDocument(reader).Assessments(extension,delegate(JsonFields row) {
                count++;
                try {
                    if (hunting) AddHunting(row);
                    else Add(row,kind,ordinal,count);
                }
                catch (InvalidDataException ex)
                {
                    throw new InvalidDataException(kind+" file "+ordinal+", row "+count+". "+ex.Message,ex);
                }
            },hunting?LastHunting:null);
            bytes+=reader.Bytes;
            return count;
        }

        public HashSet<string> CatalogKeys()
        { return new HashSet<string>(ids,StringComparer.OrdinalIgnoreCase); }

        public void AddKev(string cve,string date)
        { if (ids.Contains(cve)) kev.Add(cve,AssessmentDate.Read(date,true).Day); }

        public void AddScore(string cve,double score)
        {
            if (Double.IsNaN(score) || score<0 || score>1) throw new ArgumentException("Invalid EPSS score.");
            if (ids.Contains(cve)) epss.Add(cve,score);
        }
    }
}
