namespace DefenderEvidence
{
    internal sealed partial class FeedDocument
    {
        // Only the fixed public data fields of the review classes are eligible.
        // Do not bind arbitrary JSON names to constructors, types or members.
        static class ReviewFields<T> where T:new()
        {
            static readonly System.Reflection.FieldInfo[] Fields=typeof(T).GetFields(
                System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.Public);
            static readonly HashSet<string> Names=new HashSet<string>(Array.ConvertAll(Fields,f=>f.Name),StringComparer.Ordinal);
            internal static T Restore(JsonFields row,bool breakdown=false)
            {
                if (row==null || row.Count!=Fields.Length) throw Invalid();
                // The input feed reader ignores case. Saved projections use
                // the same exact keys as the browser and the workbook.
                foreach (string key in row.Keys) if (!Names.Contains(key)) throw Invalid();
                var item=new T();
                foreach (var field in Fields)
                {
                    object value;
                    if (!row.TryGetValue(field.Name,out value)) throw Invalid();
                    var t=Nullable.GetUnderlyingType(field.FieldType)??field.FieldType;
                    if (value==null)
                    {
                        if (t!=typeof(string) && t==field.FieldType) throw Invalid();
                    }
                    else if (t==typeof(string[]))
                    {
                        var tags=row.Array(field.Name);
                        if (tags.Count>128) throw Invalid();
                        int size=0;
                        string[] names=new string[tags.Count];
                        for (int i=0;i<names.Length;i++)
                        {
                            string s=tags[i] as string;
                            if (String.IsNullOrEmpty(s) || s.Length>256 || (size+=s.Length)>8192 ||
                                (i>0 && String.CompareOrdinal(names[i-1],s)>=0)) throw Invalid();
                            names[i]=s;
                        }
                        value=names;
                    }
                    else if (value is JsonNumber)
                    {
                        var number=(JsonNumber)value;
                        if (t==typeof(int)) value=(int)number.Unsigned(field.Name=="AgeDays"?3652059:2000000);
                        else if (t==typeof(long)) value=number.Unsigned(field.IsDefined(typeof(MeasurementCounterAttribute),false)?
                            9007199254740991L:(breakdown || typeof(T)==typeof(BatchRecording)?4294967295L:2147483648L));
                        else if (t==typeof(double)) value=number.Real(1);
                        else throw Invalid();
                    }
                    else if (value.GetType()!=t || (t!=typeof(bool) && t!=typeof(string))) throw Invalid();
                    if (value is string)
                    {
                        string s=(string)value;
                        bool path=breakdown || (typeof(T)==typeof(BatchRank) && field.Name=="Key");
                        if ((!breakdown && s.Length==0) || s.Length>(path?32767:field.Name=="Update"?2048:512)) throw Invalid();
                        foreach (char ch in s) if (Char.IsControl(ch) && !(path && (ch=='\r'||ch=='\n'||ch=='\t'))) throw Invalid();
                    }
                    field.SetValue(item,value);
                }
                return item;
            }
        }

        T[] ReviewList<T>(int limit,bool breakdown=false) where T:new()
        {
            var list=new List<T>();
            AssessmentArray(delegate(JsonFields row) {
                if (list.Count==limit) throw Invalid();
                list.Add(ReviewFields<T>.Restore(row,breakdown));
            });
            return list.ToArray();
        }

        JsonFields ReadReviewSection(ReviewResult result)
        {
            var fields=new JsonFields();
            Require('{');
            do
            {
                string key=Field();
                if (fields.ContainsKey(key)) throw Invalid();
                object value=null;
                switch (key)
                {
                    case "Days": result.Days=ReviewList<ReviewDay>(3661); break;
                    case "Findings": result.Findings=ReviewList<ReviewFinding>(50000); break;
                    case "Devices": result.Devices=ReviewList<ReviewDevice>(50000); break;
                    case "Inventory": result.Inventory=ReviewList<ReviewInstallation>(50000); break;
                    case "Actions": result.Actions=ReviewList<ReviewAction>(50000); break;
                    case "Summary": result.Summary=ReviewFields<ReviewSummary>.Restore(ReadValue(2) as JsonFields); break;
                    case "Baseline": case "AsOf": case "DetailLimit": case "DetailMiB":
                    case "InactivityDays": case "Inputs": case "Reference": case "Scores": value=ReadValue(2); break;
                    default: throw Invalid();
                }
                fields.Add(key,value);
            } while (More('}'));
            if (fields.Count!=14) throw Invalid();
            return fields;
        }

        static bool ReviewMeta(JsonFields meta,string kind)
        {
            if (meta==null) return false;
            var keys=new HashSet<string>(meta.Keys,StringComparer.Ordinal);
            return keys.Contains("Kind") && keys.Contains("SchemaVersion") &&
                meta.Text("Kind")==kind && meta.CountOf("SchemaVersion")==3;
        }

        internal JsonFields ReviewHeader(ReviewResult result)
        {
            Require('{');
            JsonFields review=null;
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key=="Remediation")
                {
                    review=ReadReviewSection(result);
                    Header.Add(key,null);
                }
                else Header.Add(key,ReadValue(1));
            } while (More('}'));
            Space();
            var meta=Header.Map("ReportMetadata");
            if (Peek()!=-1 || review==null || !ReviewMeta(meta,"Remediation")) throw Invalid();
            return review;
        }
    }

    public sealed partial class RemediationReview
    {
        static void RequireReview(bool ok)
        { if (!ok) throw new InvalidDataException("Inconsistent remediation review."); }

        static int Day(string date)
        { return date==null?0:AssessmentDate.Read(date,true).Day; }

        static string DeviceKey(ReviewDeviceFields d)
        { return d.Identity+"\u001f"+d.DeviceId; }

        static string ProductKey(ReviewInstallation x)
        { return DeviceKey(x)+"\u001f"+x.Vendor+"\u001f"+x.Software+"\u001f"+x.Version; }

        void CheckDevice(ReviewDeviceFields d)
        {
            RequireReview((d.Identity=="DeviceId" || d.Identity=="DeviceName") && d.DeviceId!=null && d.Device!=null &&
                Day(d.Activity)<=today && (d.Machine || (d.Activity==null && d.Tags.Length==0)) &&
                (!d.DeviceConflict || (d.Device==d.DeviceId && d.Group==null && d.Platform==null && d.Tags.Length==0)));
        }

        void CheckProduct(ReviewInstallation p)
        {
            CheckDevice(p);
            int end=Day(p.SupportEnd);
            RequireReview(p.Software!=null && ((p.Support=="Conflict" && p.SupportStatus==null && end==0) ||
                p.Support==SupportState(new ReviewSupport { Status=p.SupportStatus,End=end })));
        }

        static bool Match(int detail,int total,int omitted)
        { return detail<=total && total-detail<=omitted; }

        static bool Fits(int length,int limit,int total,int omitted,bool capped)
        { return length+omitted==total && length<=limit && (capped || length==Math.Min(limit,total)); }

        void CheckDaily(ReviewResult r)
        {
            var s=r.Summary;
            RequireReview(r.Days.Length==today-baseline+1);
            for (int i=0;i<r.Days.Length;i++)
            {
                var d=r.Days[i];
                RequireReview(Day(d.Date)==baseline+i && d.Active==d.InSpan+d.Carried &&
                    d.Active<=s.DistinctFindings && d.Entered<=d.Active && d.Entered<=d.StartingRows &&
                    d.Left<=s.DistinctFindings && (i==0 || (d.Left<=r.Days[i-1].Active &&
                    r.Days[i-1].Active+d.Entered-d.Left==d.Active)));
            }
            var b=r.Days[0];
            var c=r.Days[r.Days.Length-1];
            RequireReview(b.Active==s.Baseline && c.Active==s.Comparison && c.Carried==s.Carried &&
                b.EndingRows==s.BaselineObservations && c.EndingRows==s.ComparisonObservations);
        }

        static bool Only(JsonFields row,params string[] fields)
        { return row!=null && new HashSet<string>(row.Keys,StringComparer.Ordinal).SetEquals(fields); }

        static void CheckReference(JsonFields r,bool kev,bool epss)
        {
            RequireReview(Only(r,"KevVersion","KevReleased","EpssModel","EpssDate","KevSupplied","EpssSupplied") &&
                Object.Equals(r.Value("KevSupplied"),kev) && Object.Equals(r.Value("EpssSupplied"),epss));
            string version=r.Text("KevVersion"),released=r.Text("KevReleased"),model=r.Text("EpssModel"),date=r.Text("EpssDate");
            if (kev) {
                RequireReview(System.Text.RegularExpressions.Regex.IsMatch(version??"",@"\A[\w.-]{1,48}\z") &&
                    released!=null && (released.Length==10 || (released.Length==28 && released[10]=='T' && released[27]=='Z')) &&
                    AssessmentDate.Read(released,false).Day>0);
            } else RequireReview(version==null && released==null);
            RequireReview((model==null && date==null) || (epss && Day(date)>0 &&
                System.Text.RegularExpressions.Regex.IsMatch(model??"",@"\A[A-Za-z0-9._-]{1,48}\z")));
        }

        static long HuntingInput(JsonFields row,ReviewSummary summary)
        {
            string layout=row.Text("Layout");
            var keys=new HashSet<string>(row.Keys,StringComparer.Ordinal);
            RequireReview(keys.SetEquals(new[]{"Kind","Rows","Bytes","Sha256","Layout",
                "InventoryRows","SoftwareRows","UnmatchedInventory","AmbiguousInventory","EmptyInventory","LaterInventory","UndatedInventory",
                "AdvisoryRows","MatchedAdvisories","LaterAdvisories","DeviceUserRows","MatchedDeviceRows","LaterDeviceRows"}));
            RequireReview(layout=="Rows" || layout=="Array" || layout=="Value" || layout=="Results");
            long count=row.CountOf("Rows"),software=row.CountOf("SoftwareRows"),inventory=row.CountOf("InventoryRows");
            long advisories=row.CountOf("AdvisoryRows"),user=row.CountOf("DeviceUserRows");
            RequireReview(count<=MaxRows && count==inventory+advisories+user &&
                inventory==software+row.CountOf("UnmatchedInventory")+row.CountOf("AmbiguousInventory")+
                    row.CountOf("EmptyInventory")+row.CountOf("LaterInventory") &&
                software>=row.CountOf("UndatedInventory") && advisories-row.CountOf("LaterAdvisories")>=row.CountOf("MatchedAdvisories") &&
                user-row.CountOf("LaterDeviceRows")>=row.CountOf("MatchedDeviceRows") &&
                (summary.AssessmentRows>summary.FutureRows || software+row.CountOf("MatchedDeviceRows")+row.CountOf("MatchedAdvisories")==0));
            return count-software;
        }

        int[] CheckInputs(JsonFields header,ReviewSummary s)
        {
            var files=header.Array("Inputs");
            RequireReview(files!=null && files.Count>0 && files.Count<=258);
            int[] lengths=new int[files.Count+1];
            long observations=0,machines=0,software=0,applied=0,extra=0;
            bool kevFile=false,scores=false,assessments=false;
            for (int i=0;i<files.Count;i++)
            {
                var row=files[i] as JsonFields;
                RequireReview(row!=null && row.Value("Bytes") is JsonNumber &&
                    ((JsonNumber)row.Value("Bytes")).Unsigned(9007199254740991L)>=0 &&
                    System.Text.RegularExpressions.Regex.IsMatch(row.Text("Sha256")??"",@"\A[A-F0-9]{64}\z"));
                string kind=row.Text("Kind");
                if (kind=="CISA KEV" || kind=="FIRST EPSS") RequireReview(Only(row,"Kind","Bytes","Sha256"));
                else if (kind!="Hunting") RequireReview(Only(row,"Kind","Rows","Bytes","Sha256"));
                switch (kind)
                {
                    case "Assessments": assessments=true; lengths[i+1]=row.CountOf("Rows"); observations+=lengths[i+1]; break;
                    case "Machines": machines+=row.CountOf("Rows"); break;
                    case "Software": software+=row.CountOf("Rows"); break;
                    case "Hunting":
                        extra+=HuntingInput(row,s);
                        applied+=row.CountOf("SoftwareRows"); break;
                    case "CISA KEV": RequireReview(!kevFile); kevFile=true; break;
                    case "FIRST EPSS": RequireReview(!scores); scores=true; break;
                    default: throw new InvalidDataException("Unknown review input.");
                }
            }
            var reference=header.Map("Reference");
            long used=observations+machines+software+applied;
            RequireReview(assessments && observations==s.AssessmentRows && machines==s.MachineRows &&
                software+applied==s.SoftwareRows && s.FutureSoftware<=software &&
                (s.Installations>0)==(s.SoftwareRows>s.FutureSoftware) && used>0 && used+extra<=MaxRows);
            CheckReference(reference,kevFile,scores);
            int date=Day(reference.Text("EpssDate"));
            RequireReview(header.Text("Scores")==(!scores?"Not supplied":date==0?"Undated scores withheld":
                date>today?"Later scores withheld":"Dated reference"));
            // A dated assessment can carry NvdKevDate without a separate catalogue.
            catalog=kevFile;
            return lengths;
        }

        ReviewChoice CheckFinding(ReviewFinding f,ReviewAction[] actions,int[] lengths,ReviewSummary s)
        {
            CheckProduct(f);
            int first=Day(f.First),last=Day(f.Last),latest=Day(f.LatestObservation),when=f.AtComparison?today:baseline;
            int activity=Day(f.Activity),known=Day(f.KnownDate);
            bool opening=f.State=="Newly observed" || f.State=="Reappeared";
            bool absent=f.State=="Later activity" || f.State=="No follow-up";
            RequireReview((!opening || first>baseline) && (f.State!="No follow-up" || latest+window<today) &&
                (f.State!="Reappeared" || f.Records>1) && (last>=when || activity<=last));
            RequireReview((opening || absent || f.State=="Continuing") && f.AtBaseline==!opening && f.AtComparison==!absent &&
                first>0 && first<=when && first<=last && last<=latest && f.AgeDays==when-first &&
                f.DaysSinceSeen==Math.Max(0,when-last) && f.DaysSinceSeen<=window &&
                f.Evidence==(when>last?"Grace period":when==last?"Last seen":when==first?"First seen":"Within interval") &&
                (f.AtComparison?(last==latest && (last>=today || activity<=last)):
                    (latest<today && (f.State=="Later activity")== (activity>latest))));
            RequireReview(f.Known==(known==0?(catalog?(bool?)false:null):known<=today) && Rank(f.Severity)>=0 &&
                CvePattern.IsMatch(f.CVE??"") && f.Input>0 && f.Input<lengths.Length && f.Row>0 && f.Row<=lengths[f.Input] &&
                f.Records>0 && f.Records<=s.AssessmentRows && f.Priority==(f.AtComparison &&
                (f.Known==true || f.ExploitReported==true || Rank(f.Severity)>=3 || f.Support=="Ended")));
            if (f.Conflict) RequireReview(f.Severity=="Unknown" && f.Update==null && f.UpdateId==null && f.Available==null);
            if (f.Conflict || absent) RequireReview(f.Action==0);
            else
            {
                RequireReview(f.Action>0 && f.Action<=s.Actions);
                if (f.Action<=actions.Length)
                {
                    var a=actions[f.Action-1];
                    RequireReview(f.Vendor==a.Vendor && f.Update==a.Update && f.UpdateId==a.UpdateId && f.Available==a.Available &&
                        (f.Update!=null || f.UpdateId!=null?(a.Version==null && a.Software==null):
                        (a.Software==f.Software && a.Version==f.Version)));
                }
            }
            return new ReviewChoice {
                Severity=f.Severity, Known=f.Known, Exploit=f.ExploitReported, First=first, Status=f.Support, Now=f.AtComparison,
                Selected=new ReviewObservation { CVE=f.CVE,Device=new ReviewAsset { Id=f.DeviceId,Identity=f.Identity },
                    App=new ReviewProduct { Vendor=f.Vendor,Software=f.Software,Version=f.Version } }
            };
        }

        sealed class AssetLinks
        {
            readonly Dictionary<string,ReviewDeviceFields> labels=new Dictionary<string,ReviewDeviceFields>(StringComparer.OrdinalIgnoreCase);
            readonly Dictionary<string,int> ids=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            internal int Check(ReviewDeviceFields d)
            {
                string key=DeviceKey(d);
                ReviewDeviceFields prior;
                if (labels.TryGetValue(key,out prior))
                {
                    RequireReview(d.Identity==prior.Identity && d.DeviceId==prior.DeviceId && d.Device==prior.Device &&
                        d.Activity==prior.Activity && d.Machine==prior.Machine && d.Group==prior.Group &&
                        d.Platform==prior.Platform && d.DeviceConflict==prior.DeviceConflict &&
                        String.Join("\u001f",d.Tags)==String.Join("\u001f",prior.Tags));
                }
                else
                {
                    labels.Add(key,d);
                    ids.Add(key,ids.Count);
                }
                return ids[key];
            }
        }

        // Every still unseen row contributes at most one severity and can
        // count as a priority only when at least one of its signals is set.
        static void CheckRemainder(int rows,int priority,int critical,int high,int known,int reported,int ended,int carried)
        {
            RequireReview(priority>=0 && priority<=rows && critical>=0 && high>=0 &&
                critical+high<=priority && known>=0 && known<=priority && reported>=0 && reported<=priority &&
                ended>=0 && ended<=priority && carried>=0 && carried<=rows &&
                priority<=critical+high+known+reported+ended);
        }

        static void CheckSignals(ReviewAction covered,ReviewSummary s)
        {
            CheckRemainder(s.Comparison-covered.Findings,s.Priorities-covered.Priorities,
                s.Critical-covered.Critical,s.High-covered.High,s.Known-covered.Known,
                s.ExploitReported-covered.ExploitReported,s.Ended-covered.Ended,s.Carried-covered.Carried);
        }

        static void CheckAction(ReviewAction observed,ReviewAction group,int fewer)
        {
            int missing=group.Findings-observed.Findings;
            RequireReview(missing>=0 && missing<=fewer &&
                Match(observed.Assets.Count,group.Devices,missing) && Match(observed.Issues.Count,group.Cves,missing) &&
                (missing==0?observed.MaxEpss==group.MaxEpss:
                (!observed.MaxEpss.HasValue || group.MaxEpss>=observed.MaxEpss)));
            CheckRemainder(missing,group.Priorities-observed.Priorities,group.Critical-observed.Critical,
                group.High-observed.High,group.Known-observed.Known,group.ExploitReported-observed.ExploitReported,
                group.Ended-observed.Ended,group.Carried-observed.Carried);
        }

        static void ObserveAction(ReviewAction group,ReviewFinding f,int device)
        {
            group.Assets.Add(device);
            group.Issues.Add(f.CVE);
            group.Findings++;
            if (f.Priority) group.Priorities++;
            if (f.Known==true) group.Known++;
            if (f.ExploitReported==true) group.ExploitReported++;
            if (f.Support=="Ended") group.Ended++;
            if (f.Severity=="Critical") group.Critical++;
            if (f.Severity=="High") group.High++;
            if (f.DaysSinceSeen>0) group.Carried++;
            if (f.Epss.HasValue && (!group.MaxEpss.HasValue || f.Epss>group.MaxEpss)) group.MaxEpss=f.Epss;
        }

        void CheckDetail(ReviewResult r,int[] lengths,bool dated)
        {
            var s=r.Summary;
            var links=new AssetLinks();
            var devices=new Dictionary<string,ReviewDevice>(StringComparer.OrdinalIgnoreCase);
            int before=0,now=0,onlyBefore=0,onlyNow=0;
            foreach (var d in r.Devices)
            {
                CheckDevice(d);
                links.Check(d);
                devices.Add(DeviceKey(d),d);
                RequireReview(d.Baseline<=d.AssessmentRows && d.Comparison<=d.AssessmentRows &&
                    d.Carried<=d.Comparison && d.Ended<=d.Installed);
                if (d.Baseline>0) before++;
                if (d.Comparison>0) now++;
                if (d.Baseline==0 && d.Comparison>0) onlyNow++;
                if (d.Baseline>0 && d.Comparison==0) onlyBefore++;
            }
            RequireReview(Match(before,s.BaselineDevices,s.OmittedDevices) && Match(now,s.ComparisonDevices,s.OmittedDevices) &&
                Match(onlyBefore,s.BaselineOnlyDevices,s.OmittedDevices) && Match(onlyNow,s.ComparisonOnlyDevices,s.OmittedDevices));
            var installed=new HashSet<string>();
            var seen=new HashSet<string>();
            var retained=new Dictionary<string,int[]>();
            foreach (var p in r.Inventory)
            {
                CheckProduct(p);
                links.Check(p);
                RequireReview(installed.Add(ProductKey(p)));
                string key=DeviceKey(p);
                RequireReview(devices.ContainsKey(key) || s.OmittedDevices>0);
                if (!retained.ContainsKey(key)) retained.Add(key,new int[5]);
                retained[key][0]++;
                if (p.Support=="Ended") retained[key][1]++;
            }
            var linked=new ReviewAction[r.Actions.Length];
            for (int i=0;i<linked.Length;i++) linked[i]=new ReviewAction();
            int index=0;
            foreach (var a in r.Actions)
                RequireReview((dated || !a.MaxEpss.HasValue) && a.Action==++index && a.Findings>0 && a.Findings<=s.Comparison &&
                    a.Devices>0 && a.Devices<=a.Findings && a.Cves>0 && a.Cves<=a.Findings &&
                    a.Priorities<=a.Findings && a.Critical+a.High<=a.Priorities && a.Known<=a.Priorities &&
                    a.ExploitReported<=a.Priorities && a.Ended<=a.Priorities && a.Carried<=a.Findings);
            var covered=new ReviewAction();
            var expected=new ReviewSummary();
            ReviewChoice previous=null;
            foreach (var f in r.Findings)
            {
                string key=DeviceKey(f);
                RequireReview(seen.Add(ProductKey(f)+"\u001f"+f.CVE) && (dated || f.Epss==null) &&
                    (devices.ContainsKey(key) || s.OmittedDevices>0));
                int asset=links.Check(f);
                var choice=CheckFinding(f,r.Actions,lengths,s);
                RequireReview(previous==null || CompareChoice(previous,choice)<0);
                previous=choice;
                if (!retained.ContainsKey(key)) retained.Add(key,new int[5]);
                var counts=retained[key];
                if (f.AtBaseline) counts[2]++;
                if (f.AtComparison)
                {
                    expected.Comparison++;
                    counts[3]++;
                    if (f.DaysSinceSeen>0) { counts[4]++; expected.Carried++; }
                    if (f.Priority) expected.Priorities++;
                    if (f.Known==true) expected.Known++;
                    if (f.ExploitReported==true) expected.ExploitReported++;
                    if (f.Support=="Ended") expected.Ended++;
                    if (f.Severity=="Critical") expected.Critical++;
                    if (f.Severity=="High") expected.High++;
                    if (f.Action>0 && f.Action<=linked.Length) ObserveAction(linked[f.Action-1],f,asset);
                    else ObserveAction(covered,f,asset);
                }
                if (f.State=="Continuing") expected.Continuing++;
                if (f.State=="Later activity") expected.LaterActivity++;
                if (f.State=="Reappeared") expected.Reappeared++;
                if (f.State=="No follow-up") expected.NoFollowUp++;
                if (f.State=="Newly observed") expected.NewlyObserved++;
            }
            int fewer=s.Comparison-expected.Comparison;
            RequireReview(expected.Comparison==Math.Min(s.Comparison,r.Findings.Length) &&
                Match(expected.Continuing,s.Continuing,s.Omitted) && Match(expected.LaterActivity,s.LaterActivity,s.Omitted) &&
                Match(expected.Reappeared,s.Reappeared,s.Omitted) && Match(expected.NoFollowUp,s.NoFollowUp,s.Omitted) &&
                Match(expected.NewlyObserved,s.NewlyObserved,s.Omitted) && Match(expected.Known,s.Known,fewer) &&
                Match(expected.Critical,s.Critical,fewer) && Match(expected.High,s.High,fewer) &&
                Match(expected.Ended,s.Ended,fewer) && Match(expected.ExploitReported,s.ExploitReported,fewer) &&
                Match(expected.Priorities,s.Priorities,fewer) && Match(expected.Carried,s.Carried,fewer));
            long members=s.OmittedActions;
            int missingGroups=0;
            var omittedIds=new HashSet<int>();
            foreach (var a in r.Actions) members+=a.Findings;
            int activeConflicts=0;
            foreach (var f in r.Findings)
            {
                if (!f.AtComparison) continue;
                if (f.Conflict) activeConflicts++;
                else if (f.Action>linked.Length && !omittedIds.Add(f.Action)) missingGroups++;
            }
            // Every omitted group accounts for at least one member. Each
            // additional visible link to the same group raises that minimum.
            RequireReview(members+missingGroups+activeConflicts<=s.Comparison &&
                (s.OmittedActions>0 || members+s.Conflicts>=s.Comparison));
            // Add whole retained groups to the visible findings outside
            // those groups. A hidden member must not be counted twice.
            for (int i=0;i<linked.Length;i++)
            {
                var a=r.Actions[i];
                CheckAction(linked[i],a,fewer);
                covered.Findings+=a.Findings;
                covered.Priorities+=a.Priorities;
                covered.Critical+=a.Critical;
                covered.High+=a.High;
                covered.Known+=a.Known;
                covered.ExploitReported+=a.ExploitReported;
                covered.Ended+=a.Ended;
                covered.Carried+=a.Carried;
            }
            CheckSignals(covered,s);
            foreach (var entry in devices)
            {
                int[] v;
                if (!retained.TryGetValue(entry.Key,out v)) v=new int[5];
                var d=entry.Value;
                RequireReview(Match(v[0],d.Installed,s.OmittedInstallations) && Match(v[1],d.Ended,s.OmittedInstallations) &&
                    Match(v[2],d.Baseline,s.Omitted) && Match(v[3],d.Comparison,fewer) && Match(v[4],d.Carried,fewer));
            }
        }

        public static ReviewResult Validate(string json)
        {
            if (json==null || json.Length>67108864) throw new InvalidDataException("Review exceeds the text limit.");
            var r=new ReviewResult();
            var header=new FeedDocument(new StringReader(json)).ReviewHeader(r);
            var s=r.Summary;
            var review=new RemediationReview(header.Text("Baseline"),header.Text("AsOf"),header.CountOf("InactivityDays"));
            int limit=header.CountOf("DetailLimit"),mb=header.CountOf("DetailMiB");
            RequireReview(mb>=1 && mb<=48 && limit<=50000 &&
                Fits(r.Findings.Length,limit,s.Tracked,s.Omitted,s.SizeLimited) &&
                Fits(r.Inventory.Length,limit,s.Installations,s.OmittedInstallations,s.SizeLimited) &&
                Fits(r.Devices.Length,limit,s.Devices,s.OmittedDevices,s.SizeLimited) &&
                Fits(r.Actions.Length,limit,s.Actions,s.OmittedActions,s.SizeLimited));
            RequireReview(s.DecodedBytes>0 && s.Baseline==s.Continuing+s.LaterActivity+s.NoFollowUp &&
                s.Comparison==s.Continuing+s.NewlyObserved+s.Reappeared && s.Tracked==s.Comparison+s.Baseline-s.Continuing &&
                s.Tracked+s.OutsideEndpoints==s.DistinctFindings && s.DistinctFindings<=s.AssessmentRows-s.FutureRows &&
                s.Installations<=s.SoftwareRows-s.FutureSoftware && s.Machines<=s.MachineRows-s.FutureMachines &&
                s.MachinesWithoutAssessments<=s.Machines && s.Machines<=s.Devices && s.NameOnlyDevices<=s.Devices &&
                s.UnmatchedDevices<=s.Devices-s.Machines && s.BaselineDevices<=Math.Min(s.Devices,s.Baseline) &&
                s.ComparisonDevices<=Math.Min(s.Devices,s.Comparison) && s.ComparisonDevices>=s.ComparisonOnlyDevices &&
                s.ComparisonDevices-s.ComparisonOnlyDevices==s.BaselineDevices-s.BaselineOnlyDevices &&
                s.Priorities<=s.Comparison && s.High+s.Critical<=s.Priorities && s.Known<=s.Priorities &&
                s.ExploitReported<=s.Priorities && s.Ended<=s.Priorities && s.EndedInstallations<=s.Installations &&
                s.Actions<=s.Comparison && s.Carried+s.Spanning<=s.Comparison);
            review.CheckDaily(r);
            review.CheckDetail(r,review.CheckInputs(header,s),header.Text("Scores")=="Dated reference");
            return r;
        }
    }
}
