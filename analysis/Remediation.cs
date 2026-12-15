namespace DefenderEvidence
{
    internal sealed class ReviewChoice
    {
        internal ReviewObservation Selected;
        internal ReviewSupport Support;
        internal string State,Status,Severity;
        internal int First,Latest,KnownDay,Records;
        internal bool Before,Now,Conflict,Priority;
        internal bool? Known,Exploit;
        internal double? Score;
        internal ReviewAction Action;
    }

    public sealed partial class RemediationReview
    {
        // Bound repeated strings such as device tags before PowerShell creates
        // a single JSON string and the HTML copy. Fixed allowances cover keys,
        // numbers, controlled labels and dates. Charge extra for supplied text
        // and for characters the JSON/HTML writers can expand into escapes.
        int remaining;
        static int Cost(string value)
        {
            int chars=0;
            if (value!=null)
                foreach (char c in value) chars+=c<32 || c>126 || c=='"' || c=='\\' ||
                    c=='<' || c=='>' || c=='&' || c=='\''?6:1;
            return chars;
        }

        static int Cost(ReviewDeviceFields device)
        {
            int extra=Cost(device.Device)+Cost(device.DeviceId)+Cost(device.Group)+Cost(device.Platform);
            foreach (string t in device.Tags) extra+=Cost(t)+3;
            var app=device as ReviewInstallation;
            if (app!=null)
                extra+=Cost(app.Software)+Cost(app.Vendor)+Cost(app.Version)+Cost(app.SupportStatus);
            var finding=app as ReviewFinding;
            if (finding!=null) return 1152+extra+Cost(finding.Update)+Cost(finding.UpdateId);
            return 576+extra;
        }

        bool Fits(int size)
        {
            if (size>remaining) { totals.SizeLimited=true; return false; }
            remaining-=size;
            return true;
        }

        readonly ReviewSummary totals=new ReviewSummary();
        readonly List<ReviewChoice> choices=new List<ReviewChoice>();
        readonly Dictionary<string,ReviewAction> work=new Dictionary<string,ReviewAction>(StringComparer.Ordinal);
        ReviewDay[] days;
        int[] covered;
        bool catalog;

        // A later machine reading is evidence of reporting, not of patching.
        // Never allow machine evidence beyond the comparison horizon to
        // rewrite either endpoint. Unknown follow-up has a fixed grace period.
        int Through(ReviewObservation row)
        { return row.Device.Activity>row.Last?row.Last:row.Last+window; }

        static int CompareRecord(ReviewObservation a,ReviewObservation b)
        {
            int k=a.Device.Index.CompareTo(b.Device.Index);
            if (k==0) k=String.CompareOrdinal(a.CVE,b.CVE);
            if (k==0) k=a.App.Index.CompareTo(b.App.Index);
            if (k==0) k=a.First.CompareTo(b.First);
            if (k==0) k=a.Last.CompareTo(b.Last);
            if (k==0) k=a.Source.CompareTo(b.Source);
            if (k==0) k=a.Row.CompareTo(b.Row);
            return k;
        }

        static int Rank(string severity)
        { return Array.IndexOf(Levels,severity); }

        static int CompareChoice(ReviewChoice a,ReviewChoice b)
        {
            // Resolved-looking absences always stay below the active queue.
            int k=b.Now.CompareTo(a.Now);
            if (k==0) k=(b.Known==true).CompareTo(a.Known==true);
            if (k==0) k=(b.Exploit==true).CompareTo(a.Exploit==true);
            if (k==0) k=Rank(b.Severity).CompareTo(Rank(a.Severity));
            if (k==0) k=(b.Status=="Ended").CompareTo(a.Status=="Ended");
            if (k==0) k=a.First.CompareTo(b.First);
            var x=a.Selected;
            var y=b.Selected;
            if (k==0) k=String.CompareOrdinal(x.Device.Id,y.Device.Id);
            if (k==0) k=String.CompareOrdinal(x.Device.Identity,y.Device.Identity);
            if (k==0) k=String.CompareOrdinal(x.CVE,y.CVE);
            if (k==0) k=String.CompareOrdinal(x.App.Vendor,y.App.Vendor);
            if (k==0) k=String.CompareOrdinal(x.App.Software,y.App.Software);
            if (k==0) k=String.CompareOrdinal(x.App.Version,y.App.Version);
            return k;
        }

        string SupportState(ReviewSupport support)
        {
            if (support==null) return "Unknown";
            if (support.Conflict) return "Conflict";
            string s=(support.Status??"").Replace(" ","").Replace("-","").Replace("_","").ToLowerInvariant();
            bool ended=s=="eosversion" || s=="eossoftware" || s=="unsupported" ||
                s=="endofsupport" || s=="endsupport" || s=="outofsupport" || s=="endoflife";
            bool upcoming=s=="upcomingeosversion" || s=="upcomingeossoftware" || s=="upcomingeos";
            if (support.End>0)
            {
                if ((ended && support.End>today) || (upcoming && support.End<=today)) return "Conflict";
                return support.End<=today?"Ended":"Upcoming";
            }
            return ended?"Ended":upcoming?"Upcoming":"Unknown";
        }

        // Union the intervals for a finding before adding it to the daily
        // difference arrays. Multiple assessment files can overlap exactly.
        void AddInterval(int first,int last,ref int previous,bool modeled)
        {
            if (first>today || last<baseline-1 || last<=previous) return;
            int left=Math.Max(baseline,Math.Max(first,previous+1))-baseline;
            int right=Math.Min(today,last)-baseline;
            if (left<=right)
            {
                if (modeled)
                {
                    if (first>previous+1 && first>=baseline) days[left].Entered++;
                    days[left].Active++;
                    if (right+1<days.Length) days[right+1].Active--;
                }
                else
                {
                    covered[left]++;
                    if (right+1<days.Length) covered[right+1]--;
                }
            }
            if (modeled && previous>=baseline-1 && previous<today && first>previous+1)
                days[previous+1-baseline].Left++;
            previous=last;
        }

        // Same identity and end date with incompatible fields is not a
        // trustworthy recommendation. Withhold the disputed assessment
        // signals independently of device and external catalog evidence.
        static bool Disagree(ReviewObservation a,ReviewObservation b)
        {
            return a.Severity!=b.Severity || a.Available!=b.Available ||
                a.UpdateId!=b.UpdateId || a.Update!=b.Update || a.Kev!=b.Kev ||
                a.Exploit!=b.Exploit;
        }

        void Identify(int start,int stop)
        {
            totals.DistinctFindings++;
            ReviewObservation chosen=null;
            ReviewSupport direct=null;
            bool before=false,now=false,earlier=false,conflict=false;
            int first=Int32.MaxValue,span=0,modeled=0,latest=0;
            for (int i=start;i<stop;i++)
            {
                var row=readings[i];
                latest=Math.Max(latest,row.Last);
                int close=Through(row);
                AddInterval(row.First,close,ref modeled,true);
                AddInterval(row.First,row.Last,ref span,false);
                if (row.First>=baseline) days[row.First-baseline].StartingRows++;
                if (row.Last>=baseline && row.Last<=today) days[row.Last-baseline].EndingRows++;
                if (close<baseline) { earlier=true; continue; }

                bool prior=row.First<=baseline,current=close>=today;
                if (prior) before=true;
                if (!prior && !current) continue;
                if (now && !current) continue;
                if (current && !now)
                {
                    now=true; chosen=null; first=Int32.MaxValue;
                }
                first=Math.Min(first,row.First);
                if (chosen==null || chosen.Last<row.Last)
                { chosen=row; conflict=row.Conflict; direct=row.Support; }
                else if (chosen.Last==row.Last)
                {
                    direct=ReviewSupport.Merge(direct,row.Support);
                    if (row.Conflict || Disagree(chosen,row)) conflict=true;
                }
            }
            if (modeled>=baseline-1 && modeled<today) days[modeled+1-baseline].Left++;
            if (chosen==null) { totals.OutsideEndpoints++; return; }

            string state;
            if (now && before) { state="Continuing"; totals.Continuing++; }
            else if (now && earlier) { state="Reappeared"; totals.Reappeared++; }
            else if (now) { state="Newly observed"; totals.NewlyObserved++; }
            else if (chosen.Device.Activity>latest) { state="Later activity"; totals.LaterActivity++; }
            else { state="No follow-up"; totals.NoFollowUp++; }
            if (before) { totals.Baseline++; chosen.Device.Before++; }
            ReviewSupport support;
            inventory.TryGetValue(InstallKey(chosen.Device,chosen.App),out support);
            support=ReviewSupport.Merge(direct,support);
            string status=SupportState(support);
            string severity=conflict?"Unknown":chosen.Severity;
            int knownDay;
            if (!kev.TryGetValue(chosen.CVE,out knownDay) && !conflict) knownDay=chosen.Kev;
            bool? known=knownDay>0?(bool?)(knownDay<=today):(catalog?(bool?)false:null);
            bool? exploit=conflict?null:chosen.Exploit;
            double score;
            var choice=new ReviewChoice {
                Selected=chosen, Before=before, Now=now, First=first, Latest=latest, Records=stop-start, State=state, Conflict=conflict,
                Support=support, Status=status, Severity=severity, Known=known, KnownDay=knownDay, Exploit=exploit,
                Score=epss.TryGetValue(chosen.CVE,out score)?(double?)score:null,
                Priority=now && (known==true || exploit==true || Rank(severity)>=3 || status=="Ended")
            };
            choices.Add(choice);
            if (conflict || status=="Conflict") totals.Conflicts++;
            if (!now) return;
            chosen.Device.Now++;
            totals.Comparison++;
            if (choice.Priority) totals.Priorities++;
            if (chosen.Last<today) { totals.Carried++; chosen.Device.Carried++; }
            if (chosen.Last>today) totals.Spanning++;
            if (known==true) totals.Known++;
            if (exploit==true) totals.ExploitReported++;
            if (severity=="Critical") totals.Critical++;
            if (severity=="High") totals.High++;
            if (status=="Ended") totals.Ended++;
            if (!conflict) AddAction(choice);
        }

        void AddAction(ReviewChoice evidence)
        {
            var row=evidence.Selected;
            bool named=row.Update!=null || row.UpdateId!=null;
            var p=row.App;
            string key=String.Join("\u001f",new[] {p.Vendor,row.UpdateId,row.Update,row.Available.ToString(),
                named?null:p.Software,named?null:p.Version});
            ReviewAction action;
            if (!work.TryGetValue(key,out action))
            {
                if (work.Count>=100000) throw new InvalidDataException("Too many distinct update groups.");
                action=new ReviewAction { Vendor=p.Vendor, Software=named?null:p.Software, Version=named?null:p.Version,
                    Update=row.Update,UpdateId=row.UpdateId,Available=row.Available };
                work.Add(key,action);
            }
            evidence.Action=action;
            action.Assets.Add(row.Device.Index);
            action.Issues.Add(row.CVE);
            action.Findings++;
            if (evidence.Priority) action.Priorities++;
            if (evidence.Known==true) action.Known++;
            if (evidence.Exploit==true) action.ExploitReported++;
            if (evidence.Status=="Ended") action.Ended++;
            if (evidence.Severity=="Critical") action.Critical++;
            if (evidence.Severity=="High") action.High++;
            if (row.Last<today) action.Carried++;
            if (evidence.Score.HasValue && (!action.MaxEpss.HasValue || evidence.Score>action.MaxEpss))
                action.MaxEpss=evidence.Score;
        }

        ReviewAction[] Actions(int limit)
        {
            var byRank=new List<KeyValuePair<string,ReviewAction>>(work);
            byRank.Sort(delegate(KeyValuePair<string,ReviewAction> x,KeyValuePair<string,ReviewAction> y) {
                int k=y.Value.Known.CompareTo(x.Value.Known);
                if (k==0) k=y.Value.ExploitReported.CompareTo(x.Value.ExploitReported);
                if (k==0) k=y.Value.Priorities.CompareTo(x.Value.Priorities);
                if (k==0) k=y.Value.Findings.CompareTo(x.Value.Findings);
                if (k==0) k=String.CompareOrdinal(x.Key,y.Key);
                return k;
            });
            var actions=new List<ReviewAction>();
            for (int i=0;i<byRank.Count;i++)
            {
                var a=byRank[i].Value;
                a.Action=i+1;
                a.Devices=a.Assets.Count; a.Cves=a.Issues.Count;
                if (i<limit && Fits(512+Cost(a.Update)+Cost(a.Vendor)+Cost(a.Software)+Cost(a.Version)+Cost(a.UpdateId)))
                    actions.Add(a);
                else limit=i;
            }
            totals.Actions=work.Count;
            totals.OmittedActions=work.Count-actions.Count;
            return actions.ToArray();
        }

        ReviewFinding Describe(ReviewChoice choice)
        {
            var row=choice.Selected;
            int on=choice.Now?today:baseline;
            var item=new ReviewFinding {
                AtBaseline=choice.Before, AtComparison=choice.Now, State=choice.State, Priority=choice.Priority,
                Severity=choice.Severity, CVE=row.CVE, First=AssessmentDate.Label(choice.First), Last=AssessmentDate.Label(row.Last),
                LatestObservation=AssessmentDate.Label(choice.Latest),
                AgeDays=on-choice.First, DaysSinceSeen=Math.Max(0,on-row.Last),
                Evidence=on>row.Last?"Grace period":on==row.Last?"Last seen":on==row.First?"First seen":"Within interval",
                Known=choice.Known, KnownDate=AssessmentDate.Label(choice.KnownDay), Epss=choice.Score,
                ExploitReported=choice.Exploit, Records=choice.Records, Conflict=choice.Conflict, Input=row.Source, Row=row.Row
            };
            item.Describe(row.Device,row.App,choice.Status,choice.Support);
            if (!choice.Conflict)
            {
                item.Available=row.Available; item.Update=row.Update; item.UpdateId=row.UpdateId;
                if (choice.Action!=null) item.Action=choice.Action.Action;
            }
            return item;
        }

        ReviewInstallation[] Installations(int limit)
        {
            var index=new ReviewAsset[assets.Count];
            foreach (var device in assets.Values) index[device.Index]=device;
            var products=new ReviewProduct[apps.Count];
            foreach (var product in apps.Values) products[product.Index]=product;
            var installations=new List<ReviewInstallation>();
            foreach (var entry in inventory)
            {
                var device=index[(int)(entry.Key>>32)];
                var app=products[(int)(entry.Key&0xffffffffL)];
                var support=entry.Value;
                string status=SupportState(support);
                device.Installed++; totals.Installations++;
                if (status=="Ended") { device.Ended++; totals.EndedInstallations++; }
                if (status=="Conflict") totals.InventoryConflicts++;
                if (installations.Count>=limit) continue;
                var item=new ReviewInstallation();
                item.Describe(device,app,status,support);
                if (Fits(Cost(item))) installations.Add(item);
                else limit=0;
            }
            totals.OmittedInstallations=inventory.Count-installations.Count;
            return installations.ToArray();
        }

        ReviewDevice[] Devices(int limit)
        {
            var result=new List<ReviewDevice>();
            foreach (var d in assets.Values)
            {
                totals.Devices++;
                if (d.Identity=="DeviceName") totals.NameOnlyDevices++;
                if (d.Conflict) totals.DeviceConflicts++;
                if (d.Machine) totals.Machines++;
                if (d.Machine && d.Records==0) totals.MachinesWithoutAssessments++;
                if (!d.Machine && d.Records!=0) totals.UnmatchedDevices++;
                if (d.Before>0) totals.BaselineDevices++;
                if (d.Now>0) totals.ComparisonDevices++;
                if (d.Before>0 && d.Now==0) totals.BaselineOnlyDevices++;
                if (d.Now>0 && d.Before==0) totals.ComparisonOnlyDevices++;
                if (result.Count<limit)
                {
                    var item=new ReviewDevice(d);
                    if (Fits(Cost(item))) result.Add(item);
                    else limit=0;
                }
            }
            totals.OmittedDevices=assets.Count-result.Count;
            return result.ToArray();
        }

        void BuildDays()
        {
            days=new ReviewDay[today-baseline+1];
            covered=new int[days.Length];
            for (int i=0;i<days.Length;i++) days[i]=new ReviewDay { Date=AssessmentDate.Label(baseline+i) };
            readings.Sort(CompareRecord);
            for (int i=0;i<readings.Count;)
            {
                var a=readings[i];
                int stop=i+1;
                while (stop<readings.Count)
                {
                    var b=readings[stop];
                    if (a.Device!=b.Device || a.App!=b.App || a.CVE!=b.CVE) break;
                    stop++;
                }
                Identify(i,stop);
                i=stop;
            }
            for (int i=0;i<days.Length;i++)
            {
                if (i!=0)
                {
                    days[i].Active+=days[i-1].Active;
                    covered[i]+=covered[i-1];
                }
                days[i].InSpan=covered[i];
                days[i].Carried=days[i].Active-covered[i];
                if (days[i].Carried<0 || (i>0 && days[i].Active!=days[i-1].Active+days[i].Entered-days[i].Left))
                    throw new InvalidDataException("Inconsistent daily review.");
            }
            totals.BaselineObservations=days[0].EndingRows;
            totals.ComparisonObservations=days[days.Length-1].EndingRows;
            if (totals.Baseline!=days[0].Active || totals.Comparison!=days[days.Length-1].Active ||
                totals.Carried!=days[days.Length-1].Carried)
                throw new InvalidDataException("Inconsistent review endpoints.");
        }

        public ReviewResult Complete(int limit,bool hasCatalog,int detailMiB)
        {
            if (finished) throw new InvalidOperationException("Review is complete.");
            if (limit<0 || limit>50000) throw new ArgumentOutOfRangeException("limit");
            if (totals.AssessmentRows==0 && totals.MachineRows==0 && totals.SoftwareRows==0)
                throw new InvalidDataException("Empty assessment review.");
            if (detailMiB<1 || detailMiB>48) throw new ArgumentOutOfRangeException("detailMiB");
            remaining=detailMiB*1048576;
            finished=true;
            catalog=hasCatalog;
            totals.DecodedBytes=bytes;
            BuildDays();
            readings.Clear();
            choices.Sort(CompareChoice);
            totals.Tracked=choices.Count;
            var output=new ReviewResult { Summary=totals,Days=days };
            output.Actions=Actions(limit);
            var findings=new List<ReviewFinding>();
            for (int i=0;i<Math.Min(limit,choices.Count);i++)
            {
                var item=Describe(choices[i]);
                if (!Fits(Cost(item))) break;
                findings.Add(item);
            }
            output.Findings=findings.ToArray();
            output.Devices=Devices(limit);
            output.Inventory=Installations(limit);
            // Inventory counts are computed while projecting all installations.
            for (int i=0;i<output.Devices.Length;i++)
            {
                var item=output.Devices[i];
                var d=assets[(item.Identity=="DeviceId"?"I":"N")+item.DeviceId];
                item.Installed=d.Installed; item.Ended=d.Ended;
            }
            totals.Omitted=choices.Count-output.Findings.Length;
            return output;
        }
    }
}
