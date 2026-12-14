namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Text.RegularExpressions;
    using System.Text;

    public sealed class Advisory
    {
        public string CVE,State,Published,Modified,Origin,Version,Severity,Vector,Weaknesses;
        public string CisaAdded,CisaDue,Description,Action;
        public double? Score;
        public int? SourceInput;
        public bool? AfterSnapshot;
        public bool TextConflict;
        public int Devices, Findings, ScoreDifferences;
        internal string Revision;

        internal bool Compact;
        static bool EqualField(string left,string right,bool differentFormats)
        {
            // Cache rows can lack fields from the API, notably v2 severity.
            return left==right || (differentFormats && (left==null || right==null));
        }
        internal bool Same(Advisory other)
        {
            bool mixed=Compact!=other.Compact;
            return State==other.State && Published==other.Published && Modified==other.Modified &&
                Score==other.Score && (mixed || Origin==other.Origin) &&
                EqualField(Version,other.Version,mixed) && EqualField(Severity,other.Severity,mixed) &&
                EqualField(Vector,other.Vector,mixed) && EqualField(Weaknesses,other.Weaknesses,mixed) &&
                EqualField(CisaAdded,other.CisaAdded,mixed) && EqualField(CisaDue,other.CisaDue,mixed);
        }
        internal bool TextAgrees(Advisory other)
        {
            bool mixed=Compact!=other.Compact;
            return !TextConflict && !other.TextConflict && EqualField(Action,other.Action,mixed) &&
                EqualField(Description,other.Description,mixed);
        }
    }

    // At most two clock precisions and two formats per identifier. An entry
    // without a time of day must still agree with the newest precise entry.
    internal sealed class RevisionSet
    {
        sealed class Edition
        {
            public string Stamp;
            public Advisory Full, Cache;
            public bool Conflict;
            public int Rows;
            public void Include(Advisory item)
            {
                if (Stamp!=null && String.CompareOrdinal(Stamp,item.Revision)>0) return;
                if (Stamp!=item.Revision)
                {
                    Stamp=item.Revision;
                    Full=Cache=null;
                    Rows=0; Conflict=false;
                }
                Rows++;
                Advisory existing=item.Compact?Cache:Full;
                if (existing!=null)
                {
                    if (!existing.Same(item)) Conflict=true;
                    if (!existing.TextAgrees(item)) existing.TextConflict=true;
                }
                else if (item.Compact) Cache=item;
                else Full=item;
            }
        }

        string day;
        int received;
        Edition daily, exact;
        public void Add(Advisory item)
        {
            received++;
            int order=String.CompareOrdinal(item.Modified,day);
            if (order<0) return;
            if (order>0)
            {
                day=item.Modified;
                daily=new Edition(); exact=new Edition();
            }
            (item.Revision.Length==10?daily:exact).Include(item);
        }

        public Advisory Resolve(ReferenceScope summary)
        {
            int kept=exact.Rows+daily.Rows;
            summary.Revisions+=received-kept;
            var latest=new[] {exact.Full,daily.Full,exact.Cache,daily.Cache};
            Advisory best=null;
            bool conflict=exact.Conflict || daily.Conflict, prose=false;
            // Check every pair. A partial cache must not mask a disagreement
            // between two complete entries, or vice versa.
            for (int i=0;i<latest.Length;i++)
            {
                if (latest[i]==null) continue;
                if (best==null) best=latest[i];
                if (latest[i].TextConflict) prose=true;
                for (int j=0;j<i;j++)
                {
                    if (latest[j]==null) continue;
                    if (!latest[i].Same(latest[j])) conflict=true;
                    if (!latest[i].TextAgrees(latest[j])) prose=true;
                }
            }
            if (conflict)
            {
                summary.DisputedRows+=kept;
                return new Advisory {CVE=best.CVE,State="Conflict",Modified=day};
            }
            if (prose)
            {
                best.Action=best.Description=null;
                best.TextConflict=true;
                summary.TextConflicts++;
            }
            summary.Duplicates+=kept-1;
            return best;
        }
    }

    public sealed class ReferenceScope
    {
        public int Files,Records,Matched,Missing,Scored,Rejected,Unscored,Duplicates,Revisions,Conflicts;
        public int AfterSnapshot,ScoreDifferences,MetricConflicts,TextConflicts,DisputedRows;
        public bool TextIncluded;
    }

    public sealed class ReferenceSource
    {
        public int SourceInput,Records,MatchedRows,SelectedIds;
        public int? StartIndex,TotalResults,PageSize,VerifiedMetaInput;
        public long DecodedBytes;
        public string Format,Published,DecodedSha256;
    }

    // Only IDs already present in the supplied device export can be retained.
    public sealed class NvdIndex
    {
        readonly HashSet<string> targets;
        readonly string collectionDay;
        public readonly ReferenceScope Summary=new ReferenceScope();
        public readonly List<ReferenceSource> Sources=new List<ReferenceSource>();
        readonly Dictionary<int,ReferenceSource> sourceById=new Dictionary<int,ReferenceSource>();
        readonly Dictionary<string,RevisionSet> revisions=new Dictionary<string,RevisionSet>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,Advisory> selected=new Dictionary<string,Advisory>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string,HashSet<string>> devices=new Dictionary<string,HashSet<string>>(StringComparer.OrdinalIgnoreCase);
        static readonly string[] Fields={"cvssMetricV40","cvssMetricV31","cvssMetricV30","cvssMetricV2"};
        static readonly string[] Versions={"4.0","3.1","3.0","2.0"};
        const RegexOptions Flags=RegexOptions.CultureInvariant;
        static readonly Regex Identifier=new Regex(@"\ACVE-[0-9]{4}-[0-9]{4,19}\z",Flags);
        static readonly Regex Calendar=new Regex(@"\A[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|[+-][0-9]{2}:[0-9]{2})?)?\z",Flags);
        static readonly Regex VectorForm=new Regex(@"\A(?:CVSS:(?:3\.0|3\.1|4\.0)/)?[A-Za-z]{1,6}:[A-Za-z0-9.]{1,8}(?:/[A-Za-z]{1,6}:[A-Za-z0-9.]{1,8}){1,40}\z",Flags);
        static readonly Regex Weakness=new Regex(@"\ACWE-[0-9]{1,7}\z",Flags);
        static readonly Regex Controls=new Regex(@"[\x00-\x08\x0B\x0C\x0E-\x1F]",Flags);

        public NvdIndex(HashSet<string> ids,string snapshot,bool includeText)
        {
            targets=ids;
            Summary.TextIncluded=includeText;
            if (!String.IsNullOrEmpty(snapshot)) collectionDay=snapshot.Substring(0,10);
        }

        static string Stamp(string raw)
        {
            if (String.IsNullOrWhiteSpace(raw)) return null;
            DateTimeOffset value;
            if (raw.Length>35 || !Calendar.IsMatch(raw) ||
                !DateTimeOffset.TryParse(raw,CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out value))
                throw new InvalidDataException("Invalid reference date.");
            return raw.Length==10 ? raw : value.UtcDateTime.ToString("o",CultureInfo.InvariantCulture);
        }
        static string Day(string time) { return time==null?null:time.Substring(0,10); }
        static string Note(string text)
        {
            if (String.IsNullOrWhiteSpace(text)) return null;
            if (text.Length>16384 || Controls.IsMatch(text)) throw new InvalidDataException("Invalid advisory text.");
            return text.Trim();
        }
        static string English(List<object> descriptions)
        {
            if (descriptions==null) return null;
            string first=null;
            foreach (JsonFields item in descriptions)
            {
                string text=item.Text("value");
                if (String.IsNullOrWhiteSpace(text)) continue;
                if (first==null) first=text;
                if (item.Text("lang")=="en") return Note(text);
            }
            return Note(first);
        }
        static string Codes(object data,bool compact)
        {
            if (data==null) return null;
            var codes=new List<string>();
            var list=data as List<object>;
            if (compact && data is string) list=new List<object> { data };
            if (list==null || list.Count>1024) throw new InvalidDataException("Invalid weakness list.");
            foreach (object value in list)
            {
                if (compact) AddCode(codes,value as string);
                else
                {
                    var items=((JsonFields)value).Array("description");
                    if (items!=null) foreach (JsonFields x in items) AddCode(codes,x.Text("value"));
                }
            }
            codes.Sort(StringComparer.Ordinal);
            return codes.Count==0?null:String.Join(", ",codes.ToArray());
        }
        static void AddCode(List<string> codes,string value)
        {
            if (value==null || !Weakness.IsMatch(value) || codes.Contains(value)) return;
            if (codes.Count>=128) throw new InvalidDataException("Too many weakness codes.");
            codes.Add(value);
        }

        static void Rating(Advisory result,object score,string severity,string vector)
        {
            if (score!=null)
            {
                if (!(score is JsonNumber)) throw new InvalidDataException("Invalid base score.");
                result.Score=((JsonNumber)score).Units(1,100)/10.0;
            }
            if (!String.IsNullOrWhiteSpace(severity))
            {
                switch (severity.ToUpperInvariant())
                {
                    case "CRITICAL": result.Severity="Critical"; break;
                    case "HIGH": result.Severity="High"; break;
                    case "MEDIUM": result.Severity="Medium"; break;
                    case "LOW": result.Severity="Low"; break;
                    case "NONE": result.Severity="None"; break;
                    default: throw new InvalidDataException("Invalid base severity.");
                }
            }
            if (!String.IsNullOrWhiteSpace(vector))
            {
                if (vector.Length>512 || !VectorForm.IsMatch(vector))
                    throw new InvalidDataException("Invalid vector.");
                string version=vector.StartsWith("CVSS:",StringComparison.Ordinal)?vector.Substring(5,3):"2.0";
                if (result.Version!=null && version!=result.Version)
                    throw new InvalidDataException("Inconsistent vector and metric version.");
                result.Vector=vector;result.Version=version;
            }
            if (score!=null) result.State="Scored";
        }

        static void ReadMetric(Advisory result,JsonFields metrics)
        {
            if (metrics==null) return;
            for (int i=0;i<Fields.Length;i++)
            {
                var entries=metrics.Array(Fields[i]);
                if (entries==null || entries.Count==0) continue;
                int priority=-1;
                foreach (JsonFields m in entries)
                {
                    if (m==null) continue;
                    string kind=m.Text("type");
                    if (kind!=null && kind!="Primary" && kind!="Secondary") throw new InvalidDataException("Invalid rating type.");
                    priority=Math.Max(priority,kind=="Primary"?2:kind=="Secondary"?1:0);
                }
                if (priority<0) continue;
                result.Version=Versions[i];
                result.Origin=priority==2?"Primary":priority==1?"Secondary":null;
                Advisory first=null;
                bool conflict=false;
                foreach (JsonFields m in entries)
                {
                    if (m==null || m.Text("type")!=result.Origin) continue;
                    var data=m.Map("cvssData");
                    if (data==null || data.Text("version")!=Versions[i])
                        throw new InvalidDataException("Inconsistent CVSS version.");
                    var candidate=new Advisory {Version=result.Version,State="Unscored"};
                    Rating(candidate,data.Value("baseScore"),data.Text("baseSeverity")??m.Text("baseSeverity"),data.Text("vectorString"));
                    if (first==null) first=candidate;
                    else if (first.Score!=candidate.Score || first.Severity!=candidate.Severity || first.Vector!=candidate.Vector)
                        conflict=true;
                }
                if (first==null) throw new InvalidDataException("Invalid rating type.");
                if (conflict) result.State="Conflict";
                else
                {
                    result.State=first.State;
                    result.Score=first.Score;
                    result.Severity=first.Severity;
                    result.Vector=first.Vector;
                }
                return;
            }
        }

        Advisory Parse(JsonFields item,bool compact,int input,string id)
        {
            string published=Stamp(item.Text(compact?"PublishedDate":"published"));
            string changed=Stamp(item.Text(compact?"LastModifiedDate":"lastModified"));
            if (published==null || changed==null || String.CompareOrdinal(Day(published),Day(changed))>0 ||
                (changed.Length==published.Length && String.CompareOrdinal(published,changed)>0))
                throw new InvalidDataException("Missing or out-of-order publication dates.");
            var rec=new Advisory { CVE=id, Published=Day(published), Modified=Day(changed),
                Revision=changed, Compact=compact, SourceInput=input, State="Unscored" };
            string status=(item.Text("vulnStatus")??"").Trim();
            if (String.Equals(status,"Rejected",StringComparison.OrdinalIgnoreCase) ||
                String.Equals(status,"Withdrawn",StringComparison.OrdinalIgnoreCase))
            { rec.State="Rejected"; return rec; }
            if (compact)
            {
                rec.Origin="Cache";
                Rating(rec,item.Value("BaseScore"),item.Text("BaseSeverity"),item.Text("Vector"));
            }
            else ReadMetric(rec,item.Map("metrics"));
            rec.Weaknesses=Codes(item.Value("weaknesses"),compact);
            rec.CisaAdded=Day(Stamp(item.Text("cisaExploitAdd")));
            rec.CisaDue=Day(Stamp(item.Text("cisaActionDue")));
            if (Summary.TextIncluded)
            {
                rec.Description=compact?Note(item.Text("VulnerabilityDescription")):English(item.Array("descriptions"));
                rec.Action=Note(item.Text("cisaRequiredAction"));
            }
            return rec;
        }

        void Merge(Advisory value)
        {
            RevisionSet history;
            if (!revisions.TryGetValue(value.CVE,out history))
            {
                history=new RevisionSet();
                revisions.Add(value.CVE,history);
            }
            history.Add(value);
        }

        public void Add(TextReader input,int sourceInput)
        {
            var document=new FeedDocument(input);
            var file=new ReferenceSource {SourceInput=sourceInput};
            document.Read(delegate(JsonFields record,bool compact) {
                var item=compact?record:record.Map("cve");
                if (item==null) throw new InvalidDataException("Missing CVE object.");
                string id=item.Text(compact?"CveId":"id");
                if (id==null || !Identifier.IsMatch(id)) throw new InvalidDataException("Invalid reference ID.");
                if (!targets.Contains(id)) return;
                file.MatchedRows++;
                Merge(Parse(item,compact,sourceInput,id));
            });
            var header=document.Header;
            file.Records=document.Rows;
            if (document.ArrayName=="records")
            {
                if (header.Text("version")!="nvd-cve-cache-v1" || header.CountOf("recordCount")!=document.Rows)
                    throw new InvalidDataException("Unexpected cache version or record count.");
                file.Format="NVD cache v1";
                file.Published=Day(Stamp(header.Text("syncedAtUtc")));
            }
            else
            {
                if (header.Text("format")!="NVD_CVE" || header.Text("version")!="2.0")
                    throw new InvalidDataException("Unexpected NVD format or version.");
                int start=header.CountOf("startIndex"), total=header.CountOf("totalResults");
                int page=header.CountOf("resultsPerPage");
                if (start>total || document.Rows!=Math.Min(page,total-start) ||
                    (page==0 && total>start)) throw new InvalidDataException("Inconsistent NVD page.");
                file.StartIndex=start;file.TotalResults=total;file.PageSize=page;
                file.Format="NVD CVE 2.0";
                file.Published=Day(Stamp(header.Text("timestamp")));
            }
            sourceById.Add(sourceInput,file);
            Sources.Add(file);
            Summary.Files++;
            Summary.Records+=document.Rows;
        }

        public Advisory Match(string id,string device,double? original)
        {
            Advisory record;
            if (!selected.TryGetValue(id,out record))
            {
                RevisionSet history;
                record=revisions.TryGetValue(id,out history)?history.Resolve(Summary):new Advisory {CVE=id,State="No match"};
                revisions.Remove(id);
                if (record.SourceInput.HasValue) sourceById[record.SourceInput.Value].SelectedIds++;
                selected.Add(id,record);
            }
            HashSet<string> affected;
            if (!devices.TryGetValue(id,out affected))
            {
                affected=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                devices.Add(id,affected);
                if (record.State=="No match") Summary.Missing++;
                else Summary.Matched++;
                switch (record.State)
                {
                    case "Scored": Summary.Scored++; break;
                    case "Conflict":
                        Summary.Conflicts++;
                        if (record.SourceInput.HasValue) Summary.MetricConflicts++;
                        break;
                    case "Rejected": Summary.Rejected++; break;
                    case "Unscored": Summary.Unscored++; break;
                }
                if (collectionDay!=null && record.Modified!=null)
                {
                    record.AfterSnapshot=String.CompareOrdinal(record.Modified,collectionDay)>0;
                    if (record.AfterSnapshot==true) Summary.AfterSnapshot++;
                }
            }
            if (affected.Add(device)) record.Devices++;
            record.Findings++;
            if (record.Score.HasValue && original.HasValue && record.Score.Value!=original.Value)
            { record.ScoreDifferences++; Summary.ScoreDifferences++; }
            return record;
        }

        public Advisory[] Results()
        {
            var rows=new List<Advisory>(selected.Values);
            rows.Sort(delegate(Advisory a,Advisory b){ return String.CompareOrdinal(a.CVE,b.CVE); });
            return rows.ToArray();
        }
    }
}
