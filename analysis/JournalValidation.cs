namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public static partial class ArchiveJournal
    {
        static void Check(bool ok,string field) {SavedLog.Require(ok,field);}
        static void ValidateIndex(JournalRow r)
        {
            bool bound=r.IndexFile!=null;
            bool scanned=r.Frames.HasValue;
            string state=r.IndexState;
            bool absent=state=="Absent",skipped=state=="Not checked",badLength=state=="Index length";
            Check(absent==!bound && skipped==(bound && !scanned) &&
                badLength==(bound && scanned && (r.IndexBytes<32768 || r.IndexBytes%32768!=0)),"index length");
            bool noData=absent || skipped || badLength || state=="Index format" || state=="Header copies" ||
                state=="Index checksum" || state=="Index capacity" || state=="Backfill count" || state=="Different journal";
            if (noData)
            {
                Check(!r.IndexFrame.HasValue && !r.IndexPages.HasValue && !r.Backfill.HasValue && !r.Mapped.HasValue,"unchecked index");
                return;
            }
            Check(r.IndexFrame.HasValue && r.IndexFrame<=r.IndexBytes/32768*4096-34 && r.IndexPages.HasValue &&
                r.IndexPages<UInt32.MaxValue && r.Backfill.HasValue && r.Backfill<=r.IndexFrame,"index totals");
            if (r.IndexFrame==0 || r.IndexFrame>r.VerifiedFrames)
            {
                Check(!r.Mapped.HasValue && state==(r.IndexFrame==0?"Empty index":"Beyond prefix"),"unverified prefix");
                return;
            }
            Check(r.Mapped.HasValue && r.Mapped<=r.IndexFrame,"mapped pages");
            if (r.Mapped<r.IndexFrame) {Check(state=="Page map","page map");return;}
            if (state=="Backfill boundary")
            {
                Check(r.Backfill>0 && r.Backfill!=r.LastCommit && r.VerifiedFrames>r.Commits,"checkpoint boundary");
                return;
            }
            if (state=="Commit mismatch") return;
            Check((r.Backfill==0 || r.Backfill==r.IndexFrame) || r.Commits>=(r.IndexFrame==r.LastCommit?2:3),"checkpoint count");
            Check(r.IndexPages>0 && r.IndexFrame<=r.LastCommit &&
                (r.IndexFrame==r.LastCommit?state=="Last commit" && r.IndexPages==r.DatabasePages:
                state=="Earlier commit" && r.Commits>=2),"commit reference");
        }
        static void ValidateCounts(JournalRow r)
        {
            if (!r.Frames.HasValue)
            {
                Check(r.Bytes<32?r.State=="Short header":r.State=="Unknown format" || r.State=="Unsupported version" ||
                    r.State=="Page size" || r.State=="Header checksum","header");
                Check(!r.VerifiedFrames.HasValue && !r.Commits.HasValue && !r.LastCommit.HasValue && !r.PageSize.HasValue &&
                    !r.DatabasePages.HasValue && !r.UniquePages.HasValue && !r.TrailingBytes.HasValue && r.ChecksumOrder==null,"unverified header");
                return;
            }
            Check(r.Bytes>=32 && r.PageSize.HasValue && Size(r.PageSize.Value) &&
                (r.ChecksumOrder=="Little" || r.ChecksumOrder=="Big"),"page size");
            int width=r.PageSize.Value+24;
            Check(r.Frames==(r.Bytes-32)/width && r.TrailingBytes==(r.Bytes-32)%width &&
                r.VerifiedFrames.HasValue && r.VerifiedFrames<=r.Frames &&
                r.UniquePages.HasValue && r.UniquePages<=r.VerifiedFrames &&
                (r.VerifiedFrames==0)==(r.UniquePages==0),"frames");
            Check(r.Commits.HasValue && r.LastCommit.HasValue && r.Commits<=r.LastCommit &&
                r.LastCommit<=r.VerifiedFrames && (r.Commits==0)==(r.LastCommit==0) &&
                (r.Commits==0?!r.DatabasePages.HasValue:r.DatabasePages>0 && r.DatabasePages<UInt32.MaxValue),"commits");
            Check(r.Frames==r.VerifiedFrames?r.State==(r.TrailingBytes==0?"Verified":"Partial tail"):
                r.State=="Frame checksum" || r.State=="Salt change" || r.State=="Page number","prefix");
        }
        static Dictionary<string,PSObject> Members(PSObject table)
        {
            var files=SavedLog.Value(table,"Files") as object[];
            Check(files!=null && files.Length<=4096,"member list");
            var result=new Dictionary<string,PSObject>(StringComparer.OrdinalIgnoreCase);
            foreach (var item in files)
            {
                var row=item as PSObject;
                string file=SavedLog.Value(row,"File") as string;
                Check(!String.IsNullOrEmpty(file),"member name");
                if (!(file.EndsWith("-wal",StringComparison.OrdinalIgnoreCase) || file.EndsWith("-shm",StringComparison.OrdinalIgnoreCase))) continue;
                Check(SavedLog.Value(row,"Parser") as string=="File metadata","journal parser");
                result.Add(file,row);
            }
            return result;
        }
        static void Bound(Dictionary<string,PSObject> members,string file,string hash,long bytes)
        {
            Check(file!=null && members.ContainsKey(file) && SavedLog.Matches(hash,"[a-f0-9]{64}") &&
                hash==hash.ToUpperInvariant() && bytes>0 && bytes<=536870912,"member");
            var m=members[file];
            object length=SavedLog.Value(m,"Bytes");
            Check(file==SavedLog.Value(m,"File") as string && hash==SavedLog.Value(m,"Sha256") as string &&
                (length is int || length is long) && Convert.ToInt64(length)==bytes,"digest and length");
        }
        // A WAL may have multiple checkpoint snapshots. Each contributes
        // facts about the same set of commit frames even when indexes differ.
        sealed class Boundaries
        {
            readonly HashSet<long> yes=new HashSet<long>(),no=new HashSet<long>();
            readonly Dictionary<long,long> pages=new Dictionary<long,long>();
            void Mark(long frame,long? size)
            {
                if (frame==0) return;
                Check(!no.Contains(frame),"checkpoint contradiction");
                yes.Add(frame);
                long known;
                if (!size.HasValue) return;
                if (pages.TryGetValue(frame,out known)) Check(known==size,"commit size");
                else pages.Add(frame,size.Value);
            }
            public void Observe(JournalRow r)
            {
                if (!r.Frames.HasValue) return;
                int last=r.LastCommit.Value,total=r.Commits.Value;
                Mark(last,r.DatabasePages);
                if (r.IndexState=="Backfill boundary")
                {
                    long frame=r.Backfill.Value;
                    Check(!yes.Contains(frame),"known commit");
                    if (frame<last) no.Add(frame);
                }
                if (r.IndexState=="Last commit" || r.IndexState=="Earlier commit")
                    Mark(r.IndexFrame.Value,r.IndexPages);
                if (r.IndexState=="Last commit" || r.IndexState=="Earlier commit" || r.IndexState=="Commit mismatch")
                {
                    Check(r.Backfill<=last,"checkpoint after last commit");
                    Mark(r.Backfill.Value,null);
                }
                Check(yes.Count<=total && no.Count<=last-total,"known boundaries");
            }
        }
        // Header errors precede the check against the WAL's salt. Later
        // values are comparable only after both journals match that header.
        sealed class IndexFacts
        {
            string header,format;
            JournalRow decoded;
            public void Observe(JournalRow r)
            {
                if (r.IndexState=="Not checked") return;
                var state=r.IndexState;
                string result=state=="Index length" || state=="Index format" || state=="Header copies" ||
                    state=="Index checksum"?state:"Read";
                Check(header==null || header==result,"copied index header");
                header=result;
                if (result!="Read" || state=="Different journal") return;
                string value=r.IndexFrame.HasValue?"Decoded":state;
                Check(format==null || format==value,"copied index fields");
                format=value;
                if (decoded==null) decoded=r;
                else Check(decoded.IndexFrame==r.IndexFrame && decoded.IndexPages==r.IndexPages &&
                    decoded.Backfill==r.Backfill && decoded.PageSize==r.PageSize &&
                    decoded.ChecksumOrder==r.ChecksumOrder,"copied index facts");
            }
        }
        sealed class Copies
        {
            readonly Dictionary<string,JournalRow> logs=new Dictionary<string,JournalRow>(),pairs=new Dictionary<string,JournalRow>();
            readonly Dictionary<string,Boundaries> commits=new Dictionary<string,Boundaries>();
            readonly Dictionary<string,IndexFacts> indexes=new Dictionary<string,IndexFacts>();
            public void Observe(JournalRow r)
            {
                JournalRow prior;
                if (logs.TryGetValue(r.SourceHash,out prior))
                {
                    Check(prior.Bytes==r.Bytes && prior.State==r.State && prior.PageSize==r.PageSize &&
                        prior.ChecksumOrder==r.ChecksumOrder && prior.Frames==r.Frames &&
                        prior.VerifiedFrames==r.VerifiedFrames && prior.TrailingBytes==r.TrailingBytes &&
                        prior.UniquePages==r.UniquePages && prior.Commits==r.Commits &&
                        prior.LastCommit==r.LastCommit && prior.DatabasePages==r.DatabasePages,"journal copy");
                }
                else
                {
                    logs.Add(r.SourceHash,r);
                    commits.Add(r.SourceHash,new Boundaries());
                }
                commits[r.SourceHash].Observe(r);
                if (r.IndexHash==null) return;
                IndexFacts index;
                if (!indexes.TryGetValue(r.IndexHash,out index)) indexes.Add(r.IndexHash,index=new IndexFacts());
                index.Observe(r);
                string pair=r.SourceHash+r.IndexHash;
                if (pairs.TryGetValue(pair,out prior))
                    Check(prior.IndexState==r.IndexState && prior.Mapped==r.Mapped,"companion comparison");
                else pairs.Add(pair,r);
            }
        }
        public static void ValidateReport(PSObject inspection,PSObject report)
        {
            var rows=SavedLog.Rows<JournalRow>(inspection,"Journals",4096);
            var bundle=SavedLog.Value(report,"SupportBundle") as PSObject;
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            var members=Members(bundle);
            var manifest=Members(SavedLog.Value(cab,"Manifest") as PSObject);
            var eligible=new HashSet<string>(StringComparer.Ordinal);
            var copies=new Copies();
            var lengths=new Dictionary<string,long>();
            long stagedLimit=1048576,smallestSkipped=Int64.MaxValue;
            Check(members.Count==manifest.Count,"journal inventories");
            foreach (var item in manifest)
            {
                string name=item.Key;
                Check(members.ContainsKey(name),"member coverage");
                var record=members[name];
                object len=SavedLog.Value(item.Value,"Bytes"),other=SavedLog.Value(record,"Bytes");
                object hash=SavedLog.Value(item.Value,"Sha256");
                Check(name==SavedLog.Value(record,"File") as string && (len is int || len is long) &&
                    (other is int || other is long) && Convert.ToInt64(len)==Convert.ToInt64(other) &&
                    Object.Equals(hash,SavedLog.Value(record,"Sha256")),"matching inventories");
                var status=SavedLog.Value(record,"Status") as string;
                var parsed=SavedLog.Value(item.Value,"ParserStatus") as string;
                long bytes=Convert.ToInt64(len);
                if (hash!=null)
                {
                    Check((status=="Metadata only" && parsed==status) ||
                        (status=="Unreadable or malformed" && parsed=="Failed"),"staged statuses");
                    Bound(members,name,hash as string,bytes);
                    long known;
                    if (lengths.TryGetValue((string)hash,out known)) Check(known==bytes,"hash length");
                    else lengths.Add((string)hash,bytes);
                    stagedLimit=Math.Max(stagedLimit,((bytes+1048575)/1048576)*1048576);
                    if (name.EndsWith("-wal",StringComparison.OrdinalIgnoreCase)) eligible.Add(name);
                }
                else
                {
                    Check(status==parsed && (status=="Empty"?bytes==0:status=="Over limit" && bytes>1048576),"unstaged member");
                    if (bytes>0) smallestSkipped=Math.Min(smallestSkipped,bytes);
                }
            }
            Check(stagedLimit<smallestSkipped,"shared file size threshold");
            foreach (var r in rows)
            {
                Check(eligible.Remove(r.SourceFile),"journal identity");
                Bound(members,r.SourceFile,r.SourceHash,r.Bytes);
                Bound(manifest,r.SourceFile,r.SourceHash,r.Bytes);
                string sibling=r.SourceFile.Substring(0,r.SourceFile.Length-4)+"-shm";
                if (members.ContainsKey(sibling) && SavedLog.Value(members[sibling],"Sha256")!=null)
                {
                    Check(String.Equals(r.IndexFile,sibling,StringComparison.OrdinalIgnoreCase) && r.IndexBytes.HasValue,"index identity");
                    Bound(members,r.IndexFile,r.IndexHash,r.IndexBytes.Value);
                    Bound(manifest,r.IndexFile,r.IndexHash,r.IndexBytes.Value);
                }
                else Check(r.IndexFile==null && r.IndexHash==null && !r.IndexBytes.HasValue,"orphan index");
                ValidateCounts(r);
                ValidateIndex(r);
                copies.Observe(r);
            }
            Check(eligible.Count==0,"complete member set");
        }
    }
}
