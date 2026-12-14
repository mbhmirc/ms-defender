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
            if (state=="Commit mismatch") return;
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
        static Dictionary<string,PSObject> Members(PSObject table,bool inventory)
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
                if (inventory && (SavedLog.Value(row,"Parser") as string!="File metadata" || String.IsNullOrEmpty(SavedLog.Value(row,"Sha256") as string))) continue;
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
        public static void ValidateReport(PSObject inspection,PSObject report)
        {
            var rows=SavedLog.Rows<JournalRow>(inspection,"Journals",4096);
            var bundle=SavedLog.Value(report,"SupportBundle") as PSObject;
            var cab=SavedLog.Value(report,"CABIntelligence") as PSObject;
            var members=Members(bundle,true);
            var manifest=Members(SavedLog.Value(cab,"Manifest") as PSObject,false);
            var eligible=new HashSet<string>(StringComparer.Ordinal);
            foreach (var name in members.Keys)
                if (name.EndsWith("-wal",StringComparison.OrdinalIgnoreCase)) eligible.Add(name);
            foreach (var r in rows)
            {
                Check(eligible.Remove(r.SourceFile),"journal identity");
                Bound(members,r.SourceFile,r.SourceHash,r.Bytes);
                Bound(manifest,r.SourceFile,r.SourceHash,r.Bytes);
                string sibling=r.SourceFile.Substring(0,r.SourceFile.Length-4)+"-shm";
                if (members.ContainsKey(sibling))
                {
                    Check(String.Equals(r.IndexFile,sibling,StringComparison.OrdinalIgnoreCase) && r.IndexBytes.HasValue,"index identity");
                    Bound(members,r.IndexFile,r.IndexHash,r.IndexBytes.Value);
                    Bound(manifest,r.IndexFile,r.IndexHash,r.IndexBytes.Value);
                }
                else Check(r.IndexFile==null && r.IndexHash==null && !r.IndexBytes.HasValue,"orphan index");
                ValidateCounts(r);
                ValidateIndex(r);
            }
            Check(eligible.Count==0,"complete member set");
        }
    }
}
