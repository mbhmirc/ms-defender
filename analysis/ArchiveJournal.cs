// Read-only structural inspection of a staged WAL and optional wal-index.
// Never load SQLite, decode page payloads or open the associated database.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Security.Cryptography;

    public sealed class JournalRow
    {
        public string SourceFile,SourceHash,State,ChecksumOrder;
        public long Bytes;
        public int? PageSize,Frames,VerifiedFrames,Commits,LastCommit,UniquePages,TrailingBytes;
        public long? DatabasePages;
        public string IndexFile,IndexHash,IndexState;
        public long? IndexBytes,IndexFrame,IndexPages,Backfill;
        public int? Mapped;
    }
    public static partial class ArchiveJournal
    {
        const uint Version=3007000;
        static uint Word(byte[] b,int at,bool big)
        {
            return big?(uint)b[at]<<24 | (uint)b[at+1]<<16 | (uint)b[at+2]<<8 | b[at+3]:
                (uint)b[at+3]<<24 | (uint)b[at+2]<<16 | (uint)b[at+1]<<8 | b[at];
        }
        static uint Big(byte[] b,int at) {return Word(b,at,true);}
        struct Checksum
        {
            uint a,b;
            public void Add(byte[] data,int at,int length,bool big)
            {
                unchecked
                {
                    for (int i=at;i<at+length;i+=8)
                    {
                        a+=Word(data,i,big)+b;
                        b+=Word(data,i+4,big)+a;
                    }
                }
            }
            public bool Matches(byte[] bytes,int at,bool big) {return a==Word(bytes,at,big) && b==Word(bytes,at+4,big);}
        }
        static bool Size(long n) {return n>=512 && n<=65536 && (n & (n-1))==0;}
        static void Take(Stream file,byte[] buffer)
        {
            int read=0;
            while (read<buffer.Length)
            {
                int n=file.Read(buffer,read,buffer.Length-read);
                if (n==0) throw new EndOfStreamException();
                read+=n;
            }
        }
        static void Verify(FileStream file,string expected,long length)
        {
            if (file.Length!=length || length>536870912) throw new InvalidDataException("Invalid member length.");
            using (var sha=SHA256.Create())
                if (BitConverter.ToString(sha.ComputeHash(file)).Replace("-","")!=expected)
                    throw new InvalidDataException("Member changed.");
            file.Position=0;
        }
        static bool Header(JournalRow row,byte[] h)
        {
            uint magic=Big(h,0);
            if (magic!=0x377f0682U && magic!=0x377f0683U) {row.State="Unknown format";return false;}
            if (Big(h,4)!=Version) {row.State="Unsupported version";return false;}
            if (!Size(Big(h,8))) {row.State="Page size";return false;}
            return true;
        }
        // SQLite stores frame checksums in big-endian order regardless of
        // the byte order chosen for the checksum input words.
        static void Scan(FileStream file,JournalRow row,string sidecar)
        {
            Verify(file,row.SourceHash,row.Bytes);
            if (file.Length<32) {row.State="Short header";return;}
            var h=new byte[32];
            Take(file,h);
            if (!Header(row,h)) return;
            bool big=h[3]==0x83;
            Checksum checksum=new Checksum();
            checksum.Add(h,0,24,big);
            if (!checksum.Matches(h,24,true)) {row.State="Header checksum";return;}
            int page=(int)Big(h,8),length=page+24;
            int count=(int)((row.Bytes-32)/length),tail=(int)((row.Bytes-32)%length);
            row.PageSize=page;
            row.ChecksumOrder=big?"Big":"Little";
            row.Frames=count;row.TrailingBytes=tail;
            row.State=tail>0?"Partial tail":"Verified";
            int valid=0,commits=0,last=0;
            var pages=new HashSet<uint>();
            var frame=new byte[length];
            for (int i=1;i<=count;i++)
            {
                Take(file,frame);
                uint number=Big(frame,0),db=Big(frame,4);
                if (Big(frame,8)!=Big(h,16) || Big(frame,12)!=Big(h,20)) {row.State="Salt change";break;}
                if (number==0 || number==UInt32.MaxValue || db==UInt32.MaxValue) {row.State="Page number";break;}
                checksum.Add(frame,0,8,big);
                checksum.Add(frame,24,page,big);
                if (!checksum.Matches(frame,16,true)) {row.State="Frame checksum";break;}
                valid++;pages.Add(number);
                if (db>0) {commits++;last=i;row.DatabasePages=db;}
            }
            row.Commits=commits;row.LastCommit=last;row.UniquePages=pages.Count;row.VerifiedFrames=valid;
            if (sidecar==null) return;
            using (var index=File.Open(sidecar,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                Verify(index,row.IndexHash,row.IndexBytes.Value);
                row.IndexState=Compare(index,file,h,row,big);
            }
        }
        // The two wal-index headers and the page map use the writer's native
        // byte order. The salt bytes are copied verbatim from the WAL header.
        static string Compare(FileStream index,FileStream file,byte[] wal,JournalRow row,bool walBig)
        {
            if (index.Length<32768 || index.Length%32768!=0) return "Index length";
            var h=new byte[136];
            Take(index,h);
            for (int k=0;k<48;k++) if (h[k]!=h[k+48]) return "Header copies";
            bool big=Big(h,0)==Version;
            if (Word(h,0,big)!=Version || h[12]!=1 || h[13]>1) return "Index format";
            Checksum sum=new Checksum();
            sum.Add(h,0,40,big);
            if (!sum.Matches(h,40,big)) return "Index checksum";
            int size=big?(h[14]<<8)+h[15]:(h[15]<<8)+h[14];
            if (size==1) size=65536;
            if (!Size(size)) return "Index format";
            if (size!=row.PageSize || (h[13]!=0)!=walBig || Big(h,32)!=Big(wal,16) || Big(h,36)!=Big(wal,20))
                return "Different journal";
            uint limit=Word(h,16,big),pages=Word(h,20,big),back=Word(h,96,big);
            if (limit>index.Length/32768*4096-34 || pages==UInt32.MaxValue) return "Index capacity";
            if (back>limit) return "Backfill count";
            row.IndexFrame=limit;row.IndexPages=pages;row.Backfill=back;
            if (limit==0) return "Empty index";
            if (limit>row.VerifiedFrames.Value) return "Beyond prefix";
            // Walk only the referenced prefix. Frames 1..4062 use the first
            // page map. Each later 32 KiB unit has 4096 entries.
            var header=new byte[24];
            var slot=new byte[4];
            int matched=0;
            bool boundary=back==0;
            for (int n=0;n<limit;n++)
            {
                if (n>=4062 && (n-4062)%4096==0) index.Position=32768L*(1+(n-4062)/4096);
                Take(index,slot);
                file.Position=32L+(long)n*(size+24);
                Take(file,header);
                if (n+1==back) boundary=Big(header,4)!=0;
                if (Word(slot,0,big)==Big(header,0)) matched++;
            }
            row.Mapped=matched;
            if (matched!=limit) return "Page map";
            if (!boundary) return "Backfill boundary";
            if (pages==0 || Big(header,4)!=pages || Big(header,16)!=Word(h,24,big) || Big(header,20)!=Word(h,28,big))
                return "Commit mismatch";
            return limit==row.LastCommit.Value?"Last commit":"Earlier commit";
        }
        public static JournalRow Read(string journal,string file,string digest,long bytes,
            string sidecar,string related,string indexDigest,long? indexBytes)
        {
            var row=new JournalRow { SourceFile=file,SourceHash=digest,Bytes=bytes,IndexState="Absent" };
            if (!String.IsNullOrEmpty(sidecar))
            {
                row.IndexFile=related;row.IndexHash=indexDigest;row.IndexBytes=indexBytes;row.IndexState="Not checked";
            }
            else sidecar=null;
            using (var stream=File.Open(journal,FileMode.Open,FileAccess.Read,FileShare.Read)) Scan(stream,row,sidecar);
            return row;
        }
    }
}
