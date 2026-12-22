// Read exactly one gzip member. Framework GZipStream can accept a missing
// trailer and different .NET versions handle concatenated members differently.
// Use the platform's inflater for DEFLATE, validating the envelope here.
namespace DefenderEvidence
{
    using System;
    using System.IO;
    using System.IO.Compression;

    public abstract class SequentialInput : Stream
    {
        public override bool CanRead { get {return true;} }
        public override bool CanSeek { get {return false;} }
        public override bool CanWrite { get {return false;} }
        public override long Length { get {throw new NotSupportedException();} }
        public override long Position {get {throw new NotSupportedException();} set {throw new NotSupportedException();}}
        public override void Flush() {}
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] data,int offset,int size) { throw new NotSupportedException(); }
        public override long Seek(long offset,SeekOrigin origin) { throw new NotSupportedException(); }
    }

    public sealed class SingleGzipStream : SequentialInput
    {
        sealed class Payload : SequentialInput
        {
            readonly Stream source;
            public long Left { get {return source.Length-8-source.Position;} }
            public Payload(Stream stream) { source=stream; }
            public override int Read(byte[] data,int offset,int size)
            {
                if (size==0) return 0;
                long left=Left;
                if (left<=0) throw new InvalidDataException("Incomplete compressed payload.");
                // Isolate the last byte in its own read. If DEFLATE finishes
                // early, read-ahead cannot swallow all the extra bytes.
                int count=(int)Math.Min((long)size,left==1?1:left-1);
                int n=source.Read(data,offset,count);
                if (n==0) throw new InvalidDataException("Incomplete compressed payload.");
                return n;
            }
        }
        readonly Stream file;
        readonly Payload payload;
        readonly DeflateStream inflate;
        uint crc=0xffffffff;
        long total;
        bool verified;

        static readonly uint[] Table=CreateCrcTable();
        static uint[] CreateCrcTable()
        {
            var values=new uint[256];
            for (uint j=0;j<256;j++)
            {
                uint c=j;
                for (int bit=0;bit<8;bit++) c=(c&1)==1?0xedb88320^(c>>1):c>>1;
                values[j]=c;
            }
            return values;
        }

        public SingleGzipStream(Stream stream)
        {
            file=stream;
            if (!file.CanSeek || file.Position!=0 || file.Length<20 ||
                HeaderByte()!=31 || HeaderByte()!=139 || HeaderByte()!=8)
                throw new InvalidDataException("Expected a complete gzip file.");
            int flags=HeaderByte();
            if ((flags&224)!=0) throw new InvalidDataException("Reserved gzip flags.");
            for (int i=0;i<6;i++) HeaderByte();
            if ((flags&4)!=0)
            {
                int extra=HeaderByte() | (HeaderByte()<<8);
                for (int i=0;i<extra;i++) HeaderByte();
            }
            if ((flags&8)!=0) while (HeaderByte()!=0) {}
            if ((flags&16)!=0) while (HeaderByte()!=0) {}
            if ((flags&2)!=0)
            {
                uint check=(uint)(ByteFromFile()|(ByteFromFile()<<8));
                if (check!=((~crc)&0xffff)) throw new InvalidDataException("Gzip header checksum mismatch.");
            }
            crc=0xffffffff;
            payload=new Payload(file);
            inflate=new DeflateStream(payload,CompressionMode.Decompress,true);
        }

        int ByteFromFile()
        {
            int value=file.ReadByte();
            if (value<0) throw new InvalidDataException("Incomplete gzip envelope.");
            return value;
        }
        int HeaderByte()
        {
            if (file.Position>=1048576 || file.Position>=file.Length-8)
                throw new InvalidDataException("Invalid gzip header.");
            int value=ByteFromFile();
            crc=Table[(crc^(uint)value)&255]^(crc>>8);
            return value;
        }
        uint Word()
        {
            uint value=0;
            for (int bit=0;bit<32;bit+=8) value|=(uint)ByteFromFile()<<bit;
            return value;
        }

        public override int Read(byte[] data,int offset,int size)
        {
            if (size==0 || verified) return 0;
            int n=inflate.Read(data,offset,size);
            if (n==0)
            {
                if (payload.Left!=0) throw new InvalidDataException("Expected a single gzip member with no trailing bytes.");
                if (Word()!=~crc || Word()!=unchecked((uint)total))
                    throw new InvalidDataException("Gzip checksum or length mismatch.");
                verified=true;
                return 0;
            }
            total+=n;
            uint current=crc;
            int until=offset+n;
            for (int i=offset;i<until;i++)
                current=Table[(current^data[i])&255]^(current>>8);
            crc=current;
            return n;
        }
        public void ConfirmEnd()
        {
            if (!verified && ReadByte()!=-1) throw new InvalidDataException("Incomplete gzip read.");
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) inflate.Dispose();
            base.Dispose(disposing);
        }
    }
}
