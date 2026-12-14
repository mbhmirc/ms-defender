// Read JSON using the .NET JSON-to-XML reader on both PowerShell editions.
// The reader is created by the caller so this file needs no third-party assemblies.
using System;
using System.IO;
using System.Xml;
using System.Text;
using System.Globalization;
using System.Collections.Generic;

namespace DefenderEvidence
{
    // Watch decompressed bytes, even while skipping unused records. The
    // framework reader on Windows PowerShell needs a BOM-free UTF-8 stream.
    public sealed class FeedStream : Stream
    {
        readonly Stream input;
        readonly long limit;
        readonly byte[] prefix = new byte[3];
        int position, pending;
        long used;
        public FeedStream(Stream stream, long maxBytes)
        {
            input=stream; limit=maxBytes;
            while (pending<3)
            {
                int read=input.Read(prefix,pending,3-pending);
                if (read==0) break;
                pending+=read;
            }
            if (pending==3 && prefix[0]==239 && prefix[1]==187 && prefix[2]==191)
            { position=3; used=3; }
        }
        public override int Read(byte[] data,int offset,int size)
        {
            int read;
            if (position<pending)
            {
                read=Math.Min(size,pending-position);
                Buffer.BlockCopy(prefix,position,data,offset,read);
                position+=read;
            }
            else read=input.Read(data,offset,size);
            used+=read;
            if (used>limit) throw new InvalidDataException("Reference file exceeds the decoded size budget.");
            return read;
        }
        public override bool CanRead { get {return true;} }
        public override bool CanSeek { get {return false;} }
        public override bool CanWrite { get {return false;} }
        public override long Length { get { throw new NotSupportedException(); } }
        public override long Position {get {return used;} set {throw new NotSupportedException();}}
        public override void Flush() {}
        public override void SetLength(long value) { throw new NotSupportedException(); }
        public override void Write(byte[] data,int offset,int size) { throw new NotSupportedException(); }
        public override long Seek(long offset,SeekOrigin origin) { throw new NotSupportedException(); }
    }

    internal sealed class JsonFields : Dictionary<string,object>
    {
        public JsonFields() : base(StringComparer.OrdinalIgnoreCase) {}
        public object Value(string key)
        {
            object obj;
            return TryGetValue(key,out obj)?obj:null;
        }
        public string Text(string key)
        {
            object obj=Value(key);
            if (obj==null) return null;
            if (!(obj is string)) throw new InvalidDataException("Expected a text field.");
            return (string)obj;
        }
        public JsonFields Map(string key)
        {
            object obj=Value(key);
            if (obj==null) return null;
            if (!(obj is JsonFields)) throw new InvalidDataException("Expected an object.");
            return (JsonFields)obj;
        }
        public List<object> Array(string key)
        {
            object obj=Value(key);
            if (obj==null) return null;
            if (!(obj is List<object>)) throw new InvalidDataException("Expected an array.");
            return (List<object>)obj;
        }
        public int CountOf(string key)
        {
            object obj=Value(key);
            if (!(obj is double)) throw new InvalidDataException("Expected an integer count.");
            double n=(double)obj;
            if (n<0 || n>Int32.MaxValue || Math.Truncate(n)!=n) throw new InvalidDataException("Invalid count.");
            return (int)n;
        }
    }

    // Read one bounded record at a time. Repeated keys could allow a score
    // to change meaning between JSON implementations, so fail closed.
    internal sealed class FeedDocument
    {
        readonly XmlReader xml;
        int nodes, chars;
        public FeedDocument(XmlReader source) { xml=source; }
        public readonly JsonFields Header=new JsonFields();
        public string ArrayName {get; private set;}
        public int Rows {get; private set;}
        string Field()
        {
            string key=xml.GetAttribute("item")??xml.LocalName;
            if (key.Length==0 || key.Length>256) throw new InvalidDataException("Invalid field name.");
            return key;
        }

        object ReadValue()
        {
            if (++nodes>65536 || xml.Depth>48 || xml.NodeType!=XmlNodeType.Element)
                throw new InvalidDataException("Record exceeds the structure budget.");
            string kind=xml.GetAttribute("type");
            if (kind=="array" || kind=="object")
            {
                bool empty=xml.IsEmptyElement;
                xml.ReadStartElement();
                JsonFields record=kind=="object"?new JsonFields():null;
                var list=record==null?new List<object>():null;
                if (!empty)
                {
                    while (xml.MoveToContent()==XmlNodeType.Element)
                    {
                        if (record==null) list.Add(ReadValue());
                        else
                        {
                            string key=Field();
                            if (record.ContainsKey(key)) throw new InvalidDataException("Repeated JSON key.");
                            record.Add(key,ReadValue());
                        }
                    }
                    xml.ReadEndElement();
                }
                return record==null?(object)list:record;
            }
            string text=xml.ReadElementContentAsString();
            chars+=text.Length;
            if (chars>4194304) throw new InvalidDataException("Record exceeds the text budget.");
            if (kind=="null") return null;
            if (kind=="string") return text;
            if (kind=="boolean") return Boolean.Parse(text);
            double n;
            if (kind=="number" && Double.TryParse(text,NumberStyles.Float,CultureInfo.InvariantCulture,out n)
                && !Double.IsNaN(n) && !Double.IsInfinity(n)) return n;
            throw new InvalidDataException("Unsupported JSON scalar.");
        }

        public void Read(Action<JsonFields,bool> accept)
        {
            if (xml.MoveToContent()!=XmlNodeType.Element || xml.GetAttribute("type")!="object")
                throw new InvalidDataException("Expected a JSON document.");
            xml.ReadStartElement();
            while (xml.MoveToContent()==XmlNodeType.Element)
            {
                string key=Field();
                if (Header.ContainsKey(key) || Header.Count>=128) throw new InvalidDataException("Invalid document header.");
                if (key=="records" || key=="vulnerabilities")
                {
                    if (ArrayName!=null || xml.GetAttribute("type")!="array")
                        throw new InvalidDataException("Expected a single records array.");
                    ArrayName=key;
                    int priorNodes=nodes, priorChars=chars;
                    xml.ReadStartElement();
                    while (xml.MoveToContent()==XmlNodeType.Element)
                    {
                        if (++Rows>500000) throw new InvalidDataException("Split the source into smaller files.");
                        nodes=chars=0;
                        JsonFields entry=ReadValue() as JsonFields;
                        if (entry==null) throw new InvalidDataException("Expected a reference object.");
                        accept(entry,key=="records");
                    }
                    xml.ReadEndElement();
                    nodes=priorNodes; chars=priorChars;
                    Header.Add(key,null);
                }
                else Header.Add(key,ReadValue());
            }
            xml.ReadEndElement();
            if (xml.MoveToContent()!=XmlNodeType.None || ArrayName==null)
                throw new InvalidDataException("Missing records or unexpected trailing data.");
        }
    }
}
