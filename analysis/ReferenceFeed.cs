// A bounded, streaming JSON reader for offline reference files on both PowerShell editions.
using System;
using System.IO;
using System.Text;
using System.Globalization;
using System.Collections.Generic;

#if DEFENDER_REPLAY
namespace DefenderReplay
#else
namespace DefenderEvidence
#endif
{
    // Bound the decoded stream, including its optional UTF-8 BOM.
    public sealed class FeedStream : Stream
    {
        readonly Stream input;
        readonly long limit;
        readonly byte[] prefix = new byte[3];
        int position, pending, last;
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
            // The .NET Framework reader can drop incomplete UTF-8 sequences
            // at EOF. A JSON object ends in an ASCII brace or JSON whitespace.
            if (read>0) last=data[offset+read-1];
            else if (size>0 && last>=128) throw new InvalidDataException("Invalid UTF-8 document ending.");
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

    // The projected PowerShell object cannot tell whether another occurrence
    // of a measurement, capture mode or observation was silently discarded.
    public static class BenchmarkJson
    {
        public static void CheckSettingNumbers(string source,bool report)
        {
            if (String.IsNullOrEmpty(source)) throw new InvalidDataException("Missing settings.");
            new FeedDocument(new StringReader(source)).CheckBenchmarkKeys(source.Length,true,report);
        }
        public static void CheckKeys(string source)
        {
            if (String.IsNullOrEmpty(source)) throw new InvalidDataException("Missing benchmark.");
            new FeedDocument(new StringReader(source)).CheckBenchmarkKeys(source.Length);
        }
    }

    public static class PreferenceJson
    {
        public static string Verify(string text,bool legacy)
        {
            if (text==null || text.Length>8388608)
                throw new InvalidDataException("Preference input exceeds the text limit.");
            var doc=new FeedDocument(new StringReader(text)).PreferenceDocument();
            if (!legacy) return null;
            var fields=doc.Map("PreferenceHashes");
            if (doc.Count!=4 || fields==null || fields.Count==0 || fields.Count>512 ||
                doc.Map("Defender")==null || doc.Map("Defender").Count!=8 || !(doc.Value("LastRecord") is JsonNumber))
                throw new InvalidDataException("Expected a complete local guard snapshot.");
            ((JsonNumber)doc.Value("LastRecord")).Unsigned(long.MaxValue);
            return doc.Text("When");
        }
    }

    // Keep the numeric token until its use is known. Converting to double
    // first can silently round a negative exponent to zero or a value above
    // the maximum down to ten. Counts and tenths both have exact units.
    internal sealed class JsonNumber
    {
        readonly string token;
        public JsonNumber(string value) { token=value; }
        internal string Literal { get {return token;} }
        internal bool IsNegativeOne { get {return token=="-1";} }
        // Durations and native status values use exact, unsigned integer
        // JSON tokens. Do not silently round decimal or exponential forms.
        public long Unsigned(long max)
        {
            long value;
            if (!long.TryParse(token,NumberStyles.None,CultureInfo.InvariantCulture,out value) || value>max)
                throw new InvalidDataException("Integer outside the accepted range.");
            return value;
        }
        public double Real(double max)
        {
            double value;
            if (!double.TryParse(token,NumberStyles.Float,CultureInfo.InvariantCulture,out value) ||
                Double.IsNaN(value) || Double.IsInfinity(value) || value<0 || value>max || token.StartsWith("-",StringComparison.Ordinal))
                throw new InvalidDataException("Expected a finite nonnegative number.");
            // Detect underflow and test the decimal token before binary
            // conversion can round a number just above an inclusive limit.
            int e=token.IndexOfAny(new[] {'e','E'});
            string fraction=e<0?token:token.Substring(0,e);
            string digits=fraction.Replace(".","").TrimStart('0');
            if (digits.Length==0) return 0;
            if (value==0) throw new InvalidDataException("Reference value underflow.");
            if (max==1 || max==1000000000)
            {
                int power=0;
                if (e>=0 && !Int32.TryParse(token.Substring(e+1),NumberStyles.AllowLeadingSign,
                    CultureInfo.InvariantCulture,out power)) throw new InvalidDataException("Invalid exponent.");
                int dot=fraction.IndexOf('.');
                long degree=(long)power+digits.Length-1-(dot<0?0:fraction.Length-dot-1);
                int allowed=max==1?0:9;
                if (degree>allowed || (degree==allowed && digits.TrimEnd('0')!="1"))
                    throw new InvalidDataException("Reference value exceeds the maximum.");
            }
            return value;
        }
        public int Units(int places,int limit) { return checked((int)ExactUnits(places,limit)); }
        // Windows PowerShell may emit the 17-digit round-trip spelling of
        // a rounded Double. Accept only the spelling regenerated from the
        // exact candidate units, never an arbitrary nearby decimal.
        public long WatchUnits(int places,long limit)
        {
            try { return ExactUnits(places,limit); }
            catch (InvalidDataException)
            {
                if (places!=2 && places!=7) throw;
                decimal value;
                if (!Decimal.TryParse(token,NumberStyles.Float,CultureInfo.InvariantCulture,out value) ||
                    value<0 || value>limit) throw;
                int scale=places==2?100:10000000;
                decimal adjusted=Decimal.Round(value*scale,0);
                if (adjusted<=0 || adjusted>limit) throw;
                long units=(long)adjusted;
                string canonical=(units/(double)scale).ToString("G17",CultureInfo.InvariantCulture);
                if (!String.Equals(token,canonical,StringComparison.OrdinalIgnoreCase)) throw;
                return units;
            }
        }
        // A platform parser can underflow to zero or round a decimal token
        // to an integer. Verify any integer used in setting comparisons
        // against the original base-ten spelling before JSON conversion.
        internal void CheckSettingNumber()
        {
            double value;
            if (!Double.TryParse(token,NumberStyles.Float,CultureInfo.InvariantCulture,out value) ||
                Double.IsInfinity(value) || Double.IsNaN(value))
                throw new InvalidDataException("Invalid configuration number.");
            if (Math.Abs(value)<=9007199254740991L && value==Math.Truncate(value) &&
                SignedUnits(0,9007199254740991L)!=(long)value)
                throw new InvalidDataException("Rounded configuration value.");
        }
        public long SignedUnits(int places,long limit)
        {
            return token.Length>0 && token[0]=='-'?
                -new JsonNumber(token.Substring(1)).ExactUnits(places,limit):ExactUnits(places,limit);
        }
        public long ExactUnits(int places,long limit)
        {
            int e=token.IndexOfAny(new[] {'e','E'});
            int exponent=0;
            if (e>=0 && (!Int32.TryParse(token.Substring(e+1),NumberStyles.AllowLeadingSign,
                CultureInfo.InvariantCulture,out exponent) || exponent>1000 || exponent< -1000))
                throw new InvalidDataException("Invalid numeric exponent.");
            string part=e<0?token:token.Substring(0,e);
            bool negative=part[0]=='-';
            if (negative) part=part.Substring(1);
            int point=part.IndexOf('.');
            int power=places+exponent-(point<0?0:part.Length-point-1);
            string digits=part.Replace(".","").TrimStart('0');
            if (digits.Length==0) return 0;
            int n=digits.Length;
            while (n>0 && digits[n-1]=='0') { n--; power++; }
            if (negative || power<0 || n+power>16) throw new InvalidDataException("Invalid numeric range or precision.");
            long value=0;
            for (int i=0;i<n;i++) value=value*10+(digits[i]-'0');
            while (power-- > 0) value*=10;
            if (value>limit) throw new InvalidDataException("Reference value out of range.");
            return value;
        }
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
            if (!(obj is JsonNumber)) throw new InvalidDataException("Expected an integer count.");
            return ((JsonNumber)obj).Units(0,Int32.MaxValue);
        }
    }

    // Strict, bounded UTF-8 JSON. The PowerShell 5.1 JSON-to-XML adapter
    // can repair missing root delimiters and accept multiple top-level values.
    // Parse exactly one record at a time with the same grammar on both hosts.
    internal sealed partial class FeedDocument
    {
        readonly TextReader reader;
        readonly char[] block;
        int offset,end,nodes,chars;
        int maxNodes=65536,maxText=4194304;
        enum Guard { None,Input,Report,Cab,Settings,Counters }
        static Guard Child(Guard mode,string field)
        {
            switch(mode)
            {
                case Guard.Report:return field=="CABIntelligence"?Guard.Cab:Guard.None;
                case Guard.Cab:return (field=="SettingOrigins" || field=="ExclusionTrail" || field=="ChangeHistory" ||
                    field=="ChangeSources" || field=="PolicySummary")?Guard.Counters:field=="Settings"?Guard.Settings:Guard.None;
                case Guard.Settings:return field=="Value"?Guard.Input:Guard.None;
                default:return mode;
            }
        }
        internal void CheckBenchmarkKeys(int length,bool settings=false,bool report=false)
        {
            // Validate one object and discard each child after inspection.
            // Count against the source itself so long sample arrays need no
            // second in-memory object graph or small feed-record allowance.
            maxNodes=maxText=length;
            Space();
            if (Peek()!='{') throw Invalid();
            ReadValue(0,false,!settings?Guard.None:report?Guard.Report:Guard.Input);
            Space();
            if (Peek()!=-1) throw Invalid();
        }
        // A combined preference report can hold 32 x 512 small field records.
        // Validate the grammar before PowerShell can coerce strings or collapse
        // repeated property names. Keep the smaller default for all other feeds.
        internal JsonFields PreferenceDocument()
        {
            maxNodes=262144;
            return Descriptor();
        }
        public FeedDocument(TextReader source) : this(source,new char[32768]) {}
        internal FeedDocument(TextReader source,char[] buffer) { reader=source; block=buffer; }
        internal JsonFields Descriptor()
        {
            Space();
            var value=ReadValue(0) as JsonFields;
            Space();
            if (value==null || Peek()!=-1) throw Invalid();
            return value;
        }
        public readonly JsonFields Header=new JsonFields();
        public string ArrayName {get; private set;}
        public int Rows {get; private set;}

        static InvalidDataException Invalid()
        {
            return new InvalidDataException("Expected a complete, well-formed JSON document.");
        }
        int Peek()
        {
            if (offset==end)
            {
                offset=0;
                end=reader.Read(block,0,block.Length);
                if (end==0) return -1;
            }
            return block[offset];
        }
        int Next()
        {
            int ch=Peek();
            if (ch<0) throw Invalid();
            offset++;
            return ch;
        }
        bool Take(int ch)
        {
            if (Peek()!=ch) return false;
            offset++;
            return true;
        }
        void Space()
        {
            int ch;
            while ((ch=Peek())==' ' || ch=='\r' || ch=='\n' || ch=='\t') offset++;
        }
        void Require(int ch)
        {
            Space();
            if (!Take(ch)) throw Invalid();
            Space();
        }
        // Consume a closing delimiter or require a comma and one more item.
        bool More(int close)
        {
            Space();
            if (Take(close)) return false;
            Require(',');
            if (Peek()==close) throw Invalid();
            return true;
        }
        char Escape()
        {
            int c=Next();
            switch (c)
            {
                case '"': case '\\': case '/': return (char)c;
                case 'b':return '\b'; case 'f':return '\f'; case 'n':return '\n';
                case 'r':return '\r'; case 't':return '\t';
                case 'u':
                    int value=0;
                    for (int i=0;i<4;i++)
                    {
                        int digit=Next();
                        if (digit>='0' && digit<='9') digit-='0';
                        else if (digit>='a' && digit<='f') digit-=('a'-10);
                        else if (digit>='A' && digit<='F') digit-=('A'-10);
                        else throw Invalid();
                        value=(value<<4)|digit;
                    }
                    return (char)value;
                default:throw Invalid();
            }
        }
        string Quoted(int max)
        {
            if (!Take('"')) throw Invalid();
            StringBuilder buffer=null;
            while (true)
            {
                if (Peek()<0) throw Invalid();
                int start=offset;
                while (offset<end && block[offset]!='"' && block[offset]!='\\' && block[offset]>=32) offset++;
                int len=offset-start;
                if (len+(buffer==null?0:buffer.Length)>max)
                    throw new InvalidDataException("String length exceeds reference budget.");
                if (offset<end && block[offset]=='"')
                {
                    offset++;
                    if (buffer==null) return new string(block,start,len);
                    return buffer.Append(block,start,len).ToString();
                }
                if (buffer==null) buffer=new StringBuilder();
                buffer.Append(block,start,len);
                if (offset<end)
                {
                    if (block[offset++]!='\\') throw Invalid();
                    char ch=Escape();
                    if (Char.IsLowSurrogate(ch)) throw Invalid();
                    buffer.Append(ch);
                    if (Char.IsHighSurrogate(ch))
                    {
                        if (Next()!='\\' || Peek()!='u') throw Invalid();
                        char second=Escape();
                        if (!Char.IsLowSurrogate(second)) throw Invalid();
                        buffer.Append(second);
                    }
                }
            }
        }
        // The signed platform reader emits bare ASCII field names. Enable
        // this grammar only for that output. Saved files always require JSON.
        bool platformKeys=false;
        string Field()
        {
            string key;
            if (platformKeys)
            {
                var name=new StringBuilder();
                while (name.Length<64)
                {
                    int ch=Peek();
                    if ((ch>='A'&&ch<='Z') || (ch>='a'&&ch<='z') || (name.Length>0 && Digit(ch)))
                        name.Append((char)Next());
                    else break;
                }
                key=name.ToString();
            }
            else key=Quoted(256);
            if (key.Length==0) throw Invalid();
            Require(':');
            return key;
        }

        static bool Digit(int c) { return c>='0' && c<='9'; }
        void Digits(StringBuilder token)
        {
            if (!Digit(Peek())) throw Invalid();
            while (Digit(Peek()))
            {
                if (token.Length>=128) throw Invalid();
                token.Append((char)Next());
            }
        }
        JsonNumber Number()
        {
            var token=new StringBuilder();
            if (Take('-')) token.Append('-');
            if (Take('0')) token.Append('0');
            else Digits(token);
            if (Take('.')) { token.Append('.'); Digits(token); }
            if (Peek()=='E' || Peek()=='e')
            {
                token.Append((char)Next());
                if (Take('+')) token.Append('+');
                else if (Take('-')) token.Append('-');
                Digits(token);
            }
            return new JsonNumber(token.ToString());
        }
        void Literal(string word)
        {
            foreach (char c in word) if (Next()!=c) throw Invalid();
        }
        object ReadValue(int depth,bool retain=true,Guard mode=Guard.None)
        {
            if (++nodes>maxNodes || depth>48)
                throw new InvalidDataException("Record exceeds the structure budget.");
            if (Take('{'))
            {
                var fields=new JsonFields();
                Space();
                if (Take('}')) return fields;
                do
                {
                    string key=Field();
                    if (fields.ContainsKey(key)) throw new InvalidDataException("Repeated JSON key.");
                    object child=ReadValue(depth+1,retain,Child(mode,key));
                    fields.Add(key,retain?child:null);
                } while (More('}'));
                return fields;
            }
            if (Take('['))
            {
                var list=retain?new List<object>():null;
                Space();
                if (Take(']')) return list;
                do
                {
                    object item=ReadValue(depth+1,retain,mode);
                    if (retain) list.Add(item);
                } while (More(']'));
                return list;
            }
            switch (Peek())
            {
                case '"':
                    string value=Quoted(2097152);
                    chars+=value.Length;
                    if (chars>maxText) throw new InvalidDataException("Record exceeds the text budget.");
                    return value;
                case 'n':Literal("null"); return null;
                case 't':Literal("true"); return true;
                case 'f':Literal("false"); return false;
                default:
                    var number=Number();
                    if (mode==Guard.Input) number.CheckSettingNumber();
                    if (mode==Guard.Counters) number.Unsigned(Int32.MaxValue);
                    return number;
            }
        }

        // Large v1 exports can supply more than the default 25 groups.
        // Bound each list independently of other metadata and raw events.
        List<object> ReadGroupList()
        {
            int headerNodes=nodes,headerChars=chars;
            int used=0;
            var list=new List<object>();
            Require('[');
            if (!Take(']'))
            {
                do
                {
                    if (list.Count==10000) throw new InvalidDataException("Too many supplied ranking groups.");
                    nodes=chars=0;
                    var value=ReadValue(3) as JsonFields;
                    used+=nodes;
                    if (value==null || used>131072) throw new InvalidDataException("Invalid supplied group list.");
                    list.Add(value);
                } while (More(']'));
            }
            nodes=headerNodes; chars=headerChars;
            return list;
        }

        // AvProfiler nests its record array in Summary. Stream one raw event
        // at a time and apply a separate bounded budget to header fields.
        public JsonFields ReadCapture(Action<FeedDocument> accept)
        {
            Require('{');
            JsonFields summary=null;
            bool streamed=false;
            do
            {
                string key=Field();
                if (Header.ContainsKey(key) || Header.Count>=32) throw Invalid();
                if (key!="Summary") { Header.Add(key,ReadValue(1)); continue; }
                Header.Add(key,null);
                summary=new JsonFields();
                Require('{');
                do
                {
                    key=Field();
                    if (summary.ContainsKey(key) || summary.Count>=128) throw Invalid();
                    if (key=="HotPaths" || key=="HotExtensions" || key=="HotProcesses")
                    { summary.Add(key,ReadGroupList()); continue; }
                    if (key!="RawEvents") { summary.Add(key,ReadValue(2)); continue; }
                    streamed=true;
                    summary.Add(key,null);
                    int priorNodes=nodes, priorChars=chars;
                    Require('[');
                    if (!Take(']'))
                    {
                        do
                        {
                            if (++Rows>100000) throw new InvalidDataException("A capture may contain up to 100,000 operations.");
                            nodes=chars=0;
                            accept(this);
                        } while (More(']'));
                    }
                    nodes=priorNodes; chars=priorChars;
                } while (More('}'));
            } while (More('}'));
            Space();
            if (Peek()!=-1 || Header.CountOf("SchemaVersion")!=1 || summary==null || !streamed)
                throw new InvalidDataException("Expected an AvProfiler v1 summary with raw events.");
            return summary;
        }

        public void Read(Action<JsonFields,bool> accept)
        {
            Require('{');
            do
            {
                string key=Field();
                if (Header.ContainsKey(key) || Header.Count>=128) throw new InvalidDataException("Invalid document header.");
                if (key=="records" || key=="vulnerabilities")
                {
                    if (ArrayName!=null) throw new InvalidDataException("Expected a single records array.");
                    ArrayName=key;
                    int priorNodes=nodes, priorChars=chars;
                    Require('[');
                    if (!Take(']'))
                    {
                        do
                        {
                            if (++Rows>500000) throw new InvalidDataException("Split the source into smaller files.");
                            nodes=chars=0;
                            var entry=ReadValue(1) as JsonFields;
                            if (entry==null) throw new InvalidDataException("Expected a reference object.");
                            accept(entry,key=="records");
                        } while (More(']'));
                    }
                    nodes=priorNodes; chars=priorChars;
                    Header.Add(key,null);
                }
                else Header.Add(key,ReadValue(1));
            } while (More('}'));
            Space();
            if (Peek()!=-1 || ArrayName==null)
                throw new InvalidDataException("Missing records or unexpected trailing data.");
        }
    }
}
