// Read complete saved assessments a record at a time. Never interpret a URL,
// execute a recommendation or keep arbitrary fields from an exported row.
namespace DefenderEvidence
{
    // Flush the decoder even on .NET Framework, where StreamReader can drop
    // incomplete UTF-8 bytes at EOF. The caller owns the (possibly gzip) stream.
    internal sealed class AssessmentText : TextReader
    {
        readonly Stream input;
        readonly Decoder decoder=new UTF8Encoding(false,true).GetDecoder();
        readonly byte[] bytes=new byte[16384];
        readonly long limit;
        bool done;
        public long Bytes { get; private set; }

        internal AssessmentText(Stream input,long limit) { this.input=input; this.limit=limit; }
        public override int Read(char[] text,int start,int length)
        {
            if (length<bytes.Length+2) throw new ArgumentOutOfRangeException("length");
            while (!done)
            {
                int n=input.Read(bytes,0,bytes.Length);
                Bytes+=n;
                if (Bytes>limit) throw new InvalidDataException("Assessment exceeds the decoded byte limit.");
                done=n==0;
                int count=decoder.GetChars(bytes,0,n,text,start,done);
                if (count!=0) return count;
            }
            return 0;
        }
    }

    internal sealed partial class FeedDocument
    {
        // A CSV may have quoted delimiters, doubled quotes and embedded lines.
        // Match every column before applying the allowlist. Extra/missing cells
        // could otherwise put an observation or update on the wrong device.
        List<string> AssessmentCsvRow()
        {
            while (Take('\r') || Take('\n')) {}
            if (Peek()<0) return null;
            var cells=new List<string>();
            int used=0;
            do
            {
                if (cells.Count>=512) throw new InvalidDataException("Too many CSV fields.");
                var cell=new StringBuilder();
                bool quoted=Take('"');
                while (true)
                {
                    if (quoted)
                    {
                        if (Peek()<0) throw new InvalidDataException("Unterminated quoted CSV cell.");
                        if (Take('"'))
                        {
                            if (!Take('"')) break;
                            cell.Append('"');
                        }
                        else cell.Append((char)Next());
                    }
                    else
                    {
                        if (Peek()<0 || Peek()==',' || Peek()=='\r' || Peek()=='\n') break;
                        if (Peek()=='"') throw new InvalidDataException("Unexpected quote in CSV cell.");
                        cell.Append((char)Next());
                    }
                    if (++used>4194304) throw new InvalidDataException("CSV row exceeds the text limit.");
                }
                cells.Add(cell.ToString());
            } while (Take(','));
            if (Peek()>=0 && Peek()!='\r' && Peek()!='\n')
                throw new InvalidDataException("Unexpected data after CSV cell.");
            return cells;
        }

        void AssessmentCsv(Action<JsonFields> accept)
        {
            var names=AssessmentCsvRow();
            if (names==null) throw new InvalidDataException("Missing CSV header.");
            var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i=0;i<names.Count;i++)
            {
                string key=names[i]=names[i].Trim();
                if (key.Length==0 || key.Length>256 || !keys.Add(key))
                    throw new InvalidDataException("Invalid or repeated CSV header.");
            }
            List<string> cells;
            while ((cells=AssessmentCsvRow())!=null)
            {
                if (cells.Count!=names.Count) throw new InvalidDataException("CSV column count mismatch.");
                var row=new JsonFields();
                for (int i=0;i<cells.Count;i++) row.Add(names[i],cells[i]);
                accept(row);
            }
        }

        void AssessmentArray(Action<JsonFields> accept)
        {
            int headerNodes=nodes,headerChars=chars;
            Require('[');
            if (!Take(']'))
            {
                do
                {
                    nodes=chars=0;
                    var row=ReadValue(1) as JsonFields;
                    if (row==null) throw new InvalidDataException("Expected an assessment object.");
                    accept(row);
                } while (More(']'));
            }
            nodes=headerNodes; chars=headerChars;
        }

        // Files obtained from the file export API can have a .json suffix
        // even when the file contains a sequence of newline-delimited objects.
        internal void Assessments(string extension,Action<JsonFields> accept,HuntingCoverage hunting=null)
        {
            Take(0xfeff);
            if (extension==".csv") { AssessmentCsv(accept); return; }
            Space();
            if (hunting!=null && Peek()==-1) return;
            bool document=extension==".json";
            if (document && Peek()=='[')
            {
                if (hunting!=null) hunting.Layout="Array";
                AssessmentArray(accept);
                Space();
                if (Peek()!=-1) throw Invalid();
                return;
            }
            bool first=true;
            while (true)
            {
                nodes=chars=0;
                Require('{');
                var fields=new JsonFields();
                bool collection=false;
                HashSet<string> columns=null;
                int received=0;
                do
                {
                    string key=Field();
                    if (fields.Count>=512 || fields.ContainsKey(key))
                        throw new InvalidDataException("Invalid or repeated JSON key.");
                    if (document && first && (key.Equals("value",StringComparison.OrdinalIgnoreCase) ||
                        hunting!=null && key.Equals("results",StringComparison.OrdinalIgnoreCase)))
                    {
                        if (collection) throw new InvalidDataException("Ambiguous saved results.");
                        collection=true;
                        if (hunting!=null) {
                            hunting.Layout=key.Equals("value",StringComparison.OrdinalIgnoreCase)?"Value":"Results";
                            columns=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        }
                        fields.Add(key,null);
                        AssessmentArray(delegate(JsonFields r) {
                            if (columns!=null) foreach (string column in r.Keys) {
                                if (column.Equals("@odata.type",StringComparison.OrdinalIgnoreCase)) continue;
                                if (column.Length>256 || (columns.Add(column) && columns.Count>512))
                                    throw new InvalidDataException("Saved results have too many columns.");
                            }
                            accept(r);received++;
                        });
                    }
                    else fields.Add(key,ReadValue(1));
                } while (More('}'));
                if (collection)
                {
                    if (hunting!=null) CheckSavedColumns(fields,columns);
                    if (fields.ContainsKey("@odata.count"))
                    {
                        try
                        {
                            if (fields.CountOf("@odata.count")!=received)
                                throw new InvalidDataException("Mismatch.");
                        }
                        catch (InvalidDataException ex)
                        { throw new InvalidDataException("Invalid OData count or incomplete collection.",ex); }
                    }
                    if (fields.Value("@odata.nextLink")!=null || fields.Value("nextLink")!=null)
                        throw new InvalidDataException("This page declares pagination. Use a complete saved export.");
                    if (fields.ContainsKey("deviceId") || fields.ContainsKey("id") || fields.ContainsKey("CveId") ||
                        fields.ContainsKey("EventTimestamp") || fields.ContainsKey("EventType"))
                        throw new InvalidDataException("Ambiguous assessment collection.");
                }
                else accept(fields);
                bool newline=false;
                while (true)
                {
                    if (Take('\r') || Take('\n')) newline=true;
                    else if (!Take('\t') && !Take(' ')) break;
                }
                if (Peek()==-1) return;
                if (collection || !newline) throw Invalid();
                first=false;
            }
        }
    }
}
