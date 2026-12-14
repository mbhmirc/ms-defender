// Shared limits for untrusted support text. Verify the digest and parse on
// one read-only handle. Do not allocate an entire line from an opaque blob.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Security.Cryptography;
    using System.Text;
    using System.Text.RegularExpressions;

    public sealed class LogSource
    {
        public int Id,Lines,Attempts,LongLines,Malformed,Ignored,WarningLines,FirstWarning,ContextOmitted;
        public int? DuplicateOf;
        public bool Verified;
        public string File,Sha256,Copy,Status,Limit;
    }
    public sealed class LogContext
    {
        public int AttemptId,Line;
        public string Stage,Text;
    }
    public abstract class DiagnosticLog
    {
        public readonly List<LogSource> Sources=new List<LogSource>();
        public readonly List<LogContext> Context=new List<LogContext>();
        public bool IncludesContext { get; private set; }
        readonly Dictionary<string,int> seen=new Dictionary<string,int>(StringComparer.Ordinal);
        protected LogSource source;
        readonly int maxLines,maxTotal;
        int characters,lines;
        protected int Line { get {return source.Lines;} }
        protected DiagnosticLog(bool context,int maxLines,int maxTotal)
        {
            IncludesContext=context;
            this.maxLines=maxLines;
            this.maxTotal=maxTotal;
        }
        protected static Regex Pattern(string expression)
        {
            return new Regex(expression,RegexOptions.CultureInvariant|RegexOptions.IgnoreCase,TimeSpan.FromSeconds(1));
        }
        // Suppress opaque tokens before testing either severity or status.
        // Leave a placeholder to avoid joining a label to a new value.
        static readonly char[] controls={'"','\'','/','\\','-','\u2018','\u201c'};
        protected static string DiagnosticText(string text)
        {
            if (text.IndexOfAny(controls)<0) return text;
            char[] masked=null;
            bool argument=false;
            for (int i=0;i<text.Length;)
            {
                if (Char.IsWhiteSpace(text[i])) { i++;continue; }
                int start=i;
                bool option=(text[i]=='-' || text[i]=='/') && i+1<text.Length && Char.IsLetter(text[i+1]);
                bool opaque=argument || option;
                argument=option;
                char quote='\0';
                do
                {
                    char c=text[i];
                    if (quote!='\0')
                    {
                        if (c==quote) quote='\0';
                    }
                    else if (c=='"' || c=='\u2018' || c=='\u201c' ||
                        (c=='\'' && (i==start || !Char.IsLetterOrDigit(text[i-1]))))
                    {
                        quote=c=='\u2018'?'\u2019':c=='\u201c'?'\u201d':c;
                        opaque=true; argument=false;
                    }
                    else if (c=='\\' || c=='/' || c==':' || c=='=')
                    {
                        if (c=='\\' || c=='/') opaque=true;
                        if (i>start) argument=false;
                    }
                    i++;
                } while (i<text.Length && (quote!='\0' || !Char.IsWhiteSpace(text[i])));
                if (argument && CommandHistory.IsVerb(text.Substring(start+1,i-start-1))) argument=false;
                if (!opaque) continue;
                if (masked==null) masked=text.ToCharArray();
                for (int j=start;j<i;j++) masked[j]='#';
            }
            return masked==null?text:new string(masked);
        }
        // Only a labelled status can supply a failure code.
        static readonly Regex statusLabel=Pattern(@"(?:^|(?<=\s))(?:(?:hr|hresult|error(?:\s*code)?|failure|failed)\s*[:=]\s*|(?:failed|error|error code)\s*\(\s*|error(?:\s+code)?\s+)(0x[8-9a-f][0-9a-f]{7})(?=\)?[.,;]?(?:\s|$))");
        protected static string FailureStatus(string diagnostic)
        {
            var value=statusLabel.Match(diagnostic);
            return value.Success?"0x"+value.Groups[1].Value.Substring(2).ToUpperInvariant():null;
        }
        protected static bool CorruptBoundary(string text)
        {
            // A corrupted marker can no longer be trusted as detail belonging
            // to the preceding record, even if a delimiter was lost.
            return text.Length==0 || text.IndexOf('\u0000')>=0 || text.IndexOf('\ufffd')>=0 ||
                text.StartsWith("--------------------",StringComparison.Ordinal);
        }
        protected void Limit(string why)
        {
            source.Status="Sampled";
            source.Limit=why;
        }
        protected void SaveContext(int id,string phase,string text)
        {
            if (!IncludesContext) return;
            if (Context.Count>=20000 || text.Length>4096 || characters+text.Length>8388608)
            {
                source.ContextOmitted++; return;
            }
            characters+=text.Length;
            Context.Add(new LogContext {AttemptId=id,Line=Line,Stage=phase,Text=text});
        }
        protected void Warning()
        {
            if (source.FirstWarning==0) source.FirstWarning=Line;
            source.WarningLines++;
        }
        protected virtual bool IsFull {get{return false;}}
        protected virtual bool KeepEmpty {get{return false;}}
        protected bool Indented {get;private set;}
        protected bool Overlong {get;private set;}
        protected abstract void Consume(string text,bool damaged);
        protected abstract void End();
        bool Accept(StringBuilder buffer,bool over)
        {
            if (Line>=maxLines || lines>=maxTotal)
            {
                Limit(Line>=maxLines?"Member line limit":"Combined line limit");
                return false;
            }
            if (IsFull) {Limit("Index size limit");return false;}
            source.Lines++; lines++;
            // Preserve the bounded prefix for damaged record boundaries only.
            Indented=buffer.Length>0 && (buffer[0]==' ' || buffer[0]=='\t');
            string text=buffer.ToString().Trim();
            buffer.Length=0;
            bool invalid=text.IndexOf('\u0000')>=0 || text.IndexOf('\ufffd')>=0;
            if (over) source.LongLines++;
            else if (invalid) source.Malformed++;
            Overlong=over;
            if (over || invalid || text.Length!=0 || KeepEmpty) Consume(text,over || invalid);
            return source.Status=="Parsed";
        }
        void Parse(TextReader reader)
        {
            var block=new char[32768];
            var buffer=new StringBuilder(160);
            bool cr=false,over=false;
            int n;
            while ((n=reader.Read(block,0,block.Length))>0)
            {
                for (int i=0;i<n;i++)
                {
                    char c=block[i];
                    bool paired=c=='\n' && cr;
                    cr=c=='\r';
                    if (paired) continue;
                    if (cr || c=='\n')
                    {
                        if (!Accept(buffer,over)) return;
                        over=false;
                    }
                    else if (buffer.Length<8192) buffer.Append(c);
                    else over=true;
                }
            }
            if (buffer.Length>0) Accept(buffer,over);
        }
        public void Unavailable(string file,string expected)
        {
            Sources.Add(new LogSource { Id=Sources.Count+1,File=file,Sha256=expected,Status="Failed",
                Copy=file.EndsWith(".bak",StringComparison.OrdinalIgnoreCase)?"Backup":"Current" });
        }
        public LogSource Read(Stream input,Encoding encoding,string file,string expected)
        {
            source=new LogSource { Id=Sources.Count+1,File=file,Sha256=expected,Status="Parsed",
                Copy=file.EndsWith(".bak",StringComparison.OrdinalIgnoreCase)?"Backup":"Current" };
            Sources.Add(source);
            try
            {
                input.Position=0;
                string hash;
                using (var sha=SHA256.Create()) hash=BitConverter.ToString(sha.ComputeHash(input)).Replace("-","");
                if (!String.Equals(hash,expected,StringComparison.OrdinalIgnoreCase)) throw new InvalidDataException();
                source.Verified=true;
                int prior;
                if (seen.TryGetValue(hash,out prior))
                {
                    source.DuplicateOf=prior; source.Status="Duplicate";
                    return source;
                }
                // A failed decode can leave useful complete records in the prefix.
                // Register once before interpreting those bytes.
                seen.Add(hash,source.Id);
                input.Position=0;
                // The caller selected the BOM-aware strict encoding explicitly.
                using (var reader=new StreamReader(input,encoding,false,32768,true)) Parse(reader);
            }
            catch (Exception e)
            {
                if (!(e is IOException || e is InvalidDataException || e is DecoderFallbackException ||
                    e is RegexMatchTimeoutException)) throw;
                source.Status="Failed";
            }
            finally { End(); }
            return source;
        }
    }
}
