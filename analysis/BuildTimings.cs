// Read the headerless timings produced by the Windows and Unix build
// examples. All command text is inert. Keep epoch nanoseconds and signed
// differences as strings so JavaScript and spreadsheets need no conversion.
namespace DefenderEvidence
{
    public sealed class BuildTimingSource
    {
        public int Id;
        public string FileName,Sha256;
        public long Bytes;
    }
    public sealed class BuildTimingRun
    {
        public int Id,SourceId,Pass,Steps,LongestStep,Matched,Changed,Added,Missing;
        public string Clock,StartUnixNs,EndUnixNs;
        [MeasurementCounter] public long SpanNs,WorkNs,GapNs,LongestNs;
        [MeasurementCounter] public long? MatchedReferenceNs,MatchedCurrentNs;
    }
    public sealed class BuildTimingStep
    {
        public int SourceId,Line,RunId,Step;
        public string Command,Start,End,Seconds,StartUnixNs,EndUnixNs;
        [MeasurementCounter] public long DurationNs,GapNs;
    }
    public sealed class BuildTimingPair
    {
        public int RunId,Step;
        public string State,DeltaNs,Ratio;
        [MeasurementCounter] public long? ReferenceNs,CurrentNs;
    }

    internal sealed partial class FeedDocument
    {
        internal BuildTimings ReadBuildTimings()
        {
            Require('{');
            var table=new BuildTimings();
            do
            {
                string key=Field();
                if (Header.ContainsKey(key)) throw Invalid();
                if (key!="BuildTimings") { Header.Add(key,ReadValue(1)); continue; }
                Header.Add(key,null);
                var seen=new HashSet<string>();
                Require('{');
                do
                {
                    string name=Field();
                    if (!seen.Add(name)) throw Invalid();
                    switch (name)
                    {
                        case "Sources":table.Sources=ReviewList<BuildTimingSource>(32);break;
                        case "Runs":table.Runs=ReviewList<BuildTimingRun>(64);break;
                        case "Steps":table.Steps=ReviewList<BuildTimingStep>(4096);break;
                        case "Pairs":table.Pairs=ReviewList<BuildTimingPair>(32768);break;
                        default:throw Invalid();
                    }
                } while (More('}'));
                if (seen.Count!=4) throw Invalid();
            } while (More('}'));
            Space();
            var meta=Header.Map("ReportMetadata");
            if (Peek()!=-1 || table.Sources==null || !ReviewMeta(meta,"BuildTimings") ||
                !(meta.Value("SchemaVersion") is JsonNumber) || ((JsonNumber)meta.Value("SchemaVersion")).Unsigned(3)!=3 ||
                !new HashSet<string>(meta.Keys,StringComparer.Ordinal).Contains("ComputerName") ||
                meta.Text("ComputerName")!="Saved build timings") throw Invalid();
            return table;
        }
    }

    public sealed class BuildTimings
    {
        public BuildTimingSource[] Sources;
        public BuildTimingRun[] Runs;
        public BuildTimingStep[] Steps;
        public BuildTimingPair[] Pairs;
        const long Second=1000000000L,Week=604800L*Second;
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        static readonly System.Text.RegularExpressions.Regex Row=Pattern(
            @"\A[ \t]*([1-9][0-9]{0,2})[ \t]*,[ \t]*'((?:[^'\r\n]|''){1,512})'[ \t]*,[ \t]*"+
            @"([^, \t]{1,40})[ \t]*,[ \t]*([^, \t]{1,40})[ \t]*,[ \t]*([^, \t]{1,20})[ \t]*\z");
        static readonly System.Text.RegularExpressions.Regex Iso=Pattern(
            @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{7}(?:Z|[-+][0-9]{2}:[0-9]{2})\z");
        static readonly System.Text.RegularExpressions.Regex DecimalSeconds=Pattern(
            @"\A(?:(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,9})?|\.[0-9]{1,9})\z");
        static readonly System.Text.RegularExpressions.Regex Hash=Pattern(@"\A[0-9A-F]{64}\z");
        static System.Text.RegularExpressions.Regex Pattern(string expr)
        {
            return new System.Text.RegularExpressions.Regex(expr,System.Text.RegularExpressions.RegexOptions.CultureInvariant,
                TimeSpan.FromSeconds(1));
        }
        static void Check(bool ok)
        {
            if (!ok) throw new InvalidDataException("Invalid build timing source, sequence or interval.");
        }
        static long FromSeconds(string value)
        {
            Check(value!=null && value.Length<=20 && DecimalSeconds.IsMatch(value));
            int pos=value.IndexOf('.');
            if (pos<0) return checked(Int64.Parse(value,Inv)*Second);
            long whole=pos==0?0:Int64.Parse(value.Substring(0,pos),Inv);
            return checked(whole*Second+Int64.Parse(value.Substring(pos+1).PadRight(9,'0'),Inv));
        }
        static long FromClock(string value,bool iso)
        {
            Check(value!=null && value.Length<=40);
            if (!iso)
            {
                Check(!value.StartsWith(".",StringComparison.Ordinal));
                return FromSeconds(value);
            }
            Check(Iso.IsMatch(value) && !value.EndsWith("-00:00",StringComparison.Ordinal));
            if (value.EndsWith("Z",StringComparison.Ordinal)) value=value.Substring(0,value.Length-1)+"+00:00";
            DateTimeOffset when;
            Check(DateTimeOffset.TryParseExact(value,"yyyy-MM-dd'T'HH:mm:ss.fffffffzzz",Inv,DateTimeStyles.None,out when));
            long elapsed=when.UtcDateTime.Ticks-621355968000000000L;
            Check(elapsed>=0);
            return checked(elapsed*100);
        }
        static readonly int[][] Formats=new int[][] {
            new[]{0xAD,0xAD},new[]{0x600,0x605},new[]{0x61C,0x61C},
            new[]{0x6DD,0x6DD},new[]{0x70F,0x70F},new[]{0x890,0x891},
            new[]{0x8E2,0x8E2},new[]{0x180E,0x180E},new[]{0x200B,0x200F},
            new[]{0x202A,0x202E},new[]{0x2060,0x2064},new[]{0x2066,0x206F},
            new[]{0xFEFF,0xFEFF},new[]{0xFFF9,0xFFFB},new[]{0x110BD,0x110BD},
            new[]{0x110CD,0x110CD},new[]{0x13430,0x1343F},new[]{0x1BCA0,0x1BCA3},
            new[]{0x1D173,0x1D17A},new[]{0xE0001,0xE0001},new[]{0xE0020,0xE007F}
        };
        static void Text(string value)
        {
            Check(!String.IsNullOrWhiteSpace(value) && value.Length<=512);
            for (int i=0;i<value.Length;i++)
            {
                int cp=Char.ConvertToUtf32(value,i);
                Check(!Char.IsControl(value[i]) && cp!=0x2028 && cp!=0x2029 && cp!=0xFFFE && cp!=0xFFFF);
                // Scalar values, including supplementary tags. Pin the
                // Unicode 17.0 Cf ranges across Windows PowerShell and .NET.
                foreach (var range in Formats)
                    Check(cp<range[0] || cp>range[1]);
                if (cp>0xFFFF) i++;
            }
        }
        public static void ValidateLabel(string label) { Text(label); }
        static void Source(BuildTimingSource input,int id,HashSet<string> hashes,ref long used)
        {
            Text(input.FileName);
            Check(input.FileName.Length<=255 && input.FileName.EndsWith(".csv",StringComparison.OrdinalIgnoreCase) &&
                input.FileName.IndexOfAny(new[]{':','/','\\'})<0 && input.Id==id && input.Bytes>=1 &&
                input.Bytes<=4194304 && (used+=input.Bytes)<=8388608 && input.Sha256!=null &&
                Hash.IsMatch(input.Sha256) && hashes.Add(input.Sha256));
        }
        // Fixed-point ratio at nine decimal places. Compute the integer
        // quotient before formatting so host culture and midpoint rules agree.
        static string Factor(long a,long b)
        {
            decimal value=(decimal)b*Second+a/2;
            return (((value-value%a)/a)/Second).ToString("F9",Inv);
        }
        static void Compare(BuildTimingRun run,List<BuildTimingStep> reference,List<BuildTimingStep> latest,List<BuildTimingPair> rows)
        {
            for (int i=0;i<Math.Max(reference.Count,latest.Count);i++)
            {
                var a=i<reference.Count?reference[i]:null;
                var b=i<latest.Count?latest[i]:null;
                var pair=new BuildTimingPair { RunId=run.Id,Step=i+1 };
                if (a!=null) pair.ReferenceNs=a.DurationNs;
                if (b!=null) pair.CurrentNs=b.DurationNs;
                if (a==null) { pair.State="Added";run.Added++; }
                else if (b==null) { pair.State="Missing";run.Missing++; }
                else if (a.Command!=b.Command) { pair.State="Changed";run.Changed++; }
                else
                {
                    pair.State="Matched";
                    pair.DeltaNs=(b.DurationNs-a.DurationNs).ToString(Inv);
                    pair.Ratio=Factor(a.DurationNs,b.DurationNs);
                    run.Matched++;
                    run.MatchedReferenceNs=(run.MatchedReferenceNs??0)+a.DurationNs;
                    run.MatchedCurrentNs=(run.MatchedCurrentNs??0)+b.DurationNs;
                }
                rows.Add(pair);
            }
        }
        static void Same<T>(T[] expected,T[] actual)
        {
            Check(actual!=null && expected.Length==actual.Length);
            var fields=typeof(T).GetFields();
            for (int i=0;i<actual.Length;i++)
                foreach (var f in fields) Check(Object.Equals(f.GetValue(expected[i]),f.GetValue(actual[i])));
        }
        // Recreate everything derived from the supplied source rows on
        // every import, including each step's position in an appended run.
        static BuildTimings Calculate(BuildTimingSource[] sources,BuildTimingStep[] input)
        {
            Check(sources!=null && sources.Length>0 && sources.Length<=32 &&
                input!=null && input.Length>0 && input.Length<=4096);
            var hashes=new HashSet<string>();
            var runs=new List<BuildTimingRun>();
            var steps=new List<BuildTimingStep>();
            var links=new List<BuildTimingPair>();
            List<BuildTimingStep> first=null;
            long total=0;
            int pos=0;
            for (int s=0;s<sources.Length;s++)
            {
                var source=sources[s];
                Source(source,s+1,hashes,ref total);
                Check(pos<input.Length && input[pos].SourceId==source.Id && input[pos].Start!=null);
                bool iso=input[pos].Start.IndexOf('T')>=0;
                long last=0;
                int pass=0,line=0;
                long minBytes=0,maxBytes=3; // Optional UTF-8 BOM.
                while (pos<input.Length && input[pos].SourceId==source.Id)
                {
                    Check(runs.Count<64);
                    var run=new BuildTimingRun { Id=runs.Count+1,SourceId=source.Id,Pass=++pass,
                        Clock=iso?"ISO offset":"Unix seconds" };
                    var rows=new List<BuildTimingStep>();
                    long begin=0;
                    do
                    {
                        var raw=input[pos++];
                        Text(raw.Command);
                        Check(raw.Step==rows.Count+1 && raw.Step<=512 && raw.Line==++line);
                        long a=FromClock(raw.Start,iso),b=FromClock(raw.End,iso),reported=FromSeconds(raw.Seconds);
                        Check(a>=last && b>a && b-a==reported);
                        string escaped=raw.Command.Replace("'","''");
                        int octets=Encoding.UTF8.GetByteCount(escaped);
                        // Four commas, two quotes and at least one separator
                        // between lines. Permitted padding is ASCII only.
                        minBytes+=6+raw.Step.ToString(Inv).Length+octets+raw.Start.Length+raw.End.Length+
                            raw.Seconds.Length+(line==1?0:1);
                        maxBytes+=4096+2+octets-escaped.Length;
                        if (rows.Count==0) begin=a;
                        Check(b-begin<=Week);
                        var step=new BuildTimingStep { SourceId=s+1,Line=line,RunId=run.Id,Step=raw.Step,
                            Command=raw.Command,Start=raw.Start,End=raw.End,Seconds=raw.Seconds,
                            StartUnixNs=a.ToString(Inv),EndUnixNs=b.ToString(Inv),
                            DurationNs=reported,GapNs=rows.Count==0?0:a-last };
                        run.WorkNs+=step.DurationNs;
                        run.GapNs+=step.GapNs;
                        if (step.DurationNs>run.LongestNs)
                        {
                            run.LongestNs=step.DurationNs;
                            run.LongestStep=step.Step;
                        }
                        rows.Add(step);
                        steps.Add(step);
                        last=b;
                    } while(pos<input.Length && input[pos].SourceId==source.Id && input[pos].Step!=1);
                    run.Steps=rows.Count;
                    run.StartUnixNs=begin.ToString(Inv);
                    run.EndUnixNs=last.ToString(Inv);
                    run.SpanNs=last-begin;
                    if (first==null) first=rows;
                    else Compare(run,first,rows,links);
                    runs.Add(run);
                }
                Check(source.Bytes>=minBytes && source.Bytes<=maxBytes);
            }
            Check(pos==input.Length);
            return new BuildTimings { Sources=sources,Runs=runs.ToArray(),Steps=steps.ToArray(),Pairs=links.ToArray() };
        }
        public static BuildTimings Restore(string json)
        {
            Check(json!=null && json.Length<=67108864);
            var saved=new FeedDocument(new StringReader(json)).ReadBuildTimings();
            var value=Calculate(saved.Sources,saved.Steps);
            Same(value.Steps,saved.Steps);
            Same(value.Runs,saved.Runs);
            Same(value.Pairs,saved.Pairs);
            return value;
        }
        public static BuildTimings Import(string[] files)
        {
            Check(files!=null && files.Length>0 && files.Length<=32);
            var sources=new List<BuildTimingSource>();
            var entries=new List<BuildTimingStep>();
            var hashes=new HashSet<string>();
            long bytes=0;
            using (var digest=System.Security.Cryptography.SHA256.Create())
            {
                foreach (var name in files)
                {
                    using (var raw=File.Open(name,FileMode.Open,FileAccess.Read,FileShare.Read))
                    {
                        Check(raw.Length>0 && raw.Length<=4194304);
                        var src=new BuildTimingSource { Id=sources.Count+1,FileName=Path.GetFileName(name),
                            Bytes=raw.Length,Sha256=BitConverter.ToString(digest.ComputeHash(raw)).Replace("-","") };
                        Source(src,src.Id,hashes,ref bytes);
                        sources.Add(src);
                        raw.Position=0;
                        using (var reader=new StreamReader(new FeedStream(raw,src.Bytes),new UTF8Encoding(false,true),false,16384))
                        {
                            int line=0;
                            string text;
                            while ((text=reader.ReadLine())!=null)
                            {
                                line++;
                                Check(text.Length<=4096 && entries.Count<4096);
                                var match=Row.Match(text);
                                if (!match.Success) throw new InvalidDataException(
                                    "Invalid build timing format in source "+src.Id+" at line "+line+".");
                                var g=match.Groups;
                                entries.Add(new BuildTimingStep { SourceId=src.Id,Line=line,
                                    Step=Int32.Parse(g[1].Value,Inv),Command=g[2].Value.Replace("''","'"),
                                    Start=g[3].Value,End=g[4].Value,Seconds=g[5].Value });
                            }
                        }
                    }
                }
            }
            return Calculate(sources.ToArray(),entries.ToArray());
        }
    }
}
