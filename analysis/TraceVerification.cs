// Compare every field in a reproduced investigation. Keep number tokens
// until after comparison, including digits a floating-point reader loses.
namespace DefenderEvidence
{
    internal sealed partial class FeedDocument
    {
        internal JsonFields TraceDocument(int length)
        {
            maxNodes=Math.Min(length,3000000);
            maxText=length;
            return Descriptor();
        }
    }

    public sealed class TraceVerification
    {
        public int Fields {get;private set;}
        public int SourceNumbers {get;private set;}

        sealed class Comparison
        {
            readonly TraceVerification result=new TraceVerification();
            readonly List<object> path=new List<object>();
            readonly string audit,replay;
            JsonFields original,details;

            internal Comparison(string audit,string replay)
            {
                this.audit=audit;
                this.replay=replay;
            }

            // The .NET Framework and .NET can choose different round-trip
            // spellings. Accept the saved spelling only at its source field,
            // when it is also the very same finite floating-point value.
            // Never relax integer identity or newly calculated fields.
            bool SuppliedNumber(string expected,string saved,JsonFields parent)
            {
                if (path.Count==0 || !Floating(expected) || !Floating(saved)) return false;
                string section=path[0] as string;
                if (section==null || section=="TraceLink" || section=="ReportMetadata") return false;
                double left,right;
                if (!Double.TryParse(expected,NumberStyles.Float,CultureInfo.InvariantCulture,out left) ||
                    !Double.TryParse(saved,NumberStyles.Float,CultureInfo.InvariantCulture,out right) ||
                    Double.IsInfinity(left) || left==0 || left!=right) return false;
                object source;
                IEnumerable<object> lookup=path;
                if (section=="LoadReplay")
                {
                    // Hit positions and replay ranks differ after filtering.
                    // Only these two values are copied directly from a row.
                    if (path.Count!=4 || !Object.Equals(path[1],"Matches") || !(path[2] is int) ||
                        !(Object.Equals(path[3],"OffsetMs") || Object.Equals(path[3],"DurationMs")) ||
                        parent==null || !(parent.Value("Rank") is JsonNumber)) return false;
                    int rank=(int)((JsonNumber)parent.Value("Rank")).Unsigned(100000);
                    if (rank<1) return false;
                    lookup=new object[]{"ScanProfile","Rows",rank-1,path[3]};
                    section="ScanProfile";
                }
                if (section=="ScanProfile") source=details??(details=Read(replay));
                else source=original??(original=Read(audit));
                foreach(object key in lookup)
                {
                    if (key is string)
                    {
                        var obj=source as JsonFields;
                        if (obj==null || !obj.TryGetValue((string)key,out source)) return false;
                    }
                    else
                    {
                        var list=source as List<object>;
                        if (list==null || list.Count<=(int)key) return false;
                        source=list[(int)key];
                    }
                }
                return source is JsonNumber && ((JsonNumber)source).Literal==saved;
            }

            static bool Floating(string number)
            {
                return number.IndexOf('.')>=0 || number.IndexOf('e')>=0 || number.IndexOf('E')>=0;
            }

            internal TraceVerification Compare(object left,object right,JsonFields parent=null)
            {
                var a=left as JsonFields;
                var b=right as JsonFields;
                if (a!=null && b!=null && a.Count==b.Count)
                {
                    // Parsing rejects duplicate keys even if their spelling
                    // differs. Comparing also requires the original spelling.
                    var index=new Dictionary<string,object>(b,StringComparer.Ordinal);
                    result.Fields+=a.Count;
                    foreach(var pair in a)
                    {
                        object other;
                        if (!index.TryGetValue(pair.Key,out other)) throw Mismatch();
                        path.Add(pair.Key);
                        Compare(pair.Value,other,a);
                        path.RemoveAt(path.Count-1);
                    }
                }
                else if (left is List<object> && right is List<object>)
                {
                    var x=(List<object>)left;
                    var y=(List<object>)right;
                    if (x.Count!=y.Count) throw Mismatch();
                    for(int i=0;i<x.Count;i++)
                    {
                        path.Add(i);
                        Compare(x[i],y[i]);
                        path.RemoveAt(path.Count-1);
                    }
                }
                else if (left is JsonNumber && right is JsonNumber)
                {
                    string expected=((JsonNumber)left).Literal,saved=((JsonNumber)right).Literal;
                    if (expected!=saved)
                    {
                        if (!SuppliedNumber(expected,saved,parent)) throw Mismatch();
                        result.SourceNumbers++;
                    }
                }
                else if (!Object.Equals(left,right)) throw Mismatch();
                return result;
            }
        }

        static InvalidDataException Mismatch()
        {
            return new InvalidDataException("A saved value differs from the original projection.");
        }

        static JsonFields Read(string input)
        {
            if (String.IsNullOrEmpty(input) || input.Length>67108864) throw Mismatch();
            return new FeedDocument(new StringReader(input)).TraceDocument(input.Length);
        }

        public static TraceVerification Check(string expected,string supplied,string audit,string replay)
        {
            return new Comparison(audit,replay).Compare(Read(expected),Read(supplied));
        }
    }
}
