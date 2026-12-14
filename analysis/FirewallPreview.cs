// A detailed endpoint sample needs only the last few data lines. Read
// headers in order, keep bounded text and preserve the applicable layout.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Management.Automation;
    using System.Text;

    public sealed class FirewallSample
    {
        public int SourceId, Line;
        public string Time, Clock, Action, Protocol, Source, Destination, Direction;
        public long? SourcePort, DestinationPort, Pid, PacketBytes;

        internal static FirewallSample From(FirewallRow row)
        {
            return new FirewallSample { SourceId=row.SourceId,Line=row.Line,Time=row.Timestamp,Clock=row.Clock,
                Action=row.Action,Protocol=row.Protocol,Source=row.SourceIp,Destination=row.DestinationIp,
                SourcePort=row.SourcePort,DestinationPort=row.DestinationPort,Direction=row.Direction,Pid=row.Pid,
                PacketBytes=row.PacketBytes };
        }
    }

    public sealed class FirewallPreview
    {
        public readonly List<FirewallSample> Rows=new List<FirewallSample>();
        public bool Gaps,Truncated;
    }

    public sealed partial class FirewallLog
    {
        public FirewallPreview Preview(int limit)
        {
            Check(limit>0 && limit<=500,"preview size");
            var result=new FirewallPreview {Truncated=Rows.Count>limit};
            foreach (var s in Sources)
                if (s.Status=="Unavailable" || s.Status=="Limit reached" || s.Status=="Gaps") result.Gaps=true;
            for (int i=Math.Max(0,Rows.Count-limit);i<Rows.Count;i++) result.Rows.Add(FirewallSample.From(Rows[i]));
            return result;
        }

        static void ValidatePreview(PSObject endpoint,FirewallInput[] sources,FirewallRow[] rows)
        {
            var detail=endpoint.Properties["Detailed"];
            if (endpoint.Properties["FirewallLog"]==null && endpoint.Properties["FirewallLogGaps"]==null &&
                endpoint.Properties["FirewallLogTruncated"]==null)
            {
                Check(detail==null || (detail.Value is bool && !(bool)detail.Value),"missing preview");
                return;
            }
            var preview=SavedLog.Rows<FirewallSample>(endpoint,"FirewallLog",500);
            bool gaps=false;
            foreach (var s in sources)
                if (s.Status=="Unavailable" || s.Status=="Limit reached" || s.Status=="Gaps") gaps=true;
            Check(Object.Equals(SavedLog.Value(endpoint,"Detailed"),true) &&
                Object.Equals(SavedLog.Value(endpoint,"FirewallLogGaps"),gaps) &&
                Object.Equals(SavedLog.Value(endpoint,"FirewallLogTruncated"),rows.Length>preview.Length) &&
                preview.Length<=rows.Length && (preview.Length>0 || rows.Length==0),"preview coverage");
            var fields=typeof(FirewallSample).GetFields();
            for (int i=0;i<preview.Length;i++)
            {
                var expected=FirewallSample.From(rows[rows.Length-preview.Length+i]);
                foreach (var field in fields)
                    Check(Object.Equals(field.GetValue(expected),field.GetValue(preview[i])),"preview row");
            }
        }

        sealed class TailLine
        {
            internal string Data,Clock;
            internal int Line,LayoutLine;
            internal int[] Layout;
        }
        sealed class TailReader
        {
            internal readonly Queue<TailLine> Buffer=new Queue<TailLine>();
            internal readonly FirewallPreview Result=new FirewallPreview();
            readonly StringBuilder content=new StringBuilder();
            readonly int limit;
            int[] layout;
            int at,line;
            bool cr;
            string clock="Unspecified";

            internal TailReader(int max) {limit=max;}
            internal void Accept(char[] chars,int count)
            {
                for (int i=0;i<count;i++)
                {
                    char c=chars[i];
                    if (cr && c=='\n') {cr=false;continue;}
                    cr=c=='\r';
                    if (!cr && c!='\n')
                    {
                        if (content.Length<4097) content.Append(c);
                        continue;
                    }
                    Line();
                    content.Clear();
                }
            }

            void Line()
            {
                line++;
                if (content.Length==0) return;
                string value=content.ToString().Trim(' ','\t');
                if (content.Length>4096)
                {
                    Result.Gaps=true;
                    if (value.Length>0 && value[0]=='#') {layout=null;clock="Unspecified";}
                    return;
                }
                if (value.Length==0) return;
                if (value[0]=='#')
                {
                    var h=ReadHeader(value,1,line);
                    if (h==null) return;
                    if (h.Kind=="Version" || h.Kind=="Invalid version") { layout=null;at=0;clock="Unspecified"; }
                    else if (h.Kind=="Fields") { layout=Layout(h.Value);at=line; }
                    else clock=h.Value??"Unspecified";
                    if (h.Kind!="Version" && h.Value==null) Result.Gaps=true;
                    return;
                }
                if (layout==null || value.IndexOf("INFO-EVENTS-LOST",StringComparison.Ordinal)>=0) Result.Gaps=true;
                if (Buffer.Count==limit) { Buffer.Dequeue();Result.Truncated=true; }
                Buffer.Enqueue(new TailLine {Data=value,Clock=clock,Line=line,LayoutLine=at,Layout=layout});
            }
            internal FirewallPreview Finish()
            {
                if (content.Length!=0) Result.Gaps=true;
                var log=new FirewallLog();
                var input=new FirewallInput { SourceId=1 };
                foreach (var tail in Buffer)
                {
                    input.Lines=tail.Line;
                    log.ReadData(input,tail.Data,tail.Clock,tail.LayoutLine,tail.Layout);
                }
                if (log.Issues.Count>0) Result.Gaps=true;
                foreach (var row in log.Rows) Result.Rows.Add(FirewallSample.From(row));
                return Result;
            }
        }
        public static FirewallPreview PreviewFile(Stream stream,Encoding encoding,int limit)
        {
            Check(limit>0 && limit<=500,"preview limit");
            long left=stream.Length-stream.Position;
            Check(left>=0 && left<=67108864L,"preview bytes");
            var tail=new TailReader(limit);
            var decoder=encoding.GetDecoder();
            var bytes=new byte[16384];
            var chars=new char[encoding.GetMaxCharCount(bytes.Length)];
            while (left>0)
            {
                int n=stream.Read(bytes,0,(int)Math.Min(left,bytes.Length));
                Check(n>0,"truncated preview");
                left-=n;
                tail.Accept(chars,decoder.GetChars(bytes,0,n,chars,0,left==0));
            }
            return tail.Finish();
        }
    }
}
