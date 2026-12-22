namespace DefenderEvidence
{
    public sealed partial class WorkstationStudy
    {
        void ReadFile(string path)
        {
            byte[] data;
            using (var stream=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if (stream.Length<1 || stream.Length>8388608 || stream.Length+bytes>16777216)
                    throw Bad("Input exceeds the size or file limit.");
                data=new byte[stream.Length];
                int p=0;
                while (p<data.Length) {
                    int read=stream.Read(data,p,data.Length-p);
                    if (read==0) throw Bad("Truncated input.");
                    p+=read;
                }
                if (stream.ReadByte()!=-1) throw Bad("Input changed.");
            }
            string hash;
            using (var sha=System.Security.Cryptography.SHA256.Create())
                hash=BitConverter.ToString(sha.ComputeHash(data)).Replace("-","");
            string csv;
            if (data.Length>=2 && data[0]==255 && data[1]==254)
                csv=new UnicodeEncoding(false,true,true).GetString(data,2,data.Length-2);
            else {
                int bom=data.Length>=3 && data[0]==239 && data[1]==187 && data[2]==191?3:0;
                csv=new UTF8Encoding(false,true).GetString(data,bom,data.Length-bom);
            }
            var reader=new FeedDocument(new StringReader(csv));
            var header=reader.WorkstationRow();
            Layout layout=header==null?null:Array.Find(Layouts,l=>l.Matches(header));
            if (layout==null) throw Bad("Unrecognized CSV header or column order.");
            Begin(layout,Path.GetFileName(path),hash,data.Length);
            List<string> cells;
            string marker=null;
            while ((cells=reader.WorkstationRow())!=null) {
                if (layout.Name=="Cpu" && cells.Count==1 && cells[0].StartsWith("#",StringComparison.Ordinal)) {
                    if (marker!=null) throw Bad("Repeated session marker.");
                    marker=cells[0];
                    continue;
                }
                Record(cells,marker);
                marker=null;
            }
            if (marker!=null) throw Bad("Session marker without readings.");
        }

        public static WorkstationStudy Import(string[] paths,int logical,int low,int high)
        {
            var result=new WorkstationStudy(logical,low,high);
            foreach (string path in paths) result.ReadFile(path);
            return result.Finish();
        }

        // Recreate each projection from the original CSV columns in record order.
        // This checks internal consistency. The source digests can only be verified
        // against the original bytes, which a saved report does not include.
        static int UInt(JsonFields map,string field)
        {
            var number=map.Value(field) as JsonNumber;
            if (number==null) throw Bad("Expected an unsigned integer.");
            return (int)number.Unsigned(Int32.MaxValue);
        }

        static void Compare(object actual,object expected)
        {
            if (expected==null || expected is string) {
                if (!Object.Equals(actual,expected)) throw Bad("Text differs.");
            } else if (expected is int) {
                var num=actual as JsonNumber;
                if (num==null || num.Unsigned(Int32.MaxValue)!=(int)expected) throw Bad("Count differs.");
            } else if (expected is Array) {
                var items=actual as List<object>;
                var values=(object[])expected;
                if (items==null || items.Count!=values.Length) throw Bad("Array length differs.");
                for (int i=0;i<values.Length;i++) Compare(items[i],values[i]);
            } else {
                var row=actual as JsonFields;
                var fields=expected.GetType().GetFields(System.Reflection.BindingFlags.Instance|System.Reflection.BindingFlags.Public);
                if (row==null || row.Count!=fields.Length) throw Bad("Unexpected field list.");
                var names=new HashSet<string>(row.Keys,StringComparer.Ordinal);
                foreach (var field in fields) {
                    if (!names.Contains(field.Name)) throw Bad("Missing field.");
                    Compare(row[field.Name],field.GetValue(expected));
                }
            }
        }

        public static WorkstationStudy Restore(string text)
        {
            if (text.Length>67108864) throw Bad("Report exceeds the size limit.");
            var doc=new FeedDocument(new StringReader(text)).WorkstationReport();
            var meta=doc.Map("ReportMetadata");
            var tab=doc.Map("Workstation");
            var top=new HashSet<string>(doc.Keys,StringComparer.Ordinal);
            if (meta==null || !top.IsSupersetOf(new[]{"ReportMetadata","Workstation","PerformanceImpactTable"}) ||
                !new HashSet<string>(meta.Keys,StringComparer.Ordinal).IsSupersetOf(new[]{"Kind","SchemaVersion","PrivateOutput"}))
                throw Bad("Unexpected header field.");
            if (tab==null || meta.Text("Kind")!="Workstation" || UInt(meta,"SchemaVersion")!=3 ||
                !Object.Equals(meta.Value("PrivateOutput"),true) || doc.Array("PerformanceImpactTable").Count!=0)
                throw Bad("Unexpected report header.");
            var result=new WorkstationStudy(UInt(tab,"LogicalProcessors"),UInt(tab,"AvailableWarningMiB"),UInt(tab,"CommitWarningPercent"));
            var sources=tab.Array("Sources");
            var readings=tab.Array("Readings");
            if (sources==null || sources.Count>32 || readings==null || readings.Count>50000)
                throw Bad("Unexpected evidence length.");
            int next=0;
            foreach (JsonFields s in sources) {
                var layout=Array.Find(Layouts,l=>l.Name==s.Text("Format"));
                if (layout==null) throw Bad("Unknown format.");
                result.Begin(layout,s.Text("FileName"),s.Text("Sha256"),UInt(s,"Bytes"));
                int count=UInt(s,"Records");
                if (count<1 || count>readings.Count-next) throw Bad("Unexpected record count.");
                for (int i=0;i<count;i++) {
                    var r=(JsonFields)readings[next++];
                    var values=r.Array("Values");
                    int width=UInt(r,"Width");
                    if (!layout.WidthOk(width) || values==null || values.Count!=layout.Columns.Length)
                        throw Bad("Unexpected column count.");
                    var raw=new string[width];
                    for (int j=0;j<width;j++) raw[j]=(string)values[j];
                    result.Record(raw,r.Text("Marker"));
                }
            }
            result.Finish();
            Compare(tab,result);
            return result;
        }
    }
}
