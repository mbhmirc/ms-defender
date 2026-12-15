namespace DefenderEvidence
{
    public sealed partial class WorkstationStudy
    {
        static void Required(JsonFields obj,params string[] names)
        {
            if (obj==null || !new HashSet<string>(obj.Keys,StringComparer.Ordinal).IsSupersetOf(names))
                throw Bad("Expected the original workstation fields.");
        }

        static long Milliseconds(JsonFields row,string field)
        {
            return ((JsonNumber)row.Value(field)).Unsigned(253402300799999L);
        }

        static long Interval(JsonFields row,string field)
        {
            return ((JsonNumber)row.Value(field)).ExactUnits(4,36000000000L);
        }

        // All deltas are in 100 ns units. Paired timers are rounded independently.
        // UTC millisecond labels are truncated after applying the timer offset.
        public static void CheckIntervals(string text)
        {
            if (text.Length>67108864 || Encoding.UTF8.GetByteCount(text)>67108864)
                throw Bad("Workstation history exceeds the size limit.");
            var doc=new FeedDocument(new StringReader(text)).WorkstationReport();
            Required(doc,"ReportMetadata","ResourceSamples","StationTiming","PerformanceImpactTable");
            var meta=doc.Map("ReportMetadata");
            Required(meta,"Kind","SchemaVersion","PrivateOutput","LogicalProcessors","SampleIntervalSeconds","RecordingStartUnixMs");
            int cores=UInt(meta,"LogicalProcessors"),period=UInt(meta,"SampleIntervalSeconds");
            if (meta.Text("Kind")!="WorkstationHistory" || UInt(meta,"SchemaVersion")!=3 ||
                !Object.Equals(meta.Value("PrivateOutput"),true) || cores<1 || cores>4096 || period<1 || period>300 ||
                doc.Array("PerformanceImpactTable").Count!=0) throw Bad("Missing capture header.");
            var proof=doc.Map("StationTiming");
            Required(proof,"Version","MemorySha256","ProcessDetails","Frames");
            if (UInt(proof,"Version")!=1 || !System.Text.RegularExpressions.Regex.IsMatch(proof.Text("MemorySha256"),@"\A[0-9A-F]{64}\z") ||
                !(proof.Value("ProcessDetails") is bool)) throw Bad("Expected a memory source hash.");
            bool details=(bool)proof["ProcessDetails"];
            var frames=proof.Array("Frames");
            var readings=doc.Array("ResourceSamples");
            if (frames.Count<2 || frames.Count>600 || readings.Count!=frames.Count)
                throw Bad("Expected one pair per sample.");
            int total=0;
            long previous=0,lastLead=0;
            for (int i=0;i<frames.Count;i++) {
                var sample=(JsonFields)readings[i];
                var row=(JsonFields)frames[i];
                Required(sample,"AtMs","Cores","CounterSource","CounterElapsedMs");
                Required(row,"Record","ProcessAtMs","ProcessElapsedMs","MemoryAtMs","MemoryElapsedMs",
                    "ProcessPerformanceMs","ProcessClockDriftMs","MemoryLeadBeforeMs","MemoryLeadMs","MemoryClockOffsetMs","MemoryOffsetMinutes");
                ((JsonNumber)row["MemoryOffsetMinutes"]).SignedUnits(0,840);
                long at=Milliseconds(row,"ProcessAtMs"),memory=Milliseconds(row,"MemoryAtMs");
                long elapsed=Interval(row,"ProcessElapsedMs"),span=Interval(row,"MemoryElapsedMs");
                long timer=Interval(row,"ProcessPerformanceMs");
                long lead=Interval(row,"MemoryLeadMs"),before=Interval(row,"MemoryLeadBeforeMs");
                long drift=((JsonNumber)row["ProcessClockDriftMs"]).SignedUnits(4,36000000000L);
                object offset=row["MemoryClockOffsetMs"];
                if (offset!=null) ((JsonNumber)offset).SignedUnits(4,9007199254740991L);
                if (UInt(row,"Record")!=i+1 || sample.Text("CounterSource")!="Windows process deltas" ||
                    UInt(sample,"Cores")!=cores || Milliseconds(sample,"AtMs")!=at ||
                    Interval(sample,"CounterElapsedMs")!=elapsed ||
                    (i==0?Milliseconds(meta,"RecordingStartUnixMs")!=at:
                        before!=lastLead || at<=previous || Math.Abs((at-previous)*10000-elapsed)>=10000))
                    throw Bad("Clock order or identity differs.");
                if (elapsed<10000 || span<10000 || lead>50000000 || before>50000000 || timer<=lead ||
                    Math.Abs((at-memory)*10000-lead)>=10000 || elapsed-timer!=drift ||
                    Math.Abs(drift)>Math.Max(20000,elapsed/100.0)+1 || Math.Abs(timer-span+before-lead)>2)
                    throw Bad("Inconsistent performance clocks.");
                if (sample.ContainsKey("Processes")!=details)
                    throw Bad("Process detail selection differs.");
                if (details) {
                    Required(sample,"Processes");
                    var rows=sample.Array("Processes");
                    total+=rows.Count;
                    if (rows.Count==0 || total>100000) throw Bad("Unexpected family count.");
                    foreach (JsonFields item in rows) {
                        Required(item,"Name","Group","Count","Cpu","MiB","IoMiBs","PrivateMiB");
                        if (String.IsNullOrWhiteSpace(item.Text("Name")) || String.IsNullOrWhiteSpace(item.Text("Group")) ||
                            UInt(item,"Count")<1) throw Bad("Invalid process family.");
                    }
                }
                previous=at; lastLead=lead;
            }
        }
    }
}
