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

        static double? CounterValue(JsonFields item,string key,double maximum=Double.MaxValue)
        {
            object obj=item[key];
            return obj==null?(double?)null:((JsonNumber)obj).Real(maximum);
        }

        static string FamilyKey(JsonFields item)
        {
            string name=item.Text("Name");
            Text(name,4096);
            if (String.IsNullOrWhiteSpace(name)) throw Bad("Missing process name.");
            return item.Text("Group")+"|"+name;
        }

        static void Metrics(JsonFields item,bool hasPrivate)
        {
            Required(item,"Group","Cpu","MiB","IoMiBs");
            CounterValue(item,"Cpu",100);
            CounterValue(item,"IoMiBs");
            var memory=CounterValue(item,"MiB");
            if (hasPrivate) {
                Required(item,"PrivateMiB");
                var owned=CounterValue(item,"PrivateMiB");
                if (owned.HasValue && (!memory.HasValue || owned>memory)) throw Bad("Invalid private memory.");
            }
        }

        // Use the ordinary resource reducer on reopen. Compare the smaller
        // projections structurally, accepting different JSON key order and
        // number spellings across Windows PowerShell and PowerShell 7.
        public static void CheckReview(string expected,string received)
        {
            var a=new FeedDocument(new StringReader(expected)).WorkstationReport();
            var b=new FeedDocument(new StringReader(received)).WorkstationReport();
            SameReview(a,b);
        }

        static void SameReview(object a,object b)
        {
            var map=a as JsonFields;
            if (map!=null) {
                var other=b as JsonFields;
                if (other==null || !new HashSet<string>(map.Keys,StringComparer.Ordinal).SetEquals(other.Keys))
                    throw Bad("Unexpected summary fields.");
                foreach (var part in map) SameReview(part.Value,other[part.Key]);
                return;
            }
            var list=a as System.Collections.IList;
            if (list!=null) {
                var items=b as System.Collections.IList;
                if (items==null || items.Count!=list.Count) throw Bad("Unexpected summary length.");
                for (int i=0;i<list.Count;i++) SameReview(list[i],items[i]);
                return;
            }
            if (a is JsonNumber && b is JsonNumber &&
                ((JsonNumber)a).Real(Double.MaxValue)==((JsonNumber)b).Real(Double.MaxValue)) return;
            if (!Object.Equals(a,b)) throw Bad("Unexpected summary value.");
        }

        // Family and group counters round independently to three decimal
        // places. Each additional family can account for half a unit.
        static void CompareCounters(JsonFields whole,List<JsonFields> parts)
        {
            foreach (string key in new[]{"Cpu","MiB","PrivateMiB","IoMiBs"}) {
                var value=CounterValue(whole,key);
                if (value==null) continue;
                double sum=0;
                foreach (var row in parts) {
                    var item=CounterValue(row,key);
                    if (item==null) throw Bad("Group has a missing family counter.");
                    sum+=item.Value;
                }
                double tolerance=parts.Count==1?0:(parts.Count+1)*0.0005+Math.Max(1,sum)*1e-12;
                if (Double.IsInfinity(sum) || Math.Abs(sum-value.Value)>tolerance) throw Bad("Process group total differs.");
            }
        }

        static void TopCounter(JsonFields family,JsonFields item,string key)
        {
            var limit=CounterValue(family,key);
            if (limit==null) return;
            var value=CounterValue(item,key);
            double epsilon=(key=="Cpu"?0.0055:0.0005)+Math.Max(limit.Value,1)*1e-12;
            if (value==null || value-limit>epsilon || UInt(family,"Count")==1 && limit-value>epsilon)
                throw Bad("Top process differs from its family.");
        }

        static void CheckFamilies(JsonFields sample,bool details,ref int total)
        {
            Required(sample,"HostCpu","HostRam","DefenderCpu","DefenderPrivateMiB","DefenderMiB","EngineCpu","DefenderIoMiBs",
                "ProcessPairs","ProcessGaps","InstanceStarts","InstanceStops","ReusedIds","CpuResets","IoResets","CpuConflict","UnassignedCpu");
            foreach (var k in new[]{"HostCpu","HostRam","DefenderCpu","EngineCpu","UnassignedCpu"}) CounterValue(sample,k,100);
            var held=CounterValue(sample,"DefenderPrivateMiB");
            var memory=CounterValue(sample,"DefenderMiB");
            CounterValue(sample,"DefenderIoMiBs");
            long pairs=UInt(sample,"ProcessPairs"),gaps=UInt(sample,"ProcessGaps"),stops=UInt(sample,"InstanceStops");
            long count=pairs+gaps-stops;
            if (!(sample["CpuConflict"] is bool) || (held.HasValue && (!memory.HasValue || held>memory)) ||
                count<1 || count>99998 || stops>99998 || gaps<stops+UInt(sample,"InstanceStarts")+UInt(sample,"ReusedIds")+UInt(sample,"CpuResets") ||
                UInt(sample,"IoResets")>count || (sample["UnassignedCpu"]!=null && (gaps>0 || (bool)sample["CpuConflict"] || sample["HostCpu"]==null)))
                throw Bad("Invalid process accounting.");
            var names=new[]{"Processes","Groups","Top","ObserverCpu"};
            foreach (var key in names) if (sample.ContainsKey(key)!=details) throw Bad("Process detail selection differs.");
            if (!details) return;
            Required(sample,names);
            CounterValue(sample,"ObserverCpu",100);
            var rows=sample.Array("Processes");
            total+=rows.Count;
            if (rows.Count==0 || total>100000 || rows.Count>count) throw Bad("Unexpected family count.");
            var families=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
            var groups=new Dictionary<string,int>(StringComparer.Ordinal);
            var members=new Dictionary<string,List<JsonFields>>(StringComparer.Ordinal);
            var identities=new Dictionary<string,JsonFields>(StringComparer.OrdinalIgnoreCase);
            int instances=0;
            foreach (JsonFields item in sample.Array("Groups")) {
                Metrics(item,true);
                Required(item,"Count");
                string group=item.Text("Group");
                int size=UInt(item,"Count");
                if (size<1 || size>count || Array.IndexOf(new[]{"Defender","FSLogix","Citrix","Office","Browsers","Windows","Other"},group)<0)
                    throw Bad("Unknown process group.");
                groups.Add(group,size);
                members.Add(group,new List<JsonFields>());
                instances+=size;
            }
            if (instances!=count) throw Bad("Group instance count differs.");
            foreach (JsonFields item in rows) {
                Metrics(item,true);
                Required(item,"Name","Count");
                int size=UInt(item,"Count");
                string group=item.Text("Group");
                if (size<1 || size>groups[group]) throw Bad("Invalid process family count.");
                groups[group]-=size;
                members[group].Add(item);
                string identity=FamilyKey(item);
                families.Add(identity,size);
                identities.Add(identity,item);
            }
            foreach (int left in groups.Values) if (left!=0) throw Bad("Missing family members.");
            foreach (JsonFields group in sample.Array("Groups")) CompareCounters(group,members[group.Text("Group")]);
            var top=sample.Array("Top");
            if (top.Count>5) throw Bad("Too many top rows.");
            foreach (JsonFields item in top) {
                Metrics(item,false);
                Required(item,"Name");
                string id=FamilyKey(item);
                if (item["Cpu"]==null || !families.ContainsKey(id) || --families[id]<0) throw Bad("Unknown process.");
                foreach (string field in new[]{"Cpu","MiB","IoMiBs"}) TopCounter(identities[id],item,field);
            }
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
            long previous=0,lastLead=0,residual=0,low=0,high=0;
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
                // Truncated UTC labels share one unknown initial sub-millisecond
                // fraction. Every end point must admit the same starting value.
                if (i>0) residual+=elapsed-(at-previous)*10000;
                long aligned=residual+(at-memory)*10000-lead;
                low=Math.Min(low,Math.Min(residual,aligned));
                high=Math.Max(high,Math.Max(residual,aligned));
                if (high-low>=10000) throw Bad("UTC endpoints cannot share the recorded intervals.");
                CheckFamilies(sample,details,ref total);
                previous=at; lastLead=lead;
            }
        }
    }
}
