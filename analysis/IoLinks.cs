// Same-file time intersections, using the Windows UTC clock at 100 ns.
// FileOrdinal identifies the first retained operation for an exact path.
// No unrelated path, PID, command line or provider activity is copied.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;

    public sealed class IoScan
    {
        public int FileOrdinal,Operations;
        public long OffsetTicks,DurationTicks,OverlapTicks;
    }
    public sealed class IoIntersection
    {
        public int Ordinal,Scans;
        public long OverlapTicks;
    }
    public sealed partial class FileIoTrace
    {
        // Sorted endpoint counts include every pair. A cumulative union
        // deals with multiple simultaneous scans of the same file without
        // double counting any tick in an operation. Avoid a Cartesian join.
        sealed class TimeIndex
        {
            readonly List<long> starts=new List<long>(),ends=new List<long>();
            readonly List<long> left=new List<long>(),right=new List<long>(),prior=new List<long>();
            public void Add(long time,long ticks)
            {
                if (ticks<=0) return;
                starts.Add(time);
                ends.Add(time+ticks);
            }
            public void Seal()
            {
                starts.Sort();
                ends.Sort();
                int a=0,b=0,active=0;
                long begin=0,total=0;
                while (b<ends.Count)
                {
                    if (a<starts.Count && starts[a]<=ends[b])
                    {
                        if (active++==0) begin=starts[a];
                        a++;
                    }
                    else
                    {
                        long end=ends[b++];
                        if (--active==0)
                        {
                            left.Add(begin);right.Add(end);prior.Add(total);
                            total+=end-begin;
                        }
                    }
                }
            }
            static int Before(List<long> data,long tick)
            {
                int lo=0,hi=data.Count;
                while (lo<hi)
                {
                    int mid=(lo+hi)/2;
                    if (data[mid]<tick) lo=mid+1; else hi=mid;
                }
                return lo;
            }
            long Covered(long tick)
            {
                int k=Before(left,tick)-1;
                return k<0?0:prior[k]+Math.Min(tick,right[k])-left[k];
            }
            public int Measure(long start,long duration,out long ticks)
            {
                if (duration==0) {ticks=0;return 0;}
                long end=start+duration;
                ticks=Covered(end)-Covered(start);
                return Before(starts,end)-Before(ends,start+1);
            }
        }
        sealed class FileTimes
        {
            public int First;
            public TimeIndex Scans=new TimeIndex();
            public TimeIndex Operations=new TimeIndex();
        }
        public IoScan[] Scans;
        public IoIntersection[] Overlap;
        public int OverlappingScans;
        public long Intersections,OperationTicks;

        public void Relate(object[][] source)
        {
            if (Rows==null || Summary.Origin!="Windows ETW" || source==null || source.Length>100000 || Scans!=null)
                throw Bad("scans");
            var paths=new Dictionary<string,int>(StringComparer.Ordinal);
            long origin=Rows.Length==0?0:TicksOf(Rows[0].Utc)-Rows[0].OffsetTicks.Value;
            foreach (var row in Rows)
                if (!paths.ContainsKey(row.Path)) paths.Add(row.Path,row.Ordinal);
            var results=new List<IoScan>();
            foreach (var scan in source)
            {
                if (scan==null || scan.Length!=3) throw Bad("scan row");
                int first;
                if (!paths.TryGetValue((string)scan[0],out first)) continue;
                long offset=checked((long)scan[1]-origin),duration=(long)scan[2];
                if (offset< -TimeSpan.TicksPerDay || offset>TimeSpan.TicksPerDay || duration<0 || duration>TimeSpan.TicksPerDay)
                    throw Bad("scan clocks");
                results.Add(new IoScan {FileOrdinal=first,OffsetTicks=offset,DurationTicks=duration});
            }
            Associate(results.ToArray());
        }
        void Associate(IoScan[] scans)
        {
            var perFile=new Dictionary<string,FileTimes>(StringComparer.Ordinal);
            foreach (var scan in scans)
            {
                if (scan.FileOrdinal<1 || scan.FileOrdinal>Rows.Length) throw Bad("FileOrdinal");
                string path=Rows[scan.FileOrdinal-1].Path;
                FileTimes index;
                if (!perFile.TryGetValue(path,out index))
                {
                    index=new FileTimes();
                    perFile.Add(path,index);
                }
                index.Scans.Add(scan.OffsetTicks,scan.DurationTicks);
            }
            foreach (var row in Rows)
            {
                FileTimes index;
                if (!perFile.TryGetValue(row.Path,out index)) continue;
                if (index.First==0) index.First=row.Ordinal;
                index.Operations.Add(row.OffsetTicks.Value,row.DurationTicks.Value);
            }
            foreach (var times in perFile.Values) { times.Scans.Seal(); times.Operations.Seal(); }
            var matches=new List<IoIntersection>();
            foreach (var row in Rows)
            {
                FileTimes index;
                if (!perFile.TryGetValue(row.Path,out index)) continue;
                long ticks;
                int count=index.Scans.Measure(row.OffsetTicks.Value,row.DurationTicks.Value,out ticks);
                if (count==0) continue;
                matches.Add(new IoIntersection {Ordinal=row.Ordinal,Scans=count,OverlapTicks=ticks});
                Intersections+=count;
                OperationTicks+=ticks;
            }
            foreach (var scan in scans)
            {
                var index=perFile[Rows[scan.FileOrdinal-1].Path];
                if (index.First!=scan.FileOrdinal) throw Bad("file reference");
                scan.Operations=index.Operations.Measure(scan.OffsetTicks,scan.DurationTicks,out scan.OverlapTicks);
                if (scan.Operations>0) OverlappingScans++;
            }
            Scans=scans;
            Overlap=matches.ToArray();
        }
        static long Offset(PSObject row)
        {
            object v=Get(row,"OffsetTicks");
            if (!(v is long || v is int)) throw Bad("OffsetTicks");
            long offset=Convert.ToInt64(v);
            if (offset< -TimeSpan.TicksPerDay || offset>TimeSpan.TicksPerDay) throw Bad("OffsetTicks");
            return offset;
        }
        // Recreate the relative numeric records instead of cloning any
        // dynamic fields. This is shared by validation and redaction.
        public static IoScan[] NumericScans(object[] entries)
        {
            if (entries.Length>100000) throw Bad("Scans");
            var list=new IoScan[entries.Length];
            for (int i=0;i<list.Length;i++)
            {
                var row=Obj(entries[i]);
                list[i]=new IoScan {
                    FileOrdinal=(int)Integer(row,"FileOrdinal",100000),
                    OffsetTicks=Offset(row),
                    DurationTicks=Integer(row,"DurationTicks",TimeSpan.TicksPerDay),
                    Operations=(int)Integer(row,"Operations",100000),
                    OverlapTicks=Integer(row,"OverlapTicks",TimeSpan.TicksPerDay)
                };
            }
            return list;
        }
        public static IoIntersection[] NumericOverlap(object[] entries)
        {
            if (entries.Length>100000) throw Bad("Overlap");
            var list=new IoIntersection[entries.Length];
            for (int i=0;i<list.Length;i++)
            {
                var row=Obj(entries[i]);
                list[i]=new IoIntersection {
                    Ordinal=(int)Integer(row,"Ordinal",100000),Scans=(int)Integer(row,"Scans",100000),
                    OverlapTicks=Integer(row,"OverlapTicks",TimeSpan.TicksPerDay)
                };
            }
            return list;
        }
        void ValidateRelated(PSObject io,bool native)
        {
            if (io.Properties["ScanCoverage"]==null && io.Properties["Scans"]==null && io.Properties["Overlap"]==null) return;
            if (!native) throw Bad("scan source");
            var coverage=Obj(Get(io,"ScanCoverage"));
            var data=ArrayOf(io,"Scans",100000);
            var expected=NumericOverlap(ArrayOf(io,"Overlap",100000));
            var scans=NumericScans(data);
            long pairs=Integer(coverage,"Pairs",SafeInteger),omitted=Integer(coverage,"Omitted",SafeInteger);
            // The native source has a 16-bit byte length, 24 bytes of
            // fixed fields/terminators and two UTF-16 strings. At most
            // 32,755 characters fit into any one completed request.
            const int minRetained=25165824/32755;
            if (pairs-omitted>100000 || pairs-omitted<scans.Length || (omitted>0 && pairs-omitted<minRetained))
                throw Bad("scan retention");
            Integer(coverage,"Pending",32768);
            foreach (var key in new[]{"LostEvents","LostBuffers","InvalidTimes","MissingActivity","OrphanStops",
                "IdConflicts","DuplicateStarts","AmbiguousStops","DroppedStarts","ExpiredStarts","InvalidSchema"})
                Integer(coverage,key,UInt32.MaxValue);
            long cap=(Integer(Obj(Get(io,"Capture")),"DurationSeconds",300)+30)*TimeSpan.TicksPerSecond;
            long first=0,last=0;
            foreach (var row in Rows) last=Math.Max(last,row.OffsetTicks.Value+row.DurationTicks.Value);
            foreach (var scan in scans)
            {
                if (scan.DurationTicks>cap) throw Bad("scan duration");
                first=Math.Min(first,scan.OffsetTicks);
                last=Math.Max(last,scan.OffsetTicks+scan.DurationTicks);
            }
            if (last-first>cap) throw Bad("scan span");
            Associate(scans);
            if (Integer(coverage,"MatchingScans",100000)!=Scans.Length || Integer(coverage,"OverlappingScans",100000)!=OverlappingScans ||
                Integer(coverage,"OverlappingOperations",100000)!=Overlap.Length || Integer(coverage,"Intersections",10000000000L)!=Intersections ||
                Integer(coverage,"OperationTicks",SafeInteger)!=OperationTicks || expected.Length!=Overlap.Length) throw Bad("overlap coverage");
            for (int i=0;i<Overlap.Length;i++)
                if (Overlap[i].Ordinal!=expected[i].Ordinal || Overlap[i].Scans!=expected[i].Scans ||
                    Overlap[i].OverlapTicks!=expected[i].OverlapTicks) throw Bad("overlap");
            for (int i=0;i<Scans.Length;i++)
            {
                var row=Obj(data[i]);
                if (Scans[i].Operations!=Integer(row,"Operations",100000) || Scans[i].OverlapTicks!=Integer(row,"OverlapTicks",TimeSpan.TicksPerDay))
                    throw Bad("scan interval");
            }
        }
    }
}
