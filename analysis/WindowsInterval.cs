// Read exactly two local Win32_PerfRawData_PerfProc_Process snapshots.
// Identity values never leave the matcher. There are no live calls here.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed class IntervalProcess
    {
        public string Name;
        public double? PercentProcessorTime, IOReadBytesPersec, IOWriteBytesPersec;
        public long? WorkingSet, WorkingSetPrivate;
    }

    public sealed class WindowsInterval
    {
        public long AtMs;
        public double CounterElapsedMs;
        public int ProcessPairs, ProcessGaps, InstanceStarts, InstanceStops, ReusedIds, CpuResets, IoResets;
        public double? HostCpu, ObserverCpu, UnassignedCpu;
        public bool CpuConflict;
        public readonly List<IntervalProcess> Processes=new List<IntervalProcess>();
        public readonly HashSet<string> Departed=new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private sealed class Entry
        {
            public string Name;
            public long? Start, Cpu, Read, Write, Memory, Private;
        }

        private sealed class Frame
        {
            public readonly Dictionary<long,Entry> ById=new Dictionary<long,Entry>();
            public long Clock, Timer, Frequency;
            public long? Idle;
        }

        private static object Read(PSObject item,string key)
        {
            var field=item.Properties[key];
            if (field==null || (field.MemberType!=PSMemberTypes.NoteProperty && field.MemberType!=PSMemberTypes.Property)) return null;
            return field.Value;
        }

        // Raw cumulative counters and FILETIME must not pass through
        // floating point before subtracting. A double cannot hold all bits.
        private static long? Value(PSObject item,string key)
        {
            object obj=Read(item,key);
            if (obj is ulong && (ulong)obj<=(ulong)long.MaxValue) return (long)(ulong)obj;
            if (!(obj is int || obj is long || obj is uint)) return null;
            long val=Convert.ToInt64(obj);
            if (val<0) return null;
            return val;
        }

        private static ArgumentException Invalid()
        {
            return new ArgumentException("Expected two coherent Windows process frames with increasing clocks.");
        }

        private static readonly Regex Slot=new Regex(@"#[0-9]+$",RegexOptions.CultureInvariant);

        private static Frame Parse(object[] rows)
        {
            if (rows==null || rows.Length<2 || rows.Length>100000) throw Invalid();
            var frame=new Frame();
            bool total=false, idle=false, pidLabels=false;
            foreach (object raw in rows)
            {
                if (raw==null) throw Invalid();
                var item=PSObject.AsPSObject(raw);
                string name=Read(item,"Name") as string;
                long id=Value(item,"IDProcess")??-1;
                long clock=Value(item,"Timestamp_Sys100NS")??0;
                long timer=Value(item,"Timestamp_PerfTime")??0;
                long hz=Value(item,"Frequency_PerfTime")??0;
                if (String.IsNullOrWhiteSpace(name) || name.Length>4096 || name.IndexOfAny(new char[]{'\\','/',':'})>=0 ||
                    id<0 || id>uint.MaxValue || clock<116444736000000000L || clock>2650467743999999999L ||
                    timer<=0 || hz<=0 || hz>1000000000000L) throw Invalid();
                foreach (char c in name) if (Char.IsControl(c)) throw Invalid();
                if (frame.Clock==0)
                {
                    frame.Clock=clock;frame.Timer=timer;frame.Frequency=hz;
                }
                else if (frame.Clock!=clock || frame.Timer!=timer || frame.Frequency!=hz) throw Invalid();
                if (id==0)
                {
                    if (String.Equals(name,"_Total",StringComparison.OrdinalIgnoreCase))
                    {
                        if (total) throw Invalid();
                        total=true;
                    }
                    else
                    {
                        if (idle) throw Invalid();
                        pidLabels=String.Equals(name,"Idle_0",StringComparison.OrdinalIgnoreCase);
                        if (!pidLabels && !String.Equals(name,"Idle",StringComparison.OrdinalIgnoreCase)) throw Invalid();
                        idle=true;
                        frame.Idle=Value(item,"PercentProcessorTime");
                    }
                    continue;
                }
                if (frame.ById.ContainsKey(id)) throw Invalid();
                var p=new Entry {
                    Name=name,Start=Value(item,"ElapsedTime"),Cpu=Value(item,"PercentProcessorTime"),
                    Memory=Value(item,"WorkingSet"),Private=Value(item,"WorkingSetPrivate"),
                    Read=Value(item,"IOReadBytesPersec"),Write=Value(item,"IOWriteBytesPersec")
                };
                if (p.Private>p.Memory || p.Memory==null) p.Private=null;
                frame.ById.Add(id,p);
            }
            // The reserved idle identity identifies the provider's label
            // format independently of whether its timer is available.
            if (!total || !idle || frame.ById.Count==0) throw Invalid();
            foreach (var pair in frame.ById)
            {
                string name=pair.Value.Name;
                string suffix="_"+pair.Key.ToString(System.Globalization.CultureInfo.InvariantCulture);
                if (pidLabels)
                {
                    if (!name.EndsWith(suffix,StringComparison.Ordinal)) throw Invalid();
                    name=name.Substring(0,name.Length-suffix.Length);
                }
                else name=Slot.Replace(name,"");
                if (name.EndsWith(suffix,StringComparison.Ordinal)) throw Invalid();
                if (String.IsNullOrWhiteSpace(name) || String.Equals(name,"_Total",StringComparison.OrdinalIgnoreCase) ||
                    String.Equals(name,"Idle",StringComparison.OrdinalIgnoreCase)) throw Invalid();
                pair.Value.Name=name;
            }
            return frame;
        }

        public static WindowsInterval Measure(object[] before,object[] after,int cores,long observer)
        {
            if (cores<1 || cores>65536 || observer<0 || observer>uint.MaxValue) throw Invalid();
            var a=Parse(before);
            var b=Parse(after);
            long ticks=b.Clock-a.Clock;
            double seconds=(b.Timer-a.Timer)/(double)b.Frequency;
            if (b.Frequency!=a.Frequency || seconds<=0 || ticks<10000 || ticks>36000000000L ||
                Math.Abs(seconds-ticks/1e7)>Math.Max(0.002,0.01*ticks/1e7)) throw Invalid();
            var result=new WindowsInterval {
                AtMs=(b.Clock-116444736000000000L)/10000L,
                CounterElapsedMs=ticks/10000.0
            };
            long capacity=ticks*cores;
            long? idle=b.Idle-a.Idle;
            long? busy=(idle>=0 && idle<=capacity)?capacity-idle:null;
            result.HostCpu=100.0*busy/capacity;
            long observed=0;
            foreach (var kv in b.ById)
            {
                var current=kv.Value;
                var process=new IntervalProcess {
                    Name=current.Name,WorkingSet=current.Memory,WorkingSetPrivate=current.Private
                };
                result.Processes.Add(process);
                Entry old;
                if (!a.ById.TryGetValue(kv.Key,out old))
                {
                    result.InstanceStarts++;
                    result.ProcessGaps++;
                    continue;
                }
                if (!(current.Start>0) || current.Start!=old.Start || !String.Equals(old.Name,current.Name,StringComparison.OrdinalIgnoreCase))
                {
                    if (current.Start>0 && old.Start>0 && current.Start!=old.Start) result.ReusedIds++;
                    result.Departed.Add(old.Name);
                    result.ProcessGaps++;
                    continue;
                }
                long? cpu=current.Cpu-old.Cpu;
                if (cpu>=0 && cpu<=capacity)
                {
                    process.PercentProcessorTime=100.0*cpu/ticks;
                    if (kv.Key==observer) result.ObserverCpu=process.PercentProcessorTime/cores;
                    if (observed<=capacity) observed+=cpu.Value;
                    result.ProcessPairs++;
                }
                else
                {
                    if (cpu!=null) result.CpuResets++;
                    result.ProcessGaps++;
                }
                long? read=current.Read-old.Read, write=current.Write-old.Write;
                if (read>=0 && write>=0)
                {
                    process.IOReadBytesPersec=read/seconds;
                    process.IOWriteBytesPersec=write/seconds;
                }
                else if (read<0 || write<0) result.IoResets++;
            }
            foreach (var kv in a.ById) if (!b.ById.ContainsKey(kv.Key))
            {
                result.Departed.Add(kv.Value.Name);
                result.InstanceStops++;
                result.ProcessGaps++;
            }
            result.CpuConflict=observed>capacity || observed>busy;
            if (observed>capacity)
            {
                // Incoherent process counters: keep the current working
                // sets and independently differenced I/O for investigation.
                foreach (var item in result.Processes) item.PercentProcessorTime=null;
                result.ObserverCpu=null;
                result.ProcessGaps+=result.ProcessPairs;
                result.ProcessPairs=0;
            }
            if (!result.CpuConflict && result.ProcessGaps==0 && busy.HasValue)
                result.UnassignedCpu=100.0*(busy-observed)/capacity;
            return result;
        }
    }
}
