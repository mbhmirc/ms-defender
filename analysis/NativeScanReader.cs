// Standalone ETW reader for the installed Microsoft-Antimalware-Engine
// stream request schema. No persistent trace, provider registration or
// Defender configuration is required. Compiles under Windows PowerShell.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace DefenderEvidence
{
    // Concurrent file readers own separate ETW handles and projections.
    // Parallel.For joins every reader before returning to the caller, which
    // holds a read lock on each source until all consumers have closed.
    public sealed class ScanReplay
    {
        readonly string file;
        readonly Action<string,string,long,long> sink;
        public ScanSnapshot Counts { get; private set; }
        public long Records { get; private set; }
        public uint LostEvents { get; private set; }
        public uint LostBuffers { get; private set; }
        public ScanReplay(string source,Action<string,string,long,long> projection)
        {
            file=source;
            sink=projection;
        }
        void Read()
        {
            try
            {
                using (var reader=new ScanReader(1))
                {
                    reader.Replay(file,sink);
                    Records=reader.Records;
                    LostEvents=reader.LostEvents;
                    LostBuffers=reader.LostBuffers;
                    Counts=reader.Snapshot(1);
                }
            }
            catch (Exception) { Counts=null; }
        }
        public static void ReadGroup(ScanReplay[] inputs)
        {
            if (inputs==null || inputs.Length<1 || inputs.Length>4) throw new ArgumentOutOfRangeException();
            var unique=new HashSet<ScanReplay>();
            foreach (var item in inputs)
                if (item==null || !unique.Add(item)) throw new ArgumentException("Expected separate recording readers.");
            if (inputs.Length==1) inputs[0].Read();
            else System.Threading.Tasks.Parallel.For(0,inputs.Length,
                new System.Threading.Tasks.ParallelOptions {MaxDegreeOfParallelism=inputs.Length},
                delegate(int index) {inputs[index].Read();});
        }
    }

    public sealed class ScanRow
    {
        public string Activity;
        public uint RequestId, Pid;
        public long StartFileTime, DurationTicks;
        public double DurationMs;
        public string StartUtc { get { return DateTime.FromFileTimeUtc(StartFileTime).ToString("o"); } }
        public string EndUtc { get { return DateTime.FromFileTimeUtc(StartFileTime+DurationTicks).ToString("o"); } }
        public long AtMs { get { return StartFileTime / 10000L - 11644473600000L; } }
        public string Path, Process;
        internal int Chars { get { return Path.Length + Process.Length; } }
    }

    public sealed class ScanSnapshot
    {
        public long Starts, Stops, Pairs, TotalTicks, MissingActivity, OrphanStops, IdConflicts, InvalidTimes;
        public long DuplicateStarts, AmbiguousStops, DroppedStarts, ExpiredStarts, InvalidSchema, Omitted, Pending;
        public ScanRow[] Rows;
        // These measurements describe the retained window. Whole-session
        // counters and summed time remain separate when old rows roll off.
        public double? BusyMs, OverlapMs, P95Ms, P50Ms, SpanMs;
        public long RetainedTicks;
        public int? Peak;

        public void Measure()
        {
            if (Rows == null || Rows.Length == 0) return;
            long[] durations = new long[Rows.Length];
            long[] starts = new long[Rows.Length], ends = new long[Rows.Length];
            RetainedTicks=0;
            for (int i=0; i<Rows.Length; i++)
            {
                var row=Rows[i];
                starts[i]=row.StartFileTime;
                ends[i]=row.StartFileTime+row.DurationTicks;
                durations[i]=row.DurationTicks;
                RetainedTicks+=row.DurationTicks;
            }
            Array.Sort(starts);
            Array.Sort(ends);
            Array.Sort(durations);
            int next=0, stop=0, active=0, peak=0;
            long busy=0, overlap=0, cursor=starts[0];
            // Apply all changes at the same tick before measuring the
            // next half-open interval. No artificial peak at a handoff.
            while (stop < ends.Length)
            {
                long t = next < starts.Length ? Math.Min(starts[next],ends[stop]) : ends[stop];
                if (active > 0) busy += t-cursor;
                if (active > 1) overlap += t-cursor;
                cursor = t;
                while (next < starts.Length && starts[next] == t) { next++; active++; }
                while (stop < ends.Length && ends[stop] == t) { stop++; active--; }
                peak = Math.Max(peak,active);
            }
            BusyMs = busy / 10000.0;
            OverlapMs = overlap / 10000.0;
            SpanMs = (ends[ends.Length-1] - starts[0]) / 10000.0;
            P95Ms = durations[(durations.Length*95+99)/100-1] / 10000.0;
            P50Ms = durations[(durations.Length-1)/2] / 10000.0;
            Peak = peak;
        }
        internal ScanSnapshot Copy() { return (ScanSnapshot)MemberwiseClone(); }
    }

    public sealed class ScanWindow
    {
        readonly object gate = new object();
        readonly int capacity, pendingLimit;
        readonly ScanSnapshot stats = new ScanSnapshot();
        readonly Dictionary<Guid, ScanRow> pending = new Dictionary<Guid, ScanRow>();
        readonly Queue<ScanRow> kept = new Queue<ScanRow>();
        int pendingChars, retainedChars;
        const int PendingChars = 8 * 1024 * 1024, RetainedChars = 24 * 1024 * 1024;
        const long LastFileTime = 2650467743999999999L;

        internal Action<string,string,long,long> Projection {get;set;}

        public ScanWindow(int capacity, int pendingLimit)
        {
            if (capacity < 1 || capacity > 100000 || pendingLimit < 1 || pendingLimit > 32768)
                throw new ArgumentOutOfRangeException();
            this.capacity = capacity;
            this.pendingLimit = pendingLimit;
        }

        internal void InvalidRecord() { lock (gate) stats.InvalidSchema++; }

        // Bound abandoned starts by event time as well as by character
        // and item budgets. Replays use the same clock as live capture.
        const long PendingLifetime = 10 * TimeSpan.TicksPerMinute;
        long oldest = Int64.MaxValue;

        void Expire(long stamp)
        {
            long threshold = stamp - PendingLifetime;
            if (oldest >= threshold) return;
            List<Guid> stale = null;
            oldest = Int64.MaxValue;
            foreach (var item in pending)
            {
                if (item.Value.StartFileTime < threshold)
                {
                    if (stale == null) stale = new List<Guid>();
                    pendingChars -= item.Value.Chars;
                    stale.Add(item.Key);
                }
                else oldest = Math.Min(oldest,item.Value.StartFileTime);
            }
            if (stale == null) return;
            foreach (var key in stale) pending.Remove(key);
            stats.ExpiredStarts += stale.Count;
        }

        // Two starts for the same in-flight activity make the stop
        // ambiguous. Keep a tombstone until the next stop instead of
        // attributing the duration to either file.
        public void Track(bool start, Guid activity, uint request, long stamp,
                          string path, string process, uint pid)
        {
            lock (gate)
            {
                if (start) stats.Starts++; else stats.Stops++;
                if (activity == Guid.Empty) { stats.MissingActivity++; return; }
                if (stamp > 0 && stamp <= LastFileTime) Expire(stamp);
                ScanRow row;
                bool known = pending.TryGetValue(activity, out row);
                if (start)
                {
                    if (known)
                    {
                        pendingChars -= row.Chars;
                        pending[activity] = new ScanRow { StartFileTime=row.StartFileTime, Path="", Process="" };
                        stats.DuplicateStarts++;
                        return;
                    }
                    if (stamp <= 0 || stamp > LastFileTime) { stats.InvalidTimes++; return; }
                    if (path == null || process == null || path.Length > 32767 || process.Length > 32767)
                    { stats.InvalidSchema++; return; }
                    int chars = path.Length + process.Length;
                    if (pending.Count >= pendingLimit || pendingChars + chars > PendingChars)
                    { stats.DroppedStarts++; return; }
                    oldest = Math.Min(oldest,stamp);
                    pendingChars += chars;
                    pending.Add(activity, new ScanRow {
                        Activity=activity.ToString("D"), RequestId=request, StartFileTime=stamp,
                        Path=path, Process=process, Pid=pid
                    });
                    return;
                }
                if (!known) { stats.OrphanStops++; return; }
                pending.Remove(activity);
                if (row.Activity == null) { stats.AmbiguousStops++; return; }
                pendingChars -= row.Chars;
                if (row.RequestId != request) { stats.IdConflicts++; return; }
                if (stamp < row.StartFileTime || stamp > LastFileTime ||
                    stamp - row.StartFileTime > TimeSpan.TicksPerDay ||
                    stats.TotalTicks > Int64.MaxValue - (stamp - row.StartFileTime))
                { stats.InvalidTimes++; return; }
                row.DurationTicks = stamp - row.StartFileTime;
                row.DurationMs = row.DurationTicks / 10000.0;
                stats.Pairs++;
                stats.TotalTicks += row.DurationTicks;
                while (kept.Count >= capacity || retainedChars + row.Chars > RetainedChars)
                    retainedChars -= kept.Dequeue().Chars;
                kept.Enqueue(row);
                retainedChars += row.Chars;
                if (Projection!=null) Projection(row.Path,row.Process,row.StartFileTime,row.DurationTicks);
            }
        }

        public ScanSnapshot Snapshot(int take)
        {
            if (take < 1) throw new ArgumentOutOfRangeException("take");
            lock (gate)
            {
                ScanSnapshot result = stats.Copy();
                int count = Math.Min(kept.Count, take);
                result.Pending = pending.Count;
                result.Omitted = stats.Pairs - count;
                result.Rows = new ScanRow[count];
                int index = count - kept.Count;
                foreach (ScanRow row in kept)
                {
                    if (index >= 0) result.Rows[index] = row;
                    index++;
                }
                return result;
            }
        }
    }

    public sealed partial class ScanReader : IDisposable
    {
        // Windows SDK evntrace.h, evntcons.h, wmistr.h. Require the
        // 64-bit ABI and check offsets before making a native call.
        [StructLayout(LayoutKind.Sequential)]
        struct Properties
        {
            public uint Size, Provider;
            public ulong HistoricalContext;
            public long TimeStamp;
            public Guid Guid;
            public uint Clock, Flags, BufferSize, MinBuffers, MaxBuffers, MaxFile,
                        LogMode, FlushTimer, KernelFlags, Age, Buffers,
                        Free, Lost, Written, LogLost, LiveLost;
            public IntPtr LoggerThread;
            public uint PathOffset, NameOffset;
        }
        [StructLayout(LayoutKind.Sequential, Size=88)]
        struct LegacyTrace { public long Alignment; }
        [StructLayout(LayoutKind.Sequential, Size=172)]
        struct ZoneInfo { public int Bias; }
        [StructLayout(LayoutKind.Sequential)]
        struct LogHeader
        {
            public uint BufferSize, Version, ProviderVersion, ProcessorCount;
            public long EndTime;
            public uint TimerResolution, MaxFileSize, Mode, BuffersWritten;
            public uint StartBuffers, PointerSize, EventsLost, CpuSpeed;
            public IntPtr LoggerName, LogFileName;
            public ZoneInfo TimeZone;
            public long BootTime, Frequency, StartTime;
            public uint Flags, LostBuffers;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct LogFile
        {
            public IntPtr File, Name;
            public long Clock;
            public uint BuffersRead, Mode;
            public LegacyTrace Current;
            public LogHeader Header;
            public IntPtr BufferCallback;
            public uint BufferSize, Filled, EventsLost;
            public IntPtr RecordCallback;
            public uint Kernel;
            public IntPtr Context;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct EventRecord
        {
            public ushort Size, Type, Flags, Property;
            public uint ThreadId, ProcessId;
            public long TimeStamp;
            public Guid Provider;
            public ushort Id;
            public byte Version, Channel, Level, Opcode;
            public ushort Task;
            public ulong Keyword, CpuTime;
            public Guid Activity;
            public uint BufferContext;
            public ushort ExtensionCount, DataSize;
            public IntPtr Extended, Data, Context;
        }
        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        delegate void OnRecord(ref EventRecord data);

        const string AdvApi = "advapi32.dll";
        [DllImport(AdvApi, ExactSpelling=true, CharSet=CharSet.Unicode)]
        static extern uint StartTraceW(out ulong handle, string name, IntPtr properties);
        [DllImport(AdvApi, ExactSpelling=true, CharSet=CharSet.Unicode)]
        static extern uint ControlTraceW(ulong handle, string name, IntPtr properties, uint control);
        [DllImport(AdvApi, ExactSpelling=true)]
        static extern uint EnableTraceEx2(ulong handle, ref Guid provider, uint control,
                                          byte level, ulong any, ulong all, uint timeout, IntPtr parameters);
        [DllImport(AdvApi, SetLastError=true, ExactSpelling=true)]
        static extern ulong OpenTraceW(ref LogFile log);
        [DllImport(AdvApi, ExactSpelling=true)]
        static extern uint ProcessTrace([In] ulong[] handles, uint count, IntPtr start, IntPtr end);
        [DllImport(AdvApi, ExactSpelling=true)]
        static extern uint CloseTrace(ulong handle);

        public static bool ValidLayout()
        {
            return IntPtr.Size == 8 && Marshal.SizeOf(typeof(Properties)) == 120 &&
                Marshal.SizeOf(typeof(LogHeader)) == 280 && Marshal.SizeOf(typeof(LogFile)) == 448 &&
                Marshal.OffsetOf(typeof(LogFile), "RecordCallback").ToInt32() == 424 &&
                Marshal.SizeOf(typeof(EventRecord)) == 112 &&
                Marshal.OffsetOf(typeof(EventRecord), "Data").ToInt32() == 96 &&
                Marshal.OffsetOf(typeof(EventRecord), "Activity").ToInt32() == 64;
        }

        static readonly Guid Engine = new Guid("0a002690-3839-4e3a-b3b6-96d8df868d99");
        static readonly Guid Files = new Guid("edd08927-9cc4-4e65-b970-c2560fb5c289");
        readonly Action<EventRecord> fileObserver;
        public long CallbackFailures { get; private set; }
        readonly Guid provider;
        readonly ScanWindow window;
        readonly OnRecord callback;
        readonly object sessionLock = new object();
        readonly UnicodeEncoding utf16 = new UnicodeEncoding(false, false, true);
        IntPtr properties = IntPtr.Zero;
        ulong session, consumer = UInt64.MaxValue;
        Thread worker;
        Timer timer;
        volatile bool sessionActive, finished, discard;
        uint processStatus, closeStatus, interrupted;
        Func<ulong,string,IntPtr,uint,uint> controlTrace=ControlTraceW;
        Func<ulong,uint> closeTrace=CloseTrace;
        long events;
        bool disposed;
        public string Name { get; private set; }
        public bool Active { get { return sessionActive; } }
        public bool Finished { get { return finished; } }
        public long Records { get { return Interlocked.Read(ref events); } }
        public uint LostEvents { get; private set; }
        public uint LostBuffers { get; private set; }
        public uint StopStatus { get; private set; }
        public uint ProcessStatus { get { return processStatus; } }

        public ScanReader(int capacity) : this(capacity, Engine) { }
        internal ScanReader(int capacity, Guid provider) : this(capacity,provider,null) { }
        ScanReader(int capacity,Guid provider,Action<EventRecord> observer)
        {
            fileObserver=observer;
            if (!ValidLayout()) throw new PlatformNotSupportedException("Use 64-bit PowerShell on Windows.");
            window = new ScanWindow(capacity, 32768);
            this.provider = provider;
            callback = Receive;
        }

        public ScanSnapshot Snapshot(int take) { return window.Snapshot(take); }

        // Decode only the versioned schema checked against the installed
        // provider manifest. Never use null-terminated reads beyond the
        // declared UserDataLength, even when reading an external ETL.
        static int Terminator(byte[] buf, int from)
        {
            for (int i=from; i+1<buf.Length; i+=2)
                if (buf[i]==0 && buf[i+1]==0) return i;
            return -1;
        }

        void Receive(ref EventRecord data)
        {
            if (discard) return;
            Interlocked.Increment(ref events);
            if (data.Provider != provider) return;
            if (fileObserver!=null)
            {
                try { fileObserver(data); }
                catch (Exception) { CallbackFailures++; }
                return;
            }
            if (data.Id!=5 && data.Id!=6) return;
            try
            {
                if (data.Version != 1 || data.Data == IntPtr.Zero || data.DataSize < 24 ||
                    (data.DataSize & 1) != 0 ||
                    (provider == Engine && data.Opcode != (data.Id == 5 ? 1 : 2)))
                { window.InvalidRecord(); return; }
                byte[] bytes = new byte[data.DataSize];
                Marshal.Copy(data.Data, bytes, 0, bytes.Length);
                int p = Terminator(bytes, 4);
                int q = p < 0 ? -1 : Terminator(bytes, p+2);
                // After the strings come Reason, ThreadTime and PID.
                if (q < 0 || q + 18 != bytes.Length) { window.InvalidRecord(); return; }
                bool start = data.Id == 5;
                window.Track(start, data.Activity, BitConverter.ToUInt32(bytes,0), data.TimeStamp,
                    start ? utf16.GetString(bytes,4,p-4) : "",
                    start ? utf16.GetString(bytes,p+2,q-p-2) : "",
                    BitConverter.ToUInt32(bytes,q+14));
            }
            catch (Exception) { window.InvalidRecord(); }
        }

        void Open(string source, bool live)
        {
            IntPtr name = Marshal.StringToHGlobalUni(source);
            try
            {
                LogFile file = new LogFile();
                if (live) file.Name = name;
                else file.File = name;
                file.Mode = 0x10000000u | (live ? 0x100u : 0u); // EVENT_RECORD, optional REAL_TIME
                file.RecordCallback = Marshal.GetFunctionPointerForDelegate(callback);
                consumer = OpenTraceW(ref file);
                if (consumer == UInt64.MaxValue) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (!live)
                {
                    LostEvents = file.Header.EventsLost;
                    LostBuffers = file.Header.LostBuffers;
                }
            }
            finally { Marshal.FreeHGlobal(name); }
        }
        void Pump()
        {
            try { processStatus = ProcessTrace(new ulong[] { consumer },1,IntPtr.Zero,IntPtr.Zero); }
            catch (Exception) { processStatus = UInt32.MaxValue; }
            finally { finished = true; GC.KeepAlive(callback); }
        }

        void CheckUnused()
        {
            if (disposed || consumer != UInt64.MaxValue || properties != IntPtr.Zero)
                throw new InvalidOperationException("Use a new reader.");
        }
        public void Replay(string source) { Replay(source,null); }
        public void Replay(string source,Action<string,string,long,long> sink)
        {
            CheckUnused();
            if (!String.Equals(Path.GetExtension(source),".etl",StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Expected an ETL file.");
            window.Projection=sink;
            try
            {
                Open(source,false);
                Pump();
                if (processStatus != 0) throw new Win32Exception((int)processStatus);
            }
            finally { window.Projection=null; }
        }

        public void Start(int seconds)
        {
            CheckUnused();
            if ((fileObserver==null?provider!=Engine:provider!=Files) || seconds<1 || seconds>(fileObserver==null?3600:300)) throw new ArgumentOutOfRangeException();
            Name = "DefenderEvidence-" + Guid.NewGuid().ToString("N");
            int offset = Marshal.SizeOf(typeof(Properties));
            int size = offset + 2048;
            properties = Marshal.AllocHGlobal(size);
            Marshal.Copy(new byte[size],0,properties,size);
            Properties details = new Properties
            {
                Size=(uint)size, Flags=0x20000, Clock=1, Guid=Guid.NewGuid(), BufferSize=64,
                // Route the file provider to a shared, time-ordered buffer.
                // Keep the scanner's independent existing session mode.
                LogMode=fileObserver==null?0x100U:0x10000100U, FlushTimer=1, NameOffset=(uint)offset
            };
            Marshal.StructureToPtr(details, properties, false);
            uint result = StartTraceW(out session, Name, properties);
            if (result != 0) throw new Win32Exception((int)result);
            sessionActive=true;
            AppDomain.CurrentDomain.ProcessExit += OnExit;
            try
            {
                Open(Name,true);
                worker = new Thread(Pump) { IsBackground=true, Name="Defender event reader" };
                worker.Start();
                Guid id=provider;
                // File I/O + operation completion, create, read and write.
                ulong keywords=fileObserver==null?UInt64.MaxValue:0x3e0UL;
                result = EnableTraceEx2(session, ref id, 1, 4, keywords, 0, 5000, IntPtr.Zero);
                if (result != 0) throw new Win32Exception((int)result);
                timer = new Timer(delegate(object state) { EndOwnedSession(); }, null, seconds * 1000, Timeout.Infinite);
            }
            catch { EndOwnedSession(); throw; }
        }

        void OnExit(object sender, EventArgs args) { EndOwnedSession(); }
        void EndOwnedSession()
        {
            lock (sessionLock)
            {
                if (disposed || !sessionActive) return;
                // Only a handle returned by our successful StartTrace call.
                // Never attach to or control another named session.
                StopStatus = controlTrace(session, null, properties, 1);
                if (StopStatus == 0 || StopStatus == 4201 || StopStatus == 234)
                {
                    sessionActive=false;
                    Properties status=(Properties)Marshal.PtrToStructure(properties,typeof(Properties));
                    LostEvents=status.Lost;
                    LostBuffers=status.LiveLost;
                }
                else
                {
                    if (interrupted==0) interrupted=StopStatus;
                    // A control error must not extend collection past the
                    // deadline. Closing the consumer is independent of stopping
                    // the session. Ignore even already-buffered private data.
                    CloseConsumer();
                }
            }
        }

        // Called with sessionLock held. 7007 means a successful asynchronous
        // close. The callback remains rooted until the worker has returned.
        void CloseConsumer()
        {
            discard=true;
            if (consumer == UInt64.MaxValue) return;
            closeStatus=closeTrace(consumer);
            consumer=UInt64.MaxValue;
        }

        Exception StopFailure()
        {
            return new Win32Exception((int)StopStatus, "Could not confirm shutdown of " +
                Name + " (Windows error " + StopStatus + ").");
        }

        public void Stop()
        {
            EndOwnedSession();
            if (sessionActive) throw StopFailure();
            if (interrupted!=0)
                throw new InvalidOperationException("ETW capture interrupted for " + Name +
                    " (Windows error " + interrupted + "). Buffered requests may have been discarded.");
            if (worker != null && worker.IsAlive && !worker.Join(10000))
                throw new TimeoutException("Timed out draining the event session.");
            if (processStatus != 0) throw new Win32Exception((int)processStatus);
        }

        public void Dispose()
        {
            if (disposed) return;
            if (timer != null) timer.Dispose();
            try
            {
                EndOwnedSession();
                for (int attempt=0; sessionActive && attempt<2; attempt++)
                {
                    Thread.Sleep(50*(attempt+1));
                    EndOwnedSession();
                }
            }
            finally
            {
                AppDomain.CurrentDomain.ProcessExit -= OnExit;
                lock (sessionLock)
                {
                    // Queued timer callbacks must never see freed properties.
                    disposed=true;
                    try { CloseConsumer(); }
                    finally
                    {
                        if (properties != IntPtr.Zero) Marshal.FreeHGlobal(properties);
                        properties=IntPtr.Zero;
                    }
                }
            }
            bool drained=worker==null || !worker.IsAlive || worker.Join(3000);
            GC.KeepAlive(callback);
            if (sessionActive) throw StopFailure();
            if (closeStatus!=0 && closeStatus!=7007)
                throw new Win32Exception((int)closeStatus,"ETW consumer close failed (Windows error " + closeStatus + ").");
            if (!drained) throw new TimeoutException("Timed out closing the ETW consumer.");
        }
    }
}
