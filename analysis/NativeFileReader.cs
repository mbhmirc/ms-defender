// File I/O is independent of the antimalware request provider. This reader
// only retains operations linked to an observed create below the requested
// local directory. Kernel identifiers are never exported.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.IO;
    using System.Runtime.InteropServices;
    using System.Text;
    using Microsoft.Win32.SafeHandles;

    // Cache only identities of processes with completed, in-scope I/O.
    // Reuse a name only inside the time interval where this PID was
    // observed alive. A later PID incarnation cannot explain earlier work.
    public sealed class FileProcessNames : IDisposable
    {
        sealed class Identity
        {
            public long Created,Through;
            public string Name;
            public SafeFileHandle Handle;
        }
        readonly Dictionary<int,Identity> map=new Dictionary<int,Identity>();
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern SafeFileHandle OpenProcess(uint access,bool inherit,int processId);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern bool GetProcessTimes(SafeFileHandle process,out long born,out long stopped,out long kernel,out long user);
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        static extern bool QueryFullProcessImageNameW(SafeFileHandle process,uint flags,StringBuilder name,ref int length);
        [DllImport("kernel32.dll",ExactSpelling=true)]
        static extern void GetSystemTimePreciseAsFileTime(out long now);
        int handles;
        bool disposed;
        readonly StringBuilder image=new StringBuilder(32768);
        void Release(Identity who)
        {
            if (who!=null && who.Handle!=null) {
                who.Handle.Dispose();
                who.Handle=null;
                handles--;
            }
        }
        Identity Observe(int pid,Identity prior,long started)
        {
            // Keep a bounded set of read-only handles until the end of
            // capture so queued events can still be checked after exit.
            SafeFileHandle h=prior==null?null:prior.Handle;
            long through,born,exit,kernel,user;
            if (h!=null)
            {
                GetSystemTimePreciseAsFileTime(out through);
                if (GetProcessTimes(h,out born,out exit,out kernel,out user) && born==prior.Created)
                {
                    prior.Through=exit>0?Math.Min(through,exit-1):through;
                    if (exit==0 || started<=prior.Through) return prior;
                }
                Release(prior);
            }
            // PROCESS_QUERY_LIMITED_INFORMATION
            h=OpenProcess(0x1000,false,pid);
            try
            {
                if (h==null || h.IsInvalid) return null;
                GetSystemTimePreciseAsFileTime(out through);
                if (!GetProcessTimes(h,out born,out exit,out kernel,out user) || born<=0) return null;
                if (exit>0) through=Math.Min(through,exit-1);
                string name;
                if (prior!=null && prior.Created==born) name=prior.Name;
                else
                {
                    int length=image.Capacity;
                    image.Length=0;
                    if (!QueryFullProcessImageNameW(h,0,image,ref length)) return null;
                    string path=image.ToString();
                    int at=path.LastIndexOf('\\');
                    name=path.Substring(at+1);
                    if (name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)) name=name.Substring(0,name.Length-4);
                    if (name.Length==0 || name.Length>2048) return null;
                    foreach (char c in name) if (c<32) return null;
                }
                var answer=new Identity {Created=born,Through=through,Name=name};
                if (exit==0 && handles<256)
                {
                    handles++;
                    answer.Handle=h;
                    h=null;
                }
                return answer;
            }
            finally { if (h!=null) h.Dispose(); }
        }
        static Identity SystemProcess(int pid)
        {
            // The kernel process may have no Win32 executable path. Verify
            // the live OS label and its creation time before using that label.
            if (pid!=4) return null;
            try
            {
                using (var p=System.Diagnostics.Process.GetProcessById(pid))
                {
                    string name=p.ProcessName;
                    long born=p.StartTime.ToUniversalTime().ToFileTimeUtc(),through;
                    GetSystemTimePreciseAsFileTime(out through);
                    if (String.Equals(name,"System",StringComparison.OrdinalIgnoreCase) && born>0)
                        return new Identity {Name=name,Created=born,Through=through};
                }
            }
            catch (ArgumentException) { }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            catch (NotSupportedException) { }
            catch (UnauthorizedAccessException) { }
            return null;
        }
        public string Lookup(int pid,long started)
        {
            lock (map)
            {
                if (disposed || pid<=0 || started<=0) return "";
                Identity known;
                if (map.TryGetValue(pid,out known))
                {
                    if (known==null || started<known.Created) return "";
                    if (started<=known.Through) return known.Name;
                }
                else if (map.Count>=4096) return "";
                Identity found=Observe(pid,known,started)??SystemProcess(pid);
                map[pid]=found;
                return found!=null && found.Created<=started && started<=found.Through?found.Name:"";
            }
        }
        public void Dispose()
        {
            lock (map)
            {
                disposed=true;
                foreach (var item in map.Values) Release(item);
                map.Clear();
            }
        }
    }

    public sealed class FileSnapshot
    {
        public long Eligible,Pairs,TotalTicks,Omitted,Pending,CapacityDrops,OpenFiles;
        public long ReusedRequests,ReusedObjects,InvalidTimes,InvalidSchema,InvalidNames,SkippedDirectories,MissingKeys,Unconfirmed,UnknownPids;
        public object[][] Rows;
    }

    // One writer, the ETW callback. Finish is used after ProcessTrace drains.
    public sealed class FileWindow
    {
        sealed class OpenFile
        {
            public string Path;
            public long Created;
            public bool Ready;
        }
        sealed class Pending
        {
            public long Stamp;
            public uint Process;
            public int Code;
            public ulong File;
            public OpenFile Link;
        }
        readonly Dictionary<ulong,OpenFile> files=new Dictionary<ulong,OpenFile>();
        readonly Dictionary<ulong,Pending> pending=new Dictionary<ulong,Pending>();
        readonly Dictionary<ulong,long> blocked=new Dictionary<ulong,long>();
        readonly Queue<object[]> completed=new Queue<object[]>();
        internal FileProcessNames NamesAtCapture;
        readonly FileSnapshot stats=new FileSnapshot();
        readonly string devicePrefix,dosPrefix;
        readonly int capacity,pendingLimit,owner;
        readonly UnicodeEncoding utf16=new UnicodeEncoding(false,false,true);
        const long LastFileTime=2650467743999999999L;
        const int StateChars=8388608,ResultChars=25165824;
        int fileChars,pendingChars,keptChars;
        bool sealedWindow;
        static readonly string[] Names={"Create","Cleanup","Close","Read","Write"};

        public FileWindow(string root,string device,int limit,int pendingSize,int requiredPid)
        {
            if (limit<1 || limit>100000 || pendingSize<1 || pendingSize>65536 || requiredPid<0)
                throw new ArgumentOutOfRangeException();
            if (String.IsNullOrEmpty(root) || root.Length<4 || !(root[0]>='A'&&root[0]<='Z' || root[0]>='a'&&root[0]<='z') ||
                root[1]!=':' || root[2]!='\\' ||
                root.IndexOfAny(new[]{'/','*','?','\0'})>=0 || root.IndexOf(':',2)>=0 ||
                String.IsNullOrEmpty(device) || !device.StartsWith("\\Device\\HarddiskVolume",StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Expected a local directory on a mounted volume.");
            dosPrefix=root.TrimEnd('\\')+"\\";
            if (dosPrefix.Length<=3 || dosPrefix.Contains("\\..\\") || dosPrefix.Contains("\\.\\") || dosPrefix.Contains("\\\\"))
                throw new ArgumentException("Expected a scoped project directory.");
            foreach (var part in dosPrefix.Substring(3).Split('\\'))
            {
                if (part.EndsWith(" ",StringComparison.Ordinal) || part.EndsWith(".",StringComparison.Ordinal))
                    throw new ArgumentException("Expected unambiguous directory names.");
                foreach (char c in part) if (c<32) throw new ArgumentException("Invalid directory name.");
            }
            devicePrefix=device.TrimEnd('\\')+dosPrefix.Substring(2);
            capacity=limit; pendingLimit=pendingSize; owner=requiredPid;
        }
        internal string InScope(string value)
        {
            if (String.IsNullOrEmpty(value) || value.Length>32768) return null;
            int prefix;
            if (value.StartsWith(devicePrefix,StringComparison.Ordinal)) prefix=devicePrefix.Length;
            else if (value.StartsWith(dosPrefix,StringComparison.Ordinal)) prefix=dosPrefix.Length;
            else return null;
            if (value.Length<=prefix) return null;
            string tail=value.Substring(prefix);
            if (!FileScopeNames.Valid(tail)) return null;
            return dosPrefix+tail;
        }
        void Forget(ulong id,OpenFile link)
        {
            OpenFile existing;
            if (files.TryGetValue(id,out existing) && (link==null || existing==link))
            {
                fileChars-=existing.Path.Length;
                files.Remove(id);
            }
        }
        void Abandon(ulong irp,Pending prior)
        {
            pending.Remove(irp);
            pendingChars-=prior.Link.Path.Length;
            if (prior.Code==12) Forget(prior.File,prior.Link);
        }
        public void Begin(int code,ulong irp,ulong file,uint process,long stamp,string rawName)
        {
            if (sealedWindow) throw new InvalidOperationException();
            if (code<12 || code>16) { stats.InvalidSchema++;return; }
            // Invalidate a stale file object even on a new, unrelated create.
            // A late completion must never put the previous entry back.
            OpenFile link;
            files.TryGetValue(file,out link);
            if (code==12 && link!=null)
            {
                stats.ReusedObjects++;
                Forget(file,link);
                link=null;
            }
            if (code==14 && link!=null) Forget(file,link);
            Pending prior;
            if (pending.TryGetValue(irp,out prior))
            {
                stats.ReusedRequests++;
                Abandon(irp,prior);
                blocked.Add(irp,2);
                return;
            }
            long remaining;
            if (blocked.TryGetValue(irp,out remaining))
            {
                stats.ReusedRequests++;
                blocked[irp]=remaining+1;
                return;
            }
            string path;
            if (code==12)
            {
                path=InScope(rawName);
                if (path==null)
                {
                    if (rawName!=null && (rawName.StartsWith(devicePrefix,StringComparison.Ordinal) ||
                        rawName.StartsWith(dosPrefix,StringComparison.Ordinal)))
                    {
                        if (rawName.EndsWith("\\",StringComparison.Ordinal)) stats.SkippedDirectories++;
                        else stats.InvalidNames++;
                    }
                    return;
                }
            }
            else
            {
                if (link==null) return;
                if (!link.Ready) {stats.Unconfirmed++;return;}
                path=link.Path;
            }
            if (owner!=0 && process!=(uint)owner) return;
            stats.Eligible++;
            if (file==0 || irp==0) {stats.MissingKeys++;return;}
            if (stamp<=0 || stamp>LastFileTime || (link!=null && stamp<link.Created))
            {stats.InvalidTimes++;return;}
            if (pending.Count+blocked.Count>=pendingLimit || pendingChars+path.Length>StateChars ||
                (code==12 && (files.Count>=pendingLimit || fileChars+path.Length>StateChars)))
            {stats.CapacityDrops++;return;}
            if (code==12)
            {
                link=new OpenFile {Path=path,Created=stamp};
                files.Add(file,link);
                fileChars+=path.Length;
            }
            pending.Add(irp,new Pending {Stamp=stamp,Process=process,Code=code,File=file,Link=link});
            pendingChars+=path.Length;
        }
        public void End(ulong irp,long stamp,uint status)
        {
            if (sealedWindow) throw new InvalidOperationException();
            // Each ambiguous start needs its own completion before
            // this identifier can safely be used for a fresh operation.
            long remaining;
            if (blocked.TryGetValue(irp,out remaining))
            {
                if (remaining==1) blocked.Remove(irp); else blocked[irp]=remaining-1;
                return;
            }
            Pending p;
            if (!pending.TryGetValue(irp,out p)) return;
            if (stamp<p.Stamp || stamp>LastFileTime || stamp-p.Stamp>TimeSpan.TicksPerDay)
            {stats.InvalidTimes++;Abandon(irp,p);return;}
            pending.Remove(irp);
            pendingChars-=p.Link.Path.Length;
            if (p.Code==12)
            {
                OpenFile current;
                if (!files.TryGetValue(p.File,out current) || current!=p.Link) {stats.Unconfirmed++;return;}
                // On an error, a warning, a reparse or an asynchronous pending
                // result the path is insufficient evidence of an open handle.
                if (status==0) p.Link.Ready=true;
                else Forget(p.File,p.Link);
            }
            long ticks=stamp-p.Stamp;
            stats.Pairs++;
            stats.TotalTicks+=ticks;
            int pid=p.Process<=Int32.MaxValue?(int)p.Process:-1;
            if (pid<0) stats.UnknownPids++;
            string name=NamesAtCapture==null?"":NamesAtCapture.Lookup(pid,p.Stamp);
            completed.Enqueue(new object[]{p.Stamp,pid,p.Link.Path,Names[p.Code-12],ticks,status,name});
            keptChars+=p.Link.Path.Length;
            while (completed.Count>capacity || keptChars>ResultChars)
                keptChars-=((string)completed.Dequeue()[2]).Length;
        }
        public FileSnapshot Finish()
        {
            if (sealedWindow) throw new InvalidOperationException();
            sealedWindow=true;
            stats.OpenFiles=files.Count;
            stats.Pending=pending.Count;
            stats.Omitted=stats.Pairs-completed.Count;
            stats.Rows=completed.ToArray();
            completed.Clear();blocked.Clear();files.Clear();pending.Clear();
            return stats;
        }
        // Installed x64 Microsoft-Windows-Kernel-File manifest. Version 1
        // puts Irp after the byte offset for Read/Write; OperationEnd uses
        // the fixed version 0 layout. Discard mappings on a malformed event.
        readonly byte[] payload=new byte[65536];
        void Invalid()
        {
            stats.InvalidSchema++;
            stats.Unconfirmed+=pending.Count;
            pending.Clear(); files.Clear(); fileChars=pendingChars=0;
        }
        internal void Native(int id,int version,int opcode,uint process,long stamp,ushort flags,IntPtr data,int n)
        {
            if ((id<12 || id>16) && id!=24) return;
            if (opcode!=0 || (flags&32)!=0 || data==IntPtr.Zero || n<1 || n>payload.Length)
            { Invalid();return; }
            Marshal.Copy(data,payload,0,n);
            Decode(id,version,process,stamp,payload,n);
        }
        public void Decode(int id,int version,uint process,long stamp,byte[] buffer,int n)
        {
            if ((id<12 || id>16) && id!=24) return;
            if (sealedWindow) throw new InvalidOperationException();
            if (buffer==null || n>buffer.Length || n<1 || n>65535) { Invalid();return; }
            if (id==24)
            {
                if (version!=0 || n!=20) { Invalid();return; }
                End(BitConverter.ToUInt64(buffer,0),stamp,BitConverter.ToUInt32(buffer,16));
                return;
            }
            if (version!=1 || (id==12?(n<34 || (n&1)!=0):n!=(id>14?48:28)))
            { Invalid();return; }
            string name=null;
            if (id==12)
            {
                if (buffer[n-1]!=0 || buffer[n-2]!=0) { Invalid();return; }
                try { name=utf16.GetString(buffer,32,n-34); }
                catch (DecoderFallbackException) { Invalid();return; }
                if (name.IndexOf('\0')>=0) { Invalid();return; }
            }
            int at=id>14?8:0;
            Begin(id,BitConverter.ToUInt64(buffer,at),BitConverter.ToUInt64(buffer,at+8),process,stamp,name);
        }
    }

    public sealed partial class ScanReader
    {
        internal static ScanReader FileController(FileWindow target)
        {
            return new ScanReader(1,Files,delegate(EventRecord data) {
                target.Native(data.Id,data.Version,data.Opcode,data.ProcessId,data.TimeStamp,data.Flags,data.Data,data.DataSize);
            });
        }
    }

    // Only the session we started is stopped. No system logger, kernel
    // session configuration, existing ETL, or trace files are touched.
    public sealed class FileSession : IDisposable
    {
        [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
        static extern uint QueryDosDeviceW(string device,StringBuilder target,int length);
        readonly FileWindow window;
        readonly ScanReader reader;
        public string Name { get {return reader.Name;} }
        public bool Active { get {return reader.Active;} }
        public bool Finished { get {return reader.Finished;} }
        public uint LostEvents { get {return reader.LostEvents;} }
        public uint LostBuffers { get {return reader.LostBuffers;} }
        public FileSession(string root,int limit,int processId) : this(root,limit,processId,false) { }
        public FileSession(string root,int limit,int processId,bool lookup)
        {
            if (String.IsNullOrEmpty(root) || root.Length<4) throw new ArgumentException("Expected a scope directory.");
            StringBuilder buffer=new StringBuilder(32768);
            if (QueryDosDeviceW(root.Substring(0,2),buffer,buffer.Capacity)==0)
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            window=new FileWindow(root,buffer.ToString(),limit,32768,processId);
            if (lookup) window.NamesAtCapture=new FileProcessNames();
            reader=ScanReader.FileController(window);
        }
        public void Start(int seconds) { reader.Start(seconds); }
        // Keep only paths within the same root. The reporting layer
        // converts these to references to observed file rows.
        public object[][] ScopedScans(ScanSnapshot snapshot)
        {
            var list=new List<object[]>();
            foreach (var scan in snapshot.Rows)
            {
                string path=window.InScope(scan.Path);
                if (path!=null) list.Add(new object[]{path,scan.StartFileTime,scan.DurationTicks});
            }
            return list.ToArray();
        }
        public FileSnapshot Complete()
        {
            reader.Stop();
            if (reader.Active || reader.StopStatus!=0 || reader.CallbackFailures!=0 || !reader.Finished)
                throw new InvalidOperationException("The file reader did not complete successfully.");
            return window.Finish();
        }
        public void Dispose()
        {
            try { reader.Dispose(); }
            finally { if (window.NamesAtCapture!=null) window.NamesAtCapture.Dispose(); }
        }
    }
}
