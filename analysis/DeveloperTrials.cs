// A bounded Windows workload. No paths or commands from reports can start it.
// Stopwatch ticks measure elapsed time across the entire call. Neither these
// measurements nor the before/after status checks isolate a single filter.
namespace DefenderEvidence
{
    using System.Diagnostics;
    using System.Reflection;
    using System.Threading;

    public sealed partial class DeveloperBaseline
    {
        const int Bytes=10240;
        static readonly string[] Operations={"CreateWrite","Read","Delete","System","System.Core",
            "System.Data","System.Xml","System.Configuration","Process","Assembly"};
        static string Token(string name)
        {return name=="System.Configuration"?"b03f5f7f11d50a3a":"b77a5c561934e089";}

        // Only a Process returned by this invocation is ever passed here.
        // Disposal closes a handle, it cannot stop a stalled process.
        static void WaitForProbe(Func<int,bool> wait,Func<bool> exited,Action stop)
        {
            bool complete=false;
            try
            {
                complete=wait(5000);
                if (!complete) throw new TimeoutException("Process did not finish in five seconds.");
            }
            finally
            {
                if (!complete && !exited())
                {
                    try {stop();}
                    catch {if (!exited()) throw;}
                    if (!wait(5000)) throw new TimeoutException("Could not confirm process cleanup.");
                }
            }
        }

        sealed class Trials
        {
            readonly DeveloperPlan plan;
            readonly DeveloperAssembly[] assemblies=new DeveloperAssembly[5];
            readonly List<DeveloperSample> rows=new List<DeveloperSample>();
            readonly long origin;
            internal Trials(DeveloperPlan plan)
            {
                this.plan=plan;
                plan.Frequency=Stopwatch.Frequency;
                origin=Stopwatch.GetTimestamp();
            }
            int Cycles {get {return plan.Iterations+plan.Warmups;}}
            DeveloperSample Record(int index,int cycle,long start,long stop)
            {
                var s=new DeveloperSample {
                    Ordinal=rows.Count+1,Operation=Operations[index],Cycle=cycle,Warmup=cycle<=plan.Warmups,
                    OffsetQpc=start-origin,ElapsedQpc=stop-start};
                rows.Add(s);
                return s;
            }
            static void CheckFolder(string path)
            {
                for (var dir=new DirectoryInfo(path);dir!=null;dir=dir.Parent)
                    if ((File.GetAttributes(dir.FullName)&FileAttributes.ReparsePoint)!=0)
                        throw new IOException("Unexpected link during the developer benchmark.");
            }
            internal void Files(string root)
            {
                CheckFolder(root);
                string folder=Path.Combine(root,"Dev_"+Guid.NewGuid().ToString("N"));
                if (Directory.Exists(folder) || File.Exists(folder)) throw new IOException("Temporary path already in use.");
                Directory.CreateDirectory(folder);
                var random=new Random(42);
                try
                {
                    for (int i=1;i<=Cycles;i++)
                    {
                        CheckFolder(folder);
                        string path=Path.Combine(folder,"test_"+i.ToString(CultureInfo.InvariantCulture)+".tmp");
                        byte[] payload=new byte[Bytes];
                        random.NextBytes(payload);
                        bool created=false;
                        try
                        {
                            long a=Stopwatch.GetTimestamp();
                            using (var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                            {
                                created=true;
                                stream.Write(payload,0,payload.Length);
                            }
                            long b=Stopwatch.GetTimestamp();
                            byte[] copy=File.ReadAllBytes(path);
                            long c=Stopwatch.GetTimestamp();
                            File.Delete(path);
                            created=false;
                            long d=Stopwatch.GetTimestamp();
                            if (copy.Length!=Bytes || File.Exists(path)) throw new IOException("File operation incomplete.");
                            for (int j=0;j<Bytes;j++)
                                if (copy[j]!=payload[j]) throw new IOException("File verification failed.");
                            Record(0,i,a,b);
                            Record(1,i,b,c);
                            Record(2,i,c,d);
                        }
                        finally
                        {
                            if (created) {CheckFolder(folder);File.Delete(path);}
                        }
                        if (plan.Paced) Thread.Sleep(10);
                    }
                }
                finally
                {
                    CheckFolder(folder);
                    Directory.Delete(folder,false);
                }
            }
            static bool AlreadyLoaded(string name)
            {
                foreach (var a in AppDomain.CurrentDomain.GetAssemblies())
                    if (!a.IsDynamic && a.FullName==name) return true;
                return false;
            }
            internal void Assemblies()
            {
                for (int k=0;k<assemblies.Length;k++)
                {
                    string name=Operations[3+k];
                    // Ask the current runtime for its framework identity. Do
                    // not pass a filename as an assembly display name.
                    var request=new AssemblyName(name+", Version=4.0.0.0, Culture=neutral, PublicKeyToken="+Token(name));
                    for (int i=1;i<=Cycles;i++)
                    {
                        // A newer runtime can unify to a different version.
                        // Test cache presence against the actual identity.
                        var before=i==1?AppDomain.CurrentDomain.GetAssemblies():null;
                        bool cached=i!=1 && AlreadyLoaded(assemblies[k].Identity);
                        long a=Stopwatch.GetTimestamp();
                        Assembly result=Assembly.Load(request);
                        long b=Stopwatch.GetTimestamp();
                        string full=result.FullName;
                        if (i==1)
                        {
                            Check(ValidIdentity(name,full));
                            assemblies[k]=new DeveloperAssembly {Name=name,Identity=full};
                            foreach(var prior in before)
                                if (Object.ReferenceEquals(prior,result)) cached=true;
                        }
                        if (result.IsDynamic || assemblies[k].Identity!=full || (i>1 && !cached))
                            throw new InvalidDataException("Framework assembly resolution changed.");
                        Record(3+k,i,a,b).AlreadyLoaded=cached;
                        if (plan.Paced) Thread.Sleep(10);
                    }
                }
            }
            internal void Processes()
            {
                string system=Environment.SystemDirectory;
                string file=Path.Combine(system,"cmd.exe");
                if (!File.Exists(file) || !Path.IsPathRooted(system))
                    throw new FileNotFoundException("Windows command processor not available.");
                for (int i=1;i<=Cycles;i++)
                {
                    long start=Stopwatch.GetTimestamp();
                    using (var proc=new Process())
                    {
                        proc.StartInfo=new ProcessStartInfo {
                            FileName=file,WorkingDirectory=system,Arguments="/d /q /c echo test",
                            UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true};
                        if (!proc.Start()) throw new IOException("Process did not start.");
                        WaitForProbe(proc.WaitForExit,delegate{return proc.HasExited;},proc.Kill);
                        long end=Stopwatch.GetTimestamp();
                        if (proc.ExitCode!=0 || proc.StandardOutput.ReadToEnd().TrimEnd('\r','\n')!="test" ||
                            proc.StandardError.ReadToEnd().Length!=0) throw new IOException("Unexpected process result.");
                        Record(8,i,start,end).ExitCode=proc.ExitCode;
                    }
                    if (plan.Paced) Thread.Sleep(50);
                }
            }
            internal DeveloperBaseline Finish()
            {
                plan.TotalQpc=Stopwatch.GetTimestamp()-origin;
                return new DeveloperBaseline {Plan=plan,Samples=rows.ToArray(),Assemblies=assemblies};
            }
        }
        public static DeveloperBaseline Measure(string directory,DeveloperPlan plan)
        {
            if (Environment.OSVersion.Platform!=PlatformID.Win32NT || !Stopwatch.IsHighResolution)
                throw new PlatformNotSupportedException("A Windows performance counter is required.");
            if (!ValidCounts(plan) || String.IsNullOrEmpty(directory) || directory.Length<3 ||
                directory[1]!=':' || directory[2]!='\\' || !Directory.Exists(directory))
                throw new ArgumentException("Expected a bounded workload and an existing local directory.");
            var trials=new Trials(plan);
            trials.Files(directory);
            trials.Assemblies();
            trials.Processes();
            return trials.Finish();
        }
    }
}
