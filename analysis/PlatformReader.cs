// Optional Windows-only replay. No shell, arbitrary arguments, online trust
// retrieval, installation, settings changes or access to the files in the ETL.
namespace DefenderProvider
{
    using System;
    using System.IO;
    using System.Text;
    using System.Diagnostics;
    using System.Globalization;
    using System.Threading;
    using System.Threading.Tasks;
    using System.Security.Cryptography;
    using System.Runtime.InteropServices;
    using Microsoft.Win32;

    public sealed class SavedReader
    {
        public string Version {get; private set;}
        public string Hash {get; private set;}
        public string[] Documents {get; private set;}
        public int[] Warnings {get; private set;}
        SavedReader() {}
        static void Check(bool ok)
        { if (!ok) throw new InvalidDataException("Unable to validate native performance reader or its report."); }

        [StructLayout(LayoutKind.Sequential)]
        struct Target
        {
            internal uint size;
            internal IntPtr path,file,subject;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Trust
        {
            internal uint size;
            internal IntPtr policy,sip;
            internal uint ui,revocation,kind;
            internal IntPtr target;
            internal uint state;
            internal IntPtr stateData,url;
            internal uint flags,context;
            internal IntPtr settings;
        }

        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int WinVerifyTrust(IntPtr window,ref Guid action,ref Trust data);

        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr data,uint index,int counter,uint counterIndex);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer,uint index);
        [DllImport("crypt32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern uint CertGetNameStringW(IntPtr cert,uint type,uint flags,
            [MarshalAs(UnmanagedType.LPStr)] string oid,StringBuilder result,uint capacity);

        [StructLayout(LayoutKind.Sequential)]
        struct CertHeader
        {
            internal uint size;
            internal IntPtr certificate;
        }

        static void CheckSigner(IntPtr state)
        {
            Check(state!=IntPtr.Zero);
            IntPtr data=WTHelperProvDataFromStateData(state);
            Check(data!=IntPtr.Zero);
            IntPtr signer=WTHelperGetProvSignerFromChain(data,0,0,0);
            Check(signer!=IntPtr.Zero);
            IntPtr cert=WTHelperGetProvCertFromChain(signer,0);
            Check(cert!=IntPtr.Zero && Marshal.ReadInt32(cert)>=Marshal.SizeOf(typeof(CertHeader)));
            var first=(CertHeader)Marshal.PtrToStructure(cert,typeof(CertHeader));
            Check(first.certificate!=IntPtr.Zero);
            var org=new StringBuilder(160);
            Check(CertGetNameStringW(first.certificate,3,0,"2.5.4.10",org,160)>1 &&
                org.ToString()=="Microsoft Corporation");
        }

        // Only accept the installed, signed Microsoft reader. Use local trust
        // material only. This does not claim a fresh online revocation check.
        static void Verify(FileStream binary)
        {
            var action=new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var target=new Target {size=(uint)Marshal.SizeOf(typeof(Target))};
            var trust=new Trust {size=(uint)Marshal.SizeOf(typeof(Trust)),ui=2,kind=1,flags=0x1000|0x10};
            try
            {
                target.path=Marshal.StringToHGlobalUni(binary.Name);
                target.file=binary.SafeFileHandle.DangerousGetHandle();
                trust.target=Marshal.AllocHGlobal((int)target.size);
                Marshal.StructureToPtr(target,trust.target,false);
                trust.state=1;
                try
                {
                    Check(WinVerifyTrust(new IntPtr(-1),ref action,ref trust)==0);
                    CheckSigner(trust.stateData);
                }
                finally
                {
                    trust.state=2;
                    WinVerifyTrust(new IntPtr(-1),ref action,ref trust);
                }
                GC.KeepAlive(binary);
            }
            finally
            {
                if (trust.target!=IntPtr.Zero) Marshal.FreeHGlobal(trust.target);
                if (target.path!=IntPtr.Zero) Marshal.FreeHGlobal(target.path);
            }
        }

        static void CheckLocal(string path)
        {
            Check(!String.IsNullOrEmpty(path) && path.Length>=3 && path[1]==':' && path[2]=='\\' &&
                path.IndexOf('"')<0 && path.IndexOf(':',2)<0 && path==Path.GetFullPath(path));
            DriveType drive=new DriveInfo(path.Substring(0,3)).DriveType;
            Check(drive==DriveType.Fixed || drive==DriveType.Removable || drive==DriveType.Ram);
            string part=path.Substring(0,3);
            foreach(string name in path.Substring(3).Split('\\'))
            {
                Check(name.Length>0 && name!=".." && name!=".");
                part=Path.Combine(part,name);
                Check((File.GetAttributes(part)&FileAttributes.ReparsePoint)==0);
            }
        }

        static string ActiveBinary()
        {
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows Defender\Platform");
            string folder;
            using (var key=Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender",false))
            {
                folder=key.GetValue("InstallLocation",null,RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
            }
            Check(!String.IsNullOrEmpty(folder));
            folder=folder.TrimEnd('\\');
            Check(String.Equals(Path.GetDirectoryName(folder),root,StringComparison.OrdinalIgnoreCase));
            string name=Path.GetFileName(folder);
            Check(name.Length<=64 && System.Text.RegularExpressions.Regex.IsMatch(name,@"\A[0-9]+(?:\.[0-9]+){3}-[0-9]+\z"));
            string path=Path.Combine(folder,"MpCmdRun.exe");
            CheckLocal(path);
            return path;
        }

        static string Value(int value) {return value.ToString(CultureInfo.InvariantCulture);}
        static string Arguments(string trace,int index,int top,int nested,int samples,int depth,int ms)
        {
            string[] names={"File","Process","Extension","Path"};
            string[] lists={"Files","Processes","Extensions","Paths"};
            int[][] children={new[]{1},new[]{0,2,3},new[]{0,1,3},new[]{0,1,2}};
            string parent=names[index];
            var line=new StringBuilder("-PerformanceReport -RecordingPath \"").Append(trace).Append("\"");
            line.Append(" -TopScans ").Append(Value(top)).Append(" -Top").Append(lists[index]).Append(" ").Append(Value(top));
            line.Append(" -TopScansPer").Append(parent).Append(" ").Append(Value(samples));
            if (index!=0) line.Append(" -TopPathsDepth ").Append(Value(depth));
            foreach(int i in children[index])
            {
                line.Append(" -Top").Append(lists[i]).Append("Per").Append(parent).Append(" ").Append(Value(nested));
                line.Append(" -TopScansPer").Append(names[i]).Append("Per").Append(parent).Append(" ").Append(Value(samples));
            }
            if (ms>0) line.Append(" -MinDuration ").Append((10000L*ms).ToString(CultureInfo.InvariantCulture));
            return line.Append(" -Overview").ToString();
        }

        // Drain both streams concurrently even on a budget failure. Never
        // include stderr or customer paths in exceptions or progress output.
        static Task<byte[]> Collect(Stream input,int limit)
        {
            return Task.Factory.StartNew(delegate {
                using (var buffer=new MemoryStream())
                {
                    bool large=false;
                    var bytes=new byte[32768];
                    int n;
                    while ((n=input.Read(bytes,0,bytes.Length))>0)
                    {
                        if (buffer.Length+n>limit) large=true;
                        if (!large) buffer.Write(bytes,0,n);
                    }
                    Check(!large);
                    return buffer.ToArray();
                }
            },CancellationToken.None,TaskCreationOptions.LongRunning,TaskScheduler.Default);
        }
        static string Decode(byte[] bytes)
        {
            int offset=bytes.Length>=3 && bytes[0]==239 && bytes[1]==187 && bytes[2]==191?3:0;
            return new UTF8Encoding(false,true).GetString(bytes,offset,bytes.Length-offset);
        }
        static string Query(string binary,string line,ref int remaining,out int warnings)
        {
            warnings=0;
            var starter=new ProcessStartInfo {
                FileName=binary,Arguments=line,WorkingDirectory=Path.GetDirectoryName(binary),
                UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,
                RedirectStandardOutput=true,RedirectStandardError=true,RedirectStandardInput=true};
            using (var child=Process.Start(starter))
            {
                try
                {
                    child.StandardInput.Close();
                    var stdout=Collect(child.StandardOutput.BaseStream,remaining);
                    var stderr=Collect(child.StandardError.BaseStream,1048576);
                    Check(child.WaitForExit(300000) && child.ExitCode==0);
                    Check(Task.WaitAll(new Task[]{stdout,stderr},10000) && stdout.Result.Length>0);
                    remaining-=stdout.Result.Length;
                    using (var reader=new StringReader(Decode(stderr.Result)))
                    {
                        string message;
                        while ((message=reader.ReadLine())!=null)
                        {
                            Check(message.Trim()=="warning: duplicate start event with same key dropped");
                            warnings++;
                        }
                    }
                    return Decode(stdout.Result);
                }
                finally
                {
                    if (!child.HasExited) {child.Kill();child.WaitForExit(10000);}
                }
            }
        }

        // Use the same signed local reader and byte budget for a single
        // ordinary replay. Only nested extension scans feed folder totals.
        static void ValidateSummary(int top,int nested,int scans,int ms)
        {
            Check(top>=1 && top<=1000 && nested>=1 && nested<=100 &&
                scans>=top && scans<=100000 && ms>=0 && ms<=900000);
        }
        static string SummaryArguments(string trace,int top,int nested,int scans,int ms)
        {
            ValidateSummary(top,nested,scans,ms);
            var line=new StringBuilder("-PerformanceReport -RecordingPath \"").Append(trace).Append("\"");
            line.Append(" -TopScans ").Append(Value(scans));
            foreach(string name in new[]{"Files","Processes","Extensions","Paths"})
                line.Append(" -Top").Append(name).Append(" ").Append(Value(top));
            line.Append(" -TopPathsDepth 1 -TopScansPerExtension ").Append(Value(nested));
            if (ms>0) line.Append(" -MinDuration ").Append((10000L*ms).ToString(CultureInfo.InvariantCulture));
            return line.Append(" -Overview").ToString();
        }

        public static SavedReader ReadSummary(FileStream trace,int top,int nested,int scans,int ms)
        {
            ValidateSummary(top,nested,scans,ms);
            return ReadCore(trace,top,nested,scans,0,ms,true);
        }

        public static SavedReader Read(FileStream trace,int top,int nested,int samples,int depth,int ms)
        {
            Check(top>=1 && top<=100 && nested>=1 && nested<=25 && samples>=1 && samples<=25 &&
                depth>=1 && depth<=8 && ms>=0 && ms<=900000);
            return ReadCore(trace,top,nested,samples,depth,ms,false);
        }

        static SavedReader ReadCore(FileStream trace,int top,int nested,int samples,int depth,int ms,bool summary)
        {
            Check(Environment.OSVersion.Platform==PlatformID.Win32NT && IntPtr.Size==8);
            Check(trace!=null && trace.CanRead && !trace.CanWrite && trace.Length>0 && trace.Length<=2147483648L &&
                String.Equals(Path.GetExtension(trace.Name),".etl",StringComparison.OrdinalIgnoreCase));
            CheckLocal(trace.Name);
            string executable=ActiveBinary();
            using (var locked=File.Open(executable,FileMode.Open,FileAccess.Read,FileShare.Read))
            {
                Verify(locked);
                var version=FileVersionInfo.GetVersionInfo(executable);
                Check(String.Equals(version.OriginalFilename,"MpCmdRun.exe",StringComparison.OrdinalIgnoreCase) &&
                    version.CompanyName=="Microsoft Corporation");
                int count=summary?1:4;
                var result=new SavedReader {Documents=new string[count],Warnings=new int[count]};
                result.Version=String.Join(".",Value(version.FileMajorPart),Value(version.FileMinorPart),
                    Value(version.FileBuildPart),Value(version.FilePrivatePart));
                Check(Path.GetFileName(Path.GetDirectoryName(executable)).StartsWith(result.Version+"-",StringComparison.Ordinal));
                using (var sha=SHA256.Create())
                {
                    locked.Position=0;
                    result.Hash=BitConverter.ToString(sha.ComputeHash(locked)).Replace("-","");
                }
                int remaining=33554432;
                for(int i=0;i<count;i++)
                {
                    string line=summary?SummaryArguments(trace.Name,top,nested,samples,ms):
                        Arguments(trace.Name,i,top,nested,samples,depth,ms);
                    result.Documents[i]=Query(executable,line,ref remaining,out result.Warnings[i]);
                }
                Check(String.Equals(ActiveBinary(),executable,StringComparison.OrdinalIgnoreCase));
                return result;
            }
        }
    }
}
