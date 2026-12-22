// Optional, explicitly requested baseline. Measure small cached operations
// with all resident file system filters still active. The samples are not
// physical disk latencies and cannot isolate a particular filter.
namespace DefenderEvidence
{
    using System;
    using System.Diagnostics;
    using System.IO;
    using System.Management.Automation;

    public sealed class IoSample
    {
        public int Ordinal,CreateUs,WriteUs,ReadUs,DeleteUs;
        static int Micros(Stopwatch timer)
        {
            timer.Stop();
            return checked((int)(timer.ElapsedTicks*1000000L/Stopwatch.Frequency));
        }
        public static IoSample[] Measure(string root,int iterations)
        {
            if (iterations<3 || iterations>100) throw new ArgumentOutOfRangeException("iterations");
            string folder=Path.Combine(root,"FileReference_"+Guid.NewGuid().ToString("N"));
            var samples=new IoSample[iterations];
            var paths=new string[iterations];
            var payload=new byte[4096];
            var read=new byte[payload.Length];
            var random=new Random(42);
            var timer=new Stopwatch();
            Directory.CreateDirectory(folder);
            try
            {
                for (int i=0;i<iterations;i++)
                {
                    var item=new IoSample {Ordinal=i+1};
                    samples[i]=item;
                    string path=Path.Combine(folder,"sample-"+i+".tmp");
                    random.NextBytes(payload);
                    timer.Restart();
                    using (var stream=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None,1))
                    {
                        paths[i]=path;
                        item.CreateUs=Micros(timer);
                        timer.Restart();
                        stream.Write(payload,0,payload.Length);
                        item.WriteUs=Micros(timer);
                    }
                }
                random=new Random(42);
                for (int i=0;i<iterations;i++)
                {
                    random.NextBytes(payload);
                    timer.Restart();
                    using (var stream=new FileStream(paths[i],FileMode.Open,FileAccess.Read,FileShare.Read,1))
                    {
                        int n=0;
                        while (n<read.Length)
                        {
                            int added=stream.Read(read,n,read.Length-n);
                            if (added<=0) throw new EndOfStreamException();
                            n+=added;
                        }
                    }
                    samples[i].ReadUs=Micros(timer);
                    for (int j=0;j<read.Length;j++)
                        if (read[j]!=payload[j]) throw new InvalidDataException("Reference data changed.");
                }
                for (int i=0;i<iterations;i++)
                {
                    timer.Restart();
                    File.Delete(paths[i]);
                    samples[i].DeleteUs=Micros(timer);
                    paths[i]=null;
                }
                return samples;
            }
            finally
            {
                // A failed sample must not authorize deleting other files
                // placed in the directory. Clean all remaining known paths.
                bool failed=false;
                foreach (string path in paths)
                {
                    if (path==null) continue;
                    try { File.Delete(path); }
                    catch (IOException) { failed=true; }
                    catch (UnauthorizedAccessException) { failed=true; }
                }
                Directory.Delete(folder,false);
                if (failed) throw new IOException("Could not confirm reference cleanup.");
            }
        }
        public static int TrimmedMean(int[] values)
        {
            if (values==null || values.Length<3 || values.Length>100) throw new ArgumentOutOfRangeException();
            var sorted=(int[])values.Clone();
            Array.Sort(sorted);
            if (sorted[0]<0) throw new ArgumentOutOfRangeException();
            int skip=sorted.Length/5;
            long total=0;
            for (int i=skip;i<values.Length-skip;i++) total+=sorted[i];
            return (int)(total/(values.Length-2*skip));
        }
    }

    public sealed partial class FileIoTrace
    {
        static void ValidateProbe(PSObject io,int[] calibration)
        {
            var samples=ArrayOf(io,"Calibration",100);
            if (samples.Length<3) throw Bad("Calibration");
            int col=0;
            foreach (string k in new[]{"CreateUs","ReadUs","WriteUs","DeleteUs"})
            {
                int[] values=new int[samples.Length];
                for (int j=0;j<samples.Length;j++)
                {
                    var row=Obj(samples[j]);
                    if (Integer(row,"Ordinal",100)!=j+1) throw Bad("sample order");
                    values[j]=(int)Integer(row,k,Int32.MaxValue);
                }
                if (IoSample.TrimmedMean(values)!=calibration[col++]) throw Bad("Calibration");
            }
        }
    }
}
