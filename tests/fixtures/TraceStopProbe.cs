// Compiled only inside the synthetic test assembly. No Windows trace is started.
namespace ScanShutdownTest
{
    public sealed partial class ScanReader
    {
        public static string CheckStop(int failures, uint closeCode, bool timerFirst=false)
        {
            int stops=0, closes=0;
            bool discarded=false;
            var reader=new ScanReader(2);
            reader.Name="DefenderEvidence-Synthetic";
            reader.session=11;
            reader.consumer=12;
            reader.sessionActive=true;
            int bytes=Marshal.SizeOf(typeof(Properties));
            reader.properties=Marshal.AllocHGlobal(bytes);
            Marshal.Copy(new byte[bytes],0,reader.properties,bytes);
            reader.controlTrace=delegate(ulong id,string name,IntPtr data,uint op) {
                if (id!=11 || name!=null || op!=1 || data==IntPtr.Zero) throw new Exception("Wrong controller");
                stops++;
                return stops<=failures?5u:0u;
            };
            reader.closeTrace=delegate(ulong id) {
                if (id!=12) throw new Exception("Wrong consumer");
                closes++;
                var row=new EventRecord();
                long count=reader.Records;
                reader.Receive(ref row);
                discarded=reader.Records==count;
                return closeCode;
            };
            string message="";
            if (timerFirst)
            {
                reader.EndOwnedSession();
                try { reader.Stop(); }
                catch (Exception ex) { message=ex.Message; }
            }
            try { reader.Dispose(); }
            catch (Exception ex) { message=ex.Message; }
            reader.Dispose();
            if (!reader.disposed || reader.properties!=IntPtr.Zero || !discarded ||
                closes!=1 || stops<1 || stops>4) throw new Exception("Shutdown did not release its resources");
            return stops+"|"+closes+"|"+message;
        }
    }
}
