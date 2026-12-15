// Read and verify the optional event ranges for a saved comparison.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Management.Automation;
    using Entry=System.Collections.Generic.Dictionary<string,object>;
    using FieldMap=System.Collections.Generic.SortedDictionary<string,PreferenceField>;

    public sealed partial class Preferences
    {
        public readonly List<Entry> Windows=new List<Entry>();
        public readonly List<Entry> Events=new List<Entry>();
        const long epoch=621355968000000000L;
        const long limit=31L*24*3600000;
        static readonly string[] missing={"Unavailable","Discontinuous","Limit reached","Interval too long","Missing bookmark"};

        static long Record(PSObject row,string key,long max)
        {
            string id=Id(row,key,max);
            return id==null?0:Int64.Parse(id,CultureInfo.InvariantCulture);
        }
        void ReadRange(PSObject window,int i,bool system,bool typed,PSObject left,PSObject right,FieldMap before,FieldMap after,
            ref int rowsLeft,ref int readsLeft)
        {
            Shape(window,6);
            Check(Time(window,"From")==i && Time(window,"To")==i+1,"event interval");
            string channel=system?"Windows Update":"Defender";
            Check((Get(window,"Channel") as string)==channel,"log name");
            string state=Get(window,"State") as string;
            bool available=state==(system?"Read":typed?"Bookmarks matched":"IDs only");
            long start=Time(left,"StartedMs"),finish=Time(right,"StartedMs");
            long a=Record(left,"MarkerId",long.MaxValue),b=Record(right,"MarkerId",long.MaxValue);
            long aTicks=Record(left,"MarkerTicks",DateTime.MaxValue.Ticks),bTicks=Record(right,"MarkerTicks",DateTime.MaxValue.Ticks);
            long first=epoch+start*10000,last=epoch+finish*10000;
            var raw=Get(window,"Events") as object[];
            var list=SavedLog.Rows<PreferenceEvent>(window,"Events",512);
            var examined=Get(window,"Examined");
            Check((rowsLeft-=list.Length)>=0,"total event count");
            string forced=finish-start>limit?"Interval too long":system?null:a==0 || b==0?"Missing bookmark":
                b<a || a==b && aTicks!=bTicks?"Discontinuous":b-a>=32768?"Limit reached":null;
            Check(forced==null?state!="Interval too long" && state!="Missing bookmark":state==forced,"range limits");
            if (available)
            {
                long n=Time(window,"Examined");
                Check(n>=list.Length && n<=32768 && (readsLeft-=(int)n)>=0 &&
                    (system || n==b-a+1 && n>list.Length),"range count");
            }
            else Check(Array.IndexOf(missing,state)>=0 && examined==null && list.Length==0,"missing range");
            Windows.Add(new Entry{{"From",i},{"To",i+1},{"Channel",channel},{"State",state},{"Examined",examined},{"Included",list.Length},
                {"StartUtc",Utc(start)},{"NextUtc",Utc(finish)},{"StartRecord",system?null:(string)Get(left,"MarkerId")},
                {"EndRecord",system?null:(string)Get(right,"MarkerId")}});
            long prior=system?0:a;
            for (int j=0;j<list.Length;j++)
            {
                var item=raw[j] as PSObject;
                Shape(item,15);
                var e=list[j];
                long id=Record(item,"RecordId",long.MaxValue),ticks=Record(item,"Ticks",DateTime.MaxValue.Ticks);
                Check(e.Valid(system) && id>prior && ticks>0,"event values");
                if (system) Check(ticks>=first && ticks<last,"update time");
                else Check(id<=b && (!typed || id!=b || ticks==bTicks),"event cursor");
                prior=id;
                string at=new DateTime(ticks,DateTimeKind.Utc).ToString("yyyy-MM-dd HH:mm:ss.fffffff",CultureInfo.InvariantCulture);
                var row=new Entry{{"From",i},{"To",i+1},{"WhenUtc",at},{"Channel",channel},{"Coverage",state},
                    {"Id",e.Id},{"Event",PreferenceEvent.Label(system,e.Id)},{"RecordId",e.RecordId},
                    {"Clock",ticks>=first && ticks<last?"Between starts":"Outside starts"},
                    {"Update",e.Update},{"Version",e.Version},{"PriorVersion",e.PriorVersion},{"Platform",e.Platform},
                    {"BeforeArea",e.BeforeArea},{"AfterArea",e.AfterArea},{"BeforeSource",e.BeforeSource},{"AfterSource",e.AfterSource},
                    {"BeforeName",e.BeforeName},{"AfterName",e.AfterName},{"BeforeCode",e.BeforeCode},{"AfterCode",e.AfterCode},
                    {"Relation",e.Relation(before,after)}};
                Events.Add(row);
            }
        }
        void CheckEvents(PSObject section,object[] samples,bool typed,List<FieldMap> maps)
        {
            var windows=Get(section,"LocalEvents") as object[];
            Check(samples.Length>1 && windows!=null && windows.Length==2*(samples.Length-1),"event coverage");
            int rows=4096,reads=65536;
            for (int n=0;n<windows.Length;n++)
            {
                int i=n/2;
                ReadRange(windows[n] as PSObject,i+1,n%2==1,typed,samples[i] as PSObject,samples[i+1] as PSObject,maps[i],maps[i+1],ref rows,ref reads);
            }
            Events.Sort(delegate(Entry a,Entry b) {
                int c=String.CompareOrdinal((string)a["WhenUtc"],(string)b["WhenUtc"]);
                if (c==0) c=((int)a["From"]).CompareTo((int)b["From"]);
                if (c==0) c=String.CompareOrdinal((string)a["Channel"],(string)b["Channel"]);
                if (c==0) c=Int64.Parse((string)a["RecordId"],CultureInfo.InvariantCulture).CompareTo(Int64.Parse((string)b["RecordId"],CultureInfo.InvariantCulture));
                return c;
            });
        }
    }
}
