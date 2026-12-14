namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.Management.Automation;

    public sealed partial class ServiceHistory
    {
        static void Check(bool ok,string field) {SavedLog.Require(ok,field);}
        static int Positive(string value)
        {
            int n=0;
            Check(value.Length<=7 && Int32.TryParse(value,NumberStyles.None,Culture,out n) && n>0 && Number(n)==value,"positive number");
            return n;
        }
        static void VerifyFields(string kind,string fields)
        {
            if (fields.Length==0) return;
            var order=" "+keys[kind]+" ";
            var present=new HashSet<string>(StringComparer.Ordinal);
            foreach (string pair in fields.Split(' '))
            {
                int i=pair.IndexOf('=');
                Check(i>0 && i<pair.Length-1,"measurement");
                string name=pair.Substring(0,i);
                string value=pair.Substring(i+1);
                Check(Contains(order," "+name+" ") && present.Add(name) && ValidMetric(name,value),"value");
                if (name=="Reason") Check((kind=="Skipped scan")==
                    (value=="ScanError" || value=="PasswordProtected" || value=="UserLimit" || value=="NotSupported"),"reason");
            }
        }
        static void VerifyShape(string[] row,int span)
        {
            string kind=row[3],time=row[4],status=row[5];
            bool block=endings.ContainsKey(kind),damaged=kind=="Malformed" || kind=="Long line";
            Check(keys.ContainsKey(kind) && span<=(kind=="Header"?9:block?MaxBlock:1),"kind and length");
            Check((damaged?status=="Damaged":status=="Complete" || status=="Invalid clock" || (status=="Incomplete" && block)) &&
                (!block || status=="Incomplete" || span>=2),"record state");
            Check((time.Length==0 || (ValidTime(time) && status!="Invalid clock")) &&
                (kind!=Unknown || time.Length>0 || status=="Invalid clock"),"record clock");
            if (kind==Fragment || kind=="Blank" || damaged)
                Check(time.Length==0 && (damaged || status=="Complete"),"untimed row");
            VerifyFields(kind,row[6]);
            if (kind=="Header")
                Check(status!="Incomplete" || (time.Length==0 && row[6].Length==0),"header details");
            else if (block)
            {
                int details=(row[6].Length==0?0:row[6].Split(' ').Length)+(time.Length!=0 || status=="Invalid clock"?1:0);
                if (kind=="Real-time performance")
                    foreach (string family in new string[]{"NTFS","CSVFS","REFS"})
                        if (Contains(" "+row[6]," "+family)) details++;
                Check(span>=1+details+(status=="Incomplete"?0:1),"block details");
            }
        }
        public static void ValidateReport(PSObject data,PSObject report)
        {
            Check(SavedLog.Value(data,"Format") as string=="ServiceIndex/1","format");
            const string pattern=@"MP(?:Log|Detection|ScanSkip|DeviceControl)(?:-[^\\/]+)?\.log(?:\.bak)?";
            var sources=SavedLog.Sources(data,PerFile,Total,pattern);
            SavedLog.Bind(sources,report);
            var bundle=SavedLog.Value(report,"SupportBundle") as PSObject;
            var files=SavedLog.Value(bundle,"Files") as object[];
            Check(files!=null,"staged files");
            var eligible=new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in files)
            {
                var member=item as PSObject;
                string file=SavedLog.Value(member,"File") as string;
                if (SavedLog.Value(member,"Parser") as string=="Defender log" &&
                    !String.IsNullOrEmpty(SavedLog.Value(member,"Sha256") as string) &&
                    SavedLog.Matches(file,@"(?:[^\\/]+/)*"+pattern))
                    eligible.Add(file);
            }
            Check(eligible.Count==sources.Length,"all service members");
            foreach (var source in sources) Check(eligible.Contains(source.File),"eligible member");
            var entries=SavedLog.Value(data,"Entries") as object[];
            Check(entries!=null && entries.Length<=Total,"entries");
            var expected=new LogSource[sources.Length];
            for (int i=0;i<expected.Length;i++) expected[i]=new LogSource { Id=i+1 };
            var groupList=new List<ServiceGroup>();
            var map=new Dictionary<string,ServiceGroup>(StringComparer.Ordinal);
            int previous=0,chars=0,over=0;
            var bytes=new int[sources.Length];
            foreach (object value in entries)
            {
                string packed=value as string;
                Check(packed!=null && packed.Length<=2048 && packed.IndexOfAny(new char[]{'\0','\r','\n'})<0,"packed entry");
                string[] row=packed.Split('|');
                Check(row.Length==7,"columns");
                int sourceId=Positive(row[0]),line=Positive(row[1]),span=Positive(row[2]);
                Check(sourceId>=previous && sourceId<=sources.Length,"source order");
                if (chars>=MaxIndex) Check(++over==1 && sourceId==previous && span==1,"index limit");
                bytes[sourceId-1]+=packed.Length;
                previous=sourceId;chars+=packed.Length;
                var x=expected[sourceId-1];
                Check(line==x.Lines+1 && line+span-1<=sources[sourceId-1].Lines,"line coverage");
                x.Lines+=span;
                VerifyShape(row,span);
                if (row[3]=="Malformed") x.Malformed++;
                if (row[3]=="Long line") x.LongLines++;
                Count(groupList,map,x,line,span,row[3],row[4],row[5]);
            }
            int lines=0,prefix=0;
            for (int i=0;i<sources.Length;i++)
            {
                var a=sources[i];var b=expected[i];
                lines+=a.Lines;prefix+=bytes[i];
                Check(a.Lines==b.Lines && a.Attempts==b.Attempts && a.Malformed==b.Malformed && a.LongLines==b.LongLines &&
                    a.FirstWarning==b.FirstWarning && a.WarningLines==b.WarningLines && a.Ignored==b.Ignored && a.ContextOmitted==0,"source totals");
                Check(a.Status!="Sampled"?a.Limit==null:
                    (a.Limit=="Member line limit" && a.Lines==PerFile) ||
                    (a.Limit=="Combined line limit" && lines==Total) ||
                    (a.Limit=="Index size limit" && prefix>=MaxIndex),"source limit");
            }
            var saved=SavedLog.Rows<ServiceGroup>(data,"Groups",Total);
            Check(saved.Length==groupList.Count,"group count");
            var fields=typeof(ServiceGroup).GetFields();
            for (int i=0;i<saved.Length;i++)
                foreach (var f in fields)
                    Check(Object.Equals(f.GetValue(saved[i]),f.GetValue(groupList[i])),"group "+f.Name);
        }
    }
}
