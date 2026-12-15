// Check the projection against the saved source lines, file inventory and
// connectivity results. Reopening never follows paths in saved JSON.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Management.Automation;
    using System.Text.RegularExpressions;

    public sealed partial class AnalyzerOptions
    {
        static int Number(PSObject row,string field,int upper)
        {
            object v=SavedLog.Value(row,field);
            Check(v is int || v is long,field);
            int i=Convert.ToInt32(v);
            Check(i>=0 && i<=upper,field);
            return i;
        }
        static object[] ArrayOf(PSObject row,string field,int limit)
        {
            var a=SavedLog.Value(row,field) as object[];
            Check(a!=null && a.Length<=limit,field);
            return a;
        }
        static List<int> Positions(PSObject row,string field,int lower,int upper)
        {
            var positions=new List<int>();
            foreach (var v in ArrayOf(row,field,100)) {
                Check(v is int || v is long,field);
                int i=Convert.ToInt32(v);
                Check(i>lower && i<=upper,field);
                positions.Add(i);
                lower=i;
            }
            return positions;
        }
        static void ValidateFields(PSObject record,AnalyzerOptionRow row)
        {
            int fields=0;
            foreach (var p in record.Properties) fields++;
            var model=typeof(AnalyzerOptionRow).GetFields();
            Check(fields==model.Length,"shape");
            foreach (var field in model) {
                string key=field.Name;
                object expected=field.GetValue(row);
                if (field.FieldType==typeof(int)) {
                    Check(Number(record,key,250000)==(int)expected,key);
                } else if (field.FieldType==typeof(string)) {
                    Check(Object.Equals(SavedLog.Value(record,key),expected),key);
                } else if (field.FieldType==typeof(string[])) {
                    var list=(string[])expected;
                    var actual=ArrayOf(record,key,100);
                    Check(actual.Length==list.Length,key);
                    for (int i=0;i<list.Length;i++) Check(Object.Equals(actual[i],list[i]),key);
                }
            }
        }
        static void MarkConnection(HashSet<string> files,AnalyzerInventory inventory,PSObject value,string field,string parser,int max)
        {
            foreach (PSObject row in ArrayOf(value,field,max)) {
                if (parser=="Client Analyzer") {
                    string category=SavedLog.Value(row,"category") as string;
                    if (!SavedLog.Matches(category,"(Network )?Connectivity") ||
                        String.IsNullOrEmpty(SavedLog.Value(row,"check") as string) &&
                        String.IsNullOrEmpty(SavedLog.Value(row,"checkresult") as string)) continue;
                }
                string file=SavedLog.Value(row,"SourceFile") as string;
                string hash=SavedLog.Value(row,"SourceHash") as string;
                Check(file!=null && hash!=null,"connectivity file");
                var member=inventory.Members[file];
                Check(Object.Equals(SavedLog.Value(member,"Parser"),parser) &&
                    Object.Equals(SavedLog.Value(member,"Sha256"),hash),"connectivity member");
                string state=SavedLog.Value(member,"Status") as string;
                Check(state=="Analysed" || state=="Truncated","connection source");
                files.Add(file);
            }
        }
        static readonly Regex container=Pattern(@"(?:MDMLogs|ArcLogs)\.zip|WfpDiag\.cab");
        static bool Nested(string file,AnalyzerInventory inventory)
        {
            for (int slash=file.IndexOf('/');slash>=0;slash=file.IndexOf('/',slash+1)) {
                string parent=file.Substring(0,slash);
                if (container.IsMatch(parent.Substring(parent.LastIndexOf('/')+1)) && inventory.Members.ContainsKey(parent)) return true;
            }
            return false;
        }
        static readonly Regex commandFile=Pattern(@"MDEClientAnalyzer(?:Result)?\.txt");
        public void ValidateReport(PSObject report)
        {
            var inventory=new AnalyzerInventory(report);
            var bundle=(PSObject)SavedLog.Value(report,"SupportBundle");
            Check(SavedLog.Value(bundle,"OptionSchema") as string=="AnalyzerOptions/1","format");
            var values=ArrayOf(bundle,"Options",100);
            Check(values.Length>0,"empty options");
            var files=new HashSet<string>();
            MarkConnection(files,inventory,bundle,"Findings","Client Analyzer",5000);
            var connection=SavedLog.Value(bundle,"Connectivity") as PSObject;
            if (connection!=null) {
                MarkConnection(files,inventory,connection,"Attempts","Diagnostics",10000);
                MarkConnection(files,inventory,connection,"Certificates","Diagnostics",10000);
            }
            var sources=new List<PSObject>();
            foreach (PSObject member in ArrayOf(bundle,"Files",4096)) {
                string file=SavedLog.Value(member,"File") as string;
                string state=SavedLog.Value(member,"Status") as string;
                string hash=SavedLog.Value(member,"Sha256") as string;
                string parser=SavedLog.Value(member,"Parser") as string;
                bool nested=Nested(file,inventory);
                if (!nested) Add(file,hash,parser,state,files.Contains(file));
                else Check(!files.Contains(file),"nested connectivity");
                if (member.Properties["OptionCount"]==null) {
                    Check(member.Properties["OptionLineCount"]==null,"orphan lines");
                    continue;
                }
                Check(!nested && commandFile.IsMatch(file.Substring(file.LastIndexOf('/')+1)) &&
                    (state=="Analysed" || state=="Truncated") && parser=="Diagnostics" &&
                    inventory.Verify(file,hash,parser)==state,"log source");
                sources.Add(member);
            }
            int index=0;
            foreach (var member in sources) {
                string name=(string)SavedLog.Value(member,"File");
                string digest=(string)SavedLog.Value(member,"Sha256");
                int length=Number(member,"Bytes",16777216);
                int max=Number(member,"OptionLineCount",Math.Min(250000,length));
                int total=Number(member,"OptionCount",100);
                Check(total>0 && total<=values.Length-index,"source count");
                var seen=new HashSet<int>();
                var keys=new HashSet<string>();
                int previous=0,start=0,last=0;
                for (int i=0;i<total;i++) {
                    var item=(PSObject)values[index++];
                    string code=(string)SavedLog.Value(item,"Option");
                    int header=Number(item,"HeaderLine",max);
                    if (header!=start) {
                        Check(header>last,"sections");
                        keys.Clear();
                        start=header;
                    }
                    Check(header!=0 && keys.Add(code),"repeated entry");
                    int end=Math.Min(header+100,max);
                    var lines=Positions(item,"Lines",header,end);
                    var off=Positions(item,"OffLines",header,end);
                    Check(lines.Count!=0 && lines[0]>previous,"order");
                    if (code=="-o" || code=="-g" || code=="-m") Check(off.Count==0,"value argument");
                    foreach (int line in off) Check(lines.Contains(line),"disabled");
                    foreach (int line in lines) Check(seen.Add(line),"overlap");
                    int final=lines[lines.Count-1];
                    var row=new AnalyzerOptionRow {Option=code,HeaderLine=header,Line=lines[0],LastLine=final,
                        SourceFile=name,SourceHash=digest,Mentions=lines.Count,Disabled=off.Count};
                    Complete(row,inventory);
                    ValidateFields(item,row);
                    previous=lines[0];
                    last=Math.Max(last,final);
                }
            }
            Check(index==values.Length,"number of entries");
        }
    }
}
