// Derive rule and filter joins from the recorded tables. Never consume a
// supplied match, count, comparison or inferred policy decision.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Management.Automation;
    using System.Text.RegularExpressions;
    using Entry=System.Collections.Generic.Dictionary<string,object>;

    public sealed class FirewallRules
    {
        public readonly List<Entry> Sources=new List<Entry>();
        public readonly List<Entry> Rows=new List<Entry>();
        public readonly List<Entry> Comparisons=new List<Entry>();

        static readonly string[] stores={"ActiveStore","PersistentStore"};
        static readonly string[] states={"Captured","Unavailable","Unsupported","Limit reached"};
        static readonly string[] controls={"Enabled","Direction","Action","Profile","EdgeTraversalPolicy"};
        static readonly string[] display={"Name","DisplayName","DisplayGroup"};
        static readonly string[] status={"PrimaryStatus","EnforcementStatus","StatusCode"};
        static readonly Regex unsafeText=new Regex(@"[\x00-\x1f]");
        static void Check(bool ok,string field)
        {
            if (!ok) throw new InvalidDataException("Invalid firewall policy "+field+".");
        }
        static object Get(PSObject row,string field) {return SavedLog.Value(row,field);}
        static void Shape(PSObject obj,int size)
        {
            int n=0;
            Check(obj!=null,"object");
            foreach (var p in obj.Properties) if (p is PSNoteProperty) n++;
            Check(n==size,"field count");
        }
        static string ReadField(PSObject row,string name,ref int remaining)
        {
            object obj=Get(row,name);
            if (obj==null) return null;
            string v=obj as string;
            Check(!String.IsNullOrWhiteSpace(v) && v.Length<=4096 && !unsafeText.IsMatch(v),name);
            remaining-=v.Length;
            Check(remaining>=0,"total text size");
            return v;
        }
        static int Number(PSObject row,string name,int max)
        {
            object v=Get(row,name);
            Check((v is int || v is long) && Convert.ToInt64(v)>=0 && Convert.ToInt64(v)<=max,name);
            return Convert.ToInt32(v);
        }
        // Fold ASCII identifiers identically in .NET and JavaScript. Keep
        // non-ASCII identifiers exact rather than merging distinct names.
        static string Key(Entry row)
        {
            string id=(string)row["InstanceId"];
            if (id==null) return null;
            char[] chars=id.ToCharArray();
            for (int i=0;i<chars.Length;i++) if (chars[i]>='a' && chars[i]<='z') chars[i]=(char)(chars[i]-32);
            return new string(chars);
        }

        sealed class Table
        {
            public string Store,Label,Kind,State;
            public readonly List<Entry> Items=new List<Entry>();
            public readonly List<string> Fields=new List<string>();
            public readonly Dictionary<string,int> Index=new Dictionary<string,int>(StringComparer.Ordinal);
            public readonly Entry Summary=new Entry();
            public int Missing;

            public Table(PSObject table,PSObject definition,string store,ref int remaining)
            {
                Shape(table,7);
                Store=store;
                Label=(string)Get(definition,"Label");
                Kind=(string)Get(definition,"Kind");
                foreach (string field in (object[])Get(definition,"Fields")) Fields.Add(field);
                State=Get(table,"State") as string;
                Check(Get(table,"Store") as string==Store && Get(table,"Kind") as string==Kind &&
                    Array.IndexOf(states,State)>=0,"source label");
                string read=Get(table,"ReadUtc") as string;
                DateTime stamp;
                Check(DateTime.TryParseExact(read,"yyyy-MM-dd HH:mm:ss",CultureInfo.InvariantCulture,DateTimeStyles.None,out stamp),"read time");
                int elapsed=Number(table,"ElapsedMs",Int32.MaxValue);
                int count=Number(table,"Count",10000);
                var rows=Get(table,"Rows") as object[];
                Check(rows!=null && rows.Length==count && (State=="Captured" || count==0),"table length");
                foreach (object record in rows)
                {
                    var r=record as PSObject;
                    Shape(r,Fields.Count);
                    var item=new Entry();
                    foreach (string field in Fields) item[field]=ReadField(r,field,ref remaining);
                    Items.Add(item);
                    var id=Key(item);
                    if (id==null) {Missing++;continue;}
                    // Negative means ambiguous, even if the last row looks usable.
                    Index[id]=Index.ContainsKey(id)?-1:Items.Count;
                }
                Summary["Store"]=Store;
                Summary["Kind"]=Kind;
                Summary["State"]=State;
                Summary["ReadUtc"]=read;
                Summary["ElapsedMs"]=elapsed;
                Summary["Count"]=count;
                Summary["MissingId"]=Missing;
            }

            public string Lookup(string id,out int ordinal)
            {
                ordinal=0;
                if (State!="Captured") return State;
                if (id==null) return "No identity";
                if (!Index.TryGetValue(id,out ordinal)) return "Missing";
                return ordinal<0?"Ambiguous":"Matched";
            }

            public void CountLinks(Table rules)
            {
                int repeated=0,unmatched=0,linked=0,uncertain=0;
                foreach (var item in Items)
                {
                    string id=Key(item);
                    if (id==null) continue;
                    if (Index[id]<0) {repeated++;continue;}
                    int at;
                    string result=rules.Lookup(id,out at);
                    if (result=="Missing") unmatched++;
                    else if (result=="Matched") linked++;
                    else uncertain++;
                }
                Summary["Ambiguous"]=repeated;
                Summary["Unmatched"]=unmatched;
                Summary["Linked"]=linked;
                Summary["Unresolved"]=uncertain;
            }
        }

        static bool CoreKnown(Entry row)
        {
            foreach (var k in controls) if (row[k]==null) return false;
            return true;
        }

        List<Entry> Join(Table[] inputs)
        {
            var rules=inputs[0];
            foreach (var t in inputs) {t.CountLinks(rules);Sources.Add(t.Summary);}
            var result=new List<Entry>();
            foreach (var rule in rules.Items)
            {
                string key=Key(rule);
                int at;
                string state=rules.Lookup(key,out at);
                bool complete=state=="Matched" && CoreKnown(rule);
                var row=new Entry(rule);
                row["Store"]=rules.Store;
                row["Ordinal"]=result.Count+1;
                row["RuleStatus"]=state;
                for (int i=1;i<inputs.Length;i++)
                {
                    var filter=inputs[i];
                    int index=0;
                    string match=state=="Matched"?filter.Lookup(key,out index):state;
                    var item=match=="Matched"?filter.Items[index-1]:null;
                    row[filter.Label+"Status"]=match;
                    if (item==null) complete=false;
                    foreach (string field in filter.Fields)
                    {
                        if (field=="InstanceId") continue;
                        row[field]=item==null?null:item[field];
                    }
                }
                row["Coverage"]=complete?"Complete":"Partial";
                result.Add(row);
                Rows.Add(row);
            }
            return result;
        }

        static string Difference(Entry a,Entry b,IEnumerable<string> fields,List<string> unknown)
        {
            var names=new List<string>();
            foreach (var k in fields)
            {
                if (Object.Equals(a[k],b[k])) continue;
                if (a[k]==null || b[k]==null) unknown.Add(k);
                else names.Add(k);
            }
            return names.Count>0?String.Join(", ",names):null;
        }
        void Compare(Table[][] data,List<Entry>[] joined)
        {
            var active=data[0][0];var local=data[1][0];
            var visited=new HashSet<string>(StringComparer.Ordinal);
            for (int j=0;j<2;j++)
            foreach (var rule in joined[j])
            {
                var id=Key(rule);
                if (id!=null && !visited.Add(id)) continue;
                int a,b;
                string ax=active.Lookup(id,out a);
                string bx=local.Lookup(id,out b);
                string relation;
                if (id==null) relation="No identity";
                else if (ax=="Ambiguous" || bx=="Ambiguous") relation="Ambiguous";
                else if (ax=="Matched" && bx=="Matched") relation="Paired";
                else if (ax=="Matched" && bx=="Missing" && local.Missing==0) relation="Active only";
                else if (bx=="Matched" && ax=="Missing" && active.Missing==0) relation="Persistent only";
                else relation="Unresolved";
                var item=new Entry();
                item["InstanceId"]=rule["InstanceId"];
                item["Relation"]=relation;
                item["ActiveOrdinal"]=a>0?(object)a:id==null && j==0?rule["Ordinal"]:null;
                item["PersistentOrdinal"]=b>0?(object)b:id==null && j==1?rule["Ordinal"]:null;
                item["Coverage"]="Partial";
                foreach (var key in new[]{"Controls","Conditions","Program","Labels","Runtime","Unobserved"}) item[key]=null;
                if (relation=="Paired")
                {
                    var x=joined[0][a-1];var y=joined[1][b-1];
                    if ((string)x["Coverage"]=="Complete" && (string)y["Coverage"]=="Complete") item["Coverage"]="Complete";
                    var conditions=new List<string>();
                    var unknown=new List<string>();
                    for (int k=1;k<data[0].Length;k++)
                    {
                        var table=data[0][k];
                        string state=table.Label+"Status";
                        if ((string)x[state]!="Matched" || (string)y[state]!="Matched") continue;
                        foreach (var field in table.Fields)
                        {
                            if (field=="InstanceId") continue;
                            if (field=="Program") item["Program"]=Difference(x,y,new[]{"Program"},unknown);
                            else conditions.Add(field);
                        }
                    }
                    item["Controls"]=Difference(x,y,controls,unknown);
                    item["Conditions"]=Difference(x,y,conditions,unknown);
                    item["Labels"]=Difference(x,y,display,unknown);
                    item["Runtime"]=Difference(x,y,status,unknown);
                    if (unknown.Count>0)
                    {
                        item["Unobserved"]=String.Join(", ",unknown);
                        item["Coverage"]="Partial";
                    }
                }
                Comparisons.Add(item);
            }
        }

        public static FirewallRules Read(PSObject report,object[] definitions)
        {
            var m=Get(report,"ReportMetadata") as PSObject;
            var endpoint=Get(report,"Endpoint") as PSObject;
            Check(Get(m,"Kind") as string=="Diagnostics" && Get(m,"FirewallRules") as string=="Local stores" &&
                endpoint!=null && endpoint.Properties["FirewallRules"]==null &&
                endpoint.Properties["FirewallRulesTruncated"]==null,"diagnostics marker");
            var policy=Get(report,"FirewallPolicy") as PSObject;
            Shape(policy,1);
            var tables=Get(policy,"Tables") as object[];
            Check(definitions.Length==7 && tables!=null && tables.Length==14,"table manifest");
            var result=new FirewallRules();
            int remaining=16777216;
            Table[][] data=new Table[2][];
            var joined=new List<Entry>[2];
            for (int s=0;s<2;s++)
            {
                data[s]=new Table[7];
                for (int i=0;i<7;i++)
                    data[s][i]=new Table(tables[s*7+i] as PSObject,definitions[i] as PSObject,stores[s],ref remaining);
                joined[s]=result.Join(data[s]);
            }
            result.Compare(data,joined);
            return result;
        }
    }
}
