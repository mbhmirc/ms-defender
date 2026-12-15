// Read saved records only. No account data or free-form advisory content is
// copied into the review. Only support fields for assessed installations join.
namespace DefenderEvidence
{
    public sealed class HuntingCoverage
    {
        public string Layout="Rows";
        public int InventoryRows,SoftwareRows,UnmatchedInventory,AmbiguousInventory,EmptyInventory,LaterInventory,UndatedInventory;
        public int AdvisoryRows,MatchedAdvisories,LaterAdvisories;
        public int DeviceUserRows,MatchedDeviceRows,LaterDeviceRows;
    }

    internal sealed partial class FeedDocument
    {
        static void CheckSavedColumns(JsonFields fields,HashSet<string> columns)
        {
            if (fields.ContainsKey("error") || fields.ContainsKey("errors") || fields.Value("@odata.deltaLink")!=null ||
                fields.ContainsKey("RecordType") || fields.ContainsKey("LoggedOnUsers") || fields.ContainsKey("SoftwareName"))
                throw new InvalidDataException("Expected one complete saved response.");
            if (!fields.ContainsKey("schema")) return;
            var schema=fields.Array("schema");
            if (schema==null || schema.Count>512) throw new InvalidDataException("Invalid saved column schema.");
            var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (object value in schema) {
                var item=value as JsonFields;
                string name=item==null?null:item.Text("name");
                if (String.IsNullOrWhiteSpace(name) || name.Length>256 || !names.Add(name) ||
                    String.IsNullOrWhiteSpace(item.Text("type"))) throw new InvalidDataException("Expected unique typed column names.");
            }
            if (!names.IsSupersetOf(columns)) throw new InvalidDataException("Saved results differ from the declared schema.");
        }
    }

    public sealed partial class RemediationReview
    {
        public HuntingCoverage LastHunting { get; private set; }
        Dictionary<string,long> assessedKeys;

        // A printable separator in a label must not join different tuples.
        // Control characters are excluded by Clean. Ambiguous case-folded
        // identities stay unmatched even if a particular spelling looks exact.
        static string MatchKey(ReviewAsset asset,string vendor,string name,string version)
        {
            return asset.Index.ToString(CultureInfo.InvariantCulture)+"\u001f"+vendor+"\u001f"+name+"\u001f"+version;
        }

        void PrepareHunting()
        {
            LastHunting=new HuntingCoverage();
            if (assessedKeys!=null) return;
            assessedKeys=new Dictionary<string,long>(StringComparer.OrdinalIgnoreCase);
            foreach (var observation in readings) {
                if (observation.Device.Identity!="DeviceId") continue;
                var app=observation.App;
                if (app.Vendor==null || app.Version==null) continue;
                string key=MatchKey(observation.Device,app.Vendor,app.Software,app.Version);
                long id=InstallKey(observation.Device,app),old;
                if (assessedKeys.TryGetValue(key,out old)) {
                    if (old!=id) assessedKeys[key]=-1;
                } else assessedKeys.Add(key,id);
            }
        }

        void AddHunting(JsonFields row)
        {
            if (++sourceRows>MaxRows) throw new InvalidDataException("Review exceeds the combined record limit.");
            if (row.ContainsKey("EventTimestamp") || row.ContainsKey("EventType") || row.ContainsKey("results") ||
                row.ContainsKey("value") || row.ContainsKey("@odata.nextLink") || row.ContainsKey("nextLink") ||
                row.Value("@odata.deltaLink")!=null || row.ContainsKey("error") || row.ContainsKey("errors"))
                throw new InvalidDataException("Expected a complete saved hunting record.");
            string kind=Clean(row.Text("RecordType"),40);
            string id=Clean(row.Text("DeviceId"),512),name=Clean(row.Text("SoftwareName"),512);
            string cve=Clean(row.Text("CveId"),512);
            // Tabular results can pad unrelated columns with null. A null
            // account list is meaningful only on a device-only record.
            bool user=row.ContainsKey("LoggedOnUsers") && (row.Value("LoggedOnUsers")!=null || (name==null && cve==null));
            string inferred=cve!=null && id==null && name==null && !user?"Cve":
                id!=null && cve==null && name==null && user?"DeviceUsers":
                id!=null && cve==null && name!=null && !user?"Inventory":null;
            if (inferred==null || (kind!=null && !String.Equals(kind,inferred,StringComparison.OrdinalIgnoreCase)))
                throw new InvalidDataException("Unknown or ambiguous saved hunting record.");
            var counts=LastHunting;
            int day=Math.Max(OptionalDate(row,"LastModifiedTime"),OptionalDate(row,"Timestamp"));
            if (inferred=="Cve") {
                if (!CvePattern.IsMatch(cve.ToUpperInvariant())) throw new InvalidDataException("Expected an advisory identifier.");
                counts.AdvisoryRows++;
                if (Math.Max(day,OptionalDate(row,"PublishedDate"))>today) counts.LaterAdvisories++;
                else if (ids.Contains(cve)) counts.MatchedAdvisories++;
                return;
            }
            ReviewAsset asset;
            bool matched=assets.TryGetValue("I"+id,out asset) && asset.Records>0;
            if (inferred=="DeviceUsers") {
                counts.DeviceUserRows++;
                if (day>today) counts.LaterDeviceRows++;
                else if (matched) counts.MatchedDeviceRows++;
                return;
            }
            counts.InventoryRows++;
            string vendor=Clean(row.Text("SoftwareVendor"),512),version=Clean(row.Text("SoftwareVersion"),512);
            var support=Support(row,true);
            if (Math.Max(day,support.First)>today) {counts.LaterInventory++;return;}
            if (support.Status==null && support.End==0) {
                counts.EmptyInventory++;
                return;
            }
            long link;
            if (!matched || vendor==null || version==null || !assessedKeys.TryGetValue(MatchKey(asset,vendor,name,version),out link)) {
                counts.UnmatchedInventory++;
                return;
            }
            if (link<0) {counts.AmbiguousInventory++;return;}
            if (day==0 && support.First==0) counts.UndatedInventory++;
            counts.SoftwareRows++;
            totals.SoftwareRows++;
            AddInventory(link,support);
        }

        void AddInventory(long link,ReviewSupport support)
        {
            ReviewSupport prior;
            if (!inventory.TryGetValue(link,out prior)) inventory.Add(link,support);
            else inventory[link]=ReviewSupport.Merge(prior,support);
        }
    }
}
