namespace DefenderEvidence
{
    public sealed partial class RemediationReview
    {
        internal static void CsvCell(TextWriter output,string value)
        {
            output.Write('"');
            if (value!=null)
            {
                // Spreadsheet formula prefixes include fullwidth characters.
                int i=0;
                while (i<value.Length && (Char.IsWhiteSpace(value[i]) ||
                    Char.GetUnicodeCategory(value[i])==UnicodeCategory.Format)) i++;
                if (i<value.Length && "=+-@\uff1d\uff0b\uff0d\uff20".IndexOf(value[i])>=0) output.Write('\'');
                output.Write(value.Replace("\"","\"\""));
            }
            output.Write('"');
        }

        // Export every identity in the union of both endpoints, even when
        // the embedded detail view was capped. No in-memory CSV or HTML rows.
        public void Export(TextWriter output)
        {
            if (!finished || days==null || choices.Count!=totals.Tracked)
                throw new InvalidOperationException("Complete the review before exporting it.");
            output.WriteLine("Baseline,AsOf,InactivityDays,State,AtBaseline,AtComparison,DeviceId,Identity,Device,Group,Platform,Tags,Machine,Activity,DeviceConflict,CVE,Vendor,Software,Version,Severity,First,Last,LatestObservation,Evidence,AgeDays,DaysSinceSeen,Priority,Known,KnownDate,ExploitReported,Epss,Support,SupportStatus,SupportEnd,Update,UpdateId,Available,Action,Conflict,Input,Row,Records");
            string from=AssessmentDate.Label(baseline),to=AssessmentDate.Label(today);
            var culture=CultureInfo.InvariantCulture;
            foreach (var choice in choices)
            {
                var f=Describe(choice);
                string[] cells={ from,to,window.ToString(culture),f.State,f.AtBaseline.ToString(),f.AtComparison.ToString(),
                    f.DeviceId,f.Identity,f.Device,f.Group,f.Platform,String.Join("; ",f.Tags),f.Machine.ToString(),f.Activity,
                    f.DeviceConflict.ToString(),f.CVE,f.Vendor,f.Software,f.Version,f.Severity,f.First,f.Last,f.LatestObservation,f.Evidence,
                    f.AgeDays.ToString(culture),f.DaysSinceSeen.ToString(culture),f.Priority.ToString(),f.Known.ToString(),f.KnownDate,
                    f.ExploitReported.ToString(),f.Epss.HasValue?f.Epss.Value.ToString("R",culture):null,
                    f.Support,f.SupportStatus,f.SupportEnd,f.Update,f.UpdateId,f.Available.ToString(),
                    f.Action>0?f.Action.ToString(culture):null,f.Conflict.ToString(),f.Input.ToString(culture),f.Row.ToString(culture),
                    f.Records.ToString(culture) };
                for (int i=0;i<cells.Length;i++)
                {
                    if (i>0) output.Write(',');
                    CsvCell(output,cells[i]);
                }
                output.WriteLine();
            }
        }
    }
}
