namespace DefenderEvidence
{
    public static class ScanBatchCsv
    {
        static readonly CultureInfo Inv=CultureInfo.InvariantCulture;
        static string Seconds(string ticks,bool rounded)
        { return ticks==null?"":(Int64.Parse(ticks,Inv)/10000000m).ToString(rounded?"F2":"F7",Inv); }

        public static void Write(TextWriter writer,BatchRecording[] files,BatchRank[] leaders,bool rounded)
        {
            string common="FileName;TotalScannedSeconds;MatchedEvents;TopProcess;TopProcessSeconds;TopFile;TopFileSeconds";
            writer.WriteLine(common+(rounded?"":";InputIndex;State;Sha256;Bytes;TopNativeFile;TopNativeFileSeconds;Mapped;BusySeconds;OverlapSeconds;SpanSeconds;Peak;P50Seconds;P95Seconds;LostEvents;LostBuffers;Records;Starts;Stops;MissingActivity;OrphanStops;IdConflicts;InvalidTimes;DuplicateStarts;AmbiguousStops;DroppedStarts;ExpiredStarts;InvalidSchema;Pending"));
            int next=0;
            foreach (var f in files)
            {
                BatchRank p=null,file=null,native=null;
                while (next<leaders.Length && leaders[next].InputIndex==f.InputIndex)
                {
                    var item=leaders[next++];
                    if (item.Rank!=1) continue;
                    if (item.Dimension=="Process") p=item;
                    if (item.Dimension=="File") file=item;
                    if (item.Dimension=="NativeFile") native=item;
                }
                bool valid=f.Ticks!=null;
                string missing=rounded && valid?"0.00":"";
                string[] cells={f.FileName,Seconds(f.Ticks,rounded),valid?f.Pairs.ToString(Inv):"",
                    p==null?"":p.Key,p==null?missing:Seconds(p.Ticks,rounded),
                    file==null?"":file.Key,file==null?missing:Seconds(file.Ticks,rounded),
                    f.InputIndex.ToString(Inv),f.State,f.Sha256,f.Bytes.ToString(Inv),
                    native==null?"":native.Key,native==null?"":Seconds(native.Ticks,false),
                    valid?f.Mapped.ToString(Inv):"",Seconds(f.BusyTicks,false),Seconds(f.OverlapTicks,false),
                    Seconds(f.SpanTicks,false),f.Peak.HasValue?f.Peak.Value.ToString(Inv):"",
                    Seconds(f.P50Ticks,false),Seconds(f.P95Ticks,false),
                    valid?f.LostEvents.ToString(Inv):"",valid?f.LostBuffers.ToString(Inv):"",
                    valid?f.Records.ToString(Inv):"",
                    valid?f.Starts.ToString(Inv):"",
                    valid?f.Stops.ToString(Inv):"",
                    valid?f.MissingActivity.ToString(Inv):"",
                    valid?f.OrphanStops.ToString(Inv):"",
                    valid?f.IdConflicts.ToString(Inv):"",
                    valid?f.InvalidTimes.ToString(Inv):"",
                    valid?f.DuplicateStarts.ToString(Inv):"",
                    valid?f.AmbiguousStops.ToString(Inv):"",
                    valid?f.DroppedStarts.ToString(Inv):"",
                    valid?f.ExpiredStarts.ToString(Inv):"",
                    valid?f.InvalidSchema.ToString(Inv):"",
                    valid?f.Pending.ToString(Inv):""};
                for(int i=0;i<(rounded?7:cells.Length);i++)
                {
                    if (i>0) writer.Write(';');
                    RemediationReview.CsvCell(writer,cells[i]);
                }
                writer.WriteLine();
            }
        }
    }
}
