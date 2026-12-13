# Summarise the observed event sequence only. A later update is not a
# transaction identifier and cannot establish how an earlier failure ended.
function Get-DefenderUpdateReview {
    param([object[]]$Rows)
    $families=[Collections.Generic.List[object]]::new()
    $failures=[Collections.Generic.List[object]]::new()
    $sets=@{}
    $n=0
    foreach ($row in $Rows) {
        if ($row.Id -lt 2000 -or $row.Id -gt 2014) { continue }
        $n++
        $index=Get-Prop $row IntelligenceIndex
        $key=if ($row.Log -and $row.Stream) { ($row.Log,$row.Stream,$row.Area,$index) -join [char]0 } else { "No source $n" }
        if (-not $sets.ContainsKey($key)) { $sets[$key]=[Collections.Generic.List[object]]::new() }
        $sets[$key].Add($row)
    }
    foreach ($set in $sets.Values) {
        $sorted=@($set | Sort-Object Record)
        $first=$sorted[0]
        $index=Get-Prop $first IntelligenceIndex
        $identity=$first.Log -and $first.Stream -and
            ($first.Area -notin 'Intelligence','Cloud intelligence' -or $null -ne $index)
        $order=$true
        for ($i=1;$i -lt $sorted.Count;$i++) {
            $last=$sorted[$i-1]
            $current=$sorted[$i]
            if ($current.Record -le $last.Record -or [datetimeoffset]$current.Timestamp -lt [datetimeoffset]$last.Timestamp) {
                $order=$false
            }
        }
        $next=$null
        $latest=$null
        $ok=0
        $bad=0
        $gaps=[Collections.Generic.List[double]]::new()
        for ($i=$sorted.Count-1;$i -ge 0;$i--) {
            $e=$sorted[$i]
            if ($e.Id -in 2000,2002,2010,2014) {
                if ($identity -and $order -and $next) {
                    $gaps.Add(([datetimeoffset]$next.Timestamp-[datetimeoffset]$e.Timestamp).TotalHours)
                }
                if (-not $latest -and $order) { $latest=$e }
                $next=$e
                $ok++
                continue
            }
            if ($e.Id -notin 2001,2003,2004,2005,2006,2012) { continue }
            $bad++
            $linked=$order -and $identity -and $next
            $status=if (-not $identity) { 'Unknown source or type' }
                elseif (-not $order) { 'Uncertain order' }
                elseif ($linked) { 'Later success seen' }
                else { 'No later success seen' }
            $failures.Add([pscustomobject]@{
                Log=$e.Log;Stream=$e.Stream;Area=$e.Area;IntelligenceIndex=$index;Record=$e.Record;Id=$e.Id
                Timestamp=$e.Timestamp;Outcome=$e.Outcome;ErrorCode=$e.ErrorCode;Status=$status
                SourceIndex=Get-Prop $e SourceIndex;StateIndex=Get-Prop $e StateIndex;UpdateTypeIndex=Get-Prop $e UpdateTypeIndex
                NextRecord=if ($linked) { $next.Record } else { $null }
                NextUtc=if ($linked) { $next.Timestamp } else { $null }
                NextVersion=if ($linked) { $next.Version } else { $null }
                GapHours=if ($linked) { [math]::Round(([datetimeoffset]$next.Timestamp-[datetimeoffset]$e.Timestamp).TotalHours,4) } else { $null }
            })
        }
        $gaps.Sort()
        $families.Add([pscustomobject]@{
            Log=$first.Log;Stream=$first.Stream;Area=$first.Area;IntelligenceIndex=$index
            OrderVerified=($order -and $identity);Records=$sorted.Count;Successes=$ok;Failures=$bad
            LastVersion=Get-Prop $latest Version;LastSuccessUtc=Get-Prop $latest Timestamp
            MedianGapHours=if ($gaps.Count) { [math]::Round((Get-DefenderMedian $gaps.ToArray()),4) } else { $null }
            LongestGapHours=if ($gaps.Count) { [math]::Round($gaps[-1],4) } else { $null }
        })
    }
    [pscustomobject]@{
        Families=@($families | Sort-Object Log,Stream,Area,IntelligenceIndex)
        Failures=@($failures | Sort-Object Timestamp -Descending)
        Observed=$n
    }
}
