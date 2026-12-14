# Relative cost is calculated within each returned category. Absolute
# impact thresholds remain separate. Resolve ties at the end of each group.
# Snapshot and replay share the same category, unit and eligibility rules.
# Avoid formatting or copying untrusted nested properties into each row.
function Get-DefenderImpactTable {
    param($Report,[switch]$Display)
    $keys=@{
        File=@('Path','File');Process=@('ProcessPath','Process','Image','ProcessName')
        Extension=@('Extension');Scan=@('Path','File');Path=@('Path','Folder')
    }
    $rows=@(foreach ($category in 'File','Process','Extension','Scan','Path') {
        $section=if ($category -eq 'Process') { 'TopProcesses' } else { 'Top'+$category+'s' }
        $ordinal=0
        foreach ($entry in (Get-Prop $Report $section)) {
            $ordinal++
            if ($null -eq $entry) { continue }
            $map=$entry -is [Collections.IDictionary]
            $fields=$entry.PSObject.Properties
            $item=$null
            foreach ($key in $keys[$category]) {
                if ($map) { $item=$entry[$key] }
                elseif ($fields[$key]) { $item=$fields[$key].Value }
                if (-not [string]::IsNullOrWhiteSpace($item)) { break }
            }
            if ($category -eq 'Extension') { $item=Format-ExtensionDisplay $item }
            if ([string]::IsNullOrWhiteSpace($item)) { $item='Unknown' }
            $isScan=$category -eq 'Scan'
            $durationKey=if ($isScan) { 'Duration' } else { 'TotalDuration' }
            $ticks=if ($map) { $entry[$durationKey] } elseif ($fields[$durationKey]) { $fields[$durationKey].Value }
            if ($ticks -is [long] -or $ticks -is [uint64] -or $ticks -is [int]) { $ms=[double]$ticks/10000.0 }
            else { $ms=Get-DurationMs $entry -RawTicks }
            $count=if ($isScan) { 1 } elseif ($map) { $entry['Count'] } elseif ($fields['Count']) { $fields['Count'].Value }
            $row=[ordered]@{
                Category=$category;Item=$item;DurationMs=$ms;Count=$count;Impact=Get-ImpactLevel $ms
                Rank=$null;RelativeBand=$null;PeakPercent=$null;ListedPercent=$null;CumulativePercent=$null
                MinMs=$null;ReportedMeanMs=$null;MedianMs=$null;MaxMs=$null
            }
            if ($Display) { $row.Duration=Format-Duration $ms }
            if ($category -eq 'Extension') { $row.SourceOrdinal=$ordinal }
            if ($isScan) {
                $scanType=Get-Prop $entry ScanType
                $state=Get-DefenderScanState $scanType (Get-Prop $entry SkipReason)
                if ($state -ne 'Skipped' -and ($state -ne 'Measured' -or [string]$ticks -notmatch '^[0-9]{1,18}$')) { $state='Unknown' }
                $row.ScanState=$state
                if ($state -ne 'Measured') { $row.Impact=$null }
                if ($Display) {
                    if (-not $scanType) { $scanType='n/a' }
                    $row.Item="$scanType | $item"
                }
            } else {
                foreach ($name in 'Min','Average','Median','Max') {
                    $key=$name+'Duration'
                    $value=if ($map) { $entry[$key] } elseif ($fields[$key]) { $fields[$key].Value }
                    if ($null -eq $value) { continue }
                    $column=if ($name -eq 'Average') { 'ReportedMeanMs' } else { $name+'Ms' }
                    $row[$column]=if ($value -is [TimeSpan]) { $value.TotalMilliseconds } else { [double]$value/10000.0 }
                }
            }
            [pscustomobject]$row
        }
    })
    Complete-DefenderRanks $rows
    $rows
}

function Complete-DefenderRanks {
    param($Rows)
    $groups=@{}
    foreach ($row in $Rows) {
        $key=$row.Category
        if ($key -eq 'Scan' -and $row.ScanState -ne 'Measured') { continue }
        if (-not $groups.ContainsKey($key)) { $groups[$key]=[Collections.Generic.List[object]]::new() }
        $groups[$key].Add($row)
    }
    foreach ($group in $groups.Values) {
        $records=$group.ToArray()
        $length=$records.Length
        $ticks=[long[]]::new($length)
        # A typed index array avoids PowerShell sorting a converted copy
        # of object[] instead of the original secondary array.
        $index=[int[]]::new($length)
        $total=0L
        for ($i=0;$i -lt $length;$i++) {
            $index[$i]=$i
            $ticks[$i]=[long][math]::Round($records[$i].DurationMs*10000.0)
            $total+=$ticks[$i]
        }
        [array]::Sort($ticks,$index)
        $highest=$ticks[$length-1]
        $sum=0L
        $end=$length-1
        while ($end -ge 0) {
            $rank=$length-$end
            $time=$ticks[$end]
            $start=$end
            while ($start -gt 0 -and $ticks[$start-1] -eq $time) { $start-- }
            $sum+=($end-$start+1)*$time
            if ($highest -gt 0) {
                $peak=[math]::Round(100.0*$time/$highest,6)
                $share=[math]::Round(100.0*$time/$total,6)
                $cumulative=[math]::Round(100.0*$sum/$total,6)
                $band=if (2L*$time -gt $highest) {'HIGH'} elseif (5L*$time -gt $highest) {'MEDIUM'} else {'LOW'}
            }
            for ($i=$start;$i -le $end;$i++) {
                $row=$records[$index[$i]]
                $row.Rank=$rank
                if ($highest -gt 0) {
                    $row.PeakPercent=$peak
                    $row.ListedPercent=$share
                    $row.CumulativePercent=$cumulative
                    $row.RelativeBand=$band
                }
            }
            $end=$start-1
        }
    }
}

# The native report stores aggregate durations in 100 ns units. DefenderLens
# has already rounded these fields to milliseconds. Reject invalid units in
# saved files before converting, including statistics on rows beyond TopN.
function Read-DefenderRankStatistics {
    param($Fields,$Row,[bool]$Lens)
    foreach ($key in 'MinDuration','AverageDuration','MedianDuration','MaxDuration') {
        $field=$Fields[$key]
        if (-not $field -or $null -eq $field.Value) { continue }
        $value=$field.Value
        if (($value -isnot [long] -and $value -isnot [int] -and
            -not ($Lens -and ($value -is [double] -or $value -is [decimal]))) -or
            $value -lt 0 -or $value -gt 8640000000000L -or ($Lens -and $value -gt 864000000) -or [double]::IsNaN([double]$value)) {
            throw "Invalid $key in saved rankings."
        }
        $ticks=if ($Lens) { [long][math]::Round([double]$value*10000.0) } else { [long]$value }
        if ($ticks -gt $Row.TotalDuration) { throw "$key exceeds aggregate duration." }
        $Row[$key]=$ticks
    }
    foreach ($key in 'AverageDuration','MedianDuration') {
        if ($null -eq $Row[$key]) { continue }
        if (($null -ne $Row['MinDuration'] -and $Row[$key] -lt $Row.MinDuration) -or
            ($null -ne $Row['MaxDuration'] -and $Row[$key] -gt $Row.MaxDuration)) { throw "$key is outside the reported range." }
    }
    if ($null -ne $Row['MinDuration'] -and $null -ne $Row['MaxDuration'] -and $Row.MinDuration -gt $Row.MaxDuration) {
        throw 'Minimum duration exceeds maximum duration.'
    }
}

function Get-DefenderSourceLabel {
    param($Source,[string]$Name,[int]$Limit=256)
    $field=$Source.PSObject.Properties[$Name]
    if (-not $field -or $null -eq $field.Value) { return $null }
    $value=$field.Value
    if ($value -isnot [string] -or $value.Length -gt $Limit -or $value -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') {
        throw "Invalid source label for $Name."
    }
    $value
}
