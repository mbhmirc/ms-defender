# Saved benchmark evidence. Host CPU and memory are evaluated together
# and separately from the wall time of the measured task.
function Get-WorkloadHostWindow($Report) {
    $meta=Get-MeasurementField $Report ReportMetadata
    $samples=Get-MeasurementField $Report ResourceSamples
    $summary=Get-MeasurementField $Report ResourceSummary
    $start=Get-MeasurementField $meta RecordingStartUnixMs
    $seconds=Get-ReportNumber (Get-MeasurementField $meta RecordDuration)
    $interval=Get-MeasurementField $meta SampleIntervalSeconds
    $cores=Get-MeasurementField $meta LogicalProcessors
    $reasons=[Collections.Generic.List[string]]::new()
    $keys='HostCpu','HostRam','DefenderCpu','OtherCpu','EngineCpu','DefenderMiB','DefenderIoMiBs'
    $fields=@{}
    $weights=@{}
    foreach ($key in $keys) {
        $fields[$key]=[Collections.Generic.List[double]]::new()
        $weights[$key]=[Collections.Generic.List[long]]::new()
    }
    $run=[pscustomobject]@{
        StartMs=$null;DurationMs=$null;IntervalMs=$null;Readings=0;JointSamples=0;CoveragePct=$null;LongestGapMs=$null
        Reasons=@();Metrics=@();Ready=$false
    }
    $version=Get-MeasurementField $meta PowerShellVersion
    if ($version -isnot [string] -or -not $version.Trim()) { $reasons.Add('Missing PowerShell version.') }
    $protection=Get-MeasurementField $meta RealTimeProtectionEnd
    if (-not [object]::Equals((Get-MeasurementField $meta Kind),'Benchmark') -or
        $protection -isnot [bool] -or -not $protection) { $reasons.Add('Need a benchmark with protection verified at the end.') }
    if (-not (Test-MeasurementInteger $start 1 253402300799999) -or
        -not (Test-MeasurementInteger $interval 1 3600) -or -not (Test-MeasurementInteger $cores 1) -or
        $null -eq $seconds -or $seconds -le 0 -or $seconds -gt 253402300799 -or
        $samples -isnot [array] -or $samples.Count -gt 100000) {
        $reasons.Add('Need the original clock, sampling interval and raw readings.')
        $run.Reasons=$reasons.ToArray()
        return $run
    }
    $run.StartMs=[long]$start
    $run.IntervalMs=[long]$interval*1000
    $run.DurationMs=[long][math]::Floor(1000.0*[double]$seconds+0.5)
    $run.Readings=$samples.Count
    $end=$start+$run.DurationMs
    $measurement=Get-MeasurementField $Report WorkloadMeasurement
    $times=Get-MeasurementField $measurement ElapsedMs
    $timings=Get-DefenderTimingSummary $times
    if ($timings) {
        if (-not (Test-MeasurementSummary $measurement $timings)) { $reasons.Add('The timing summary disagrees with the original repetitions.') }
        $sum=0.0
        foreach ($time in $times) { $sum+=[double]$time }
        if ($sum -gt $run.DurationMs+2 -or $run.DurationMs-$sum -gt [math]::Max(2.0,[math]::Min(1000.0,0.05*$run.DurationMs))) {
            $reasons.Add('The task times do not fit the sampling window.')
        }
    } else { $reasons.Add('No complete set of timed repetitions.') }
    if ($run.DurationMs -lt 1 -or $end -gt 253402300799999L) {
        $reasons.Add('Invalid recording window.')
        $run.Reasons=$reasons.ToArray()
        return $run
    }
    $previous=$null
    $lastJoint=$start
    $covered=0L
    $gap=0L
    $rawCounts=@{HostCpu=0;HostRam=0}
    $rawSums=@{HostCpu=0.0;HostRam=0.0}
    $rawPeaks=@{HostCpu=0.0;HostRam=0.0}
    $limits=@{HostCpu=100;HostRam=100;DefenderCpu=100;EngineCpu=100;DefenderMiB=9007199254740991L;DefenderIoMiBs=9007199254740991L}
    $sampleKeys='HostCpu','HostRam','DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs'
    $invalid=$badClock=$clustered=$aggregated=$false
    $values=@{}
    $types=@([int],[long],[double],[decimal])
    # Preserve the shape and type of every field. Avoid a PowerShell command
    # pipeline per scalar in the hot loop over up to 100,000 samples.
    foreach ($point in $samples) {
        if ($null -eq $point -or $point -is [array]) { $badClock=$true;continue }
        $dictionary=$point -is [Collections.IDictionary]
        if ($dictionary) {
            $at=$point['AtMs']
            $n=$point['Cores']
            $marked=$point.Contains('Readings') -or $point.Contains('LastAtMs') -or $point.Contains('DefenderCpuSamples')
        } else {
            $properties=$point.PSObject.Properties
            if ($null -eq $properties['AtMs'] -or $null -eq $properties['Cores']) { $badClock=$true;continue }
            $at=$point.AtMs
            $n=$point.Cores
            $marked=$null -ne $properties['Readings'] -or $null -ne $properties['LastAtMs'] -or $null -ne $properties['DefenderCpuSamples']
        }
        if ($null -eq $at -or $null -eq $n -or $at.GetType() -notin $types -or $n.GetType() -notin $types -or
            $at -lt $start -or $at -gt $end -or $at -ne [math]::Floor([double]$at) -or [double]::IsNaN($at) -or
            $n -ne $cores -or ($null -ne $previous -and $at -le $previous)) { $badClock=$true;continue }
        $previous=$at
        if ($marked) {
            $list=Get-MeasurementField $point Readings
            $last=Get-MeasurementField $point LastAtMs
            $count=Get-MeasurementField $point DefenderCpuSamples
            if (($null -ne $list -and -not (Test-MeasurementInteger $list 1 1)) -or
                ($null -ne $last -and -not (Test-MeasurementInteger $last $at $at)) -or
                ($null -ne $count -and -not (Test-MeasurementInteger $count 0 1))) { $aggregated=$true;continue }
        }
        $values.Clear()
        foreach ($key in $sampleKeys) {
            if ($dictionary) { $value=$point[$key] }
            else {
                $property=$properties[$key]
                if ($null -eq $property) { continue }
                $value=$property.Value
            }
            if ($null -eq $value) {continue}
            if ($value.GetType() -notin $types -or $value -lt 0 -or $value -gt $limits[$key] -or [double]::IsNaN($value)) {
                $invalid=$true;continue
            }
            $num=[double]$value
            $values[$key]=$num
            if ($rawCounts.ContainsKey($key)) {
                $rawCounts[$key]++
                $rawSums[$key]+=$num
                if ($num -gt $rawPeaks[$key]) { $rawPeaks[$key]=$num }
            }
        }
        if (-not $values.ContainsKey('HostCpu') -or -not $values.ContainsKey('HostRam')) {continue}
        if ($values.ContainsKey('DefenderCpu') -and $values.DefenderCpu -le $values.HostCpu) {
            $values.OtherCpu=$values.HostCpu-$values.DefenderCpu
        }
        # A reading covers up to one preceding sample period. Adjacent
        # readings cannot both claim the same milliseconds.
        $distance=[long]$at-[long]$lastJoint
        $span=[math]::Min([long]$run.IntervalMs,$distance)
        if (2*$span -lt $run.IntervalMs) { $clustered=$true }
        if ($span -le 0) {continue}
        foreach ($key in $values.Keys) {
            $fields[$key].Add($values[$key])
            $weights[$key].Add($span)
        }
        $covered+=$span
        $gap=[math]::Max($gap,$distance)
        $lastJoint=$at
        $run.JointSamples++
    }
    if ($aggregated) { $reasons.Add('Aggregated readings cannot establish a matched window.') }
    if ($clustered) { $reasons.Add('A reading covers less than half the sampling period.') }
    if ($badClock) { $reasons.Add('Invalid sample order, time or core count.') }
    if ($invalid) { $reasons.Add('Invalid counter type or value.') }
    $run.LongestGapMs=[math]::Max($gap,([long]$end-[long]$lastJoint))
    $run.CoveragePct=[math]::Round(100.0*$covered/$run.DurationMs,3)
    if ($run.JointSamples -lt 3 -or $covered*10 -lt $run.DurationMs*7) {
        $reasons.Add('Need three paired CPU and RAM readings covering at least 70% of the run.')
    }
    if ($run.LongestGapMs -gt 3*$run.IntervalMs) { $reasons.Add('A gap exceeds three sampling periods.') }
    if ($null -ne $summary) {
        $reported=Get-MeasurementField $summary Count
        $consistent=(Test-MeasurementInteger $reported 0) -and $reported -eq $run.Readings
        foreach ($key in 'HostCpu','HostRam') {
            $reported=Get-MeasurementField $summary ($key+'Samples')
            if (-not (Test-MeasurementInteger $reported 0) -or $reported -ne $rawCounts[$key]) { $consistent=$false;continue }
            if ($reported) {
                $observed=$rawSums[$key]/$reported
                $mean=Get-ReportNumber (Get-MeasurementField $summary ($key+'Mean'))
                $peak=Get-ReportNumber (Get-MeasurementField $summary ($key+'Peak'))
                if ($null -eq $mean -or $null -eq $peak -or [math]::Abs($mean-$observed) -gt 0.000500001 -or
                    [math]::Abs($peak-$rawPeaks[$key]) -gt 0.000500001) { $consistent=$false }
            }
        }
        if (-not $consistent) { $reasons.Add('The host summary disagrees with the original readings.') }
    }
    $run.Metrics=@(foreach ($key in $keys) {
        $values=$fields[$key].ToArray()
        $spans=$weights[$key].ToArray()
        $count=$values.Length
        $total=0L
        $mean=$median=$p95=$peak=$null
        if ($count) {
            $sum=0.0
            for ($i=0;$i -lt $count;$i++) {
                $sum+=$values[$i]*$spans[$i]
                $total+=$spans[$i]
            }
            $mean=$sum/$total
            [array]::Sort($values,$spans)
            # Treat each supported millisecond as one observation. For
            # even support, average the middle two. P95 uses nearest rank.
            $seen=0L
            for ($i=0;$i -lt $count;$i++) {
                $seen+=$spans[$i]
                if ($null -eq $median -and $seen*2 -ge $total) {
                    $median=$values[$i]
                    if ($seen*2 -eq $total) { $median+=($values[$i+1]-$median)/2 }
                }
                if ($seen*20 -ge $total*19) { $p95=$values[$i];break }
            }
            $peak=$values[-1]
        }
        [pscustomobject]@{Metric=$key;Count=$count;CoveredMs=$total;Mean=$mean;Median=$median;P95=$p95;Peak=$peak}
    })
    $run.Reasons=$reasons.ToArray()
    $run.Ready=-not $reasons.Count
    return $run
}

# Compare full precision values. A rounded label near a boundary must not
# silently change the classification.
function Get-HostImpactResult([double]$OldCpu,[double]$NewCpu,[double]$OldRam,[double]$NewRam,$Criteria) {
    $drop=$OldCpu-$NewCpu
    $rise=$NewRam-$OldRam
    $relative=if ($OldCpu -gt 0) {100*$drop/$OldCpu} else {$null}
    if ($null -ne $relative -and [double]::IsInfinity($relative)) { $relative=$null }
    $eps=1e-10
    $absolute=$drop+$eps -ge $Criteria.MinCpuImprovementPoints
    $proportional=$OldCpu -gt 0 -and $drop+$eps -ge 1 -and $relative+$eps -ge $Criteria.MinCpuImprovementPct
    $cpuWorse=-$drop+$eps -ge $Criteria.MinCpuImprovementPoints
    $ramWorse=$rise+$eps -ge $Criteria.MaxRamIncreasePoints
    $outcome=if ($cpuWorse -or $ramWorse) { 'Worse' } elseif ($absolute -or $proportional) { 'Better' } else { 'No clear change' }
    [pscustomobject]@{
        Outcome=$outcome;CpuDropPoints=$drop;CpuDropPct=$relative;RamRisePoints=$rise
        AbsoluteDrop=$absolute;RelativeDrop=$proportional;CpuWorse=$cpuWorse;RamWorse=$ramWorse
    }
}

function Get-WorkloadHostAssessment($Baseline,$Current,[bool]$Matched,[string]$InputStatus,[string]$Timing,$Criteria,$a,$b) {
    if ($null -eq $a) { $a=Get-WorkloadHostWindow $Baseline }
    if ($null -eq $b) { $b=Get-WorkloadHostWindow $Current }
    $reasons=[Collections.Generic.List[string]]::new()
    if (-not $Matched) { $reasons.Add('Workload, environment or timing checks failed.') }
    if ($InputStatus -ne 'Matched') { $reasons.Add('Need matching declared workload inputs.') }
    foreach ($reason in $a.Reasons) { $reasons.Add('Baseline - '+$reason) }
    foreach ($reason in $b.Reasons) { $reasons.Add('Current - '+$reason) }
    if ($a.Ready -and $b.Ready) {
        if ($a.IntervalMs -ne $b.IntervalMs) { $reasons.Add('Sampling periods differ.') }
        if ($a.StartMs -lt $b.StartMs+$b.DurationMs -and $b.StartMs -lt $a.StartMs+$a.DurationMs) { $reasons.Add('Recording windows overlap.') }
    }
    $status='Inconclusive'
    $result=$null
    $tail=$false
    if (-not $reasons.Count) {
        $result=Get-HostImpactResult $a.Metrics[0].Mean $b.Metrics[0].Mean $a.Metrics[1].Mean $b.Metrics[1].Mean $Criteria
        $status=$result.Outcome
        $tail=$b.Metrics[0].P95-$a.Metrics[0].P95+1e-10 -ge $Criteria.MinCpuImprovementPoints -or
            $b.Metrics[1].P95-$a.Metrics[1].P95+1e-10 -ge $Criteria.MaxRamIncreasePoints
    }
    $metrics=@(if ($a.Metrics.Count -and $b.Metrics.Count) {
        for ($i=0;$i -lt $a.Metrics.Count;$i++) {
            $left=$a.Metrics[$i]
            $right=$b.Metrics[$i]
            $change=$pct=$null
            if ($result -and $left.Count -ge 3 -and $right.Count -ge 3 -and
                $left.CoveredMs*10 -ge $a.DurationMs*7 -and $right.CoveredMs*10 -ge $b.DurationMs*7) {
                $change=$right.Mean-$left.Mean
                if ($left.Mean -gt 0) {
                    $pct=100*$change/$left.Mean
                    if ([double]::IsInfinity($pct)) { $pct=$null }
                }
            }
            [pscustomobject]@{
                Metric=$left.Metric;BeforeCount=$left.Count;AfterCount=$right.Count;BeforeMean=$left.Mean;AfterMean=$right.Mean
                BeforeMs=$left.CoveredMs;AfterMs=$right.CoveredMs
                Delta=$change;ChangePct=$pct;BeforeMedian=$left.Median;AfterMedian=$right.Median
                BeforeP95=$left.P95;AfterP95=$right.P95;BeforePeak=$left.Peak;AfterPeak=$right.Peak
            }
        }
    })
    # Use copies here so workbook export can reuse the same parsed windows.
    $a=$a | Select-Object -Property * -ExcludeProperty Metrics
    $b=$b | Select-Object -Property * -ExcludeProperty Metrics
    [pscustomobject]@{
        Outcome=$status;Reasons=$reasons.ToArray();Criteria=$Criteria;Before=$a;After=$b;Metrics=$metrics
        CpuDropPoints=Get-Prop $result CpuDropPoints;CpuDropPct=Get-Prop $result CpuDropPct;RamRisePoints=Get-Prop $result RamRisePoints
        AbsoluteDrop=Get-Prop $result AbsoluteDrop;RelativeDrop=Get-Prop $result RelativeDrop
        CpuWorse=Get-Prop $result CpuWorse;RamWorse=Get-Prop $result RamWorse;TailWorse=$tail
        TradeOff=($status -eq 'Better' -and $Timing -eq 'Slower') -or ($status -eq 'Worse' -and $Timing -eq 'Faster')
        CausationEstablished=$false
    }
}
