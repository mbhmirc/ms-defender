# Saved benchmark evidence. Host CPU and memory are evaluated together
# and separately from the wall time of the measured task.
. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function Initialize-BenchmarkWindow {
    $file=Join-Path $PSScriptRoot 'BenchmarkWindow.cs'
    if (Test-DefenderReaderLoaded 'DefenderEvidence.BenchmarkWindow' BenchmarkWindow $file) { return }
    $code=[IO.File]::ReadAllText($file)+(Get-DefenderReaderStamp BenchmarkWindow $file)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        Add-Type -TypeDefinition $code -CompilerOptions '/optimize+' -ErrorAction Stop
    } else {
        $parameters=[System.CodeDom.Compiler.CompilerParameters]::new()
        $parameters.GenerateInMemory=$true
        $parameters.CompilerOptions='/optimize+'
        $parameters.ReferencedAssemblies.AddRange([string[]]@('System.dll','System.Core.dll',[Management.Automation.PSObject].Assembly.Location))
        Add-Type -TypeDefinition $code -CompilerParameters $parameters -ErrorAction Stop
    }
}

function Get-WorkloadHostWindow($Report) {
    $meta=Get-MeasurementField $Report ReportMetadata
    $samples=Get-MeasurementField $Report ResourceSamples
    $summary=Get-MeasurementField $Report ResourceSummary
    $start=Get-MeasurementField $meta RecordingStartUnixMs
    $seconds=Get-ReportNumber (Get-MeasurementField $meta RecordDuration)
    $interval=Get-MeasurementField $meta SampleIntervalSeconds
    $cores=Get-MeasurementField $meta LogicalProcessors
    $reasons=[Collections.Generic.List[string]]::new()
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
    try {
        Initialize-BenchmarkWindow
        $data=[DefenderEvidence.BenchmarkWindow]::Read($samples,$run.StartMs,$run.DurationMs,$run.IntervalMs,$cores,$summary)
    } catch {
        Write-Verbose $_
        $reasons.Add('Unable to verify raw counter observations.')
        $run.Reasons=$reasons.ToArray()
        return $run
    }
    $run.Metrics=$data.Metrics
    $run.JointSamples=$data.JointSamples
    $run.LongestGapMs=$data.LongestGapMs
    $run.CoveragePct=[math]::Round(100.0*$data.CoveredMs/$run.DurationMs,3)
    if ($data.Aggregated) { $reasons.Add('Aggregated readings cannot establish a matched window.') }
    if ($data.Clustered) { $reasons.Add('A reading covers less than half the sampling period.') }
    if ($data.BadClock) { $reasons.Add('Invalid sample order, time or core count.') }
    if ($data.Invalid) { $reasons.Add('Invalid counter type or value.') }
    if ($run.JointSamples -lt 3 -or $data.CoveredMs*10 -lt $run.DurationMs*7) {
        $reasons.Add('Need three paired CPU and RAM readings covering at least 70% of the run.')
    }
    if ($run.LongestGapMs -gt 3*$run.IntervalMs) { $reasons.Add('A gap exceeds three sampling periods.') }
    if ($data.Inconsistent) { $reasons.Add('The host summary disagrees with the original readings.') }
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
