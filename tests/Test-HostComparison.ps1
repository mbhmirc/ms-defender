#Requires -Version 5.1
# Synthetic reports only. Model host-level observations independently of
# elapsed task times, without performing any change to security controls.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-HostResult([bool]$Pass,[string]$Case) {
        if (-not $Pass) {throw "Host comparison failed for $Case"}
        $checks.Add($Case)
    }
    function New-CounterTrial([int]$Offset,[double]$Cpu,[double]$Ram,[int]$Seconds=10,[double]$Defender=10) {
        $start=1735700000000L+$Offset*60000L
        $samples=@(for ($i=1;$i -le $Seconds;$i++) {
            [pscustomobject]@{
                AtMs=$start+$i*1000;HostCpu=$Cpu;HostRam=$Ram;DefenderCpu=$Defender
                EngineCpu=$Defender/2;DefenderMiB=300.0;DefenderIoMiBs=5.0;Cores=8
            }
        })
        [pscustomobject]@{
            ReportMetadata=[ordered]@{
                Kind='Benchmark';ComputerName='Sample';Platform='Windows';LogicalProcessors=8;PowerShellVersion='7.4'
                GeneratedAt='2025-01-01 03:00:00 UTC';RecordingStartUnixMs=$start;RecordDuration=$Seconds
                SampleIntervalSeconds=1;WorkloadId='Offline sample';WorkloadHash=('A'*64);SyntheticWorkload=$false
                Demo=$true;InputCount=2;InputSha256=('B'*64);RealTimeProtection=$true;RealTimeProtectionEnd=$true
            }
            WorkloadMeasurement=[ordered]@{ElapsedMs=@([double]($Seconds*200))*5;Succeeded=$true;Warmup=1}
            PerformanceImpactTable=@()
            ResourceSamples=$samples
            ResourceSummary=(Get-DefenderResourceReview -Samples $samples -IntervalSeconds 1).Summary
        }
    }
    function Compare-CounterTrial($a,$b) { (Get-DefenderVerification $a $b).HostAssessment }
    $a=New-CounterTrial 0 40 60 10 14
    $b=New-CounterTrial 1 32 61 8 8
    $result=Get-DefenderVerification $a $b
    $h=$result.HostAssessment
    Confirm-HostResult ($h.Outcome -ceq 'Better' -and $result.Verdict -ceq 'Faster' -and -not $h.CausationEstablished) 'faster task with lower total CPU'
    Confirm-HostResult ($h.CpuDropPoints -eq 8 -and $h.CpuDropPct -eq 20 -and $h.RamRisePoints -eq 1) 'signed percentage points and relative drop'
    Confirm-HostResult ($h.Before.JointSamples -eq 10 -and $h.After.JointSamples -eq 8 -and $h.After.CoveragePct -eq 100) 'aligned windows'
    $other=$h.Metrics|Where-Object Metric -eq 'OtherCpu'
    Confirm-HostResult ($h.Metrics.Count -eq 7 -and $other.BeforeMean -eq 26 -and $other.AfterMean -eq 24 -and $other.Delta -eq -2) 'paired residual CPU'
    $flat=Compare-CounterTrial $a (New-CounterTrial 2 39 61)
    Confirm-HostResult ($flat.Outcome -ceq 'No clear change' -and $flat.CpuDropPct -eq 2.5) 'down slightly without material change'
    Confirm-HostResult ((Compare-CounterTrial $b $a).Outcome -ceq 'Worse') 'reversed valid pair'
    $trade=Get-DefenderVerification $a (New-CounterTrial 3 28 65 8 3)
    Confirm-HostResult ($trade.Verdict -ceq 'Faster' -and $trade.HostAssessment.Outcome -ceq 'Worse' -and $trade.HostAssessment.TradeOff) 'RAM boundary overrides CPU, timings remain independent'
    $cpu=Get-DefenderVerification $a (New-CounterTrial 4 45 60 8 3)
    Confirm-HostResult ($cpu.HostAssessment.Outcome -ceq 'Worse' -and $cpu.HostAssessment.TradeOff) 'lower Defender CPU alone cannot determine outcome'
    $sameTime=Get-DefenderVerification $a (New-CounterTrial 5 35 64.999)
    Confirm-HostResult ($sameTime.Verdict -ceq 'Inconclusive' -and $sameTime.HostAssessment.Outcome -ceq 'Better') 'host outcome separate from overlapping task durations'
    $x=New-CounterTrial 1 20 60
    Confirm-HostResult ((Compare-CounterTrial $x (New-CounterTrial 2 17 61)).Outcome -ceq 'Better') 'exact relative boundary'
    Confirm-HostResult ((Compare-CounterTrial $x (New-CounterTrial 2 17.001 61)).Outcome -ceq 'No clear change') 'avoid rounding up to relative boundary'
    Confirm-HostResult ((Compare-CounterTrial (New-CounterTrial 1 2 60) (New-CounterTrial 2 1.1 60)).Outcome -ceq 'No clear change') 'relative improvement needs at least one point'
    $zeros=Compare-CounterTrial (New-CounterTrial 1 0 60) (New-CounterTrial 2 0 59)
    Confirm-HostResult ($zeros.Outcome -ceq 'No clear change' -and $null -eq $zeros.CpuDropPct -and ($zeros.Metrics|Where-Object Metric -eq 'OtherCpu').BeforeCount -eq 0) 'zero denominator and inconsistent residual'
    $x=New-CounterTrial 1 25 62
    $x.ResourceSamples[3].HostCpu=90
    $x.ResourceSummary=(Get-DefenderResourceReview -Samples $x.ResourceSamples -IntervalSeconds 1).Summary
    $tail=Compare-CounterTrial $a $x
    $total=$tail.Metrics|Where-Object Metric -eq 'HostCpu'
    Confirm-HostResult ($tail.Outcome -ceq 'Better' -and $tail.TailWorse -and $total.AfterMedian -eq 25 -and $total.AfterP95 -eq 90 -and $total.AfterMean -eq 31.5) 'a lower average can hide a worse tail'
    $tuned=Get-DefenderVerification $a $b -MinCpuImprovementPoints 9 -MinCpuImprovementPct 21 -MaxRamIncreasePoints 4
    Confirm-HostResult ($tuned.HostAssessment.Outcome -ceq 'No clear change' -and $tuned.HostAssessment.Criteria.MinCpuImprovementPoints -eq 9) 'independent user thresholds recorded'
    Confirm-HostResult ((Compare-CounterTrial (New-CounterTrial 0 40 61 8) $b).Outcome -ceq 'Better') 'untouched pair for the broken cases'
    foreach ($case in 'id','name','hash','unmatched','unknownEnd','unprotected','overlap','kind','processor','cadence','clock','duration','tooShort',
        'sparse','gap','same','reordered','before','after','cores','negative','overflow','string','array','boolean','summary','missing','elapsed','missingInputs') {
      foreach ($side in 'Baseline','Current') {
        # Each side is broken in turn against a valid partner. The untouched
        # pair is Better, so a missed problem cannot stay Inconclusive.
        $index=[int]($side -eq 'Current')
        $level=if ($index) {32} else {40}
        $test=New-CounterTrial $index $level 61 8
        $meta=$test.ReportMetadata
        $points=$test.ResourceSamples
        switch ($case) {
            id { $meta.WorkloadId='Other' }
            name { $meta.ComputerName='Other' }
            hash { $meta.WorkloadHash='F'*64 }
            unmatched { $meta.InputSha256='C'*64 }
            unknownEnd { $meta.Remove('RealTimeProtectionEnd') }
            unprotected { $meta.RealTimeProtection=$false }
            overlap { $move=if ($index) {-60000L} else {60000L};$meta.RecordingStartUnixMs+=$move;foreach ($p in $points) {$p.AtMs+=$move} }
            kind { $meta.Kind='History' }
            processor { $meta.LogicalProcessors='8' }
            cadence { $meta.SampleIntervalSeconds=2 }
            clock { $meta.RecordingStartUnixMs='wrong' }
            duration { $meta.RecordDuration=12 }
            tooShort { $test=New-CounterTrial $index $level 61 2 }
            sparse { $test.ResourceSamples=@($points[0,3,7]);$test.ResourceSummary=$null }
            gap { $test=New-CounterTrial $index $level 61 10;$test.ResourceSamples=@($test.ResourceSamples[0,1,2,6,7,8,9]);$test.ResourceSummary=$null }
            same { $points[3].AtMs=$points[2].AtMs }
            reordered { $points[3].AtMs=$points[2].AtMs-1 }
            before { $points[0].AtMs=$meta.RecordingStartUnixMs-1 }
            after { $points[-1].AtMs++ }
            cores { $points[3].Cores=9 }
            negative { $points[0].HostCpu=-2 }
            overflow { $points[0].HostRam=101 }
            string { $points[0].HostCpu='32' }
            array { $points[0].HostRam=@(61) }
            boolean { $points[0].HostRam=$true }
            summary { $test.ResourceSummary.HostCpuMean=60 }
            missing { $test.ResourceSamples=@() }
            elapsed { $test.WorkloadMeasurement.ElapsedMs[0]=10000 }
            missingInputs { $meta.Remove('InputCount');$meta.Remove('InputSha256') }
        }
        $r=if ($index) { Compare-CounterTrial $a $test } else { Compare-CounterTrial $test $b }
        Confirm-HostResult ($r.Outcome -ceq 'Inconclusive' -and $r.Reasons.Count -gt 0 -and $null -eq $r.CpuDropPoints -and
            -not $r.TradeOff -and -not $r.TailWorse) "withhold unsupported comparison $case on $side"
        if ($case -notin 'id','name','hash','unmatched','unprotected','overlap','cadence','missingInputs') {
            # Problems inside one recording name the side they came from.
            $partner=if ($index) {'Baseline'} else {'Current'}
            Confirm-HostResult (@($r.Reasons -like "$side - *").Count -gt 0 -and
                @($r.Reasons -like "$partner - *").Count -eq 0) "name $side as the source of $case"
        }
      }
    }
    # A reading needs positive support within the measured operation.
    $zero=New-CounterTrial 1 40 60 4
    $extra=$zero.ResourceSamples[0].PSObject.Copy()
    $extra.AtMs-=1000
    $extra.HostCpu=0
    $zero.ResourceSamples=@($extra)+$zero.ResourceSamples
    $zero.ResourceSummary=$null
    $answer=Compare-CounterTrial (New-CounterTrial 0 40 60 4) $zero
    Confirm-HostResult ($answer.Outcome -ceq 'Inconclusive' -and $answer.After.JointSamples -eq 4 -and $answer.Metrics[0].AfterMean -eq 40) 'a reading at the window start cannot manufacture a drop'
    $burst=New-CounterTrial 1 40 60 4
    $burst.ResourceSamples[1].AtMs=$burst.ResourceSamples[0].AtMs+1
    $burst.ResourceSamples[1].HostCpu=0
    $burst.ResourceSummary=$null
    $answer=Compare-CounterTrial (New-CounterTrial 0 40 60 4) $burst
    Confirm-HostResult ($answer.Outcome -ceq 'Inconclusive' -and $answer.Metrics[0].AfterMean -gt 39) 'one millisecond is not a full interval'
    $uneven=New-CounterTrial 1 40 60 4
    $uneven.ResourceSamples[0].AtMs-=500
    $uneven.ResourceSamples[0].HostCpu=12
    $uneven.ResourceSummary=$null
    $answer=Compare-CounterTrial (New-CounterTrial 0 40 60 4) $uneven
    Confirm-HostResult ($answer.Outcome -ceq 'No clear change' -and $answer.Metrics[0].AfterMean -eq 36 -and
        $answer.Metrics[0].AfterMedian -eq 40 -and $answer.Metrics[0].AfterP95 -eq 40 -and
        $answer.After.CoveragePct -eq 87.5 -and $answer.Metrics[0].AfterMs -eq 3500) 'use covered time to weight means and percentiles'
    $jitter=New-CounterTrial 1 30 60 14
    $jitter.ResourceSamples[0].AtMs-=500
    $jitter.ResourceSamples[0].HostCpu=99
    $jitter.ResourceSummary=$null
    $answer=Compare-CounterTrial $a $jitter
    Confirm-HostResult ($answer.Outcome -ceq 'Better' -and $answer.Metrics[0].AfterP95 -eq 30 -and $answer.Metrics[0].AfterPeak -eq 99 -and -not $answer.TailWorse) 'brief spike kept in peak, time-weighted P95'
    $tiny=Compare-CounterTrial (New-CounterTrial 0 1e-310 60 4) (New-CounterTrial 1 17 60 4)
    Confirm-HostResult ($tiny.Outcome -ceq 'Worse' -and $null -eq $tiny.CpuDropPct -and $null -eq $tiny.Metrics[0].ChangePct) 'unrepresentable percent is unavailable'
    $trial=New-CounterTrial 1 32 61 8
    $trial.WorkloadMeasurement=@($trial.WorkloadMeasurement)
    Confirm-HostResult ((Compare-CounterTrial $a $trial).Outcome -eq 'Inconclusive') 'reject singleton list standing in for workload'
    foreach ($field in 'WorkloadHash','InputSha256','SyntheticWorkloadMode','PowerShellVersion') {
        $pairA=New-CounterTrial 0 40 60 10
        $pairB=New-CounterTrial 1 32 61 8
        foreach ($part in $pairA,$pairB) {
            switch ($field) {
                SyntheticWorkloadMode { $part.ReportMetadata[$field]=@('Invalid') }
                PowerShellVersion { $part.ReportMetadata.Remove($field) }
                default { $part.ReportMetadata[$field]+=[char]10 }
            }
        }
        Confirm-HostResult ((Compare-CounterTrial $pairA $pairB).Outcome -ceq 'Inconclusive') "invalid benchmark identity $field"
    }
    $slack=New-CounterTrial 1 32 61 3
    $slack.WorkloadMeasurement.ElapsedMs=@(400.0)*5
    Confirm-HostResult ((Compare-CounterTrial $a $slack).Outcome -eq 'Inconclusive') 'timings cannot omit a third of a short recording'
    foreach ($field in 'Count','MedianMs','MadMs','MinimumMs','P95Ms','MaximumMs') {
        $inconsistent=New-CounterTrial 1 32 61 8
        $inconsistent.WorkloadMeasurement[$field]=50
        $m=Get-DefenderVerification $a $inconsistent
        Confirm-HostResult ($m.HostAssessment.Outcome -ceq 'Inconclusive' -and $m.Verdict -ceq 'Inconclusive') "contradictory timing summary $field"
    }
    $limited=New-CounterTrial 1 32 61 8
    for ($i=0;$i -lt 6;$i++) {$limited.ResourceSamples[$i].EngineCpu=$null}
    $m=(Compare-CounterTrial $a $limited).Metrics|Where-Object Metric -eq 'EngineCpu'
    Confirm-HostResult ($m.AfterCount -eq 2 -and $m.AfterMs -eq 2000 -and $null -eq $m.Delta -and $null -eq $m.ChangePct) 'report sparse optional counter, withhold its trend'
    foreach ($case in 'rollup','span','multiple','badLast','badCount','badCounter') {
        $summary=New-CounterTrial 1 32 61 8
        $p=$summary.ResourceSamples[0]
        $last=$p.AtMs
        $count=1
        switch ($case) {
            rollup { $count=2; $last+=20000 }
            span { $last+=200 }
            multiple { $count=3 }
            badLast { $last=@($last) }
            badCount { $count='1' }
            badCounter { $p|Add-Member NoteProperty DefenderCpuSamples 4 }
        }
        $p|Add-Member NoteProperty Readings $count
        $p|Add-Member NoteProperty LastAtMs $last
        $m=Compare-CounterTrial $a $summary
        Confirm-HostResult ($m.Outcome -ceq 'Inconclusive' -and $null -eq $m.Metrics[0].Delta) "reject aggregated evidence $case"
    }
    $marked=New-CounterTrial 1 32 61 8
    $p=$marked.ResourceSamples[0]
    $p|Add-Member NoteProperty Readings 1
    $p|Add-Member NoteProperty LastAtMs $p.AtMs
    Confirm-HostResult ((Compare-CounterTrial $a $marked).Outcome -eq 'Better') 'single point carries one original reading'
    $dictionary=New-CounterTrial 1 32 61 8
    $dictionary.ResourceSamples=@(foreach($row in $dictionary.ResourceSamples) {
        $map=[ordered]@{}
        foreach ($field in $row.PSObject.Properties) { $map[$field.Name]=$field.Value }
        $map
    })
    $d=Compare-CounterTrial $a $dictionary
    Confirm-HostResult ($d.Outcome -ceq 'Better' -and $d.Metrics.Count -eq 7) 'typed ordered dictionary samples'
    $dictionary.ResourceSamples[0].HostRam=@(61)
    Confirm-HostResult ((Compare-CounterTrial $a $dictionary).Outcome -eq 'Inconclusive') 'dictionary sample preserves arrays'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[2].PSObject.Properties.Remove('EngineCpu')
    $counter.ResourceSamples[2]|Add-Member NoteProperty enginecpu 3
    $e=Compare-CounterTrial $a $counter
    Confirm-HostResult ($e.Metrics[4].AfterCount -eq 7) 'no case-folded counter additions unsupported in the browser'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[1].HostCpu=[double]::NaN
    Confirm-HostResult ((Compare-CounterTrial $a $counter).Outcome -eq 'Inconclusive') 'reject non-finite counter'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[1].AtMs=[decimal]$counter.ResourceSamples[1].AtMs+0.1D
    Confirm-HostResult ((Compare-CounterTrial $a $counter).Outcome -eq 'Inconclusive') 'reject fractional clock'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[1]=$null
    Confirm-HostResult ((Compare-CounterTrial $a $counter).Outcome -eq 'Inconclusive') 'reject null record'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[1].DefenderCpu=[double]::PositiveInfinity
    Confirm-HostResult ((Compare-CounterTrial $a $counter).Outcome -eq 'Inconclusive') 'reject infinite counter'
    $counter=New-CounterTrial 1 32 61 8
    $counter.ResourceSamples[1].DefenderMiB=9007199254740992L
    Confirm-HostResult ((Compare-CounterTrial $a $counter).Outcome -eq 'Inconclusive') 'reject value beyond interoperable numeric range'
    $contradiction=New-CounterTrial 1 32 61 8
    foreach ($row in $contradiction.ResourceSamples) { $row|Add-Member NoteProperty DefenderCpuSamples 0 }
    $m=Compare-CounterTrial $a $contradiction
    Confirm-HostResult ($m.Outcome -eq 'Inconclusive' -and $null -eq $m.Metrics[2].Delta -and $m.Metrics[3].AfterCount -eq 0) 'declared missing process counter cannot drive residuals'
    $empty=New-CounterTrial 1 32 61 8
    foreach ($row in $empty.ResourceSamples) {
        $row|Add-Member NoteProperty DefenderCpuSamples 0
        $row.DefenderCpu=$null
    }
    $m=Compare-CounterTrial $a $empty
    Confirm-HostResult ($m.Outcome -eq 'Better' -and $m.Metrics[2].AfterCount -eq 0 -and $m.Metrics[3].AfterCount -eq 0) 'explicit missing optional process counter'
    $falsePositive=New-CounterTrial 1 32 61 8
    $falsePositive.ResourceSamples[0].DefenderCpu=$null
    $falsePositive.ResourceSamples[0]|Add-Member NoteProperty DefenderCpuSamples 1
    Confirm-HostResult ((Compare-CounterTrial $a $falsePositive).Outcome -eq 'Inconclusive') 'stated observation requires a reading'
    $untracked=New-CounterTrial 0 40 60
    $second=New-CounterTrial 2 32 60 8
    foreach($d in $untracked,$second){$d.ReportMetadata.Remove('InputCount');$d.ReportMetadata.Remove('InputSha256')}
    $v=Get-DefenderVerification $untracked $second
    Confirm-HostResult ($v.HostAssessment.Outcome -ceq 'Inconclusive' -and $v.Verdict -ceq 'Faster') 'undeclared task inputs cannot establish host equivalence'
    $partial=New-CounterTrial 1 28 62 8
    $partial.ResourceSamples[3].HostRam=$null
    $partial.ResourceSamples[5].HostCpu=$null
    $partial.ResourceSummary=(Get-DefenderResourceReview -Samples $partial.ResourceSamples -IntervalSeconds 1).Summary
    $p=Compare-CounterTrial $a $partial
    Confirm-HostResult ($p.Outcome -ceq 'Better' -and $p.After.JointSamples -eq 6 -and $p.After.CoveragePct -eq 75) 'paired coverage excludes either missing counter'
    $partial.ResourceSamples[2].HostRam=$null
    $partial.ResourceSummary=(Get-DefenderResourceReview -Samples $partial.ResourceSamples -IntervalSeconds 1).Summary
    Confirm-HostResult ((Compare-CounterTrial $a $partial).Outcome -ceq 'Inconclusive') 'joint coverage below threshold'
    $partial.ResourceSamples[2].HostRam=62
    $partial.ResourceSamples[3].HostRam=62
    $partial.ResourceSamples[5].HostCpu=28
    $partial.ResourceSamples[5].DefenderCpu=$null
    $partial.ResourceSummary=(Get-DefenderResourceReview -Samples $partial.ResourceSamples -IntervalSeconds 1).Summary
    $p=Compare-CounterTrial $a $partial
    Confirm-HostResult ($p.Outcome -ceq 'Better' -and ($p.Metrics|Where-Object Metric -eq 'OtherCpu').AfterCount -eq 7) 'optional Defender counter gaps do not turn into zeroes'
    $folder=[IO.Directory]::CreateDirectory((Join-Path $Root ('host-'+[guid]::NewGuid().ToString('N')))).FullName
    $bad=New-CounterTrial 5 24 60
    $bad.ResourceSamples=$bad.ResourceSamples[0..1]
    $bad.ResourceSummary=(Get-DefenderResourceReview -Samples $bad.ResourceSamples -IntervalSeconds 1).Summary
    $trials=@($a,$b,(New-CounterTrial 3 28 65 8 3),$x,$bad,$zero,$burst,$uneven,$jitter,$slack,$inconsistent,$limited,$summary,$marked,$contradiction,$empty,$falsePositive)
    $reports=@(foreach($trial in $trials){
        $run=Save-DefenderReport $trial $folder 'HostTrial'
        $run.JsonReport
    })
    $html=Join-Path $Root 'host-outcomes.html'
    Export-MsDefenderDashboard -ReportPath $reports -OutputPath $html -Force | Out-Null
    $dest=Join-Path $folder 'pairs'
    Compare-MsDefenderPerformanceReport -BaselineReport $reports[0] -CurrentReport $reports[1] -OutputPath $dest -NoOpenReport -MinCpuImprovementPoints 9 -MinCpuImprovementPct 21 -MaxRamIncreasePoints 4 6>$null
    $cmp=Get-ChildItem -LiteralPath $dest -Filter '*.json'|Select-Object -First 1
    $pair=(Get-Content -LiteralPath $cmp.FullName -Raw -Encoding utf8|ConvertFrom-Json).Verification.HostAssessment
    Confirm-HostResult ($pair.Outcome -ceq 'No clear change' -and $pair.Metrics.Count -eq 7 -and $pair.Before.JointSamples -eq 10) 'saved comparison includes evidence'
    [IO.File]::Copy([IO.Path]::ChangeExtension($cmp.FullName,'html'),(Join-Path $Root 'host-criteria.html'),$true)
    $xlsx=Export-MsDefenderWorkbook -ReportPath $reports -OutputPath (Join-Path $folder 'host.xlsx') -MinCpuImprovementPoints 9 -MinCpuImprovementPct 21 -MaxRamIncreasePoints 4
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($xlsx.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try{
        $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
        try {$names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name)} finally {$reader.Dispose()}
        Confirm-HostResult ($names -contains 'BenchmarkWindows' -and $names -contains 'BenchmarkChanges') 'counter coverage and changes in workbook'
        $id=[array]::IndexOf($names,'BenchmarkChanges')+1
        $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$id.xml").Open())
        try { $records=([xml]$reader.ReadToEnd()).worksheet.sheetData.row } finally { $reader.Dispose() }
        $columns=@($records[0].c | ForEach-Object {$_.is.t.InnerText})
        $sample=$records[1].c
        $result=$sample[[array]::IndexOf($columns,'Outcome')].is.t.InnerText
        $points=$sample[[array]::IndexOf($columns,'MinCpuImprovementPoints')].v
        $pct=$sample[[array]::IndexOf($columns,'MinCpuImprovementPct')].v
        $ram=$sample[[array]::IndexOf($columns,'MaxRamIncreasePoints')].v
        Confirm-HostResult ($result -ceq 'No clear change' -and $points -eq '9' -and $pct -eq '21' -and $ram -eq '4') 'Excel reproduces saved custom thresholds'
    } finally {$zip.Dispose()}
    Write-Host "[PASS] $($checks.Count) matched host CPU, memory, coverage and trade-off checks."
} $OutputRoot
