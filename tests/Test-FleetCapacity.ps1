#Requires -Version 5.1
# No network or administration privileges. Every worker and reading below is fabricated.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$OutputRoot)
    $checks=[Collections.Generic.List[string]]::new()
    function Assert-FleetValue([bool]$Pass,[string]$Title) {
        if (-not $Pass) {throw "Fleet evidence failed for $Title"}
        $checks.Add($Title)
    }
    function New-CapacityReport([string]$Name,[double]$Av=10,[double]$Total=50,[int]$N=10) {
        $base=1710000000000L
        $samples=@(for ($j=1;$j -le $N;$j++) {
            $groups=@(
                [pscustomobject]@{Group='Defender';Cpu=$Av;MiB=300.0;IoMiBs=5.0;Count=2}
                [pscustomobject]@{Group='Office';Cpu=($Total-$Av)*.6;MiB=400.0;IoMiBs=3.0;Count=1}
                [pscustomobject]@{Group='Browsers';Cpu=($Total-$Av)*.4;MiB=500.0;IoMiBs=2.0;Count=5}
            )
            $processes=@(
                [pscustomobject]@{Name='MsMpEng';Group='Defender';Cpu=$Av*.8;MiB=250.0;IoMiBs=4.0;Count=1}
                [pscustomobject]@{Name='MpCmdRun';Group='Defender';Cpu=$Av*.2;MiB=50.0;IoMiBs=1.0;Count=1}
                [pscustomobject]@{Name='office-demo';Group='Office';Cpu=($Total-$Av)*.6;MiB=400.0;IoMiBs=3.0;Count=1}
                [pscustomobject]@{Name='browser-demo';Group='Browsers';Cpu=($Total-$Av)*.4;MiB=500.0;IoMiBs=2.0;Count=5}
            )
            [pscustomobject]@{
                AtMs=$base+1000L*$j;Cores=8;HostCpu=$Total;HostRam=50;DefenderCpu=$Av;DefenderMiB=300
                EngineCpu=$Av*.8;DefenderIoMiBs=5;ObserverCpu=0.1;Groups=$groups;Processes=$processes
            }
        })
        [pscustomobject]@{
            ReportMetadata=[pscustomobject]@{ComputerName=$Name;Kind='Resource';GeneratedAt='2024-03-09 16:00:10 UTC';RecordingStartUnixMs=$base
                RecordDuration=$N;SampleIntervalSeconds=1;LogicalProcessors=8;RealTimeProtection=$true;ProcessBreakdown=$true}
            PerformanceImpactTable=@()
            ResourceSamples=$samples
            ResourceSummary=(Get-DefenderResourceReview -Samples $samples -IntervalSeconds 1).Summary
        }
    }
    function Read-Capacity($doc) { (Get-DefenderFleetProfile @($doc) 15).Workers[0] }
    $a=New-CapacityReport 'Only'
    $worker=Read-Capacity $a
    $s=$worker.Summary
    Assert-FleetValue ($s.State -ceq 'Measured' -and $s.Input -eq 1 -and $s.Latest -and $s.Host -ceq 'Only') 'source identity'
    Assert-FleetValue ($s.Attention -ceq 'Review' -and $s.CpuSharePct -eq 20 -and $s.CoveragePct -eq 100) 'share of busy host, separate from capacity'
    Assert-FleetValue ($s.HostCpu -eq 50 -and $s.DefenderCpu -eq 10 -and $s.DefenderP95 -eq 10 -and $s.DefenderPeak -eq 10) 'host and Defender CPU measures'
    Assert-FleetValue ($s.CpuCores -eq .8 -and $s.RestPerDefender -eq 4 -and $s.ObserverCpu -eq .1 -and $s.UnassignedCpu -eq 0) 'capacity and accounting'
    Assert-FleetValue ($s.DefenderMiB -eq 300 -and $s.MemorySharePct -eq 25 -and $s.DefenderIoMiBs -eq 5 -and $s.IoSharePct -eq 50) 'shares in observed process totals'
    Assert-FleetValue ($s.Leader -ceq 'office-demo' -and $s.LeaderCpu -eq 24 -and $s.DefenderRank -eq 3) 'complete process ranks'
    Assert-FleetValue ($worker.Groups.Count -eq 3 -and $worker.Processes.Count -eq 4 -and $worker.Timeline.Count -eq 10) 'drill down'
    $cat=$worker.Groups|Where-Object Group -eq Office
    Assert-FleetValue ($cat.Cpu -eq 24 -and $cat.CpuSharePct -eq 48 -and $cat.CpuCores -eq 1.92 -and $cat.IoSharePct -eq 30 -and $cat.InstancesPeak -eq 1) 'category accounting'
    $proc=$worker.Processes|Where-Object Name -eq browser-demo
    Assert-FleetValue ($proc.Cpu -eq 16 -and $proc.CpuSharePct -eq 32 -and $proc.Rank -eq 2 -and $proc.InstancesPeak -eq 5 -and $proc.P95 -eq 16) 'family accounting'
    Assert-FleetValue ($worker.Timeline[0].AtMs -eq 1710000001000L -and $worker.Timeline[0].CpuSharePct -eq 20 -and $worker.Timeline[0].Office -eq 24 -and $null -eq $worker.Timeline[0].FSLogix) 'timeline preserves absent groups'
    $x=New-CapacityReport 'wide' 6 40
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.Attention -eq 'Review' -and $s.CpuSharePct -eq 15) 'inclusive threshold'
    $s=(Read-Capacity (New-CapacityReport 'edge' 5.999 40)).Summary
    Assert-FleetValue ($s.Attention -eq 'Within limit' -and $s.CpuSharePct -lt 15) 'display rounding cannot trigger'
    $s=(Read-Capacity (New-CapacityReport 'zero' 0 0)).Summary
    Assert-FleetValue ($s.Attention -eq 'Insufficient data' -and $null -eq $s.CpuSharePct -and $null -eq $s.RestPerDefender -and $s.DefenderCpu -eq 0) 'no denominator'
    $s=(Read-Capacity (New-CapacityReport 'idle' 0 30)).Summary
    Assert-FleetValue ($s.CpuSharePct -eq 0 -and $null -eq $s.RestPerDefender -and $s.Attention -eq 'Within limit') 'known engine idle'
    $x=New-CapacityReport 'absent'
    foreach ($pt in $x.ResourceSamples) {
        $pt.Groups=@()
        $pt.Processes=@()
        $pt|Add-Member NoteProperty Top @([pscustomobject]@{Name='estimated-only';Group='Other';Cpu=10})
    }
    $w=Read-Capacity $x
    Assert-FleetValue ($null -eq $w.Summary.Leader -and $null -eq $w.Summary.DefenderRank -and $w.Processes.Count -eq 0 -and
        $null -eq $w.Summary.MemorySharePct -and $null -eq $w.Summary.IoSharePct) 'a short top list cannot prove rank or share'
    $x=New-CapacityReport 'partial'
    for ($i=0;$i -lt 4;$i++) { $x.ResourceSamples[$i].HostCpu=$null }
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -eq 'Partial' -and $s.Attention -eq 'Insufficient data' -and $s.Pairs -eq 6 -and $s.CoveragePct -eq 60 -and $null -eq $s.CpuSharePct) 'coverage below 70 percent'
    $x=New-CapacityReport 'limited'
    foreach ($k in 1,3,7) { $x.ResourceSamples[$k].HostCpu=$null }
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -eq 'Measured' -and $s.CoveragePct -eq 70 -and $s.CpuSharePct -eq 20) '70 percent with short gaps'
    $x=New-CapacityReport 'unbalanced'
    $x.ResourceSamples[0].HostCpu=5
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.Incompatible -eq 1 -and $w.Summary.Pairs -eq 9 -and $null -eq $w.Timeline[0].CpuSharePct) 'different counter clocks cannot yield over 100 percent'
    $x=New-CapacityReport 'unknown'
    foreach ($pt in $x.ResourceSamples) {
        $pt.Groups[1].IoMiBs=$null;$pt.Groups[1].MiB=$null
    }
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -eq 'Measured' -and $null -eq $s.IoSharePct -and $null -eq $s.MemorySharePct -and $s.DefenderMiB -eq 300) 'independent denominators'
    $x=New-CapacityReport 'older'
    $x.ResourceSamples=@()
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -ceq 'Unavailable' -and $null -eq $s.DefenderCpu -and $null -eq $s.CpuSharePct) 'never manufacture a trend from a recorded mean'
    foreach ($case in 'order','count','cores','clock','interval','type','invalid','aggregate','duration','null') {
        $x=New-CapacityReport 'invalid'
        $pt=$x.ResourceSamples[1]
        switch ($case) {
            order { $pt.AtMs--;$pt.AtMs-=1000 }
            count { $pt|Add-Member NoteProperty DefenderCpuSamples 0 }
            cores { $pt.Cores=12 }
            clock { $pt.AtMs=1 }
            interval { $x.ReportMetadata.SampleIntervalSeconds=0 }
            type { $pt.HostCpu=@(50) }
            invalid { $pt.DefenderCpu='10' }
            aggregate { $pt|Add-Member NoteProperty Readings 4 }
            duration { $x.ReportMetadata.RecordDuration=0 }
            null { $x.ResourceSamples[1]=$null }
        }
        $s=(Read-Capacity $x).Summary
        Assert-FleetValue ($s.State -ne 'Measured' -and $s.Attention -eq 'Insufficient data' -and $null -eq $s.CpuSharePct) "withhold invalid $case"
    }
    # Leave out one early or clustered reading, not the whole host.
    $x=New-CapacityReport 'early'
    $x.ResourceSamples[0].AtMs=$x.ReportMetadata.RecordingStartUnixMs-5
    $x.ResourceSamples[0].DefenderCpu=50;$x.ResourceSamples[0].HostCpu=100
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.State -eq 'Measured' -and $w.Summary.OutsideWindow -eq 1 -and $w.Summary.Pairs -eq 9 -and
        $w.Summary.DefenderPeak -eq 10 -and $w.Summary.CpuSharePct -eq 20 -and $w.Timeline[0].OutsideWindow -and
        $w.Timeline[0].CoveredMs -eq 0 -and $w.Summary.DefenderRank -eq 3) 'leave out one early reading'
    $x=New-CapacityReport 'clustered'
    $x.ResourceSamples[4].AtMs-=700
    $x.ResourceSamples[4].DefenderCpu=50;$x.ResourceSamples[4].HostCpu=100
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.State -eq 'Measured' -and $w.Summary.Clustered -eq 1 -and $w.Summary.OutsideWindow -eq 0 -and
        $w.Summary.Pairs -eq 9 -and $w.Summary.CoveragePct -eq 90 -and $w.Summary.DefenderPeak -eq 10 -and
        $w.Timeline[4].Clustered -and -not $w.Timeline[4].Paired -and $w.Summary.DefenderRank -eq 3) 'leave out one clustered reading'
    $x=New-CapacityReport 'start'
    foreach ($pt in $x.ResourceSamples) { $pt.AtMs-=700 }
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.State -eq 'Measured' -and $w.Summary.Clustered -eq 1 -and $w.Summary.CoveragePct -eq 90) 'first reading soon after the start'
    $x=New-CapacityReport 'dense'
    for ($i=0;$i -lt 10;$i++) { $x.ResourceSamples[$i].AtMs=$x.ReportMetadata.RecordingStartUnixMs+1000+100*$i }
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -eq 'Partial' -and $s.Clustered -eq 8 -and $null -eq $s.CpuSharePct) 'clustered readings cannot add coverage'
    $x=New-CapacityReport 'before'
    foreach ($pt in $x.ResourceSamples) { $pt.AtMs-=20000 }
    Assert-FleetValue ((Read-Capacity $x).Summary.State -eq 'Invalid') 'no reading inside the recording'
    # Started, finished and expected wait for a two-second schedule.
    foreach ($t in @(@(0,150,1850),@(2005,2400,1600),@(1990,2100,1900),@(2000,4600,0),@(4600,4700,1300),@(5500,5600,2400))) {
        Assert-FleetValue ((Get-DefenderSamplerDelay $t[0] $t[1] 2000) -eq $t[2]) "sampler wait after $($t[1]) ms"
    }
    # Even with irregular reads, every gap stays over half a period.
    $now=0L;$prior=-2000L;$least=[long]::MaxValue
    foreach ($cost in 900,300,1300,1950,100,2600,5100,40,1700,1,3999,10) {
        $least=[math]::Min($least,$now-$prior)
        $prior=$now
        $now+=$cost
        $now+=Get-DefenderSamplerDelay $prior $now 2000
    }
    Assert-FleetValue ($least -gt 1000) 'sampler schedule cannot cluster readings'
    foreach ($case in 'mismatch','duplicate','badName','incomplete','unpaired','extra') {
        $x=New-CapacityReport 'mixed'
        foreach ($pt in $x.ResourceSamples) {
            switch ($case) {
                mismatch { $pt.Processes[1].Cpu=99 }
                duplicate { $pt.Processes+=$pt.Processes[0] }
                badName { $pt.Processes[2].Name='bad'+[char]10+'value' }
                incomplete { $pt.Processes=$pt.Processes[1..3] }
                unpaired { $pt.Groups=@() }
                extra { $pt.Groups+=$pt.Groups[0] }
            }
        }
        $s=(Read-Capacity $x).Summary
        Assert-FleetValue ($null -eq $s.Leader -and $null -eq $s.DefenderRank -and $s.ProcessFrames -eq 0) "withhold unsupported ranking $case"
    }
    $x=New-CapacityReport 'mixed'
    $x.ResourceSamples[4].Groups[0].Cpu=13
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.InvalidGroups -eq 1 -and $s.ProcessFrames -eq 9 -and $null -eq $s.DefenderRank) 'an incomplete series cannot establish process rank'
    $x=New-CapacityReport 'History' 10 50 60
    $x.ReportMetadata.Kind='History'
    $x.ReportMetadata.RecordingStartUnixMs=$x.ResourceSamples[0].AtMs
    $x.ReportMetadata.RecordDuration=59
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.State -eq 'Measured' -and $s.DurationMs -eq 60000 -and $s.CoveragePct -eq 100) 'history includes initial period'
    $original=$x.ResourceSamples
    foreach($slice in @(0,1,2),@(57,58,59)) {
        $x.ResourceSamples=$original[$slice]
        $s=(Read-Capacity $x).Summary
        Assert-FleetValue ($s.State -eq 'Partial' -and $s.DurationMs -eq 60000 -and $s.CoveragePct -eq 5 -and $null -eq $s.CpuSharePct) 'preserve both original history boundaries'
    }
    $x.ResourceSamples=$original
    $x.ReportMetadata.RecordDuration=30
    Assert-FleetValue ((Read-Capacity $x).Summary.State -eq 'Invalid') 'history outside declared window'
    $x=New-CapacityReport 'interval' .15 1 3
    for ($i=0;$i -lt 3;$i++) { $x.ResourceSamples[$i].AtMs-=$i+1 }
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.Attention -eq 'Review') 'exact inclusive threshold despite binary rounding'
    $x=New-CapacityReport 'rounding' .14999999 1
    Assert-FleetValue ((Read-Capacity $x).Summary.Attention -eq 'Within limit') 'nearby measurement below limit'
    foreach ($extra in 20,60) {
        $x=New-CapacityReport 'unbalanced' 20 80
        foreach ($pt in $x.ResourceSamples) {
            $pt.Groups[1].Cpu=$pt.Processes[2].Cpu=30+$extra/2
            $pt.Groups[2].Cpu=$pt.Processes[3].Cpu=30+$extra/2
        }
        $w=Read-Capacity $x
        $s=$w.Summary
        Assert-FleetValue ($s.CpuSharePct -eq 25 -and $s.MemorySharePct -eq 25 -and $s.GroupConflicts -eq 10 -and $null -eq $s.DefenderRank) 'preserve only independently measured counters'
        Assert-FleetValue (@($w.Groups|Where-Object {$null -ne $_.CpuSharePct -or $null -eq $_.MemorySharePct}).Count -eq 0 -and
            @($w.Processes|Where-Object {$null -ne $_.CpuSharePct -or $null -eq $_.MiB -or $null -ne $_.Rank}).Count -eq 0) 'withhold impossible CPU shares and ranks'
        Assert-FleetValue ($w.Timeline[0].CpuConflict -and $null -eq $w.Timeline[0].UnassignedCpu) 'explain clocks separately from missing process data'
    }
    $x=New-CapacityReport 'survivors'
    foreach ($pt in $x.ResourceSamples) {
        $pt | Add-Member NoteProperty CounterSource 'macOS top / ps'
        $pt | Add-Member NoteProperty ProcessGaps 1
        $pt.Groups[1].Group=$pt.Processes[2].Group='Other'
        $pt.Groups[1].Cpu=$null
    }
    $w=Read-Capacity $x
    $m=$w.Processes|Where-Object Name -eq MsMpEng
    Assert-FleetValue ($w.Summary.ProcessFrames -eq 10 -and $w.Summary.InvalidProcesses -eq 0 -and $m.Cpu -eq 8 -and $null -eq $m.Rank) 'surviving macOS families remain usable on a documented process gap'
    Assert-FleetValue ($null -eq ($w.Groups|Where-Object Group -eq Other).Cpu -and $null -eq $w.Summary.DefenderRank) 'departed process makes the group incomplete'
    $x.ResourceSamples|ForEach-Object {$_.ProcessGaps=0}
    Assert-FleetValue ((Read-Capacity $x).Summary.InvalidProcesses -eq 10) 'an undocumented dropped sum is inconsistent'
    $aliasCache=@{}
    $alias1=Get-ReportAlias $aliasCache Host 'worker01'
    $alias2=Get-ReportAlias $aliasCache Host ' WORKER01 '
    Assert-FleetValue ($alias1 -eq $alias2) 'redaction uses the fleet identity'
    $idle=Get-DefenderFleetProfile @((New-CapacityReport 'idle' 0 0),(New-CapacityReport 'busy' 10 50)) 20
    Assert-FleetValue ($idle.Measured -eq 2 -and $idle.Eligible -eq 1 -and $idle.Review -eq 1) 'distinguish measured from threshold eligible'
    foreach ($case in 'tie','tiny','adjacent') {
        $x=New-CapacityReport 'precise' 0 1 3
        for ($i=0;$i -lt 3;$i++) {
            $pt=$x.ResourceSamples[$i]
            $pt.AtMs-=$i+1
            $a=@(0,0,.3)[$i]
            $b=@(0,.1,.2)[$i]
            if ($case -eq 'tiny') { $pt.HostCpu=.0011;$a=.001;$b=.001 }
            if ($case -eq 'adjacent' -and $i -eq 1) { $b+=0.000000001 }
            $pt.DefenderCpu=$pt.EngineCpu=$pt.Groups[0].Cpu=$pt.Processes[0].Cpu=$a
            $pt.Processes[1].Cpu=0
            $pt.Groups[1].Cpu=$pt.Processes[2].Cpu=$b
            $pt.Groups[2].Cpu=$pt.Processes[3].Cpu=0
        }
        $w=Read-Capacity $x
        if ($case -eq 'tiny') {
            Assert-FleetValue ($w.Summary.GroupConflicts -eq 3 -and $w.Summary.ObservedFrames -eq 0 -and
                @($w.Groups|Where-Object {$null -ne $_.CpuSharePct}).Count -eq 0 -and
                @($w.Processes|Where-Object {$null -ne $_.CpuSharePct -or $null -ne $_.ObservedSharePct}).Count -eq 0) 'rounding must not create busy shares above total CPU'
        } else {
            $rank=if ($case -eq 'tie') {1} else {2}
            Assert-FleetValue ($w.Summary.DefenderRank -eq $rank -and $w.Summary.ObservedDefenderRank -eq $rank) "proportionate comparison for $case"
        }
    }
    $x=New-CapacityReport 'churn'
    for($i=0;$i -lt 3;$i++) { $x.ResourceSamples[$i].Processes[2].Name='earlier' }
    $w=Read-Capacity $x
    $s=$w.Summary
    Assert-FleetValue ($null -eq $s.Leader -and $null -eq $s.DefenderRank -and $s.ObservedLeader -ceq 'office-demo' -and
        $s.ObservedDefenderRank -eq 3 -and $s.ObservedLeaderSeconds -eq 13.44) 'rank interval work separately from continuous families'
    $p=$w.Processes|Where-Object Name -eq office-demo
    Assert-FleetValue ($p.ObservedRank -eq 1 -and $p.ObservedCoveragePct -eq 70 -and $p.ObservedCpuSeconds -eq 13.44 -and
        $p.ObservedSharePct -eq 33.6 -and $null -eq $p.Rank -and $null -eq $p.CpuSharePct -and $null -eq $p.MemorySharePct -and $null -eq $p.IoSharePct) 'a partial family has no full-period share'
    Assert-FleetValue (($w.Processes|Measure-Object -Property ObservedSharePct -Sum).Sum -eq 100 -and $s.ObservedFrames -eq 10 -and
        $s.ObservedCoveragePct -eq 100 -and $w.Timeline[0].Observed) 'use a common busy denominator across all observed families'
    $x=New-CapacityReport 'short'
    foreach ($pt in $x.ResourceSamples[0..1]) {
        $pt.Groups[1].Cpu=60;$pt.Processes[2].Cpu=60
    }
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.ObservedFrames -eq 8 -and $w.Summary.ObservedCoveragePct -eq 80 -and $w.Summary.ObservedLeaderSeconds -eq 15.36 -and
        -not $w.Timeline[1].Observed -and $null -eq $w.Summary.Leader) 'implausible group totals never earn observed work'
    $x.ResourceSamples[3].Processes=@()
    $x.ResourceSamples[5].Processes=@()
    $w=Read-Capacity $x
    Assert-FleetValue ($w.Summary.ObservedCoveragePct -eq 60 -and $null -eq $w.Summary.ObservedLeader -and
        @($w.Processes|Where-Object {$null -ne $_.ObservedRank -or $null -ne $_.ObservedSharePct}).Count -eq 0) 'do not rank a short series'
    $x=New-CapacityReport 'separate'
    foreach ($pt in $x.ResourceSamples[0..2]) { $pt.Groups[1].Group=$pt.Processes[2].Group='Other' }
    $w=Read-Capacity $x
    $p=$w.Groups|Where-Object Group -eq Office
    Assert-FleetValue ($p.Cpu -eq 24 -and $null -eq $p.CpuSharePct -and $null -eq $p.MemorySharePct -and $null -eq $p.IoSharePct) 'partial categories cannot masquerade as full window shares'
    $x=New-CapacityReport 'uneven' 20 40 4
    $pt=$x.ResourceSamples[0]
    $pt.AtMs-=500
    $pt.DefenderCpu=6
    $pt.Groups=@()
    $pt.Processes=@()
    $s=(Read-Capacity $x).Summary
    Assert-FleetValue ($s.CpuSharePct -eq 45 -and $s.DefenderCpu -eq 18 -and $s.CoveragePct -eq 87.5) 'weight by covered milliseconds'
    $series=@(
        New-CapacityReport 'West.unit' 44 66
        New-CapacityReport 'North.unit' 9 60
        New-CapacityReport 'West.other' 1 50
        New-CapacityReport 'WEST.unit' 2 50
    )
    $model=Get-DefenderFleetProfile $series 20
    Assert-FleetValue ($model.Hosts -eq 3 -and $model.Inputs -eq 4 -and -not $model.Workers[0].Summary.Latest -and $model.Workers[3].Summary.Latest) 'last input per full host label, case insensitive'
    Assert-FleetValue ($model.Measured -eq 3 -and $model.Review -eq 0 -and $model.ShareWarningPct -eq 20) 'deduplicate before alerts'
    $def=$model.GroupSummary|Where-Object Group -eq Defender
    Assert-FleetValue ($def.Hosts -eq 3 -and $def.MeanCpuSharePct -eq 7 -and $def.MaxCpuSharePct -eq 15) 'per-group fleet distribution'
    $m=$model.Metrics|Where-Object Metric -eq CpuSharePct
    Assert-FleetValue ($m.Hosts -eq 3 -and $m.Mean -eq 7 -and $m.Median -eq 4 -and $m.P95 -eq 15 -and $m.Minimum -eq 2 -and $m.Maximum -eq 15 -and $m.Unit -eq '%') 'capacity distribution uses unique eligible hosts'
    $d=@($model.DefenderFamilies|Where-Object Name -eq MsMpEng)
    Assert-FleetValue ($model.DefenderFamilies.Count -eq 2 -and $d.Count -eq 1 -and $d[0].Hosts -eq 3 -and
        [math]::Abs($d[0].MeanSharePct-5.6) -lt .00001 -and $d[0].TopHosts -eq 0 -and $d[0].MedianCoveragePct -eq 100) 'Defender process distribution on observed periods'
    $row=$model.Workers[3].Matrix
    Assert-FleetValue ($row.Defender -eq 4 -and [math]::Abs($row.Office-57.6) -lt 1e-10 -and $null -eq $row.Citrix -and [math]::Abs($row.Browsers-38.4) -lt 1e-10) 'pivot group host shares'
    $series[0].ReportMetadata.ComputerName=''
    $series[1].ReportMetadata.ComputerName='  '
    $model=Get-DefenderFleetProfile $series 15
    Assert-FleetValue ($model.Hosts -eq 4 -and $model.Measured -eq 2 -and $model.Unassigned -eq 2) 'unnamed reports stay distinct and outside fleet means'
    $folder=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('fleet-'+[guid]::NewGuid().ToString('N')))).FullName
    $series=@(
        New-CapacityReport 'West.unit' 44 66
        New-CapacityReport 'North.unit' 9 60
        New-CapacityReport 'West.other' 1 50
        New-CapacityReport 'WEST.unit' 2 50
        New-CapacityReport 'Review.office' 24 60
        New-CapacityReport 'Unavailable.unit' 10 30
    )
    $series[0].ReportMetadata.ComputerName=' West.unit '
    $series[5].ResourceSamples=@()
    $series[4].ReportMetadata.RealTimeProtection=$false
    $series[3].ReportMetadata.RealTimeProtection='false'
    $paths=@(for ($i=0;$i -lt $series.Count;$i++) {
        $path=Join-Path $folder ("worker-$i.json")
        $series[$i]|ConvertTo-Json -Depth 10 -Compress|Set-Content -LiteralPath $path -Encoding UTF8
        $path
    })
    $all=$paths+@((Join-Path $folder 'missing-secret.json'))
    $run=Invoke-MsDefenderFleet -ReportPath $all -OutputPath $folder -IncludeWorkbook -Compact -ShareWarningPct 20
    Assert-FleetValue ($run.Received -eq 6 -and $run.Failed -eq 1 -and $run.Measured -eq 4 -and $run.Review -eq 1) 'summary returns latest eligible hosts'
    $file=Get-Content -LiteralPath $run.Manifest -Raw -Encoding utf8|ConvertFrom-Json
    Assert-FleetValue ($file.Profile.Workers.Count -eq 6 -and $file.Profile.Hosts -eq 5 -and $file.Profile.ShareWarningPct -eq 20 -and
        $file.Profile.Workers[2].Processes.Count -eq 4 -and $file.Failed.Count -eq 1) 'saved manifest contains the worker evidence'
    $html=[IO.File]::ReadAllText($run.HtmlReport)
    $payload=[regex]::Match($html,'<script id="report-data" type="application/json">(.*?)</script>','Singleline').Groups[1].Value|ConvertFrom-Json
    Assert-FleetValue ($payload.FleetProfile.Workers[0].Processes.Count -eq 4 -and -not $payload.Reports[0].ResourceSamples[0].PSObject.Properties['Processes']) 'compact dashboard retains aggregates'
    [IO.File]::Copy($run.HtmlReport,(Join-Path $OutputRoot 'fleet-capacity.html'),$true)
    $safe=Invoke-MsDefenderFleet -ReportPath $all -OutputPath $folder -IncludeWorkbook -Redact -ShareWarningPct 20
    $private=[IO.File]::ReadAllText($safe.Manifest)+[regex]::Match([IO.File]::ReadAllText($safe.HtmlReport),'<script id="report-data" type="application/json">(.*?)</script>','Singleline').Groups[1].Value
    Assert-FleetValue ($private -notmatch 'office-demo|browser-demo|West\.unit|west\.other|North\.unit|Review\.office|171000000|missing-secret|MpCmdRun') 'redaction covers profile, timeline and failures'
    $public=[IO.File]::ReadAllText($safe.Manifest)|ConvertFrom-Json
    Assert-FleetValue (@($public.Profile.Metrics|Where-Object Metric -eq CpuCores).Count -eq 0 -and $public.Profile.DefenderFamilies.Count -eq 0 -and
        $public.Profile.Workers[4].Matrix.Defender -eq 40) 'redaction covers aggregate names and capacity'
    Assert-FleetValue ($safe.Measured -eq 4 -and $safe.Review -eq 1) 'redaction cannot change measurement eligibility'
    [IO.File]::Copy($safe.HtmlReport,(Join-Path $OutputRoot 'fleet-capacity-safe.html'),$true)
    $single=Export-MsDefenderWorkbook -ReportPath $paths -OutputPath (Join-Path $folder 'separate.xlsx') -IncludeFleet -ShareWarningPct 20
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach($path in $run.Workbook,$safe.Workbook,$single.FullName) {
        $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($path),[IO.Compression.ZipArchiveMode]::Read)
        try {
            $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
            try { $names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
            Assert-FleetValue ($names -contains 'FleetCapacity' -and $names -contains 'FleetGroups' -and $names -contains 'FleetTimeline' -and
                $names -contains 'FleetGroupSummary' -and ($names -contains 'FleetProcesses') -eq ($path -ne $safe.Workbook)) 'capacity and attributable group tables'
            Assert-FleetValue ($names -contains 'FleetMatrix' -and $names -contains 'FleetMetrics' -and ($names -contains 'FleetDefender') -eq ($path -ne $safe.Workbook)) 'matrix and distributions'
            Assert-FleetValue (($names -contains 'FleetFailures') -eq ($path -ne $single.FullName)) 'failure list belongs to the collection'
            if ($path -eq $safe.Workbook) {
                foreach ($entry in $zip.Entries) {
                    $reader=[IO.StreamReader]::new($entry.Open())
                    try { $xml=$reader.ReadToEnd() } finally { $reader.Dispose() }
                    if ($xml -match 'office-demo|browser-demo|West\.unit|North\.unit|171000000|missing-secret|MpCmdRun') {
                        throw 'Leaked private workbook value.'
                    }
                }
            }
        } finally { $zip.Dispose() }
    }
    $emptyRun=New-CapacityReport 'WEST.unit'
    $emptyRun.ResourceSamples=@()
    $missing=Join-Path $folder 'latest.json'
    $emptyRun|ConvertTo-Json -Depth 10 -Compress|Set-Content -LiteralPath $missing -Encoding UTF8
    $older=Invoke-MsDefenderFleet -ReportPath $paths[0],$missing -OutputPath $folder -IncludeWorkbook
    [IO.File]::Copy($older.HtmlReport,(Join-Path $OutputRoot 'fleet-missing.html'),$true)
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($older.Workbook),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
        try { $sheets=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
        $i=[array]::IndexOf($sheets,'FleetMatrix')+1
        $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$i.xml").Open())
        try { $rows=@(([xml]$reader.ReadToEnd()).worksheet.sheetData.row) } finally { $reader.Dispose() }
        Assert-FleetValue ($rows.Length -eq 3) 'preserve matrix row for latest unavailable input'
        $cells=@{}
        foreach ($row in $rows) {
            foreach ($value in $row.c) { $cells[$value.r]=$value.InnerText }
        }
        Assert-FleetValue ($cells['C1'] -eq 'Latest' -and $cells['D1'] -eq 'State' -and $cells['E1'] -eq 'Defender' -and
            $cells['C2'] -eq '0' -and $cells['D2'] -eq 'Measured' -and [double]$cells['E2'] -gt 66 -and
            $cells['C3'] -eq '1' -and $cells['D3'] -eq 'Unavailable' -and -not $cells.ContainsKey('E3')) 'older evidence distinct from the latest blank row'
    } finally { $zip.Dispose() }
    $special=@(foreach($name in 'Count','Values','Keys','psbase','GetEnumerator') {
        $item=New-CapacityReport $name
        foreach($sample in $item.ResourceSamples) { $sample.Processes[0].Name=$name }
        $item
    })
    $labels=Get-DefenderFleetProfile $special
    Assert-FleetValue ($labels.Measured -eq 5 -and $labels.Hosts -eq 5 -and $labels.DefenderFamilies.Count -eq 6 -and
        $labels.DefenderFamilies.Name -ccontains 'Keys' -and $labels.DefenderFamilies.Name -ccontains 'Values') 'data keys cannot shadow collection properties'
    Write-Host "[PASS] $($checks.Count) fleet share, accounting and coverage checks."
} $OutputRoot
