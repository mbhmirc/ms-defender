#Requires -Version 5.1
# Fabricated raw Windows performance counter snapshots, no live queries.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Interval([bool]$Pass,[string]$Label) {
    if (-not $Pass) { throw "Windows counters failed for $Label" }
    $checks.Add($Label)
}
function New-Frame([int]$Second=0) {
    $clock=133545600000000000L+($Second*10000000L)
    $items=@(
        @('_Total',0,0,40000000,0,0),
        @('Idle',0,0,20000000,0,0),
        @('MsMpEng',42,1,4000000,400,1),
        @('MsMpEng#1',45,2,2000000,120,2),
        @('NisSrv',99,3,2000000,40,1),
        @('msedge',71,4,5000000,160,1),
        @('powershell',66,5,1000000,90,3),
        @('msedge#1',89,6,2000000,90,1),
        @('lower',100,7,1000000,5,0)
    )
    foreach ($r in $items) {
        [pscustomobject]@{
            Name=$r[0];IDProcess=[uint32]$r[1];ElapsedTime=[uint64](133000000000000000L+$r[2])
            Timestamp_Sys100NS=[uint64]$clock;Timestamp_PerfTime=[uint64](5000000000L+$Second*5000000L);Frequency_PerfTime=[uint64]5000000
            PercentProcessorTime=[uint64](9007199254740993L+($Second*$r[3]))
            WorkingSet=[uint64]($r[4]*1MB);WorkingSetPrivate=[uint64]($r[4]*512KB)
            IOReadBytesPersec=[uint64](99007199254740993L+$Second*1MB*$r[5]);IOWriteBytesPersec=[uint64](99007199254741993L+$Second*1MB*$r[5])
        }
    }
}
function Read-Interval($Before,$After) {
    ConvertFrom-MsDefenderWindowsSample -Before $Before -After $After -Cores 4 -Observer 66 -IncludeProcesses -Memory ([pscustomobject]@{TotalVisibleMemorySize=8000;FreePhysicalMemory=2000})
}
$start=@(New-Frame)
$end=@(New-Frame 1)
foreach($amount in -1,9000,'8000',[double]::NaN,[double]::PositiveInfinity,$null,$false,@(42)) {
    $observed=ConvertFrom-MsDefenderWindowsSample -Before $start -After $end -Cores 4 -Memory ([pscustomobject]@{
        TotalVisibleMemorySize=[uint64]8000;FreePhysicalMemory=$amount
    })
    Check-Interval ($null -eq $observed.HostRam -and $observed.DefenderCpu -eq 20) 'impossible memory readings do not change interval CPU'
}
foreach($memory in @{},([pscustomobject]@{FreePhysicalMemory=10}),@{TotalVisibleMemorySize=[double]::PositiveInfinity;FreePhysicalMemory=10}) {
    $observed=ConvertFrom-MsDefenderWindowsSample -Before $start -After $end -Cores 4 -Memory $memory
    Check-Interval ($null -eq $observed.HostRam) 'unavailable RAM capacity'
}
$observed=ConvertFrom-MsDefenderWindowsSample -Before $start -After $end -Cores 4 -Memory @{TotalVisibleMemorySize=[uint64]8000;FreePhysicalMemory=[uint64]1}
Check-Interval ($observed.HostRam -eq 99.99) 'CIM UInt64 physical memory'
$s=Read-Interval $start $end
Check-Interval ($s.CounterSource -ceq 'Windows process deltas' -and $s.CounterElapsedMs -eq 1000 -and $s.AtMs -eq 1710086401000L) 'one end clock for all counters'
Check-Interval ($s.HostCpu -eq 50 -and $s.HostRam -eq 75 -and $s.Cores -eq 4) 'idle and memory'
Check-Interval ($s.ProcessPairs -eq 7 -and $s.ProcessGaps -eq 0 -and $s.InstanceStarts -eq 0 -and $s.InstanceStops -eq 0) 'stable identity'
Check-Interval ($s.DefenderCpu -eq 20 -and $s.EngineCpu -eq 15 -and $s.DefenderMiB -eq 560 -and $s.DefenderPrivateMiB -eq 280) 'independent memory bases'
Check-Interval ($s.DefenderIoMiBs -eq 8 -and $s.ObserverCpu -eq 2.5 -and $s.UnassignedCpu -eq 7.5) 'unassigned work includes anything outside known processes'
Check-Interval ($s.Groups.Count -eq 3 -and $s.Processes.Count -eq 5) 'family and group counts'
$engine=$s.Processes|Where-Object Name -eq MsMpEng
Check-Interval ($engine.Count -eq 2 -and $engine.Cpu -eq 15 -and $engine.PrivateMiB -eq 260 -and $engine.MiB -eq 520 -and $engine.IoMiBs -eq 6) 'combined instances'
Check-Interval (($s|ConvertTo-Json -Depth 7) -notmatch 'IDProcess|ElapsedTime|#1|Timestamp_|[0-9]{14,}') 'instance identifiers and raw clocks remain transient'
$plain=ConvertFrom-MsDefenderWindowsSample -Before $start -After $end -Cores 4
Check-Interval ($plain.EngineCpu -eq 15 -and $plain.HostCpu -eq 50 -and -not $plain.PSObject.Properties['Processes'] -and -not $plain.PSObject.Properties['Groups']) 'opt-in detail'
$ls=@($start[1],$start[8],$start[6],$start[5],$start[4],$start[2],$start[7],$start[3],$start[0])
$names=@(New-Frame 1)
$names[2].Name='MsMpEng#1'
$names[3].Name='MsMpEng'
Check-Interval ((Read-Interval $ls $names).EngineCpu -eq 15) 'instance slot changes do not break a stable PID'
$names=@(New-Frame 1)
foreach($p in $names) { if($p.Name -ne '_Total') { $p.Name=($p.Name -replace '#\d+$','')+'_'+$p.IDProcess } }
$tagged=Read-Interval $start $names
Check-Interval ($tagged.DefenderCpu -eq 20 -and $tagged.Processes.Count -eq 5 -and $tagged.ObserverCpu -eq 2.5) 'provider PID suffix format'
foreach ($case in 'earlier','reused','rename','missingStart','new','gone','unchanged') {
    $a=@(New-Frame)
    $b=@(New-Frame 1)
    switch ($case) {
        earlier {$b[2].PercentProcessorTime=0}
        reused {$b[2].ElapsedTime++}
        rename {$a[2].Name='unrelated'}
        missingStart {$a[2].ElapsedTime=$null}
        new {$a=@($a[0,1,3,4,5,6,7,8])}
        gone {$b=@($b[0,1,3,4,5,6,7,8])}
        unchanged {$b[2].PercentProcessorTime=$a[2].PercentProcessorTime}
    }
    $p=Read-Interval $a $b
    if($case -eq 'unchanged'){
        Check-Interval ($p.EngineCpu -eq 5 -and $p.DefenderCpu -eq 10 -and $p.ProcessGaps -eq 0) 'zero delta is measured'
        continue
    }
    Check-Interval ($null -eq $p.EngineCpu -and $null -eq $p.DefenderCpu -and $p.ProcessGaps -gt 0 -and $p.HostCpu -eq 50) "unknown CPU on $case"
    Check-Interval ($p.DefenderMiB -eq $(if ($case -eq 'gone') {160}else{560})) "keep endpoint memory on $case"
    if($case -eq 'earlier'){ Check-Interval ($p.DefenderIoMiBs -eq 8 -and $p.CpuResets -eq 1) 'reset CPU leaves valid I/O' }
    if($case -eq 'reused'){ Check-Interval ($p.ReusedIds -eq 1 -and $null -eq $p.DefenderIoMiBs) 'PID reuse by the same name' }
}
$b=@(New-Frame 1)
$b[2].IOReadBytesPersec=0
$p=Read-Interval $start $b
Check-Interval ($null -eq $p.DefenderIoMiBs -and $p.DefenderCpu -eq 20 -and $p.IoResets -eq 1) 'I/O reset leaves valid CPU'
$b=@(New-Frame 1)
$b[2].WorkingSetPrivate=$b[2].WorkingSet+1
$p=Read-Interval $start $b
Check-Interval ($null -eq $p.DefenderPrivateMiB -and $p.DefenderMiB -eq 560) 'impossible private memory'
$b=@(New-Frame 1)
$b[1].PercentProcessorTime=0
$p=Read-Interval $start $b
Check-Interval ($null -eq $p.HostCpu -and $null -eq $p.UnassignedCpu -and $p.DefenderCpu -eq 20) 'missing idle denominator'
$b=@(New-Frame 1)
$b[5].PercentProcessorTime+=5000000
$p=Read-Interval $start $b
Check-Interval ($null -eq $p.UnassignedCpu -and $p.CpuConflict -and $p.DefenderCpu -eq 20) 'timers disagree'
$b=@(New-Frame 1)
$b[5].PercentProcessorTime+=30000000
$p=Read-Interval $start $b
Check-Interval ($null -eq $p.UnassignedCpu -and $p.CpuConflict -and $null -eq $p.DefenderCpu -and $p.DefenderMiB -eq 560) 'aggregate exceeds capacity'
$b=@(New-Frame 1)
$b=$b[0..7]
$p=Read-Interval $start $b
Check-Interval ($p.InstanceStops -eq 1 -and $p.DefenderCpu -eq 20 -and $null -eq ($p.Groups|Where-Object Group -eq Other).Cpu -and $null -eq $p.UnassignedCpu) 'departed unrelated application'
foreach($case in 'duplicate','clock','rate','reset','invalid','same','reverse','noTotal','empty','fake','future','misaligned','frequency','huge','label','short') {
    $a=@(New-Frame)
    $b=@(New-Frame 1)
    switch($case) {
        duplicate {$b+=$b[-1]}
        clock {$b[3].Timestamp_Sys100NS++}
        rate {$b[6].Frequency_PerfTime=0}
        reset {$b|ForEach-Object {$_.Timestamp_PerfTime=1}}
        invalid {$b[7].IDProcess=-1}
        same {$b=$a}
        reverse {$a=New-Frame 2}
        noTotal {$b=$b[1..8]}
        empty {$b=@()}
        fake {$b[5].IDProcess='71'}
        future {$b|ForEach-Object {$_.Timestamp_Sys100NS=[long]::MaxValue}}
        misaligned {$b|ForEach-Object {$_.Timestamp_PerfTime+=5000000}}
        frequency {$b|ForEach-Object {$_.Frequency_PerfTime*=2}}
        huge {$b=New-Frame 4000}
        label {$b[5].Name='C:\app'}
        short {$b[5].ElapsedTime=0;$b[5].Name=''}
    }
    $rejected=$false
    try { $null=Read-Interval $a $b } catch { $rejected=$true }
    Check-Interval $rejected "reject unusable $case frame"
}
$controller=& (Get-Module MSDefender) {
    param($a,$b)
    $state=@{Index=0}
    function Read-WindowsProcessFrame {
        $state.Index++
        if ($state.Index -eq 1) { $a } else { $b }
    }
    function Start-Sleep { param([int]$Milliseconds) }
    function Get-CimInstance {
        param($ClassName,$Property,$OperationTimeoutSec,$ErrorAction)
        if ($ClassName -ne 'Win32_OperatingSystem') { throw 'Unexpected class.' }
        [pscustomobject]@{TotalVisibleMemorySize=16000;FreePhysicalMemory=4000}
    }
    Get-WindowsIntervalSample $state 1 4
} $start $end
Check-Interval ($controller.HostCpu -eq 50 -and $controller.HostRam -eq 75 -and $controller.ProcessPairs -eq 7) 'fresh collector state'
$points=@(for ($i=1;$i -le 6;$i++) {Read-Interval @(New-Frame ($i-1)) @(New-Frame $i)})
$folder=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('windows-'+[guid]::NewGuid().ToString('N')))).FullName
$doc=& (Get-Module MSDefender) {
    param($samples)
    New-ResourceReport $samples 'raw-lab' 1
} $points
$clockDemo=$doc|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
$clockDemo.ReportMetadata.Kind='Resource'
$clockDemo.ReportMetadata.RecordingStartUnixMs=$points[0].AtMs-81
$clockDemo.ReportMetadata.RecordDuration=5.5
$clockDemo.ResourceSamples[0].HostCpu=100
$clockDemo.ResourceSamples[0].DefenderCpu=99
function Measure-Clocks($Document) {
    & (Get-Module MSDefender) {
        param($item)
        (Get-DefenderFleetProfile @($item)).Workers[0]
    } $Document
}
$w=Measure-Clocks $clockDemo
Check-Interval ($w.Summary.State -eq 'Measured' -and $w.Summary.Pairs -eq 5 -and $w.Summary.OutsideWindow -eq 1 -and $w.Summary.CpuSharePct -eq 40) 'exclude the interval which crosses the trace boundary'
Check-Interval ($w.Timeline[0].OutsideWindow -and $w.Timeline[0].CoveredMs -eq 0 -and -not $w.Timeline[0].Paired -and $null -eq $w.Timeline[0].DefenderCpu) 'explain omitted crossing interval'
$clockDemo.ResourceSamples=$clockDemo.ResourceSamples[0,1,2,4,5]
$w=Measure-Clocks $clockDemo
Check-Interval ($w.Summary.Pairs -eq 4 -and $w.Summary.State -eq 'Measured' -and $w.Summary.CoveragePct -lt 73 -and $w.Summary.CoveragePct -gt 72) 'a missing intermediate sample reduces coverage'
$clockDemo.ResourceSamples[2].CounterElapsedMs=1500
Check-Interval ((Measure-Clocks $clockDemo).Summary.State -eq 'Invalid') 'do not count overlapping windows twice'
$untagged=@($names[0,2,3,4,5,6,7,8])
$removedIdle=$false
try { $null=Read-Interval $start $untagged } catch { $removedIdle=$true }
Check-Interval $removedIdle 'do not assume label mode from a frame with no idle identity'
$badLabels=@(New-Frame 1)
$badLabels[2].Name='MsMpEng_42'
$unrecognised=$false
try { $null=Read-Interval $start $badLabels } catch { $unrecognised=$true }
Check-Interval $unrecognised 'an unexpected PID tag cannot be retained in the process label'
$slow=$doc|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
$slow.ReportMetadata.SampleIntervalSeconds=5
$slow.ReportMetadata.RecordDuration=25
for ($i=1;$i -lt $slow.ResourceSamples.Length;$i++) {
    $slow.ResourceSamples[$i].CounterElapsedMs=5000
    $slow.ResourceSamples[$i].AtMs=$slow.ResourceSamples[0].AtMs+5000*$i
}
$w=Measure-Clocks $slow
Check-Interval ($w.Summary.State -eq 'Measured' -and $w.Summary.Pairs -eq 6 -and $w.Timeline[0].CoveredMs -eq 1000 -and
    $w.Summary.DurationMs -eq 26000 -and $w.Summary.CoveragePct -eq 100) 'the first warmup period is bounded by its actual counter interval'
$slow.ResourceSamples[3].CounterElapsedMs=1000
$w=Measure-Clocks $slow
Check-Interval ($w.Summary.State -eq 'Measured' -and $w.Summary.CoveragePct -gt 84 -and $w.Summary.CoveragePct -lt 85) 'a short interval after sampler recovery leaves a measurable gap'
foreach ($field in 'ProcessPairs','ProcessGaps','InstanceStarts','InstanceStops','CpuResets','ReusedIds','IoResets','CpuConflict') {
    $copy=$doc|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
    $copy.ResourceSamples[1].$field=switch ($field) {
        ProcessPairs {0}
        CpuConflict {'false'}
        IoResets {1000}
        default {1}
    }
    $w=Measure-Clocks $copy
    Check-Interval ($w.Summary.State -eq 'Invalid' -and $null -eq $w.Summary.CpuSharePct -and $null -eq $w.Summary.DefenderRank) "reject contradictory interval counts $field"
}
$copy=$doc|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
foreach($tick in $copy.ResourceSamples) {
    $tick.ProcessPairs=3
    $tick.ProcessGaps=$tick.CpuResets=4
    $tick.ObserverCpu=$null
    foreach($group in $tick.Groups) { if($group.Group -ne 'Defender'){ $group.Cpu=$null } }
}
$w=Measure-Clocks $copy
Check-Interval ($w.Summary.ProcessFrames -eq 0 -and $w.Summary.InvalidProcesses -eq 6 -and $w.Summary.ObservedFrames -eq 0 -and
    $null -eq $w.Summary.ObservedLeader) 'a partial group must not hide an impossible family count'
$ended=$doc|ConvertTo-Json -Depth 10 -Compress|ConvertFrom-Json
$ended.ResourceSamples=@(for ($i=1;$i -le 6;$i++) {
    $b=@(New-Frame $i)
    Read-Interval @(New-Frame ($i-1)) $b[0,1,2,3,4,5,7]
})
$w=Measure-Clocks $ended
Check-Interval ($w.Summary.State -eq 'Measured' -and $null -eq $w.Timeline[0].UnassignedCpu -and $null -eq $w.Summary.UnassignedCpu -and
    $null -eq $w.Summary.IoSharePct -and $null -ne $w.Summary.DefenderIoMiBs -and $null -ne $w.Summary.PrivateSharePct) 'a lost group cannot support residual CPU or full I/O'
$trimmed=@(& (Get-Module MSDefender) {
    param($source)
    function Stop-Job {param($Job,[switch]$Force,$ErrorAction)}
    function Remove-Job {param($Job,[switch]$Force,$ErrorAction)}
    function Receive-Job {
        param($Job,$ErrorAction)
        foreach($reading in $source) { $reading|ConvertTo-Json -Depth 7 -Compress }
    }
    Stop-DefenderSampler 'fabricated' ($source[0].AtMs-81) ($source[-1].AtMs+25)
} $points)
Check-Interval ($trimmed.Count -eq 5 -and $trimmed[0].AtMs -eq $points[1].AtMs) 'trace writer excludes a prior interval before saving'
$path=Join-Path $folder 'time.json'
$doc|ConvertTo-Json -Depth 10 -Compress|Set-Content -LiteralPath $path -Encoding UTF8
$run=Invoke-MsDefenderFleet -ReportPath $path -OutputPath $folder -IncludeWorkbook
$manifest=Get-Content -LiteralPath $run.Manifest -Raw -Encoding UTF8|ConvertFrom-Json
$worker=$manifest.Profile.Workers[0]
Check-Interval ($worker.Summary.State -eq 'Measured' -and $worker.Summary.CpuSharePct -eq 40 -and $worker.Summary.ProcessFrames -eq 6) 'synchronized readings usable in fleet'
Check-Interval ($worker.Summary.DefenderPrivateMiB -eq 280 -and $worker.Summary.PrivateSharePct -gt 60 -and $worker.Summary.PrivateSharePct -lt 65) 'private share of reported working sets'
Check-Interval ($worker.Summary.DefenderRank -eq 2 -and $worker.Summary.Leader -eq 'msedge') 'rank uses family total'
$expected=Export-MsDefenderDashboard -ReportPath $path -OutputPath (Join-Path $folder 'raw.html')
[IO.File]::Copy($expected.FullName,(Join-Path $OutputRoot 'windows-sample.html'),$true)
$project=Invoke-MsDefenderFleet -ReportPath $path -OutputPath $folder -Redact
$payload=[regex]::Match([IO.File]::ReadAllText($project.HtmlReport),'<script id="report-data" type="application/json">(.*?)</script>','Singleline').Groups[1].Value
Check-Interval ($payload -notmatch 'raw-lab|MsMpEng|msedge|17100864|\bIDProcess\b|powershell' -and $payload -match 'Windows process deltas') 'redaction preserves only the source and statistics'
$projection=$payload|ConvertFrom-Json
Check-Interval ($projection.Reports[0].ResourceSamples[1].DefenderPrivateMiB -eq 280 -and $projection.Reports[0].ResourceSamples[0].ProcessPairs -eq 7) 'redacted intervals'
Write-Host "[PASS] $($checks.Count) raw Windows process interval checks."
