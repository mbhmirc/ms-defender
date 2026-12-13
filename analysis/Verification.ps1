function Get-DefenderMedian([double[]]$Values) {
    $sorted=@($Values | Sort-Object)
    if (-not $sorted.Count) { return $null }
    $i=[int][math]::Floor($sorted.Count/2)
    if ($sorted.Count % 2) { return $sorted[$i] }
    return ($sorted[$i-1]+$sorted[$i])/2.0
}

function Get-DefenderVerification {
    param($Baseline,$Current)
    $a=$Baseline.ReportMetadata
    $b=$Current.ReportMetadata
    $issues=[Collections.Generic.List[string]]::new()
    $left=Get-Prop $Baseline 'WorkloadMeasurement'
    $right=Get-Prop $Current 'WorkloadMeasurement'
    foreach ($field in 'ComputerName','WorkloadId','WorkloadHash') {
        $x=Get-Prop $a $field
        $y=Get-Prop $b $field
        if (-not $x -or -not $y -or $x -ne $y) { $issues.Add("Missing or different $field.") }
    }
    foreach ($field in 'SyntheticWorkload','SyntheticWorkloadMode','TopN','MinDurationMs','Demo','Platform','LogicalProcessors') {
        if ((Get-Prop $a $field) -ne (Get-Prop $b $field)) { $issues.Add("Different $field.") }
    }
    if ((Get-Prop $a 'SyntheticWorkload') -or (Get-Prop $b 'SyntheticWorkload')) { $issues.Add('Synthetic workload.') }
    if ((Get-Prop $a 'Redacted') -or (Get-Prop $b 'Redacted')) { $issues.Add('Redacted report.') }
    if ($true -ne (Get-Prop $a 'RealTimeProtection') -or $true -ne (Get-Prop $b 'RealTimeProtection') -or
        (Get-Prop $a 'RealTimeProtection') -isnot [bool] -or (Get-Prop $b 'RealTimeProtection') -isnot [bool]) {
        $issues.Add('Protection state unknown or disabled.')
    }
    foreach ($m in $a,$b) {
        if ((Get-Prop $m WorkloadHash) -notmatch '^[a-fA-F0-9]{64}$' -or
            -not (Get-Prop $m Platform) -or -not (Get-Prop $m LogicalProcessors) -or
            (Get-Prop $m SyntheticWorkload) -isnot [bool]) { $issues.Add('Incomplete workload identity or environment.') }
    }
    $samples=@()
    foreach ($measure in $left,$right) {
        if (-not $measure -or -not (Get-Prop $measure ElapsedMs) -or $measure.ElapsedMs -isnot [array] -or $measure.ElapsedMs.Count -gt 100 -or
            $measure.ElapsedMs -contains $null -or $null -eq (Get-Prop $measure Warmup)) { $issues.Add('Invalid repetition data.') }
        $times=@(Get-Prop $measure 'ElapsedMs' | Where-Object { $_ -is [ValueType] -and $_ -isnot [bool] -and $_ -gt 0 -and $_ -lt [double]::PositiveInfinity })
        if ($times.Count -lt 3 -or $times.Count -ne @(Get-Prop $measure 'ElapsedMs').Count -or (Get-Prop $measure 'Succeeded') -isnot [bool] -or -not (Get-Prop $measure 'Succeeded')) {
            $issues.Add('Need at least three successful timed repetitions per run.')
        }
        $samples+=,([double[]]$times)
    }
    if ($samples[0].Length -ne $samples[1].Length -or (Get-Prop $left Warmup) -ne (Get-Prop $right Warmup)) {
        $issues.Add('Different repetition or warm-up counts.')
    }
    $before=Get-DefenderMedian $samples[0]
    $after=Get-DefenderMedian $samples[1]
    $gain=if ($before -and $after -and -not $issues.Count) { 100*($before-$after)/$before }
    $status='Inconclusive'
    if ($null -ne $gain) {
        $l=$samples[0] | Measure-Object -Minimum -Maximum
        $r=$samples[1] | Measure-Object -Minimum -Maximum
        if ($gain -ge 5 -and $r.Maximum -lt $l.Minimum) { $status='Faster' }
        elseif ($gain -le -5 -and $r.Minimum -gt $l.Maximum) { $status='Slower' }
        else { $issues.Add('Overlapping observations or median shift below 5%.') }
    }
    $resources=@(foreach ($key in 'DefenderCpu','EngineCpu','HostCpu','DefenderMiB','HostRam','DefenderIoMiBs') {
        $old=Get-Prop (Get-Prop $Baseline 'ResourceSummary') ($key+'Mean')
        $new=Get-Prop (Get-Prop $Current 'ResourceSummary') ($key+'Mean')
        [pscustomobject]@{Metric=$key;Before=$old;After=$new;Delta=if ($null -ne $old -and $null -ne $new) { [math]::Round([double]$new-[double]$old,3) } else { $null }}
    })
    [pscustomobject]@{
        Verdict=$status; Reasons=@($issues | Select-Object -Unique)
        BeforeMedianMs=$before; AfterMedianMs=$after; ElapsedReductionPct=if ($null -ne $gain) { [math]::Round($gain,2) } else { $null }
        Resources=$resources; LowerMedianIsBetter=$true; CausationEstablished=$false
    }
}

function Measure-MsDefenderWorkload {
    <#
    .SYNOPSIS
        Time a caller-supplied, repeatable local operation. A failed operation
        stops the run. The script text and its output never enter the report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$WorkloadId,
        [Parameter(Mandatory)][scriptblock]$Workload,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(3,100)][int]$Iterations=5,
        [ValidateRange(0,10)][int]$Warmup=1,
        [string]$BaselineReport
    )
    $ErrorActionPreference='Stop'
    $baseline=if ($BaselineReport) { Read-DefenderReport $BaselineReport }
    $hash=[Security.Cryptography.SHA256]::Create()
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($Workload.ToString())
        $digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','')
    } finally { $hash.Dispose() }
    $windows=$env:OS -eq 'Windows_NT'
    $mac=$PSVersionTable['Platform'] -eq 'Unix' -and $IsMacOS
    $rtp=$null
    if ($windows) {
        try { $rtp=(Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled } catch { Write-Verbose $_ }
    }
    if ($mac -and (Test-Path -LiteralPath '/usr/local/bin/mdatp' -PathType Leaf)) {
        $mode=& /usr/local/bin/mdatp health --field real_time_protection_enabled 2>$null
        if ($LASTEXITCODE -eq 0 -and $mode -in 'true','false') { $rtp=[bool]::Parse($mode) }
    }
    $job=$null
    $samples=@()
    $durations=[Collections.Generic.List[double]]::new()
    $start=[datetimeoffset]::UtcNow
    try {
        for ($i=-$Warmup;$i -lt $Iterations;$i++) {
            if ($i -eq 0) {
                if ($windows -or $mac) { $job=Start-DefenderSampler -IntervalSeconds 1 }
                $start=[datetimeoffset]::UtcNow
            }
            $global:LASTEXITCODE=0
            $watch=[Diagnostics.Stopwatch]::StartNew()
            & $Workload *> $null
            $success=$?
            $watch.Stop()
            if (-not $success -or $global:LASTEXITCODE -ne 0) { throw "Workload returned exit code $LASTEXITCODE." }
            if ($i -ge 0) { $durations.Add([math]::Max(0.0001,$watch.Elapsed.TotalMilliseconds)) }
        }
    } finally {
        $end=[datetimeoffset]::UtcNow
        if ($job) { $samples=@(Stop-DefenderSampler $job $start.ToUnixTimeMilliseconds() $end.ToUnixTimeMilliseconds()) }
    }
    $resourceReview=Get-DefenderResourceReview -Samples $samples -IntervalSeconds 1
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3; Kind='Benchmark'; ComputerName=[Environment]::MachineName
            GeneratedAt=$end.UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss UTC'); RecordingStartUnixMs=$start.ToUnixTimeMilliseconds()
            RecordDuration=($end-$start).TotalSeconds; SampleIntervalSeconds=1
            WorkloadId=$WorkloadId; WorkloadHash=$digest; RealTimeProtection=$rtp; SyntheticWorkload=$false
            Platform=[Environment]::OSVersion.VersionString; LogicalProcessors=[Environment]::ProcessorCount
        }
        WorkloadMeasurement=[pscustomobject]@{ElapsedMs=$durations.ToArray(); Succeeded=$true; Warmup=$Warmup; MedianMs=Get-DefenderMedian $durations.ToArray()}
        PerformanceImpactTable=@(); ResourceSamples=$samples; ResourceSummary=$resourceReview.Summary
        ResourceActivity=$resourceReview.Activity
    }
    $saved=Save-DefenderReport $report $OutputPath 'DefenderPerf_Benchmark'
    if ($baseline) {
        $check=Get-DefenderVerification $baseline $report
        $file=[IO.Path]::ChangeExtension($saved.JsonReport,'.verification.json')
        $check | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $file -Encoding utf8 -NoClobber
        Write-DefenderDashboard -Reports @($baseline,$report) -Comparison ([pscustomobject]@{Verification=$check}) -OutputPath $saved.HtmlReport -Force | Out-Null
        $saved | Add-Member NoteProperty Verification $check
        $saved | Add-Member NoteProperty VerificationPath $file
    }
    $saved
}
