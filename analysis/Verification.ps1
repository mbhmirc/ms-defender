# Preserve scalar types and reject arrays with a single item in scalar fields.
# PowerShell normally unwraps the latter when returning pipeline output.
function Get-MeasurementField($Object,[string]$Name) {
    if ($Object -is [Collections.IDictionary]) { return ,$Object[$Name] }
    if ($Object -and $Object.PSObject.Properties[$Name]) { return ,$Object.$Name }
}

function Get-WorkloadCaptureMode($Metadata) {
    if (Test-VersionAlias $Metadata @('TrialCapture')) {return 'Invalid'}
    $exists=if ($Metadata -is [Collections.IDictionary]) { $Metadata.Contains('TrialCapture') }
        else { $Metadata -and $null -ne $Metadata.PSObject.Properties['TrialCapture'] }
    if (-not $exists) {return 'Unspecified'}
    $mode=Get-MeasurementField $Metadata TrialCapture
    if ($mode -is [string] -and @('Standard','Clock','Scans.Light').Contains($mode)) {return $mode}
    return 'Invalid'
}

function Test-MeasurementInteger($Value,[long]$Minimum,[long]$Maximum=9007199254740991L) {
    $n=Get-ReportNumber $Value
    return $null -ne $n -and $n -ge $Minimum -and $n -le $Maximum -and $n -eq [math]::Floor([double]$n)
}

function Get-DefenderTimingSummary($Values) {
    if ($Values -isnot [array] -or $Values.Length -lt 3 -or $Values.Length -gt 100) { return $null }
    foreach ($v in $Values) {
        if ((Get-ReportNumber $v) -le 0) { return $null }
    }
    $sorted=[double[]]$Values.Clone()
    [array]::Sort($sorted)
    $middle=Get-DefenderMedian $sorted
    $deviation=@(foreach ($n in $sorted) { [math]::Abs($n-$middle) })
    [pscustomobject]@{
        Count=$sorted.Length;MinimumMs=$sorted[0];MedianMs=$middle;MaximumMs=$sorted[-1]
        MadMs=Get-DefenderMedian $deviation
        P95Ms=$sorted[[int][math]::Ceiling($sorted.Length*0.95)-1]
    }
}

function Test-MeasurementSummary($Measure,$Stats) {
    if ($null -eq $Stats) { return $false }
    foreach ($key in 'Count','MinimumMs','MedianMs','MaximumMs','P95Ms','MadMs') {
        $provided=if ($Measure -is [Collections.IDictionary]) { $Measure.Contains($key) } else { [bool]$Measure.PSObject.Properties[$key] }
        if (-not $provided) {continue}
        $value=Get-ReportNumber (Get-MeasurementField $Measure $key)
        if ($null -eq $value -or $value -lt 0 -or
            ($key -eq 'Count' -and $value -ne $Stats.Count) -or
            [math]::Abs([double]$value-$Stats.$key) -gt [math]::Max(1e-8,1e-12*$Stats.$key)) { return $false }
    }
    return $true
}

# Bind the comparison to exactly the files the caller named. Hashing is
# outside the timed interval. Names, file contents and per-file hashes stay
# out of the report. An unchanged pair of snapshots is not continuous proof.
function Get-DefenderInputFingerprint([string[]]$InputPath) {
    if (-not $InputPath) { return }
    $windows=$env:OS -eq 'Windows_NT'
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $records=[Collections.Generic.List[string]]::new()
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        foreach ($path in $InputPath) {
            if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
                throw 'Expected an existing input file.'
            }
            $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if ($item -isnot [IO.FileInfo]) { throw 'Expected a filesystem input file.' }
            $full=$item.FullName
            if ($windows) { $full=$full.ToUpperInvariant() }
            if (-not $seen.Add($full)) { throw 'Duplicate workload input file.' }
            $nameHash=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($full))).Replace('-','')
            $stream=$item.OpenRead()
            try { $hash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
            finally { $stream.Dispose() }
            $records.Add($nameHash+$hash)
        }
        $records.Sort([StringComparer]::Ordinal)
        $data=[Text.Encoding]::UTF8.GetBytes('DefenderBenchmarkInputs/1|'+($records -join '|'))
        [pscustomobject]@{Files=$records.Count;Sha256=[BitConverter]::ToString($sha.ComputeHash($data)).Replace('-','')}
    } finally { $sha.Dispose() }
}

function Read-DefenderEvidenceInput([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Report not found.' }
    $file=(Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
    $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
    $report=Read-DefenderReport $file
    if (-not $hash -or (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne $hash) { throw 'Input changed while reading.' }
    [pscustomobject]@{Report=$report;Sha256=$hash;Path=$file}
}

. (Join-Path $PSScriptRoot 'WorkloadResources.ps1')
function Get-DefenderVerification {
    param($Baseline,$Current,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPoints=5,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPct=15,
        [ValidateRange(0.1,100)][double]$MaxRamIncreasePoints=5,
        $BaselineWindow,$CurrentWindow
    )
    $a=$Baseline.ReportMetadata
    $b=$Current.ReportMetadata
    $issues=[Collections.Generic.List[string]]::new()
    $left=Get-MeasurementField $Baseline WorkloadMeasurement
    $right=Get-MeasurementField $Current WorkloadMeasurement
    $versions=Compare-DefenderVersionEvidence (Get-DefenderVersionEvidence $Baseline) (Get-DefenderVersionEvidence $Current)
    if ($versions.Issue) { $issues.Add($versions.Issue) }
    $baselineCapture=Get-WorkloadCaptureMode $a
    $currentCapture=Get-WorkloadCaptureMode $b
    if ($baselineCapture -eq 'Invalid' -or $baselineCapture -cne $currentCapture) {
        $issues.Add('Different or invalid trial capture modes.')
    }
    if ($left -is [array] -or $right -is [array]) { $issues.Add('Expected a single workload measurement per report.') }
    foreach ($field in 'ComputerName','WorkloadId','WorkloadHash','Platform') {
        $x=Get-MeasurementField $a $field
        $y=Get-MeasurementField $b $field
        if ($x -isnot [string] -or $y -isnot [string] -or -not $x.Trim() -or -not $y.Trim() -or
            -not [string]::Equals($x,$y,[StringComparison]::OrdinalIgnoreCase)) { $issues.Add("Missing or different $field.") }
    }
    foreach ($field in 'SyntheticWorkload','SyntheticWorkloadMode','TopN','MinDurationMs','Demo','LogicalProcessors','PowerShellVersion') {
        $x=Get-MeasurementField $a $field
        $y=Get-MeasurementField $b $field
        if ($field -in 'PowerShellVersion','SyntheticWorkloadMode') {
            if (($null -ne $x -and $x -isnot [string]) -or ($null -ne $y -and $y -isnot [string]) -or
                -not [object]::Equals($x,$y)) { $issues.Add("Different $field.") }
        } elseif ($x -ne $y -or $y -ne $x) { $issues.Add("Different $field.") }
    }
    foreach ($m in $a,$b) {
        $synthetic=Get-MeasurementField $m SyntheticWorkload
        $redacted=Get-MeasurementField $m Redacted
        $demo=Get-MeasurementField $m Demo
        $rtp=Get-MeasurementField $m RealTimeProtection
        $hasEnd=if ($m -is [Collections.IDictionary]) { $m.Contains('RealTimeProtectionEnd') } else { [bool]$m.PSObject.Properties['RealTimeProtectionEnd'] }
        if ($hasEnd) {
            $rtpEnd=Get-MeasurementField $m RealTimeProtectionEnd
            if ($rtpEnd -isnot [bool] -or -not $rtpEnd) { $issues.Add('Protection state unknown or disabled at completion.') }
        }
        foreach ($k in 'TopN','MinDurationMs') {
            $value=Get-MeasurementField $m $k
            if ($null -ne $value -and -not (Test-MeasurementInteger $value 0)) { $issues.Add("Invalid $k.") }
        }
        $version=Get-MeasurementField $m PowerShellVersion
        if ($synthetic -isnot [bool] -or $synthetic) { $issues.Add('Synthetic or unknown workload.') }
        if ($null -ne $redacted -and ($redacted -isnot [bool] -or $redacted)) { $issues.Add('Redacted or unknown report.') }
        if ($rtp -isnot [bool] -or -not $rtp) { $issues.Add('Protection state unknown or disabled.') }
        if ((Get-MeasurementField $m WorkloadHash) -cnotmatch '\A[a-fA-F0-9]{64}\z' -or
            -not (Test-MeasurementInteger (Get-MeasurementField $m LogicalProcessors) 1) -or
            ($null -ne $version -and ($version -isnot [string] -or -not $version.Trim())) -or
            ($null -ne $demo -and $demo -isnot [bool])) { $issues.Add('Incomplete workload identity or environment.') }
    }
    $firstHash=Get-MeasurementField $a InputSha256
    $lastHash=Get-MeasurementField $b InputSha256
    $firstCount=Get-MeasurementField $a InputCount
    $lastCount=Get-MeasurementField $b InputCount
    $inputState='Not recorded'
    if ($null -ne $firstHash -or $null -ne $lastHash -or $null -ne $firstCount -or $null -ne $lastCount) {
        if ($firstHash -is [string] -and $lastHash -is [string] -and $firstHash -cmatch '\A[a-fA-F0-9]{64}\z' -and
            [string]::Equals($firstHash,$lastHash,[StringComparison]::OrdinalIgnoreCase) -and (Test-MeasurementInteger $firstCount 1) -and
            (Test-MeasurementInteger $lastCount 1) -and $firstCount -eq $lastCount) { $inputState='Matched' }
        else { $inputState='Mismatch';$issues.Add('Different or incomplete workload inputs.') }
    }
    $before=Get-DefenderTimingSummary (Get-MeasurementField $left ElapsedMs)
    $after=Get-DefenderTimingSummary (Get-MeasurementField $right ElapsedMs)
    if (-not $before -or -not $after) { $issues.Add('Need 3 to 100 positive, finite elapsed times per run.') }
    elseif (-not (Test-MeasurementSummary $left $before) -or -not (Test-MeasurementSummary $right $after)) {
        $issues.Add('The timing summary disagrees with the original repetitions.')
    }
    foreach ($measure in $left,$right) {
        $success=Get-MeasurementField $measure Succeeded
        if ($success -isnot [bool] -or -not $success -or -not (Test-MeasurementInteger (Get-MeasurementField $measure Warmup) 0 10)) {
            $issues.Add('Invalid warm-up count or unsuccessful operation.')
        }
    }
    if ((Get-Prop $before Count) -ne (Get-Prop $after Count) -or (Get-Prop $left Warmup) -ne (Get-Prop $right Warmup)) {
        $issues.Add('Different repetition or warm-up counts.')
    }
    $gain=$null
    $status='Inconclusive'
    if (-not $issues.Count) {
        $gain=100*(($before.MedianMs-$after.MedianMs)/$before.MedianMs)
        if ([double]::IsInfinity($gain) -or [double]::IsNaN($gain)) { $gain=$null;$issues.Add('Invalid elapsed time range.') }
        elseif ($gain -ge 5 -and $after.MaximumMs -lt $before.MinimumMs) { $status='Faster' }
        elseif ($gain -le -5 -and $after.MinimumMs -gt $before.MaximumMs) { $status='Slower' }
        else { $issues.Add('Overlapping observations or median shift below 5%.') }
    }
    $hostAssessment=$null
    if ($left -and $right) {
        $criteria=[pscustomobject]@{MinCpuImprovementPoints=$MinCpuImprovementPoints;MinCpuImprovementPct=$MinCpuImprovementPct;MaxRamIncreasePoints=$MaxRamIncreasePoints}
        $hostAssessment=Get-WorkloadHostAssessment $Baseline $Current ($null -ne $gain) $inputState $status $criteria $BaselineWindow $CurrentWindow
    }
    $resources=@(foreach ($key in 'DefenderCpu','EngineCpu','HostCpu','DefenderMiB','HostRam','DefenderIoMiBs') {
        $old=Get-ReportNumber (Get-MeasurementField (Get-Prop $Baseline 'ResourceSummary') ($key+'Mean'))
        $new=Get-ReportNumber (Get-MeasurementField (Get-Prop $Current 'ResourceSummary') ($key+'Mean'))
        [pscustomobject]@{Metric=$key;Before=$old;After=$new;Delta=if ($null -ne $old -and $null -ne $new) { [math]::Round([double]$new-[double]$old,3) } else { $null }}
    })
    [pscustomobject]@{
        Verdict=$status; Reasons=@($issues | Select-Object -Unique); Versions=$versions
        BaselineCapture=$baselineCapture;CurrentCapture=$currentCapture
        Before=$before;After=$after;InputStatus=$inputState
        BeforeMedianMs=Get-Prop $before MedianMs; AfterMedianMs=Get-Prop $after MedianMs
        ElapsedReductionPct=if ($null -ne $gain) { [math]::Round($gain,2) } else { $null }
        Resources=$resources; HostAssessment=$hostAssessment; LowerMedianIsBetter=$true; CausationEstablished=$false
    }
}

function Get-MeasurementProtectionPoint([bool]$Windows,[bool]$Mac) {
    if ($Windows) { return Read-DefenderStatusPoint }
    $value=$null
    if ($Mac -and (Test-Path -LiteralPath '/usr/local/bin/mdatp' -PathType Leaf)) {
        $mode=& /usr/local/bin/mdatp health --field real_time_protection_enabled 2>$null
        if ($LASTEXITCODE -eq 0 -and $mode -in 'true','false') { $value=[bool]::Parse($mode) }
    }
    [pscustomobject]@{RealTimeProtection=$value}
}

# Verify create and write access before starting an expensive operation.
# Never touch a pre-existing file. Close the temporary handle on any failure.
function Assert-MeasurementDestination([string]$Path) {
    $file=Resolve-PrivateEvidenceFile $Path
    $writer=[IO.FileStream]::new($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,4096,
        [IO.FileOptions]::DeleteOnClose)
    try { $writer.WriteByte(0);$writer.Flush($true) }
    finally { $writer.Dispose() }
}

# Check errors as the operation produces them. Windows PowerShell wraps
# native stderr in error records even for a successful compiler invocation.
function Invoke-MeasuredOperation([scriptblock]$Operation) {
    $normal=$false
    $prior=$ErrorActionPreference
    try {
        $desktop=$PSVersionTable.PSEdition -eq 'Desktop'
        if ($desktop) {
            # Script blocks supplied from outside this module retain their own
            # session state. Set Continue only in the invoked child scope.
            $preferences=[Collections.Generic.List[Management.Automation.PSVariable]]::new()
            $preferences.Add([Management.Automation.PSVariable]::new(
                'ErrorActionPreference',[Management.Automation.ActionPreference]::Continue))
            $ErrorActionPreference='Continue'
        }
        # An unlabelled break or continue must end here, not in the caller's
        # iteration loop. A normal return sets the completion marker.
        do {
            # Keep normal program output out of the per-error pipeline.
            & {
                if ($desktop) { $null=$Operation.InvokeWithContext($null,$preferences) }
                else { & $Operation 1>$null }
            } 2>&1 3>$null 4>$null 5>$null 6>$null | ForEach-Object {
                if ($_ -is [Management.Automation.ErrorRecord] -and
                    -not ($_.FullyQualifiedErrorId -in 'NativeCommandError','NativeCommandErrorMessage' -and
                        $_.Exception -is [Management.Automation.RemoteException])) {
                    throw 'Operation reported a PowerShell error.'
                }
            }
            $success=$?
            $normal=$true
        } while ($false)
    } finally { $ErrorActionPreference=$prior }
    if (-not $normal -or (-not $success -and $global:LASTEXITCODE -eq 0)) {throw 'Operation did not complete successfully.'}
}

function Measure-MsDefenderWorkload {
    <#
    .SYNOPSIS
        Time a caller-supplied, repeatable local operation. A failed operation
        stops the run. The script text and its output never enter the report.
    .PARAMETER InputPath
        Explicit files used by the task. Hashes their absolute names and bytes
        before warm-up and after measurement, outside the timed interval. A
        changed set stops the comparison. Reports store one hash and a count.
        Only include inputs that the task is expected to leave unchanged.
    .PARAMETER TrialTarget
        Save a separate local Windows timing log with precise UTC boundaries,
        including warm-ups. Specify the exact target path for matching. This
        option neither opens nor runs the named target. Workload is executed.
    .PARAMETER TrialFolder
        Optional workload folder to match separately from the executable.
        Defaults to the target directory. Both scopes use exact path text.
    .PARAMETER RecordTrials
        With TrialTarget, use the installed Windows Performance Recorder and
        Defender scan profile in a dedicated local session. Saves an ETL and
        links up to 50,000 ranked requests. Requires an elevated 64-bit shell.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$WorkloadId,
        [Parameter(Mandatory)][scriptblock]$Workload,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(3,100)][int]$Iterations=5,
        [ValidateRange(0,10)][int]$Warmup=1,
        [string]$BaselineReport,
        [ValidateNotNullOrEmpty()][string[]]$InputPath,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPoints=5,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPct=15,
        [ValidateRange(0.1,100)][double]$MaxRamIncreasePoints=5,
        [ValidateNotNullOrEmpty()][string]$TrialTarget,
        [ValidateNotNullOrEmpty()][string]$TrialFolder,
        [switch]$RecordTrials
    )
    $ErrorActionPreference='Stop'
    if (-not $WorkloadId.Trim()) { throw 'WorkloadId cannot be blank.' }
    $log=$capture=$recording=$null
    if ($TrialTarget) {
        $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
        $log=New-DefenderTrialLog $WorkloadId $TrialTarget $TrialFolder
    } elseif ($TrialFolder -or $RecordTrials) {throw 'TrialFolder and RecordTrials require TrialTarget.'}
    $logging=[bool]$log
    $source=if ($BaselineReport) { Read-DefenderEvidenceInput $BaselineReport }
    $inputs=Get-DefenderInputFingerprint $InputPath
    $hash=[Security.Cryptography.SHA256]::Create()
    try {
        $bytes=[Text.Encoding]::UTF8.GetBytes($Workload.ToString())
        $digest=[BitConverter]::ToString($hash.ComputeHash($bytes)).Replace('-','')
    } finally { $hash.Dispose() }
    $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath
    $null=[IO.Directory]::CreateDirectory($OutputPath)
    Assert-MeasurementDestination (Join-Path $OutputPath ('Probe-'+[guid]::NewGuid().ToString('N')+'.tmp'))
    $windows=$env:OS -eq 'Windows_NT'
    $mac=$PSVersionTable['Platform'] -eq 'Unix' -and $IsMacOS
    $previous=Get-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $old=if ($previous) {$previous.Value}
    try {
        $initial=Get-MeasurementProtectionPoint $windows $mac
        $job=$null
        $samples=@()
        $durations=[Collections.Generic.List[double]]::new()
        $start=[datetimeoffset]::UtcNow
        try {
            if ($RecordTrials) { $capture=Start-DefenderTrialRecording $OutputPath }
            for ($i=-$Warmup;$i -lt $Iterations;$i++) {
                if ($i -eq 0) {
                    if ($windows -or $mac) { $job=Start-DefenderSampler -IntervalSeconds 1 }
                    $start=[datetimeoffset]::UtcNow
                }
                $global:LASTEXITCODE=0
                if ($log) { $firstTrial=Read-TrialSystemClock }
                $watch=[Diagnostics.Stopwatch]::StartNew()
                Invoke-MeasuredOperation $Workload
                $watch.Stop()
                if ($log) { $lastTrial=Read-TrialSystemClock }
                if ($global:LASTEXITCODE -ne 0) { throw "Workload returned exit code $LASTEXITCODE." }
                if ($logging) { $logging=Add-DefenderTrial $log $firstTrial $lastTrial $watch.ElapsedTicks ($i -lt 0) }
                if ($i -ge 0) { $durations.Add([math]::Max(0.0001,$watch.Elapsed.TotalMilliseconds)) }
            }
        } finally {
            $end=[datetimeoffset]::UtcNow
            try {
                if ($job) { $samples=@(Stop-DefenderSampler $job $start.ToUnixTimeMilliseconds() $end.ToUnixTimeMilliseconds()) }
            } finally {
                if ($capture) { $recording=Stop-DefenderTrialRecording $capture }
            }
        }
        if ($durations.Count -ne $Iterations -or ($logging -and $log.Trials.Count -ne $Iterations+$Warmup)) {
            throw 'Incomplete workload repetitions. No timing report was produced.'
        }
        $final=Get-MeasurementProtectionPoint $windows $mac
    } finally {
        if ($previous) {$global:LASTEXITCODE=$old}
        else {Remove-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue}
    }
    if ($inputs) {
        $current=try { Get-DefenderInputFingerprint $InputPath } catch { $null }
        if (-not $current -or $current.Sha256 -ne $inputs.Sha256) { throw 'Workload inputs changed during measurement.' }
    }
    if ($source -and $source.Sha256 -ne (Get-FileHash -LiteralPath $source.Path -Algorithm SHA256).Hash) {
        throw 'Baseline changed during measurement.'
    }
    $measurement=Get-DefenderTimingSummary $durations.ToArray()
    $measurement | Add-Member NoteProperty ElapsedMs $durations.ToArray()
    $measurement | Add-Member NoteProperty Warmup $Warmup
    $measurement | Add-Member NoteProperty Succeeded $true
    $resourceReview=Get-DefenderResourceReview -Samples $samples -IntervalSeconds 1
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3; Kind='Benchmark'; ComputerName=[Environment]::MachineName
            GeneratedAt=$end.UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss UTC',[Globalization.CultureInfo]::InvariantCulture); RecordingStartUnixMs=$start.ToUnixTimeMilliseconds()
            RecordDuration=($end-$start).TotalSeconds; SampleIntervalSeconds=1
            TrialCapture=if ($RecordTrials) {'Scans.Light'} elseif ($log) {'Clock'} else {'Standard'}
            WorkloadId=$WorkloadId; WorkloadHash=$digest; RealTimeProtection=$initial.RealTimeProtection; SyntheticWorkload=$false
            Platform=[Environment]::OSVersion.VersionString; LogicalProcessors=(Get-DefenderLogicalProcessorCount)
            PowerShellVersion=$PSVersionTable.PSVersion.ToString();RealTimeProtectionEnd=$final.RealTimeProtection
        }
        WorkloadMeasurement=$measurement
        PerformanceImpactTable=@(); ResourceSamples=$samples; ResourceSummary=$resourceReview.Summary
        ResourceActivity=$resourceReview.Activity
    }
    if ($windows) { Add-DefenderVersionFields $report.ReportMetadata $initial $final }
    if ($inputs) {
        $report.ReportMetadata | Add-Member NoteProperty InputCount $inputs.Files
        $report.ReportMetadata | Add-Member NoteProperty InputSha256 $inputs.Sha256
    }
    $saved=Save-DefenderReport $report $OutputPath 'DefenderPerf_Benchmark' -PrivateOutput:([bool]$log)
    if ($log) {
        if (-not $logging) { $log=Limit-DefenderTrialLog $log }
        Save-DefenderTrialLog $log $saved $recording
    }
    if ($source) {
        $baseline=$source.Report
        $check=Get-DefenderVerification $baseline $report $MinCpuImprovementPoints $MinCpuImprovementPct $MaxRamIncreasePoints
        $check | Add-Member NoteProperty BaselineSha256 $source.Sha256
        $check | Add-Member NoteProperty CurrentSha256 (Get-FileHash -LiteralPath $saved.JsonReport -Algorithm SHA256).Hash
        $file=[IO.Path]::ChangeExtension($saved.JsonReport,'.verification.json')
        $check | ConvertTo-Json -Depth 6 | Out-File -LiteralPath $file -Encoding utf8 -NoClobber
        Write-DefenderDashboard -Reports @($baseline,$report) -Comparison ([pscustomobject]@{Verification=$check}) -OutputPath $saved.HtmlReport -Force | Out-Null
        $saved | Add-Member NoteProperty Verification $check
        $saved | Add-Member NoteProperty VerificationPath $file
    }
    $saved
}
