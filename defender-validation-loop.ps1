<#
.SYNOPSIS
    Self-elevating loop harness for defender-test.ps1.

.DESCRIPTION
    Prompts for UAC elevation when needed, then runs repeated validation cycles
    against defender.ps1 through defender-test.ps1. Each cycle gets its own
    output directory, and a consolidated loop_summary.json is updated after
    every run.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 20)]
    [int]$Iterations = 2,

    [ValidateRange(10, 900)]
    [int]$RecordingSeconds = 180,

    [ValidateRange(5, 100)]
    [int]$TopN = 25,

    [ValidateRange(0, 240)]
    [int]$WaitMinutes = 15,

    [string]$OutputRoot,

    [datetime]$StartAt,

    [string]$StartAtTime,

    [switch]$StrictCAB,

    [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
    [string]$SyntheticWorkloadMode = 'Mixed',

    [switch]$AIMode,
    [switch]$StopOnFailure,
    [ValidateRange(0, 900000)][int]$MinDurationMs = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$selfPath = $MyInvocation.MyCommand.Path
$testHarness = Join-Path $scriptDir 'defender-test.ps1'

. (Join-Path $PSScriptRoot 'ElevationHelpers.ps1')
. (Join-Path $PSScriptRoot 'Resolve-ScheduledStart.ps1')
. (Join-Path $PSScriptRoot 'analysis/LocalOutput.ps1')

# Cycle reports list exclusions. Keep them out of the checkout and OneDrive.
if (-not $OutputRoot) {
    $OutputRoot = Join-Path (Get-DefenderPrivateOutputRoot 'runs') ("validation_loop_{0}" -f ((Get-Date).ToString('yyyyMMdd_HHmmss',[Globalization.CultureInfo]::InvariantCulture)))
}

function Wait-UntilScheduledStart {
    param(
        [Parameter(Mandatory)][datetime]$StartAt,
        [string]$Mode = 'DateTime',
        [string]$InputText
    )

    $waitStartedAt = Get-Date
    $remaining = $StartAt - $waitStartedAt
    if ($remaining.TotalSeconds -le 0) {
        return 0
    }

    $waitDescription = if ($remaining.TotalMinutes -ge 1) {
        "{0} minute(s)" -f [math]::Ceiling($remaining.TotalMinutes)
    }
    else {
        "{0} second(s)" -f [math]::Ceiling($remaining.TotalSeconds)
    }

    Write-Stage -Stage 'SCHEDULE' -Message ("Mode: {0}" -f $Mode) -Color Yellow
    if ($InputText) {
        Write-Stage -Stage 'SCHEDULE' -Message ("Requested input: {0}" -f $InputText) -Color Yellow
    }
    Write-Stage -Stage 'SCHEDULE' -Message ("Waiting until {0} ({1})" -f $StartAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture), $waitDescription) -Color Yellow

    while ($true) {
        $remaining = $StartAt - (Get-Date)
        if ($remaining.TotalSeconds -le 0) {
            break
        }

        $sleepSeconds = [int][math]::Min([math]::Ceiling($remaining.TotalSeconds), 60)
        Start-Sleep -Seconds $sleepSeconds
    }

    return [math]::Round(((Get-Date) - $waitStartedAt).TotalSeconds, 1)
}

function Get-LatestFilePath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Filter
    )

    $item = Get-ChildItem -LiteralPath $Path -Filter $Filter -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if ($item) { return $item.FullName }
    return $null
}

function Save-LoopSummary {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Settings,
        [Parameter(Mandatory)]$History
    )

    $payload = [ordered]@{
        GeneratedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        Settings    = $Settings
        Cycles      = @($History)
    }

    $payload | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $Path -Encoding UTF8 -Force
}

$OutputRoot = Resolve-ValidationOutput $OutputRoot $scriptDir
$startAtSpecified = $PSBoundParameters.ContainsKey('StartAt')
$startAtTimeSpecified = $PSBoundParameters.ContainsKey('StartAtTime')
try {
    $scheduleRequest = Resolve-ScheduledStart -ExplicitStart $StartAt -TimeOfDay $StartAtTime -ExplicitStartSpecified $startAtSpecified -TimeOfDaySpecified $startAtTimeSpecified
}
catch {
    Write-Stage -Stage 'SCHEDULE' -Message $_.Exception.Message -Color Red
    exit 1
}
$scheduledWaitSeconds = 0

if (-not (Test-Path -LiteralPath $testHarness)) {
    throw "Test harness not found: $testHarness"
}

if (-not (Test-IsAdministrator)) {
    Write-Stage -Stage 'ELEVATE' -Message 'Requesting administrator approval via UAC...'
    $hostExecutable = Get-PowerShellHostExecutable
    $workingDirectory = Get-SafeElevationWorkingDirectory

    $argList = @(
        '-NoProfile'
        '-ExecutionPolicy'
        'Bypass'
        '-File'
        $selfPath
        '-Iterations'
        $Iterations
        '-RecordingSeconds'
        $RecordingSeconds
        '-TopN'
        $TopN
        '-MinDurationMs'
        $MinDurationMs
        '-WaitMinutes'
        $WaitMinutes
        '-OutputRoot'
        $OutputRoot
        '-SyntheticWorkloadMode'
        $SyntheticWorkloadMode
    )

    if ($scheduleRequest) {
        Write-Stage -Stage 'SCHEDULE' -Message ("Scheduled first cycle resolved to {0}" -f $scheduleRequest.StartAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture))
        # A late UAC approval can pass a time of day, so the elevated run resolves it again.
        if ($startAtTimeSpecified) {
            $argList += '-StartAtTime'
            $argList += $StartAtTime
        }
        else {
            $argList += '-StartAt'
            $argList += $scheduleRequest.StartAt.ToString('o')
        }
    }
    if ($StrictCAB) {
        $argList += '-StrictCAB'
    }

    if ($AIMode) { $argList += '-AIMode' }
    if ($StopOnFailure) {
        $argList += '-StopOnFailure'
    }

    $argumentLine = Join-CommandLineArguments -Arguments $argList
    $elevatedExitCode = Invoke-ElevatedRelaunch -StartProcess { Start-PowerShellRelaunch -FilePath $hostExecutable -Arguments $argumentLine -WorkingDirectory $workingDirectory }
    Write-Stage -Stage 'ELEVATE' -Message ("Elevated loop finished with exit code {0}." -f $elevatedExitCode) -Color $(if ($elevatedExitCode -eq 0) { 'Green' } else { 'Yellow' })
    exit $elevatedExitCode
}

$OutputRoot = New-PrivateOutputDirectory -Path $OutputRoot -Repository $scriptDir

$summaryFile = Join-Path $OutputRoot 'loop_summary.json'
$cycleHost = Get-PowerShellHostExecutable
$settings = [ordered]@{
    PSEdition        = [string]$PSVersionTable.PSEdition
    PSVersion        = $PSVersionTable.PSVersion.ToString()
    Iterations       = $Iterations
    RecordingSeconds = $RecordingSeconds
    TopN             = $TopN
    MinDurationMs      = $MinDurationMs
    WaitMinutes      = $WaitMinutes
    ScheduleMode     = if ($scheduleRequest) { $scheduleRequest.Mode } else { 'Immediate' }
    ScheduleInput    = if ($scheduleRequest) { $scheduleRequest.InputText } else { $null }
    ScheduledStartAt = if ($scheduleRequest) { $scheduleRequest.StartAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) } else { $null }
    ScheduledWaitSeconds = $scheduledWaitSeconds
    StrictCAB        = [bool]$StrictCAB
    SyntheticWorkloadMode = $SyntheticWorkloadMode
    OutputRoot       = $OutputRoot
    StopOnFailure    = [bool]$StopOnFailure
    AIMode           = [bool]$AIMode
}

$history = [System.Collections.Generic.List[object]]::new()

Write-Stage -Stage 'START' -Message "Output root: $OutputRoot"
Write-Stage -Stage 'START' -Message "Running $Iterations cycle(s) with a $WaitMinutes minute pause between runs."

if ($scheduleRequest) {
    $scheduledWaitSeconds = Wait-UntilScheduledStart -StartAt $scheduleRequest.StartAt -Mode $scheduleRequest.Mode -InputText $scheduleRequest.InputText
    $settings['ScheduledWaitSeconds'] = $scheduledWaitSeconds
}

for ($iteration = 1; $iteration -le $Iterations; $iteration++) {
    $cycleStartedAt = Get-Date
    $cycleDir = Join-Path $OutputRoot ("cycle_{0:00}_{1}" -f $iteration, $cycleStartedAt.ToString('yyyyMMdd_HHmmss',[Globalization.CultureInfo]::InvariantCulture))
    $cycleDir = New-PrivateOutputDirectory -Path $cycleDir -Repository $scriptDir

    Write-Stage -Stage 'CYCLE' -Message "Starting cycle $iteration of $Iterations" -Color Yellow

    $exceptionMessage = $null
    $exitCode = 0
    $resultData = $null

    try {
        $testArgs = @(
            '-NoProfile'
            '-ExecutionPolicy'
            'Bypass'
            '-File'
            $testHarness
            '-RecordingSeconds'
            $RecordingSeconds
            '-TopN'
            $TopN
            '-MinDurationMs'
            $MinDurationMs
            '-OutputRoot'
            $cycleDir
            '-SyntheticWorkloadMode'
            $SyntheticWorkloadMode
            '-NoAutoClose'
            '-NoOpenReport'
        )

        if ($StrictCAB) {
            $testArgs += '-StrictCAB'
        }

        if ($AIMode) { $testArgs += '-AIMode' }
        # The same edition as this loop, so its result counts for the edition that ran it.
        & $cycleHost @testArgs
        $exitCode = $LASTEXITCODE
    }
    catch {
        $exceptionMessage = $_.ToString()
        $exitCode = 1
        Write-Stage -Stage 'ERROR' -Message $exceptionMessage -Color Red
    }

    $resultFile = Get-LatestFilePath -Path $cycleDir -Filter 'test_result_*.json'
    if ($resultFile) {
        try {
            $resultData = Get-Content -LiteralPath $resultFile -Raw | ConvertFrom-Json
        }
        catch {
            $parseMessage = "Could not parse result JSON '$resultFile': $_"
            $exceptionMessage = if ($exceptionMessage) { "$exceptionMessage | $parseMessage" } else { $parseMessage }
            $exitCode = 1
            Write-Stage -Stage 'ERROR' -Message $parseMessage -Color Red
        }
    }
    else {
        $missingMessage = "No test_result_*.json file found under $cycleDir"
        $exceptionMessage = if ($exceptionMessage) { "$exceptionMessage | $missingMessage" } else { $missingMessage }
        $exitCode = 1
        Write-Stage -Stage 'ERROR' -Message $missingMessage -Color Red
    }

    $historyEntry = [ordered]@{
        Cycle      = $iteration
        StartedAt  = $cycleStartedAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        FinishedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        PSEdition  = if ($resultData -and $resultData.PSObject.Properties['PSEdition']) { $resultData.PSEdition } else { $null }
        PSVersion  = if ($resultData -and $resultData.PSObject.Properties['PSVersion']) { $resultData.PSVersion } else { $null }
        ExitCode   = $exitCode
        Verdict    = if ($resultData) { $resultData.Verdict } else { 'ERROR' }
        Passed     = if ($resultData) { $resultData.Passed } else { $null }
        Warned     = if ($resultData) { $resultData.Warned } else { $null }
        Failed     = if ($resultData) { $resultData.Failed } else { $null }
        ResultFile = $resultFile
        LogFile    = if ($resultData) { $resultData.LogFile } else { Get-LatestFilePath -Path $cycleDir -Filter 'test_run_*.log' }
        ReportDir  = if ($resultData) { $resultData.ReportDir } else { $null }
        Exception  = $exceptionMessage
    }

    $history.Add([PSCustomObject]$historyEntry)
    Save-LoopSummary -Path $summaryFile -Settings $settings -History $history

    if ($historyEntry.ExitCode -eq 0 -and $historyEntry.Verdict -eq 'PASS') {
        Write-Stage -Stage 'CYCLE' -Message "Cycle $iteration passed. Summary updated: $summaryFile" -Color Green
    }
    else {
        Write-Stage -Stage 'CYCLE' -Message "Cycle $iteration failed. Summary updated: $summaryFile" -Color Red
    }

    if ($StopOnFailure -and ($historyEntry.ExitCode -ne 0 -or $historyEntry.Verdict -eq 'FAIL')) {
        Write-Stage -Stage 'STOP' -Message 'Stopping early because StopOnFailure is set.' -Color Yellow
        break
    }

    if ($iteration -lt $Iterations) {
        $nextRun = (Get-Date).AddMinutes($WaitMinutes)
        Write-Stage -Stage 'WAIT' -Message "Sleeping $WaitMinutes minute(s) until $($nextRun.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture))" -Color Yellow
        Start-Sleep -Seconds ($WaitMinutes * 60)
    }
}

$failedCycles = @($history | Where-Object { $_.ExitCode -ne 0 -or $_.Verdict -eq 'FAIL' }).Count
$warnedCycles = @($history | Where-Object { $_.Warned -gt 0 }).Count

Write-Stage -Stage 'DONE' -Message "Cycles completed: $($history.Count), failed: $failedCycles, warned: $warnedCycles"
Write-Stage -Stage 'DONE' -Message "Loop summary: $summaryFile"

exit $(if ($failedCycles -gt 0) { 1 } else { 0 })
