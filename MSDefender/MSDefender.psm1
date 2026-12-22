$script:RepositoryRoot = Split-Path -Parent $PSScriptRoot
$script:EntryScripts = @{
    Defender        = Join-Path $script:RepositoryRoot 'defender.ps1'
    SingleRun       = Join-Path $script:RepositoryRoot 'defender-single-run.ps1'
    ValidationLoop  = Join-Path $script:RepositoryRoot 'defender-validation-loop.ps1'
    Workload        = Join-Path $script:RepositoryRoot 'defender-workload.ps1'
    TestHarness     = Join-Path $script:RepositoryRoot 'defender-test.ps1'
    Compare         = Join-Path $script:RepositoryRoot 'defender-compare.ps1'
    OfflineFixtures = Join-Path $script:RepositoryRoot 'defender-offline-fixture-tests.ps1'
    Dashboard       = Join-Path $script:RepositoryRoot 'dashboard\Export-Dashboard.ps1'
    ReportLib       = Join-Path $script:RepositoryRoot 'defender-report-lib.ps1'
    ElevationHelpers = Join-Path $script:RepositoryRoot 'ElevationHelpers.ps1'
}

foreach ($scriptPath in $script:EntryScripts.Values) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "MSDefender module dependency not found: $scriptPath"
    }
}

. $script:EntryScripts.ReportLib
. $script:EntryScripts.ElevationHelpers
. $script:EntryScripts.Dashboard
foreach ($component in 'Resources','Mac','History','Verification','Diagnostics','Firewall','FirewallRules','Preferences','Mdatp','TraceProfile','EngineTime','ScanStream','RecordingPicker','ScanBatch','ScanBreakdown','TrialTrace','TrialCapture','DeveloperBaseline','BuildTimings','Workstation','WorkstationCapture','JsonReader','WatchHistory','WatchRecording','FileIo','LiveFileIo','TraceLink','Fleet','Exposure','Remediation','Response','BuildProfile','Workbook','Review','Artifacts','Bundle','SupportEvidence') {
    . (Join-Path $script:RepositoryRoot "analysis/$component.ps1")
}

function Get-MsDefenderHostExecutable {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        return 'powershell.exe'
    }
    # PowerShell 7 has no .exe suffix on Linux and macOS.
    if ($env:OS -ne 'Windows_NT') {
        return 'pwsh'
    }

    return 'pwsh.exe'
}

function ConvertTo-MsDefenderScriptArguments {
    param(
        [Parameter(Mandatory)][hashtable]$Parameters
    )

    $argumentList = New-Object System.Collections.Generic.List[string]

    foreach ($entry in $Parameters.GetEnumerator() | Sort-Object Key) {
        $name = $entry.Key
        $value = $entry.Value

        if ($null -eq $value) {
            continue
        }

        if ($value -is [System.Management.Automation.SwitchParameter]) {
            if ($value.IsPresent) {
                [void]$argumentList.Add("-$name")
            }
            continue
        }

        if ($value -is [datetime]) {
            [void]$argumentList.Add("-$name")
            [void]$argumentList.Add($value.ToString('o'))
            continue
        }

        [void]$argumentList.Add("-$name")
        [void]$argumentList.Add([string]$value)
    }

    return $argumentList.ToArray()
}

function Invoke-MsDefenderScript {
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter()][hashtable]$Parameters = @{}
    )

    $hostExecutable = Get-MsDefenderHostExecutable
    $scriptArguments = @(ConvertTo-MsDefenderScriptArguments -Parameters $Parameters)

    $nativeArguments = @(ConvertTo-NativeCommandArguments -Arguments (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScriptPath) + $scriptArguments))

    & $hostExecutable @nativeArguments
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        throw ("MSDefender entry script failed with exit code {0}: {1}" -f $exitCode, $ScriptPath)
    }
}

# Standard audits only record, so they run without a prompt.  -ValidateExclusions
# temporarily adds and removes a Defender exclusion, so it asks first unless the
# caller passed -Confirm or -Confirm:$false.  -WhatIf always runs nothing.
function Confirm-MsDefenderAuditRun {
    param(
        [Parameter(Mandatory)][System.Management.Automation.PSCmdlet]$Cmdlet,
        [Parameter(Mandatory)][hashtable]$BoundParameters,
        [int]$RecordingSeconds,
        [switch]$ValidateExclusions
    )

    $target = 'Microsoft Defender on this computer'
    if (-not $ValidateExclusions) {
        return $Cmdlet.ShouldProcess($target, "Record Defender performance for $RecordingSeconds second(s)")
    }

    $action = "Record Defender performance for $RecordingSeconds second(s) and temporarily add and remove a Defender exclusion (-ValidateExclusions)"
    if (-not $Cmdlet.ShouldProcess($target, $action)) {
        return $false
    }
    if ($BoundParameters.ContainsKey('Confirm')) {
        return $true
    }
    return $Cmdlet.ShouldContinue("$action. Run this only on an approved lab machine. Continue?", 'Lab exclusion validation')
}

function Invoke-MsDefenderPerformanceAudit {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [ValidateRange(10, 900)]
        [int]$RecordingSeconds = 600,

        [ValidateRange(5, 100)]
        [int]$TopN = 25,

        [string]$ReportPath,
        [datetime]$StartAt,
        [string]$StartAtTime,
        [switch]$StrictCAB,
        [switch]$ValidateLoad,
        [switch]$ScanGeneratedFiles,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$ValidateExclusions,
        [switch]$VerboseCAB,
        [switch]$NoOpenReport,
        [switch]$AIMode,
        [ValidateRange(0, 900000)][int]$MinDurationMs = 0,
        [ValidateRange(1,60)][int]$SampleIntervalSeconds=2,
        [switch]$NoResourceSampling,
        [switch]$IncludeDiagnostics,
        [switch]$IncludeProcesses
    )

    if (-not (Confirm-MsDefenderAuditRun -Cmdlet $PSCmdlet -BoundParameters $PSBoundParameters -RecordingSeconds $RecordingSeconds -ValidateExclusions:$ValidateExclusions)) {
        return
    }

    # Confirmation is handled here; the script does not declare these.
    [void]$PSBoundParameters.Remove('Confirm')
    [void]$PSBoundParameters.Remove('WhatIf')
    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Defender -Parameters $PSBoundParameters
}

function Invoke-MsDefenderSingleRun {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param(
        [ValidateRange(10, 900)]
        [int]$RecordingSeconds = 120,

        [ValidateRange(5, 100)]
        [int]$TopN = 25,

        [string]$OutputRoot,
        [datetime]$StartAt,
        [string]$StartAtTime,
        [switch]$StrictCAB,
        [switch]$ValidateLoad,
        [switch]$ScanGeneratedFiles,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$ValidateExclusions,
        [switch]$AIMode,
        [switch]$NoOpenReport,
        [ValidateRange(0, 900000)][int]$MinDurationMs = 0,
        [ValidateRange(1,60)][int]$SampleIntervalSeconds=2,
        [switch]$NoResourceSampling,
        [switch]$IncludeDiagnostics,
        [switch]$IncludeProcesses
    )

    if (-not (Confirm-MsDefenderAuditRun -Cmdlet $PSCmdlet -BoundParameters $PSBoundParameters -RecordingSeconds $RecordingSeconds -ValidateExclusions:$ValidateExclusions)) {
        return
    }

    # Confirmation is handled here; the script does not declare these.
    [void]$PSBoundParameters.Remove('Confirm')
    [void]$PSBoundParameters.Remove('WhatIf')
    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.SingleRun -Parameters $PSBoundParameters
}

function Invoke-MsDefenderValidationLoop {
    <#
    .SYNOPSIS
        Lab only. Repeats the live test harness, which changes Defender exclusions on every cycle.

    .DESCRIPTION
        Runs defender-validation-loop.ps1 in a child process.  Each cycle runs
        defender-test.ps1, which records live Defender activity and temporarily
        adds and removes a Defender exclusion (ValidateExclusions) to test
        exclusion discovery.  Up to 20 cycles can run, so the configuration can
        change up to 20 times.  The script asks for elevation when needed.

        Run this only on an approved lab machine.  It is not a read-only check.
        The command asks for confirmation first; -WhatIf runs nothing.  If a
        cycle is interrupted or cleanup cannot be verified, review the Defender
        exclusions on the machine.

    .EXAMPLE
        Invoke-MsDefenderValidationLoop -Iterations 2 -OutputRoot C:\LabRuns

        Asks for confirmation, then runs two lab validation cycles.

    .EXAMPLE
        Invoke-MsDefenderValidationLoop -WhatIf

        Shows what would run without starting anything.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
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
        [switch]$NoOpenReport,
        [switch]$NoAutoClose,
        [ValidateRange(0, 900000)][int]$MinDurationMs = 0
    )

    $action = "Run $Iterations lab validation cycle(s) that temporarily add and remove Defender exclusions"
    if (-not $PSCmdlet.ShouldProcess('Microsoft Defender exclusions on this computer', $action)) {
        return
    }

    # The loop already runs the harness with both switches enabled.
    [void]$PSBoundParameters.Remove('NoOpenReport')
    [void]$PSBoundParameters.Remove('NoAutoClose')
    # Confirmation is handled here; the script does not declare these.
    [void]$PSBoundParameters.Remove('Confirm')
    [void]$PSBoundParameters.Remove('WhatIf')
    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.ValidationLoop -Parameters $PSBoundParameters
}

function Invoke-MsDefenderSyntheticWorkload {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 900)]
        [int]$DurationSeconds = 30,
        [string]$WorkDir,
        [switch]$ScanGeneratedFiles,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$Mode = 'Mixed'
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Workload -Parameters $PSBoundParameters
}

function Test-MsDefenderPerformanceAudit {
    <#
    .SYNOPSIS
        Lab only. Runs the live test harness, which temporarily changes Defender exclusions.

    .DESCRIPTION
        Runs defender-test.ps1 in a child process.  This is not a read-only
        check.  The harness always runs defender.ps1 with -ValidateLoad and
        -ValidateExclusions: it records live Defender activity, generates a
        synthetic workload and temporarily adds and removes a Defender exclusion
        to test exclusion discovery.  It requires elevation.

        Run this only on an approved lab machine.  The command asks for
        confirmation first; -WhatIf runs nothing.  If the run is interrupted or
        cleanup cannot be verified, review the Defender exclusions on the
        machine.  For read-only offline checks use Test-MsDefenderOfflineFixtures.

    .EXAMPLE
        Test-MsDefenderPerformanceAudit -RecordingSeconds 20 -OutputRoot C:\LabRuns

        Asks for confirmation, then runs one lab harness pass.

    .EXAMPLE
        Test-MsDefenderPerformanceAudit -WhatIf

        Shows what would run without starting anything.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [ValidateRange(10, 900)]
        [int]$RecordingSeconds = 20,

        [ValidateRange(5, 100)]
        [int]$TopN = 15,

        [string]$OutputRoot,
        [datetime]$StartAt,
        [string]$StartAtTime,
        [switch]$StrictCAB,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$AIMode,
        [switch]$NoAutoClose,
        [switch]$NoOpenReport,
        [ValidateRange(0, 900000)][int]$MinDurationMs = 0
    )

    if (-not $PSCmdlet.ShouldProcess('Microsoft Defender exclusions on this computer', 'Run the lab test harness, which temporarily adds and removes a Defender exclusion')) {
        return
    }

    # Confirmation is handled here; the script does not declare these.
    [void]$PSBoundParameters.Remove('Confirm')
    [void]$PSBoundParameters.Remove('WhatIf')
    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.TestHarness -Parameters $PSBoundParameters
}

function Compare-MsDefenderPerformanceReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BaselineReport,
        [Parameter(Mandatory)][string]$CurrentReport,
        [string]$OutputPath,
        [switch]$NoOpenReport,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPoints=5,
        [ValidateRange(0.1,100)][double]$MinCpuImprovementPct=15,
        [ValidateRange(0.1,100)][double]$MaxRamIncreasePoints=5
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Compare -Parameters $PSBoundParameters
}

function Test-MsDefenderOfflineFixtures {
    [CmdletBinding()]
    param(
        [string]$OutputRoot
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.OfflineFixtures -Parameters $PSBoundParameters
}

function Get-MsDefenderRecommendationResult {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$PerfReport,
        [Parameter(Mandatory)]$DiscoveredExclusions,
        [bool]$ContextualExclusionsSupported,
        [bool]$ValidateLoad,
        [double]$HighThresholdMs = 5000,
        [double]$MediumThresholdMs = 1000,
        [switch]$RequireExistingProcessPath,
        [switch]$RawTicks,
        [object]$ResourcePressure
    )

    # Apply the audit's review gate. Without CPU evidence every candidate is
    # held, and held items are listed without a command.
    if (-not $PSBoundParameters.ContainsKey('ResourcePressure')) { $ResourcePressure = Get-Prop $PerfReport 'ResourcePressure' }
    [void]$PSBoundParameters.Remove('ResourcePressure')
    $analysis = Get-DefenderRecommendationResult @PSBoundParameters
    $pressure = Resolve-DefenderReviewPressure $ResourcePressure
    $screen = Select-DefenderReviewCandidates -Analysis $analysis -Pressure $pressure
    [PSCustomObject]@{
        Suggestions          = @($screen.Candidates)
        WithheldEvidence     = @($screen.Held)
        ResourcePressure     = $pressure
        SuppressedCandidates = @($analysis.SuppressedCandidates)
        TopScanContexts      = @($analysis.TopScanContexts)
        ExtensionHotspots    = @($analysis.ExtensionHotspots)
    }
}

function Get-MsDefenderCabIntelligence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ExtractedDirectory,
        [ValidateSet('Standard','None')][string]$RedactionLevel='Standard',
        [switch]$IncludeLogContext
    )

    Get-DefenderCabIntelligenceFromExtractedDirectory @PSBoundParameters
}

Export-ModuleMember -Function `
    Get-MsDefenderResourceSample, `
    ConvertFrom-MsDefenderMacSample, `
    ConvertFrom-MsDefenderWindowsSample, `
    Watch-MsDefenderPerformance, `
    Watch-MsDefenderEngineTime, `
    Watch-MsDefenderScan, `
    Watch-MsDefenderFileIo, `
    Measure-MsDefenderFileBaseline, `
    Watch-MsDefenderScanHistory, `
    Import-MsDefenderWatchHistory, `
    Import-MsDefenderFileIo, `
    Export-MsDefenderHistory, `
    Measure-MsDefenderWorkload, `
    Export-MsDefenderDiagnostics, `
    Import-MsDefenderFirewallLog, `
    Get-MsDefenderFirewallEvent, `
    Get-MsDefenderFirewallRule, `
    Export-MsDefenderPreferenceSnapshot, `
    Compare-MsDefenderPreference, `
    Get-MsDefenderPreferenceChange, `
    Get-MsDefenderPreferenceEvent, `
    Invoke-MsDefenderFleet, `
    Import-MsDefenderRecording, `
    Import-MsDefenderPerformanceReport, `
    Import-MsDefenderPolicy, `
    Join-MsDefenderTrace, `
    Test-MsDefenderTrace, `
    Import-MsDefenderExposure, `
    Import-MsDefenderRemediation, `
    Get-MsDefenderResponseReview, `
    Export-MsDefenderScanBatch, `
    Import-MsDefenderScanBreakdown, `
    Import-MsDefenderTrialTrace, `
    Measure-MsDefenderBuildTimings, `
    Import-MsDefenderBuildTimings, `
    Import-MsDefenderWorkstation, `
    Measure-MsDefenderWorkstation, `
    Measure-MsDefenderDeveloperBaseline, `
    Get-MsDefenderBuildProfile, `
    Get-MsDefenderVersionReference, `
    Compare-MsDefenderVersion, `
    Export-MsDefenderWorkbook, `
    New-MsDefenderReview, `
    Import-MsDefenderSupportBundle, `
    Invoke-MsDefenderPerformanceAudit, `
    Invoke-MsDefenderSingleRun, `
    Invoke-MsDefenderValidationLoop, `
    Invoke-MsDefenderSyntheticWorkload, `
    Test-MsDefenderPerformanceAudit, `
    Export-MsDefenderDashboard, `
    Compare-MsDefenderPerformanceReport, `
    Test-MsDefenderOfflineFixtures, `
    Get-MsDefenderRecommendationResult, `
    Get-MsDefenderCabIntelligence
