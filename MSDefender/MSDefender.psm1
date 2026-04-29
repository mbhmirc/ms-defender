<#
.DESCRIPTION
    Module shim over the Defender .ps1 entrypoints.

    The module's exported functions (Invoke-MsDefenderPerformanceAudit,
    Invoke-MsDefenderSingleRun, etc.) are thin shims that delegate to
    the corresponding .ps1 file at the repo root via Invoke-MsDefenderScript.

    The .ps1 files contain the substantive logic. The module exists so
    automation, scheduled tasks, and downstream tooling can use cmdlet
    syntax (e.g., 'Invoke-MsDefenderPerformanceAudit -RecordingSeconds 300')
    instead of '.\defender.ps1 -RecordingSeconds 300'.

    The Phase 1 spec contemplates inverting this — moving logic INTO the
    module under MSDefender/Private/, with the .ps1 files becoming thin
    shims that import the module. That inversion is deferred to Phase 2;
    Phase 1 PR 7 ships only the parity tests (in tests/pester/Shims.Tests.ps1)
    that catch drift between module-shim parameters and .ps1 parameters.

    See docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md
    for the full architecture and deferred-work plan.
#>

$script:RepositoryRoot = Split-Path -Parent $PSScriptRoot
$script:EntryScripts = @{
    Defender        = Join-Path $script:RepositoryRoot 'defender.ps1'
    SingleRun       = Join-Path $script:RepositoryRoot 'defender-single-run.ps1'
    ValidationLoop  = Join-Path $script:RepositoryRoot 'defender-validation-loop.ps1'
    Workload        = Join-Path $script:RepositoryRoot 'defender-workload.ps1'
    TestHarness     = Join-Path $script:RepositoryRoot 'defender-test.ps1'
    Compare         = Join-Path $script:RepositoryRoot 'defender-compare.ps1'
    OfflineFixtures = Join-Path $script:RepositoryRoot 'defender-offline-fixture-tests.ps1'
    ReportLib       = Join-Path $script:RepositoryRoot 'defender-report-lib.ps1'
}

foreach ($scriptPath in $script:EntryScripts.Values) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "MSDefender module: required file not found at expected path: $scriptPath. The module assumes it is loaded from its in-repo location next to the .ps1 entrypoints."
    }
}

. $script:EntryScripts.ReportLib

function Get-MsDefenderHostExecutable {
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        return 'powershell.exe'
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
    $scriptArguments = ConvertTo-MsDefenderScriptArguments -Parameters $Parameters

    & $hostExecutable '-NoProfile' '-ExecutionPolicy' 'Bypass' '-File' $ScriptPath @scriptArguments
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        throw ("MSDefender entry script failed with exit code {0}: {1}" -f $exitCode, $ScriptPath)
    }
}

function Invoke-MsDefenderPerformanceAudit {
    [CmdletBinding()]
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
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$ValidateExclusions,
        [switch]$VerboseCAB,
        [switch]$NoOpenReport,
        [switch]$AIMode
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Defender -Parameters $PSBoundParameters
}

function Invoke-MsDefenderSingleRun {
    [CmdletBinding()]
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
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$ValidateExclusions,
        [switch]$AIMode,
        [switch]$NoOpenReport
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.SingleRun -Parameters $PSBoundParameters
}

function Invoke-MsDefenderValidationLoop {
    [CmdletBinding()]
    param(
        [ValidateRange(1, 100)]
        [int]$Iterations = 3,

        [ValidateRange(10, 900)]
        [int]$RecordingSeconds = 120,

        [ValidateRange(5, 100)]
        [int]$TopN = 25,

        [ValidateRange(0, 1440)]
        [int]$WaitMinutes = 3,

        [string]$OutputRoot,
        [datetime]$StartAt,
        [string]$StartAtTime,
        [switch]$StrictCAB,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$SyntheticWorkloadMode = 'Mixed',
        [switch]$AIMode,
        [switch]$NoOpenReport,
        [switch]$NoAutoClose
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.ValidationLoop -Parameters $PSBoundParameters
}

function Invoke-MsDefenderSyntheticWorkload {
    [CmdletBinding()]
    param(
        [int]$DurationSeconds = 30,
        [string]$WorkDir,
        [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
        [string]$Mode = 'Mixed'
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.Workload -Parameters $PSBoundParameters
}

function Test-MsDefenderPerformanceAudit {
    [CmdletBinding()]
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
        [switch]$NoOpenReport
    )

    Invoke-MsDefenderScript -ScriptPath $script:EntryScripts.TestHarness -Parameters $PSBoundParameters
}

function Compare-MsDefenderPerformanceReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BaselineReport,
        [Parameter(Mandatory)][string]$CurrentReport,
        [string]$OutputPath,
        [switch]$NoOpenReport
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
        [switch]$RequireExistingProcessPath
    )

    Get-DefenderRecommendationResult @PSBoundParameters
}

function Get-MsDefenderCabIntelligence {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ExtractedDirectory
    )

    Get-DefenderCabIntelligenceFromExtractedDirectory -ExtractedDirectory $ExtractedDirectory
}

Export-ModuleMember -Function `
    Invoke-MsDefenderPerformanceAudit, `
    Invoke-MsDefenderSingleRun, `
    Invoke-MsDefenderValidationLoop, `
    Invoke-MsDefenderSyntheticWorkload, `
    Test-MsDefenderPerformanceAudit, `
    Compare-MsDefenderPerformanceReport, `
    Test-MsDefenderOfflineFixtures, `
    Get-MsDefenderRecommendationResult, `
    Get-MsDefenderCabIntelligence
