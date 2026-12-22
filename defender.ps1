#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Windows Defender performance audit, security configuration check, and
    exclusion advisor with risk-tiered recommendations.

.DESCRIPTION
    Best used during a real workload or performance issue, especially on
    servers where exclusions should be avoided unless the evidence clearly
    supports a narrow Microsoft Defender Antivirus tuning action.

    1. Validates exclusion discovery methods (optional, -ValidateExclusions).
    2. Discovers current exclusions via three fallback methods (Get-MpPreference,
       registry direct-read, MpCmdRun -GetFiles CAB extraction).
    3. Extracts diagnostic intelligence from MpSupportFiles.cab (effective config,
       scan skips, detection history, filter drivers, IFEO hijack check,
       network protection, device control, product health, WSC state, MDE hints).
    4. Audits Defender security configuration against best practices.
    5. Captures a live performance trace using New-MpPerformanceRecording.
    6. Optionally generates synthetic workload during recording (-ValidateLoad).
    7. Analyses the recording with Get-MpPerformanceReport (-Raw).
    8. Ranks review candidates and withholds blocked and synthetic evidence.
    9. Outputs colour-coded console report, JSON report, and HTML dashboard.

.PARAMETER RecordingSeconds
    How many seconds to capture the performance trace. Default: 600 (10 min).
    Longer recordings produce more representative results under real workloads.

.PARAMETER TopN
    Number of top items to show in each impact category. Default: 25.

.PARAMETER MinDurationMs
    Exclude scans shorter than this many milliseconds. Default 0 retains short scans.
    Specify 100 to reproduce the earlier collection filter.

.PARAMETER SampleIntervalSeconds
    Sample resource counters at this interval. Default 2 seconds.
.PARAMETER IncludeProcesses
    Save all sampled process names and grouped counters. The default retains only the leading active instances.
.PARAMETER NoResourceSampling
    Disable concurrent performance counter collection. Without Defender CPU readings
    the CPU gate cannot be evaluated, so every exclusion candidate is withheld and
    listed in Step 7 with the reason.
.PARAMETER IncludeDiagnostics
    Also collect local event and firewall details for the endpoint view.
.PARAMETER ReportPath
    Directory where reports are saved. Defaults to %LOCALAPPDATA%\Defender2\reports.
    The checkout, OneDrive and network paths are refused. New folders are
    created for SYSTEM, Administrators and the current user only.

.PARAMETER StartAt
    Exact future date and time to begin the run. Use this when you want a
    one-off scheduled start such as 2026-04-03T23:30.  Text is read as
    ISO 8601 or month/day/year, never day/month/year, whatever the regional
    settings.  A UTC value is converted to local time.

.PARAMETER StartAtTime
    Daily time-of-day to begin the run in the local time zone, using the next
    occurrence of that time. Example: 23:30 starts tonight if still in the
    future, otherwise tomorrow night.

.PARAMETER StrictCAB
    Generate and bind the report to one fresh MpSupportFiles.cab snapshot for
    this run. If a fresh CAB cannot be produced, the script stops instead of
    silently falling back to an older CAB. Only a CAB in Defender's support
    folder or SupportLogLocation owned by SYSTEM, Administrators or the
    Defender service is used; a CAB in TEMP never is.

.PARAMETER ValidateLoad
    Generate synthetic file/process workload during the recording period to
    produce meaningful scan data for testing or baseline analysis. For real
    troubleshooting, prefer running during the actual workload issue instead.

.PARAMETER ScanGeneratedFiles
    With ValidateLoad, request a custom scan of only the new project tree.
    Use this as a positive control when normal background activity is inconclusive.

.PARAMETER SyntheticWorkloadMode
    Select the synthetic workload type used with -ValidateLoad:
    Mixed (default), PowerShell, or NativeExe.

.PARAMETER ValidateExclusions
    Add a temporary test exclusion and verify each discovery method can find it,
    then clean up. Tests the reliability of the exclusion discovery pipeline.
    The test path is random, inside a new folder under ProgramData that only
    SYSTEM and Administrators can change. Removal also runs after an error or
    Ctrl+C. Test exclusions left by earlier runs are reported, not removed.

.PARAMETER VerboseCAB
    Extract and display full diagnostic details from the MpSupportFiles.cab,
    including effective config dump, full scan skip logs, MPLog analysis,
    and network protection state.

.PARAMETER NoOpenReport
    Do not automatically open the generated HTML report. Useful for looped or
    unattended validation runs.

.PARAMETER AIMode
    Generate an AI-ready export JSON and a review prompt alongside the normal
    report outputs for external analysis or second-opinion workflows.

.EXAMPLE
    .\defender.ps1
    .\defender.ps1 -RecordingSeconds 300 -TopN 30
    .\defender.ps1 -ValidateLoad -ValidateExclusions -VerboseCAB
    .\defender.ps1 -ValidateLoad -SyntheticWorkloadMode NativeExe -TopN 100
    .\defender.ps1 -RecordingSeconds 120 -ReportPath "C:\Reports"
    .\defender.ps1 -StartAtTime "23:30" -RecordingSeconds 300 -ReportPath "C:\Reports"
    .\defender.ps1 -StrictCAB -RecordingSeconds 300 -ReportPath "C:\Reports"
    .\defender.ps1 -RecordingSeconds 120 -AIMode
#>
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
    [switch]$ScanGeneratedFiles,

    [ValidateSet('Mixed', 'PowerShell', 'NativeExe')]
    [string]$SyntheticWorkloadMode = 'Mixed',

    [switch]$ValidateExclusions,

    [switch]$VerboseCAB,

    [switch]$NoOpenReport,

    [switch]$AIMode,
    [ValidateRange(0, 900000)][int]$MinDurationMs = 0,
    [ValidateRange(1,60)][int]$SampleIntervalSeconds = 2,
    [switch]$NoResourceSampling,
    [switch]$IncludeDiagnostics,
    [switch]$IncludeProcesses
)

Set-StrictMode -Version Latest
if ($IncludeProcesses -and $NoResourceSampling) { throw 'IncludeProcesses requires resource sampling.' }
if ($ScanGeneratedFiles -and -not $ValidateLoad) { throw 'ScanGeneratedFiles requires ValidateLoad.' }
. (Join-Path $PSScriptRoot 'ElevationHelpers.ps1')
. (Join-Path $PSScriptRoot 'Resolve-ScheduledStart.ps1')
. (Join-Path $PSScriptRoot 'defender-report-lib.ps1')
. (Join-Path $PSScriptRoot 'analysis/Bundle.ps1')
. (Join-Path $PSScriptRoot 'analysis/Resources.ps1')
. (Join-Path $PSScriptRoot 'analysis/TraceProfile.ps1')
. (Join-Path $PSScriptRoot 'analysis/Diagnostics.ps1')
. (Join-Path $PSScriptRoot 'analysis/LocalOutput.ps1')
. (Join-Path $PSScriptRoot 'analysis/Firewall.ps1')
. (Join-Path $PSScriptRoot 'analysis/ExclusionValidation.ps1')
. (Join-Path $PSScriptRoot 'dashboard\Export-Dashboard.ps1')

# ===============================================================================
#  RESOLVE REPORT PATH
# ===============================================================================
# The transcript and reports list exclusions that Defender hides from standard
# users. Keep them in a private local folder, never the checkout or OneDrive.
if (-not $ReportPath) { $ReportPath = Get-DefenderPrivateOutputRoot 'reports' }
$ReportPath = New-PrivateOutputDirectory -Path $ReportPath -Repository $PSScriptRoot

$script:sessionId = (Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)
$script:transcriptFile = Join-Path $ReportPath "DefenderPerf_$($script:sessionId).transcript.log"
$script:transcriptStarted = $false

# ===============================================================================
#  HELPERS
# ===============================================================================

function Write-Section([string]$Title) {
    $w = 66
    Write-Host ""
    Write-Host ("+" + ("=" * $w) + "+") -ForegroundColor Cyan
    Write-Host ("|  {0,-$($w - 3)}|" -f $Title) -ForegroundColor Cyan
    Write-Host ("+" + ("=" * $w) + "+") -ForegroundColor Cyan
}

function Write-OK([string]$msg) { Write-Host "  [OK]   $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }
function Write-Bad([string]$msg) { Write-Host "  [FAIL] $msg" -ForegroundColor Red }
function Write-Info([string]$msg) { Write-Host "  [info] $msg" -ForegroundColor Gray }

function Close-RunTranscript {
    if (-not $script:transcriptStarted) { return }

    try { Stop-Transcript | Out-Null } catch { }
    $script:transcriptStarted = $false
}

function Exit-Script([int]$Code) {
    Close-RunTranscript
    exit $Code
}

function Write-ExceptionDetails($errorRecord) {
    if (-not $errorRecord) { return }

    $exception = $errorRecord.Exception
    if ($exception) {
        Write-Info "Exception type     : $($exception.GetType().FullName)"
        Write-Info "Exception message  : $($exception.Message)"
        if ($exception.InnerException) {
            Write-Info "Inner exception    : $($exception.InnerException.GetType().FullName): $($exception.InnerException.Message)"
        }
    }

    if ($errorRecord.FullyQualifiedErrorId) {
        Write-Info "FullyQualifiedId   : $($errorRecord.FullyQualifiedErrorId)"
    }
    if ($errorRecord.CategoryInfo) {
        Write-Info "Category           : $($errorRecord.CategoryInfo)"
    }
    if ($errorRecord.InvocationInfo -and $errorRecord.InvocationInfo.PositionMessage) {
        Write-Info "Position           : $($errorRecord.InvocationInfo.PositionMessage.Trim())"
    }
    if ($errorRecord.ScriptStackTrace) {
        Write-Info "Script stack       : $($errorRecord.ScriptStackTrace)"
    }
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

    Write-Section "0 - Scheduled Start"
    Write-Info "Schedule mode   : $Mode"
    if ($InputText) {
        Write-Info "Requested input : $InputText"
    }
    Write-Info "Scheduled start : $($StartAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture))"
    Write-Info "Current time    : $($waitStartedAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture))"
    Write-Info "Waiting         : $waitDescription"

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

function Truncate([string]$s, [int]$maxLen = 55) {
    if (-not $s -or $s.Length -le $maxLen) { return $s }
    return ("..." + $s.Substring($s.Length - ($maxLen - 3)))
}

function Test-VersionAtLeast([string]$versionString, [string]$minimumVersion) {
    if ([string]::IsNullOrWhiteSpace($versionString)) { return $false }
    try {
        return ([version]$versionString) -ge ([version]$minimumVersion)
    }
    catch {
        return $false
    }
}

function Invoke-ExternalTool {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [switch]$IgnoreExitCode
    )

    $output = & $FilePath @ArgumentList 2>&1
    $exitCode = $LASTEXITCODE

    if (-not $IgnoreExitCode -and $exitCode -ne 0) {
        $preview = (@($output) | Select-Object -First 10) -join [Environment]::NewLine
        $name = [System.IO.Path]::GetFileName($FilePath)
        throw "$name exited with code $exitCode.$([Environment]::NewLine)$preview"
    }

    return [PSCustomObject]@{
        Output   = @($output)
        ExitCode = $exitCode
    }
}

function Stop-BackgroundJob {
    param(
        $Job,
        [switch]$StopIfRunning,
        [switch]$WaitForCompletion,
        [int]$WaitTimeoutSeconds = 30
    )

    if (-not $Job) { return @() }

    if ($StopIfRunning -and $Job.State -notin @('Completed', 'Failed', 'Stopped')) {
        try { Stop-Job -Job $Job -ErrorAction SilentlyContinue | Out-Null } catch { }
    }

    if ($WaitForCompletion) {
        try { $Job | Wait-Job -Timeout $WaitTimeoutSeconds | Out-Null } catch { }
    }

    $jobState = $Job.State
    $output = @()
    try { $output = @($Job | Receive-Job -ErrorAction SilentlyContinue) } catch { }
    try { $Job | Remove-Job -Force -ErrorAction SilentlyContinue } catch { }
    if ($WaitForCompletion -and $jobState -ne 'Completed') {
        throw "The validation workload did not complete ($jobState)."
    }
    return $output
}

# MpCmdRun -GetFiles writes MpSupportFiles.cab to Defender's support folder,
# or to SupportLogLocation when that is set. The elevated user's TEMP is
# writable by their unelevated processes, so a CAB there is never used.
function Get-MpSupportCabCandidates {
    $candidates = @(Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Microsoft\Windows Defender\Support\MpSupportFiles.cab')
    try {
        $location = Get-Prop (Get-MpPreference -ErrorAction Stop) 'SupportLogLocation'
        if ($location -is [string] -and -not [string]::IsNullOrWhiteSpace($location) -and [System.IO.Path]::IsPathRooted($location)) {
            $candidates += [System.IO.Path]::Combine($location, 'MpSupportFiles.cab')
        }
    }
    catch { }
    return @($candidates | Select-Object -Unique)
}

# A CAB counts only if it is a plain file that SYSTEM, Administrators,
# TrustedInstaller or the Defender service owns. A file a standard user
# planted is owned by that user. A rejection reason goes into $Diagnostics, so
# a legitimate CAB with an unexpected owner can be diagnosed.
function Get-DefenderOwnedSupportCab([string]$Path, [hashtable]$Diagnostics = @{}) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
        $Diagnostics['Rejected'] = "$Path is not a plain file"
        return $null
    }
    try { $owner = (Get-Acl -LiteralPath $item.FullName -ErrorAction Stop).GetOwner([System.Security.Principal.SecurityIdentifier]).Value }
    catch {
        $Diagnostics['Rejected'] = "the owner of $Path could not be read: $($_.Exception.Message)"
        return $null
    }
    $trusted = 'S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464',
        'S-1-5-80-1913148863-3492339771-4165695881-2087618961-4109116736'
    if ($trusted -notcontains $owner) {
        $Diagnostics['Rejected'] = "$Path is owned by $owner, not SYSTEM, Administrators, TrustedInstaller or the Defender service"
        return $null
    }
    # A timestamp well in the future is not evidence of any run.
    if ($item.LastWriteTime -gt (Get-Date).AddMinutes(2)) {
        $Diagnostics['Rejected'] = "$Path has a future timestamp"
        return $null
    }
    return $item
}

function Get-MpSupportCabPath {
    param(
        [datetime]$NewerThan = [datetime]::MinValue,
        [int]$TimeoutSeconds = 15,
        [switch]$AllowStaleFallback = $true,
        # Receives 'Rejected' with the last reason a CAB was refused.
        [hashtable]$Diagnostics = @{}
    )

    $candidatePaths = @(Get-MpSupportCabCandidates)

    $timeoutSeconds = [Math]::Max(0, $TimeoutSeconds)
    $deadline = (Get-Date).AddSeconds($timeoutSeconds)

    do {
        foreach ($candidate in $candidatePaths) {
            $item = Get-DefenderOwnedSupportCab $candidate $Diagnostics
            if ($item -and $item.LastWriteTime -ge $NewerThan) {
                return $item.FullName
            }
        }

        if ($timeoutSeconds -le 0) { break }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)

    if ($AllowStaleFallback) {
        foreach ($candidate in $candidatePaths) {
            $item = Get-DefenderOwnedSupportCab $candidate $Diagnostics
            if ($item) { return $item.FullName }
        }
    }

    return $null
}

function Get-FileSha256Hex([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path)) { return $null }

    try {
        return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    }
    catch {
        return $null
    }
}

function New-ReportCabSnapshot {
    param(
        [switch]$Strict,
        [string]$Purpose = 'Report'
    )

    $snapshot = [ordered]@{
        Purpose            = $Purpose
        StrictMode         = [bool]$Strict
        RequestedAt        = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        GenerateExitCode   = $null
        Path               = $null
        LastWriteTime      = $null
        FileSizeBytes      = $null
        SHA256             = $null
        Fresh              = $false
        StaleFallbackUsed  = $false
        Error              = $null
    }

    $mpCmdRun = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
    if (-not (Test-Path -LiteralPath $mpCmdRun)) {
        $mpCmdRun = "${env:ProgramW6432}\Windows Defender\MpCmdRun.exe"
    }

    if (-not (Test-Path -LiteralPath $mpCmdRun)) {
        $snapshot['Error'] = 'MpCmdRun.exe not found'
        if ($Strict) {
            throw "StrictCAB is enabled but MpCmdRun.exe was not found."
        }

        return [PSCustomObject]$snapshot
    }

    $requestedAt = Get-Date
    $snapshot['RequestedAt'] = $requestedAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)

    try {
        $getFilesResult = Invoke-ExternalTool -FilePath $mpCmdRun -ArgumentList @('-GetFiles') -IgnoreExitCode
        $snapshot['GenerateExitCode'] = $getFilesResult.ExitCode
    }
    catch {
        $snapshot['Error'] = $_.Exception.Message
        if ($Strict) {
            throw "StrictCAB is enabled and MpCmdRun.exe -GetFiles failed: $($_.Exception.Message)"
        }
    }

    $cabDiagnostics = @{}
    $cabPath = Get-MpSupportCabPath -NewerThan $requestedAt.AddSeconds(-1) -TimeoutSeconds 20 -AllowStaleFallback:(-not $Strict) -Diagnostics $cabDiagnostics
    if (-not $cabPath) {
        $rejected = if ($cabDiagnostics['Rejected']) { " Rejected: $($cabDiagnostics['Rejected'])." } else { '' }
        $snapshot['Error'] = $(if ($Strict) { 'No fresh CAB snapshot found' } else { 'No CAB snapshot found' }) + $rejected
        if ($Strict) {
            throw "StrictCAB is enabled and no fresh MpSupportFiles.cab snapshot was produced for this run.$rejected"
        }

        return [PSCustomObject]$snapshot
    }

    $cabItem = Get-Item -LiteralPath $cabPath -ErrorAction SilentlyContinue
    $isFresh = [bool]($cabItem -and $cabItem.LastWriteTime -ge $requestedAt.AddSeconds(-1))

    $snapshot['Path'] = $cabPath
    $snapshot['LastWriteTime'] = if ($cabItem) { $cabItem.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) } else { $null }
    $snapshot['FileSizeBytes'] = if ($cabItem) { [int64]$cabItem.Length } else { $null }
    $snapshot['SHA256'] = Get-FileSha256Hex $cabPath
    $snapshot['Fresh'] = $isFresh
    $snapshot['StaleFallbackUsed'] = -not $isFresh

    if ($Strict -and -not $isFresh) {
        throw "StrictCAB is enabled and the available CAB snapshot is stale."
    }

    return [PSCustomObject]$snapshot
}

# Impact classification
$thresholdHigh = 5000
$thresholdMedium = 1000
function Get-ImpactColour([string]$impact) {
    switch ($impact) { 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'Green' } }
}

trap { Close-RunTranscript; break }

$startAtSpecified = $PSBoundParameters.ContainsKey('StartAt')
$startAtTimeSpecified = $PSBoundParameters.ContainsKey('StartAtTime')
$script:scheduleMode = 'Immediate'
$script:scheduleInput = $null
$script:scheduledStartAt = $null
$script:scheduledWaitSeconds = 0
$script:actualRunStartedAt = $null

try {
    $scheduleRequest = Resolve-ScheduledStart -ExplicitStart $StartAt -TimeOfDay $StartAtTime -ExplicitStartSpecified $startAtSpecified -TimeOfDaySpecified $startAtTimeSpecified
    if ($scheduleRequest) {
        $script:scheduleMode = $scheduleRequest.Mode
        $script:scheduleInput = $scheduleRequest.InputText
        $script:scheduledStartAt = $scheduleRequest.StartAt
    }
}
catch {
    Write-Section "0 - Scheduled Start"
    Write-Bad $_.Exception.Message
    Exit-Script 1
}

try {
    Start-Transcript -LiteralPath $script:transcriptFile -Force | Out-Null
    $script:transcriptStarted = $true
    Write-Info "Full PowerShell transcript: $script:transcriptFile"
}
catch {
    Write-Warn "Could not start transcript logging: $($_.Exception.Message)"
}

$folderWarning = Get-ScriptFolderWarning -Path $PSScriptRoot
if ($folderWarning) { Write-Warn $folderWarning }

if ($script:scheduledStartAt) {
    $script:scheduledWaitSeconds = Wait-UntilScheduledStart -StartAt $script:scheduledStartAt -Mode $script:scheduleMode -InputText $script:scheduleInput
}

$script:actualRunStartedAt = Get-Date

# ===============================================================================
#  STEP 1 - PRE-FLIGHT CHECKS
# ===============================================================================
Write-Section "1 - Pre-flight Checks"

foreach ($asset in 'index.html','dashboard.css','dashboard.js') {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot "dashboard\$asset") -PathType Leaf)) {
        Write-Bad "Missing dashboard asset $asset. Run from a complete checkout."
        Exit-Script 1
    }
}

# Verify New-MpPerformanceRecording exists
if (-not (Get-Command New-MpPerformanceRecording -ErrorAction SilentlyContinue)) {
    Write-Bad "New-MpPerformanceRecording cmdlet not found."
    Write-Host "  Required: Defender platform version 4.18.2108.7 or later." -ForegroundColor Yellow
    Write-Host "  Run: Get-MpComputerStatus | Select AMProductVersion" -ForegroundColor Yellow
    Exit-Script 1
}

$status = Get-MpComputerStatus -ErrorAction SilentlyContinue
$versionStart = New-DefenderStatusPoint $status
$prefs = Get-MpPreference     -ErrorAction SilentlyContinue

$contextualMinPlatformVersion = '4.18.2205.7'
$contextualMinEngineVersion = '1.1.19300.2'
$platformVersion = if ($status) { Get-Prop $status 'AMProductVersion' } else { $null }
$engineVersion = if ($status) { Get-Prop $status 'AMEngineVersion' } else { $null }
$contextualExclusionsSupported = Test-VersionAtLeast $platformVersion $contextualMinPlatformVersion
if ($contextualExclusionsSupported) {
    $contextualExclusionsSupported = Test-VersionAtLeast $engineVersion $contextualMinEngineVersion
}

$disableLocalAdminMerge = if ($prefs) { Get-Prop $prefs 'DisableLocalAdminMerge' } else { $null }
$exclusionGuidance = [ordered]@{
    ContextualExclusionsSupported = $contextualExclusionsSupported
    LocalAdminMergeDisabled       = $disableLocalAdminMerge
    Principles                    = @(
        'Treat exclusions as a last resort and review them regularly.'
        'Prefer exact process paths and contextual file or folder exclusions over broad folder or extension exclusions when the platform supports them.'
        'When the issue is limited to one file type in one directory, prefer a file-pattern path exclusion such as C:\App\Logs\*.log over excluding the whole folder.'
        'Folder and extension exclusions are broad and can affect real-time, scheduled, and on-demand scanning.'
        'Process exclusions cover every file the process opens in any folder, and attack surface reduction rules and network protection also stop inspecting that process; the process binary itself is still scanned.'
        'Microsoft Defender Antivirus exclusions do not automatically replace separate controls such as ASR, CFA, or Defender for Endpoint indicators.'
        'Defender for Endpoint automated investigation can still inspect items in Microsoft Defender Antivirus exclusions, so exclusions are not a substitute for investigation or containment controls.'
        'Protect excluded folders with restrictive NTFS ACLs and change control so only the intended trusted processes can write there.'
        'Enable the Disable local admin merge setting in managed environments if you do not want locally added exclusions to combine with policy-managed exclusions.'
    )
    Sources                       = @(
        'https://cloudbrothers.info/en/guide-to-defender-exclusions/'
        'https://learn.microsoft.com/en-au/defender-endpoint/configure-contextual-file-folder-exclusions-microsoft-defender-antivirus'
        'https://learn.microsoft.com/en-us/defender-endpoint/configure-extension-file-exclusions-microsoft-defender-antivirus'
        'https://learn.microsoft.com/en-us/defender-endpoint/configure-process-opened-file-exclusions-microsoft-defender-antivirus'
    )
}

if ($status) {
    Write-OK  "Defender platform         : $($status.AMProductVersion)"
    Write-OK  "Signature version         : $($status.AntivirusSignatureVersion)"
    Write-Info "Real-time protection      : $(if ($status.RealTimeProtectionEnabled) {'Enabled'} else {'DISABLED'})"
    if ($engineVersion) {
        Write-Info "Defender engine version   : $engineVersion"
    }
}
else {
    Write-Warn "Could not read MpComputerStatus -- some metadata will be unavailable."
}

if ($contextualExclusionsSupported) {
    Write-OK "Contextual exclusions     : Supported"
}
else {
    Write-Warn "Contextual exclusions     : Not confirmed from current Defender version data"
}

if ($null -ne $disableLocalAdminMerge) {
    if ($disableLocalAdminMerge) {
        Write-OK "Local admin merge         : Disabled"
    }
    else {
        Write-Warn "Local admin merge         : Enabled -- local admin exclusions can merge with managed policy"
    }
}

Write-OK "Pre-flight checks passed"

$requestedValidateExclusions = [bool]$ValidateExclusions
$exclusionValidationDetails = New-ExclusionValidationDetails $requestedValidateExclusions

# ===============================================================================
#  STEP 1b - EXCLUSION VALIDATION TEST (optional)
# ===============================================================================
if ($ValidateExclusions) {
    Write-Section "1b - Validating Exclusion Discovery Methods"

    # A killed earlier run can leave its test exclusion behind. Report it for
    # review without naming it. Never remove it here: a name is not proof.
    $knownExclusionPaths = @()
    if ($prefs) { $knownExclusionPaths += @(Get-Prop $prefs 'ExclusionPath') }
    try {
        $knownExclusionPaths += @((Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths' -ErrorAction Stop).GetValueNames())
    }
    catch { }
    $staleTestExclusions = @(Find-StaleValidationExclusion $knownExclusionPaths)
    $exclusionValidationDetails['StaleTestExclusions'] = $staleTestExclusions.Count
    if ($staleTestExclusions.Count) {
        Write-Warn "$($staleTestExclusions.Count) test exclusion(s) from an earlier validation run are still present. Review them, then remove them in an elevated PowerShell:"
        Write-Warn "  $(Get-StaleValidationCleanupCommand)"
    }
    # A killed or blocked run can also leave its administrator-only folder.
    $staleTestDirectories = @(Find-StaleValidationDirectory ([Environment]::GetFolderPath('CommonApplicationData')))
    $exclusionValidationDetails['StaleTestDirectories'] = $staleTestDirectories.Count
    if ($staleTestDirectories.Count) {
        Write-Warn "$($staleTestDirectories.Count) administrator-only folder(s) from an earlier validation run remain in ProgramData. Once no test exclusion remains, delete them in an elevated PowerShell:"
        Write-Warn "  $(Get-StaleValidationDirectoryCleanupCommand)"
    }

    # The test path is random and sits inside a new folder that only SYSTEM and
    # Administrators can change, so no other user can create the excluded path.
    # Its name stays out of the console and transcript.
    $testExclDir = $null
    $testExclPath = $null
    $exclusionRequested = $false
    $exclusionAdded = $false
    $exclusionRemoved = $false
    $removalFailed = $false
    $m1Found = $m2Found = $false
    $cleanup = $null
    try {
        try {
            try {
                $testExclDir = New-ValidationProtectedDirectory ([Environment]::GetFolderPath('CommonApplicationData'))
                $testExclPath = Join-Path $testExclDir "DefenderPerfTest_$([guid]::NewGuid().ToString('N'))"
                $exclusionValidationDetails['TemporaryPath'] = $testExclPath
            }
            catch {
                Write-Bad "Could not create the protected test folder: $($_.Exception.Message)"
                Write-Warn "Exclusion validation skipped -- no exclusion was added"
                $exclusionValidationDetails['SkippedReason'] = "Failed to create the protected test folder: $($_.Exception.Message)"
                $ValidateExclusions = $false
            }
            if ($ValidateExclusions) {
                try {
                    Write-Info "Test exclusion: a random path in a new folder only SYSTEM and Administrators can change"
                    # Set before the call, so a partial add is still removed below.
                    $exclusionRequested = $true
                    Add-MpPreference -ExclusionPath $testExclPath -ErrorAction Stop
                    $exclusionAdded = $true
                    Write-OK "Test exclusion added successfully"
                }
                catch {
                    Write-Bad "Failed to add test exclusion: $($_.Exception.Message)"
                    Write-Warn "Exclusion validation skipped -- Tamper Protection may be blocking changes"
                    $exclusionValidationDetails['SkippedReason'] = "Failed to add temporary exclusion: $($_.Exception.Message)"
                    $ValidateExclusions = $false
                }
            }

            if ($ValidateExclusions) {
                $exclusionValidationDetails['Executed'] = $true
                Start-Sleep -Seconds 2  # Allow propagation

                $validationStates = [ordered]@{}
                $validationElapsed = [ordered]@{}
                $validationEvidence = [ordered]@{}

                # Method 1: Get-MpPreference
                Write-Info "Testing Method 1: Get-MpPreference..."
                $m1Found = $false
                $methodTimer = [Diagnostics.Stopwatch]::StartNew()
                try {
                    $m1Prefs = Get-MpPreference -ErrorAction Stop
                    $m1Paths = @($m1Prefs.ExclusionPath | Where-Object { $_ })
                    $m1Found = $m1Paths -contains $testExclPath
                }
                catch { }
                $validationElapsed['Get-MpPreference'] = $methodTimer.ElapsedMilliseconds
                $validationStates['Get-MpPreference'] = if ($m1Found) { 'Found' } else { 'NotFound' }
                if ($m1Found) { Write-OK  "Method 1 (Get-MpPreference)    : FOUND" }
                else          { Write-Warn "Method 1 (Get-MpPreference)    : NOT VISIBLE (likely hidden)" }

                # Method 2: Direct registry read
                Write-Info "Testing Method 2: Registry direct read..."
                $m2Found = $false
                $methodTimer = [Diagnostics.Stopwatch]::StartNew()
                try {
                    $regBase = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
                    $regProps = (Get-ItemProperty "$regBase\Paths" -ErrorAction Stop).PSObject.Properties |
                        Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
                        ForEach-Object { $_.Name }
                    $m2Found = $regProps -contains $testExclPath
                }
                catch { }
                $validationElapsed['Registry'] = $methodTimer.ElapsedMilliseconds
                $validationStates['Registry'] = if ($m2Found) { 'Found' } else { 'NotFound' }
                if ($m2Found) { Write-OK  "Method 2 (Registry)            : FOUND" }
                else          { Write-Warn "Method 2 (Registry)            : NOT VISIBLE (access blocked)" }

                # Method 2b: Group Policy registry
                Write-Info "Testing Method 2b: GP registry..."
                $m2bFound = $false
                $methodTimer = [Diagnostics.Stopwatch]::StartNew()
                try {
                    $gpBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
                    $gpProps = (Get-ItemProperty "$gpBase\Paths" -ErrorAction Stop).PSObject.Properties |
                        Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
                        ForEach-Object { $_.Name }
                    $m2bFound = $gpProps -contains $testExclPath
                }
                catch { }
                # A local Add-MpPreference entry never appears under Policies, so a
                # miss here does not count against discovery.
                $validationElapsed['GroupPolicy-Registry'] = $methodTimer.ElapsedMilliseconds
                $validationStates['GroupPolicy-Registry'] = if ($m2bFound) { 'Found' } else { 'NotApplicable' }
                if ($m2bFound) { Write-OK  "Method 2b (GP Registry)        : FOUND" }
                else          { Write-Info "Method 2b (GP Registry)        : NOT APPLICABLE (local test entry is not GP-managed)" }

                # Method 3: CAB extraction (expensive, so just test if MpCmdRun works)
                Write-Info "Testing Method 3: MpCmdRun CAB extraction..."
                $m3Found = $false
                $method3Evidence = [ordered]@{
                    GetFilesExitCode = $null
                    CabPath          = $null
                    CabLastWriteTime = $null
                    RegistryFileFound = $false
                    ExtractionStatus = 'CabUnavailable'
                    SectionStatus    = $null
                    MatchFound       = $false
                    Error            = $null
                    SkipReason       = $null
                }
                $methodTimer = [Diagnostics.Stopwatch]::StartNew()
                $mpCmdRun = "$env:ProgramFiles\Windows Defender\MpCmdRun.exe"
                if (-not (Test-Path $mpCmdRun)) { $mpCmdRun = "${env:ProgramW6432}\Windows Defender\MpCmdRun.exe" }
                if (-not (Test-Path $mpCmdRun)) { $method3Evidence['SkipReason'] = 'MpCmdRun.exe not found' }
                else {
                    $cabDiagnostics = @{}
                    try {
                        $cabRequestedAt = Get-Date
                        $getFilesResult = Invoke-ExternalTool -FilePath $mpCmdRun -ArgumentList @('-GetFiles') -IgnoreExitCode
                        $method3Evidence['GetFilesExitCode'] = $getFilesResult.ExitCode
                        $cabPath = Get-MpSupportCabPath -NewerThan $cabRequestedAt.AddSeconds(-1) -TimeoutSeconds 20 -AllowStaleFallback:$false -Diagnostics $cabDiagnostics
                        if ($cabPath -and (Test-Path -LiteralPath $cabPath)) {
                            $cabItem = Get-Item -LiteralPath $cabPath -ErrorAction SilentlyContinue
                            $method3Evidence['CabPath'] = $cabPath
                            $method3Evidence['CabLastWriteTime'] = if ($cabItem) { $cabItem.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) } else { $null }
                            $method3Evidence['CabSha256'] = Get-FileSha256Hex $cabPath
                            $method3Evidence['FreshCab'] = [bool]($cabItem -and $cabItem.LastWriteTime -ge $cabRequestedAt.AddSeconds(-1))
                            $extractDir = Join-Path $env:TEMP "DefenderCAB_Validate_$([guid]::NewGuid().ToString('N'))"
                            New-Item -ItemType Directory -Path $extractDir -ErrorAction Stop | Out-Null
                            try {
                                # Same validated extraction and parser as discovery. No substring match.
                                $cabRegistry = Read-DefenderCabRegistry $cabPath $extractDir
                                $method3Evidence['ExtractionStatus'] = $cabRegistry.Status
                                $method3Evidence['SectionStatus'] = $cabRegistry.SectionStatus
                                if ($cabRegistry.Error) { $method3Evidence['Error'] = $cabRegistry.Error }
                                if ($cabRegistry.Status -in 'Parsed','Unreadable') { $method3Evidence['RegistryFileFound'] = $true }
                                if (Test-DefenderCabExclusion $cabRegistry.Exclusions 'Paths' $testExclPath) {
                                    $m3Found = $true
                                    $method3Evidence['MatchFound'] = $true
                                }
                            }
                            finally { Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue }
                        }
                    }
                    catch {
                        $method3Evidence['Error'] = $_.Exception.Message
                    }
                    if (-not $method3Evidence['CabPath']) {
                        $method3Evidence['SkipReason'] = 'No fresh support CAB was generated'
                        if ($cabDiagnostics['Rejected']) { $method3Evidence['SkipReason'] += ". Rejected: $($cabDiagnostics['Rejected'])" }
                    }
                }
                $validationElapsed['CAB-MpRegistry'] = $methodTimer.ElapsedMilliseconds
                $validationStates['CAB-MpRegistry'] = if ($m3Found) { 'Found' } elseif ($method3Evidence['SkipReason']) { 'Skipped' } else { 'NotFound' }
                $validationEvidence['CAB-MpRegistry'] = $method3Evidence
                if ($m3Found) { Write-OK  "Method 3 (CAB MpRegistry.txt)  : FOUND" }
                elseif ($method3Evidence['SkipReason']) { Write-Warn "Method 3 (CAB MpRegistry.txt)  : SKIPPED ($($method3Evidence['SkipReason']))" }
                else          { Write-Warn "Method 3 (CAB MpRegistry.txt)  : NOT VISIBLE (may need fresh CAB)" }
            }
        }
        finally {
            # Runs after errors and Ctrl+C too. Once an add was attempted, always
            # ask for removal; a failure only counts if the add had succeeded.
            if ($exclusionRequested) {
                try {
                    Remove-MpPreference -ExclusionPath $testExclPath -ErrorAction Stop
                    $exclusionRemoved = $true
                    if ($exclusionAdded) { Write-OK "Test exclusion removal requested" }
                }
                catch {
                    if ($exclusionAdded) {
                        $removalFailed = $true
                        Write-Bad "Manual cleanup required for '$testExclPath'. Removal failed. $($_.Exception.Message)"
                    }
                }
            }
        }

        if ($ValidateExclusions) {
            # Policy refresh can lag removal: retry with backoff, then fail closed.
            # Each probe failure is reported once, not on every retry.
            $cleanupWarned = @{}
            $cleanupProbe = {
                if ($m1Found) {
                    try {
                        $postPrefs = Get-MpPreference -ErrorAction Stop
                        if ($postPrefs -and $postPrefs.PSObject.Properties['ExclusionPath']) {
                            @($postPrefs.ExclusionPath) -notcontains $testExclPath
                        }
                    }
                    catch { if (-not $cleanupWarned['Preference']) { $cleanupWarned['Preference'] = $true; Write-Warn "Preference verification unavailable. $_" } }
                }
                if ($m2Found) {
                    try {
                        $postKey = Get-Item -LiteralPath "$regBase\Paths" -ErrorAction Stop
                        $postKey.GetValueNames() -notcontains $testExclPath
                    }
                    catch { if (-not $cleanupWarned['Registry']) { $cleanupWarned['Registry'] = $true; Write-Warn "Registry verification unavailable. $_" } }
                }
            }
            $cleanup = if ($removalFailed) { [pscustomobject]@{ Verified = $false; Attempts = 0; WaitMs = 0 } }
                       else { Invoke-ExclusionCleanupCheck -Probe $cleanupProbe }
            $exclusionValidationDetails['CleanupVerificationAttempts'] = $cleanup.Attempts
            $exclusionValidationDetails['CleanupVerificationWaitMs'] = $cleanup.WaitMs
            if ($cleanup.Verified -eq $false) {
                $exclusionValidationDetails.CleanupVerified = $false
                Write-Bad "Verify removal of '$testExclPath' before continuing ($($cleanup.Attempts) check(s) over $($cleanup.WaitMs) ms)."
                Exit-Script 1
            }
            elseif ($cleanup.Verified) {
                $exclusionValidationDetails.CleanupVerified = $true
                Write-OK "The test exclusion is no longer visible (check $($cleanup.Attempts), $($cleanup.WaitMs) ms)."
            }
            else {
                Write-Warn "Could not verify removal of '$testExclPath'. Check managed policy."
            }

            # Summary: score only the methods that apply and could run.
            $score = Update-ExclusionValidationDetails -Details $exclusionValidationDetails -States $validationStates -ElapsedMs $validationElapsed
            $exclusionValidationDetails['Evidence'] = $validationEvidence
            $workingMethods = $score.WorkingMethods
            $totalMethods = $score.TotalMethods
            foreach ($entry in $validationElapsed.GetEnumerator()) {
                Write-Info ("{0,-21}: {1} ({2} ms)" -f $entry.Key, $validationStates[$entry.Key], $entry.Value)
            }
            Write-Host ""
            if ($workingMethods -gt 0) {
                Write-OK  "Exclusion validation: $workingMethods/$totalMethods discovery methods can detect exclusions"
                $bestMethod = $score.BestMethod
                Write-Info "Best working method: $bestMethod"
            }
            else {
                Write-Bad "Exclusion validation: NO discovery methods could detect the test exclusion"
                Write-Warn "All exclusion data in this report may be incomplete"
            }
        }
    }
    finally {
        # Delete the folder only when no exclusion can still point into it. While
        # it exists, nobody but SYSTEM and Administrators can create the test path.
        # Runs after errors, Ctrl+C and Exit-Script too.
        if ($testExclDir) {
            $folderFree = -not $exclusionRequested -or (-not $exclusionAdded -and $exclusionRemoved) -or ($cleanup -and $cleanup.Verified -eq $true)
            if (-not $folderFree -and -not $exclusionAdded) {
                # The add was refused and so was the removal. Delete the folder
                # unless the exclusion list shows the add applied after all.
                try { $folderFree = @((Get-MpPreference -ErrorAction Stop).ExclusionPath) -notcontains $testExclPath }
                catch { $folderFree = $false }
            }
            if ($folderFree) {
                Remove-Item -LiteralPath $testExclDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            else {
                Write-Warn "Keeping the administrator-only folder '$testExclDir' until the test exclusion is confirmed gone. Delete it afterwards."
            }
        }
    }
}

# ===============================================================================
#  STEP 2 - PREPARE CAB SNAPSHOT
# ===============================================================================
Write-Section "2 - Preparing CAB Snapshot"

$script:reportCabSnapshot = $null

try {
    $script:reportCabSnapshot = New-ReportCabSnapshot -Strict:$StrictCAB -Purpose 'Report'

    if ($script:reportCabSnapshot.Path) {
        $cabSizeMb = if ($script:reportCabSnapshot.FileSizeBytes) { [math]::Round(($script:reportCabSnapshot.FileSizeBytes / 1MB), 2) } else { $null }
        $freshnessText = if ($script:reportCabSnapshot.Fresh) { 'fresh' } else { 'stale fallback' }
        Write-OK "CAB snapshot ready: $($script:reportCabSnapshot.Path)"
        Write-Info "CAB details : $freshnessText, $cabSizeMb MB, $($script:reportCabSnapshot.LastWriteTime)"
        if ($script:reportCabSnapshot.SHA256) {
            Write-Info "CAB SHA256  : $($script:reportCabSnapshot.SHA256)"
        }
    }
    elseif ($script:reportCabSnapshot.Error) {
        Write-Warn "CAB snapshot unavailable: $($script:reportCabSnapshot.Error)"
    }
    else {
        Write-Warn "CAB snapshot unavailable for this run"
    }
}
catch {
    Write-Bad $_.Exception.Message
    Exit-Script 1
}

# ===============================================================================
#  STEP 2b - DISCOVER EXCLUSIONS (Multi-source: cmdlet -> registry -> CAB)
# ===============================================================================
Write-Section "2b - Discovering Exclusions (Hidden-Exclusion Aware)"

$exclusionSource = 'none'
$cabListCoverage = $null
$discoveryEvidence = [ordered]@{}
$discoveredExcl = [ordered]@{
    Paths      = @()
    Processes  = @()
    Extensions = @()
}

# Method 1: Get-MpPreference (fastest, but may be hidden)
Write-Info "Trying Get-MpPreference..."
if ($prefs) {
    # An 'N/A: ...' placeholder marks a hidden list. It is never an exclusion.
    $mpVisible = [ordered]@{}
    foreach ($name in 'ExclusionPath','ExclusionProcess','ExclusionExtension') {
        $mpVisible[$name] = Get-DefenderVisibleExclusionList (Get-Prop $prefs $name)
    }
    $hiddenLists = @($mpVisible.Keys | Where-Object { $mpVisible[$_].Hidden })
    if ($hiddenLists.Count) { $discoveryEvidence['HiddenPreferenceLists'] = $hiddenLists }
    $mpPaths = @($mpVisible.ExclusionPath.Values)
    $mpProcs = @($mpVisible.ExclusionProcess.Values)
    $mpExts = @($mpVisible.ExclusionExtension.Values | ForEach-Object { Normalize-Extension $_ } | Where-Object { $_ } | Select-Object -Unique)

    # Each later source replaces all lists and labels them as one source, so a
    # partly hidden result is not mixed in. HideExclusionsFromLocalAdmins hides
    # every list together, so visible values are rarely discarded.
    if ($hiddenLists.Count) {
        Write-Warn "Get-MpPreference hides $($hiddenLists -join ', ') (N/A placeholder). Trying other sources."
    }
    elseif (($mpPaths.Count + $mpProcs.Count + $mpExts.Count) -gt 0) {
        $discoveredExcl.Paths = $mpPaths
        $discoveredExcl.Processes = $mpProcs
        $discoveredExcl.Extensions = $mpExts
        $exclusionSource = 'Get-MpPreference'
        Write-OK  "Exclusions visible via Get-MpPreference ($($mpPaths.Count) paths, $($mpProcs.Count) procs, $($mpExts.Count) exts)"
    }
    else {
        Write-Warn "Get-MpPreference returned no exclusions. The list may be empty or hidden by policy."
    }
}

# Method 2: Direct registry read
if ($exclusionSource -eq 'none') {
    Write-Info "Trying direct registry read..."
    $regBase = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions'
    try {
        $regPaths = @((Get-ItemProperty "$regBase\Paths" -ErrorAction Stop).PSObject.Properties |
            Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
            ForEach-Object { $_.Name })
        $regProcs = @((Get-ItemProperty "$regBase\Processes" -ErrorAction Stop).PSObject.Properties |
            Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
            ForEach-Object { $_.Name })
        $regExts = @((Get-ItemProperty "$regBase\Extensions" -ErrorAction Stop).PSObject.Properties |
            Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
            ForEach-Object { Normalize-Extension $_.Name } |
            Where-Object { $_ } |
            Select-Object -Unique)

        if (($regPaths.Count + $regProcs.Count + $regExts.Count) -gt 0) {
            $discoveredExcl.Paths = @($regPaths | Where-Object { $_ })
            $discoveredExcl.Processes = @($regProcs | Where-Object { $_ })
            $discoveredExcl.Extensions = @($regExts | Where-Object { $_ })
            $exclusionSource = 'Registry'
            Write-OK  "Exclusions found in registry ($($regPaths.Count) paths, $($regProcs.Count) procs, $($regExts.Count) exts)"
        }
        else {
            Write-Warn "Registry exclusion keys exist but are empty"
        }
    }
    catch {
        Write-Warn "Registry keys inaccessible (access denied or not present)"
    }

    # Also check the Group Policy registry location
    if ($exclusionSource -eq 'none') {
        $gpBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
        try {
            $gpPaths = @((Get-ItemProperty "$gpBase\Paths" -ErrorAction Stop).PSObject.Properties |
                Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
                ForEach-Object { $_.Name })
            $gpProcs = @((Get-ItemProperty "$gpBase\Processes" -ErrorAction Stop).PSObject.Properties |
                Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
                ForEach-Object { $_.Name })
            $gpExts = @((Get-ItemProperty "$gpBase\Extensions" -ErrorAction Stop).PSObject.Properties |
                Where-Object { $_.Name -notin 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider' } |
                ForEach-Object { Normalize-Extension $_.Name } |
                Where-Object { $_ } |
                Select-Object -Unique)

            if (($gpPaths.Count + $gpProcs.Count + $gpExts.Count) -gt 0) {
                $discoveredExcl.Paths = @($gpPaths | Where-Object { $_ })
                $discoveredExcl.Processes = @($gpProcs | Where-Object { $_ })
                $discoveredExcl.Extensions = @($gpExts | Where-Object { $_ })
                $exclusionSource = 'GroupPolicy-Registry'
                Write-OK  "Exclusions found in GP registry ($($gpPaths.Count) paths, $($gpProcs.Count) procs, $($gpExts.Count) exts)"
            }
        }
        catch {
            Write-Info "No Group Policy exclusion keys found"
        }
    }
}

# Method 3: MpCmdRun -GetFiles CAB extraction
if ($exclusionSource -eq 'none') {
    Write-Info "Exclusions hidden -- extracting from the report CAB snapshot..."

    $cabPath = if ($script:reportCabSnapshot) { $script:reportCabSnapshot.Path } else { $null }

    if ($cabPath -and (Test-Path -LiteralPath $cabPath)) {
        try {
            Write-OK  "Using CAB snapshot: $cabPath ($([math]::Round((Get-Item -LiteralPath $cabPath).Length / 1MB, 1)) MB)"

            # Extract to temp directory
            $extractDir = Join-Path $env:TEMP "DefenderCAB_$([guid]::NewGuid().ToString('N'))"
            New-Item -ItemType Directory -Path $extractDir -ErrorAction Stop | Out-Null
            try {
                # Validated extraction. expand.exe alone reports success for a non-cabinet file.
                $cabRegistry = Read-DefenderCabRegistry $cabPath $extractDir
                $discoveryEvidence['CabExtractionStatus'] = $cabRegistry.Status
                $discoveryEvidence['CabSectionStatus'] = $cabRegistry.SectionStatus
                if ($cabRegistry.Error) { $discoveryEvidence['CabError'] = $cabRegistry.Error }

                if ($cabRegistry.Status -in 'InvalidCabinet','ExtractFailed','Unreadable') {
                    Write-Warn "CAB exclusion discovery: $($cabRegistry.Status). $($cabRegistry.Error)"
                }
                elseif ($cabRegistry.Status -eq 'Parsed') {
                    $entries = $cabRegistry.Exclusions
                    $sectionText = @($cabRegistry.SectionStatus.Keys | ForEach-Object { "$_=$($cabRegistry.SectionStatus[$_])" }) -join ', '
                    Write-OK  "Parsed MpRegistry.txt from CAB ($sectionText)"
                    if (@($cabRegistry.SectionStatus.Values) -contains 'Partial') {
                        Write-Warn "Some MpRegistry.txt exclusion lines were not recognised. Partial lists are not treated as complete."
                    }
                    if (($entries.Paths.Count + $entries.Processes.Count + $entries.Extensions.Count) -gt 0) {
                        $discoveredExcl.Paths = $entries.Paths
                        $discoveredExcl.Processes = $entries.Processes
                        $discoveredExcl.Extensions = $entries.Extensions
                        $cabListCoverage = $entries.Sections
                        $exclusionSource = 'CAB-MpRegistry.txt'
                        Write-OK  "Extracted exclusions from CAB ($($entries.Paths.Count) paths, $($entries.Processes.Count) procs, $($entries.Extensions.Count) exts)"
                    }
                    elseif ($requestedValidateExclusions -and $exclusionValidationDetails.Results['CAB-MpRegistry']) {
                        Write-Info "No exclusion entries were read from this CAB snapshot ($sectionText). CAB discovery was validated earlier with the temporary test exclusion."
                    }
                    else {
                        Write-Info "No exclusion entries were read from this CAB snapshot ($sectionText). NotFound or Partial lists are not evidence of an empty list."
                    }
                }
                else {
                    Write-Warn "MpRegistry.txt not found in CAB contents"

                    # Fallback: try parsing MPLog files for exclusion evidence
                    $mpLogs = @(Get-ChildItem -LiteralPath $extractDir -Filter "MPLog-*.log" -Recurse -ErrorAction SilentlyContinue)
                    if ($mpLogs) {
                        Write-Info "Found $($mpLogs.Count) MPLog file(s) -- scanning for exclusion references..."
                        $logExclPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
                        foreach ($log in $mpLogs) {
                            $logLines = Get-Content -LiteralPath $log.FullName -ErrorAction SilentlyContinue
                            foreach ($l in $logLines) {
                                # MPLog lines with "Exclusion" often show: ProcessExclusion:..., PathExclusion:...
                                if ($l -match 'PathExclusion:\s*(.+)') {
                                    [void]$logExclPaths.Add($Matches[1].Trim())
                                }
                            }
                        }
                        if ($logExclPaths.Count -gt 0) {
                            $discoveredExcl.Paths = @($logExclPaths)
                            $exclusionSource = 'CAB-MPLog'
                            Write-OK  "Found $($logExclPaths.Count) path exclusion(s) from MPLog analysis"
                        }
                    }
                }

            }
            finally { Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue }
        }
        catch {
            if (-not $discoveryEvidence.Contains('CabExtractionStatus')) { $discoveryEvidence['CabExtractionStatus'] = 'ExtractFailed' }
            $discoveryEvidence['CabError'] = $_.Exception.Message
            Write-Warn "CAB extraction failed: $_"
        }
    }
    else {
        $discoveryEvidence['CabExtractionStatus'] = 'CabUnavailable'
        Write-Warn "No report CAB snapshot is available for CAB-based exclusion discovery"
    }
}

# Summary
Write-Host ""
Write-Info "Exclusion discovery source: $exclusionSource"
Write-Info "  Paths      : $($discoveredExcl.Paths.Count)"
Write-Info "  Processes  : $($discoveredExcl.Processes.Count)"
Write-Info "  Extensions : $($discoveredExcl.Extensions.Count)"

if ($exclusionSource -eq 'none') {
    Write-Warn "Could not discover any exclusions through any method."
    Write-Warn "Exclusions may genuinely be empty, or all access methods are blocked."
}

# Check for HideExclusionsFromLocalAdmins status
$tpExcl = Get-Prop (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Features' -Name 'TPExclusions' -ErrorAction SilentlyContinue) 'TPExclusions'
if ($tpExcl -eq 1) {
    Write-Warn "TPExclusions=1 : Exclusions are protected by Tamper Protection"
}

# Show discovered exclusions
if ($discoveredExcl.Paths.Count -gt 0) {
    Write-Host ""
    Write-Host "  Discovered Path Exclusions:" -ForegroundColor White
    foreach ($p in $discoveredExcl.Paths) { Write-Host "    - $p" -ForegroundColor Gray }
}
if ($discoveredExcl.Processes.Count -gt 0) {
    Write-Host ""
    Write-Host "  Discovered Process Exclusions:" -ForegroundColor White
    foreach ($p in $discoveredExcl.Processes) { Write-Host "    - $p" -ForegroundColor Gray }
}
if ($discoveredExcl.Extensions.Count -gt 0) {
    Write-Host ""
    Write-Host "  Discovered Extension Exclusions:" -ForegroundColor White
    foreach ($p in $discoveredExcl.Extensions) { Write-Host "    - $(Format-ExtensionDisplay $p)" -ForegroundColor Gray }
}

# ===============================================================================
#  STEP 2c - CAB DIAGNOSTIC INTELLIGENCE
# ===============================================================================
Write-Section "2c - Extracting CAB Diagnostic Intelligence"

$cabIntel = [ordered]@{}

$cabPath = if ($script:reportCabSnapshot) { $script:reportCabSnapshot.Path } else { $null }
if ($cabPath -and (Test-Path -LiteralPath $cabPath)) {
    $cabExtractDir = Join-Path $env:TEMP "DefenderCAB_Intel_$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $cabExtractDir -ErrorAction Stop | Out-Null

    try {
        $intelExtraction = Invoke-DefenderCabExtraction $cabPath $cabExtractDir
        if ($intelExtraction.Status -ne 'Extracted') { throw "$($intelExtraction.Status). $($intelExtraction.Error)" }
        Write-OK "CAB extracted for intelligence gathering"

        $cabIntel = Get-DefenderCabIntelligenceFromExtractedDirectory -ExtractedDirectory $cabExtractDir
        $categories = @($cabIntel.PSObject.Properties | ForEach-Object Name)
        Write-Info "CAB diagnostics: $($categories -join ', ')"
        foreach ($name in 'EffectiveConfig', 'PlatformVersions', 'HealthState', 'NetworkProtection', 'DeviceControl') {
            $details = Get-Prop $cabIntel $name
            if ($details) { Write-Info "$name $($details | ConvertTo-Json -Compress -Depth 4)" }
        }
        foreach ($name in 'RecentDetections', 'IFEODebuggerHijacks') {
            $findings = Get-Prop $cabIntel $name
            if ($findings) { Write-Warn "$name has $(@($findings).Count) entries to review in Diagnostics." }
        }
        if ($VerboseCAB) { Write-Info ($cabIntel | ConvertTo-Json -Depth 12) }
    }
    catch {
        Write-Warn "CAB intelligence extraction failed: $_"
    }
    finally {
        Remove-Item -LiteralPath $cabExtractDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
else {
    Write-Info "CAB file not available -- skipping intelligence extraction"
    Write-Info "Run 'MpCmdRun.exe -GetFiles' first to generate the CAB"
}

# ===============================================================================
#  STEP 3 - CAPTURE PERFORMANCE RECORDING
# ===============================================================================
Write-Section "3 - Capturing Performance Recording ($RecordingSeconds s)"

$etlFile = Join-Path $env:TEMP "DefenderPerf_$((Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)).etl"

Write-Info "Trace file : $etlFile"
Write-Info "Duration   : $RecordingSeconds seconds"
Write-Info "Preparing Defender performance recording..."
Write-Host ""

$sampler=$null
$samplerFailed=$false
$resourceSamples=@()
$traceStartMs=0
$workloadJob=$null
$workloadOutput = @()
$recordingSucceeded = $false
$recordingAttempt = 0
$maxRecordingAttempts = 2
$recordingError = $null
try {
    if (-not $NoResourceSampling) {
        try { $sampler = Start-DefenderSampler -IntervalSeconds $SampleIntervalSeconds -Detail -IncludeProcesses:$IncludeProcesses }
        catch {
            $samplerFailed=$true
            Write-Warn 'Resource counters unavailable. Exclusion candidates will be withheld because the CPU gate needs Defender CPU readings.'
        }
    }
    if ($ValidateLoad) {
        $workloadScript = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) 'defender-workload.ps1'
        if (Test-Path $workloadScript) {
            Write-Info "Launching workload generator in background (mode: $SyntheticWorkloadMode)..."
            $workloadJob = Start-Job -ScriptBlock {
                param($script, $seconds, $mode, $scan)
                & $script -DurationSeconds $seconds -Mode $mode -PassThru -ScanGeneratedFiles:$scan
            } -ArgumentList $workloadScript, $RecordingSeconds, $SyntheticWorkloadMode, ([bool]$ScanGeneratedFiles)
            Write-OK "Workload job started (Job ID: $($workloadJob.Id))"
        }
        else {
            Write-Bad "Workload script not found at: $workloadScript"
            Exit-Script 1
        }
    }

    while (-not $recordingSucceeded -and $recordingAttempt -lt $maxRecordingAttempts) {
        $recordingAttempt++

        try {
            Write-Info "Starting recording (attempt $recordingAttempt of $maxRecordingAttempts) -- keep your normal workload running..."
            $traceStartedAt = Get-Date
            $traceStartMs = ([datetimeoffset]$traceStartedAt).ToUnixTimeMilliseconds()
            New-MpPerformanceRecording -RecordTo $etlFile -Seconds $RecordingSeconds -ErrorAction Stop
            $recordingSucceeded = $true
            Write-OK "Recording completed successfully"
            $etlSize = (Get-Item -LiteralPath $etlFile -ErrorAction SilentlyContinue).Length
            if ($etlSize) { Write-Info "File size  : $([math]::Round($etlSize / 1MB, 2)) MB" }
        }
        catch {
            $recordingError = $_
            Write-Warn "Recording attempt $recordingAttempt failed: $($_.Exception.Message)"
            Write-ExceptionDetails $_

            if ($recordingAttempt -lt $maxRecordingAttempts) {
                Write-Info "Retrying without interrupting any other active trace..."
                Start-Sleep -Seconds 2
            }
        }
    }

    if (-not $recordingSucceeded) {
        if ($recordingError) { throw $recordingError }
        throw "New-MpPerformanceRecording failed without returning an error record."
    }
}
catch {
    Write-Bad "Failed to create performance recording: $_"
    Write-ExceptionDetails $_
    Write-Host ""
    Write-Host "  Possible causes:" -ForegroundColor Yellow
    Write-Host "    - Another WPR trace is already running" -ForegroundColor Yellow
    Write-Host "    - Defender platform too old (need 4.18.2108+)" -ForegroundColor Yellow
    Write-Host "    - Insufficient permissions" -ForegroundColor Yellow
    Write-Host "    - Another capture mechanism is blocking the recording" -ForegroundColor Yellow
    Write-Host ""
    Write-Info "Transcript log : $script:transcriptFile"
    Exit-Script 1
}
finally {
    if ($sampler) {
        $resourceSamples=@(Stop-DefenderSampler -Job $sampler -StartMs $traceStartMs -EndMs ($traceStartMs + $RecordingSeconds*1000))
    }
    if ($workloadJob) {
        if ($recordingSucceeded) {
            Write-Info "Waiting for workload generator to finish..."
            try { $workloadOutput = Stop-BackgroundJob -Job $workloadJob -WaitForCompletion -WaitTimeoutSeconds 30 }
            catch { Close-RunTranscript; throw }
            if (@($workloadOutput).Count -ne 1 -or $workloadOutput.Mode -ne $SyntheticWorkloadMode) {
                throw 'Expected exactly one completed workload.'
            }
            Write-OK "Workload generator completed and cleaned up"
        }
        else {
            $null = Stop-BackgroundJob -Job $workloadJob -StopIfRunning
            Write-Warn "Workload generator stopped after recording failure"
        }
    }
}

# ===============================================================================
#  STEP 4 - GENERATE PERFORMANCE REPORT FROM RECORDING
# ===============================================================================
$versionEnd = Read-DefenderStatusPoint
Write-Section "4 - Generating Performance Report"
Write-Info "Minimum scan duration: $MinDurationMs ms. Top items per category: $TopN."

try {
    $optionalReportFields=@{}
    if ((Get-Command Get-MpPerformanceReport).Parameters.ContainsKey('Overview')) { $optionalReportFields.Overview=$true }
    $optionalReportFields += @{
        Path=$etlFile;TopFiles=$TopN;TopScansPerFile=3;TopProcesses=$TopN;TopScansPerProcess=3
        TopExtensions=$TopN;TopScansPerExtension=3;TopScans=$TopN
        MinDuration="$($MinDurationMs)ms";Raw=$true
    }
    $perfReport = Get-DefenderNativeReport $optionalReportFields
    Write-OK "Performance report generated (with -Raw for clean JSON)"
}
catch {
    Write-Bad "Failed to parse performance recording: $_"
    Write-Host "  The .etl file may be corrupt or empty. Try a longer recording." -ForegroundColor Yellow
    Write-ExceptionDetails $_
    Write-Info "Transcript log : $script:transcriptFile"
    Exit-Script 1
}

# ===============================================================================
#  STEP 5 - CONVERT TO JSON
# ===============================================================================
Write-Section "5 - Converting Report to JSON"

$timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
$runId = (Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)
$htmlFile = Join-Path $ReportPath "DefenderPerf_$runId.html"
$aiExportFile = if ($AIMode) { Join-Path $ReportPath "DefenderPerf_$runId.ai-export.json" } else { $null }
$aiPromptFile = if ($AIMode) { Join-Path $ReportPath "DefenderPerf_$runId.ai-prompt.md" } else { $null }

$resourceReview = Get-DefenderResourceReview -Samples $resourceSamples -IntervalSeconds $SampleIntervalSeconds -IncludeGroups
$resourceSummary = $resourceReview.Summary
$logicalProcessors = Get-DefenderLogicalProcessorCount
$pressure = Get-DefenderPressure $resourceSummary $RecordingSeconds $SampleIntervalSeconds -Cores $logicalProcessors
Write-Info "Defender CPU evidence: $($pressure.Status). Samples: $($resourceSummary.DefenderCpuSamples)."
$endpoint = Get-DefenderEndpointEvidence -Status $status -Preferences $prefs -Detailed:$IncludeDiagnostics
$jsonData = [ordered]@{
    ResourceSamples = $resourceSamples
    ResourceSummary = $resourceSummary
    ResourceActivity = $resourceReview.Activity
    ResourcePressure = $pressure
    Endpoint = $endpoint
    ReportMetadata     = [ordered]@{
        SchemaVersion      = 3
        RecordingStartUnixMs = $traceStartMs
        LogicalProcessors  = $logicalProcessors
        SampleIntervalSeconds = $SampleIntervalSeconds
        ProcessBreakdown   = [bool]$IncludeProcesses
        Kind               = 'Audit'
        RawDurationUnit    = 'ticks'
        TopN               = $TopN
        MinDurationMs      = $MinDurationMs
        HighThresholdMs    = $thresholdHigh
        MediumThresholdMs  = $thresholdMedium
        GeneratedAt        = $timestamp
        ComputerName       = $env:COMPUTERNAME
        OSVersion          = [System.Environment]::OSVersion.VersionString
        RecordingFile      = $etlFile
        RecordingSha256    = Get-FileSha256Hex $etlFile
        DuplicateStartWarnings = $perfReport.DuplicateStartWarnings
        RankedDurationDecimals = 4
        RecordDuration     = $RecordingSeconds
        RecordingStartedAt = $traceStartedAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        TranscriptLog      = $script:transcriptFile
        DefenderEngine     = if ($status) { $status.AMProductVersion } else { 'N/A' }
        DefenderCoreEngine = if ($engineVersion) { $engineVersion } else { 'N/A' }
        SignatureVersion   = if ($status) { $status.AntivirusSignatureVersion } else { 'N/A' }
        RealTimeProtection = if ($status) { $status.RealTimeProtectionEnabled } else { $null }
        CustomScanRequested = [bool]$ScanGeneratedFiles
        SyntheticWorkload  = [bool]$ValidateLoad
        SyntheticWorkloadMode = if ($ValidateLoad) { $SyntheticWorkloadMode } else { $null }
        ExclusionValidation = $requestedValidateExclusions
        AIMode             = [bool]$AIMode
        AIExportFile       = $aiExportFile
        AIPromptFile       = $aiPromptFile
        ScheduleMode       = $script:scheduleMode
        ScheduleInput      = $script:scheduleInput
        ScheduledStartAt   = if ($script:scheduledStartAt) { $script:scheduledStartAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) } else { $null }
        ActualRunStartedAt = if ($script:actualRunStartedAt) { $script:actualRunStartedAt.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) } else { $null }
        ScheduledWaitSeconds = $script:scheduledWaitSeconds
        StrictCAB          = [bool]$StrictCAB
        CABSnapshot        = $script:reportCabSnapshot
        ContextualExclusionsSupported = $contextualExclusionsSupported
        DisableLocalAdminMerge = $disableLocalAdminMerge
    }
    ExclusionValidationDetails = $exclusionValidationDetails
    ExclusionDiscovery = Get-DefenderExclusionDiscovery $exclusionSource $discoveredExcl $prefs $cabListCoverage $discoveryEvidence
    ExclusionGuidance  = $exclusionGuidance
    CABIntelligence    = $cabIntel
    TopFiles           = $perfReport.TopFiles
    TopProcesses       = $perfReport.TopProcesses
    TopExtensions      = $perfReport.TopExtensions
    TopScans           = $perfReport.TopScans
    ScanProfile        = Get-DefenderScanProfile -Scans @(Get-Prop $perfReport TopScans) -Overview (Get-Prop $perfReport Overview) -Limit $TopN -MinDurationMs $MinDurationMs
}

Add-DefenderVersionFields $jsonData.ReportMetadata $versionStart $versionEnd
$jsonFile = Join-Path $ReportPath "DefenderPerf_$runId.json"
Write-OK "JSON data prepared (will be saved after analysis)"

# Use the same raw timing, attribution and ranking code as the module and fixtures.
$analysis = Get-DefenderRecommendationResult -PerfReport $perfReport -DiscoveredExclusions $discoveredExcl `
    -ContextualExclusionsSupported $contextualExclusionsSupported -ValidateLoad ([bool]$ValidateLoad) `
    -HighThresholdMs $thresholdHigh -MediumThresholdMs $thresholdMedium -RequireExistingProcessPath -RawTicks
$script:topScanContexts = $analysis.TopScanContexts
$script:extensionHotspots = $analysis.ExtensionHotspots
$screen = Select-DefenderReviewCandidates -Analysis $analysis -Pressure $pressure
$script:suggestions = $screen.Candidates
$jsonData['WithheldEvidence'] = $screen.Held
$script:suppressedSuggestions = $analysis.SuppressedCandidates

# ===============================================================================
#  STEP 6 - PERFORMANCE IMPACT ANALYSIS
# ===============================================================================
Write-Section "6 - Performance Impact Analysis"

$script:impactTableRows=@(Get-DefenderImpactTable $perfReport -Display)
foreach ($category in 'File','Process','Extension','Scan','Path') {
    $section=@($script:impactTableRows | Where-Object Category -eq $category)
    if (-not $section.Count) { continue }
    $title=switch ($category) {
        'File' {'Top Files'} 'Process' {'Top Processes'} 'Extension' {'Top Extensions'}
        'Scan' {'Top Individual Scans'} 'Path' {'Top Paths'}
    }
    Write-Host ""
    Write-Host ("  +-- {0} by Scan Time" -f $title) -ForegroundColor White
    foreach ($row in $section) {
        $status=if ($row.Impact) { $row.Impact } else { $row.ScanState }
        $colour=if ($row.Impact) { Get-ImpactColour $row.Impact } else { 'Gray' }
        $quantity=if ($null -eq $row.Count) { 'n/a' } else { $row.Count }
        Write-Host ("  | {0,-8} {1,10}  x{2,-5}  {3}" -f $status, $row.Duration, $quantity, (Truncate $row.Item 45)) -ForegroundColor $colour
    }
    Write-Host "  +--------------------------------------------------------------------" -ForegroundColor White
}

if ($script:extensionHotspots -and $script:extensionHotspots.Count -gt 0) {
    Write-Host ""
    Write-Host "  +-- Extension Hotspots by Folder ------------------------------------" -ForegroundColor White
    foreach ($hotspot in ($script:extensionHotspots | Select-Object -First ([Math]::Min(10, $script:extensionHotspots.Count)))) {
        $impact = Get-ImpactColour $hotspot.EstimatedImpact
        $dominantFolder = if ($hotspot.DominantFolderPath) { $hotspot.DominantFolderPath } else { '<insufficient folder detail>' }
        Write-Host ("  | {0,-8} {1,10}  {2}" -f $hotspot.Extension, $hotspot.Duration, (Truncate $dominantFolder 45)) -ForegroundColor $impact

        if ($hotspot.DominantFolderPath) {
            $processLabel = if ($hotspot.DominantProcessPath) { $hotspot.DominantProcessPath } elseif ($hotspot.DominantProcessImage) { $hotspot.DominantProcessImage } else { 'n/a' }
            Write-Info ("      observed hotspot: {0}% of observed extension time | process: {1}" -f $hotspot.DominantFolderShare, $processLabel)
        }
        else {
            Write-Info ("      observed coverage: {0}% of total extension duration" -f $hotspot.ObservedCoveragePercent)
        }
    }
    Write-Host "  +--------------------------------------------------------------------" -ForegroundColor White
}


if ($script:topScanContexts -and $script:topScanContexts.Count -gt 0) {
    Write-Host ""
    Write-Host "  +-- High-Impact Scan Context ----------------------------------------" -ForegroundColor White
    foreach ($context in ($script:topScanContexts | Select-Object -First ([Math]::Min(8, $script:topScanContexts.Count)))) {
        $colour = Get-ImpactColour $context.EstimatedImpact
        Write-Host ("  | {0,-6} {1,10}  {2}" -f $context.EstimatedImpact, $context.Duration, (Truncate $context.TargetPath 45)) -ForegroundColor $colour
        $contextStart = if ($context.StartTimeLocal) { $context.StartTimeLocal } else { 'n/a' }
        $contextScanType = if ($context.ScanType) { $context.ScanType } else { 'n/a' }
        $contextReason = if ($context.Reason) { $context.Reason } else { 'n/a' }
        Write-Info ("      {0} | {1} | {2}" -f $contextStart, $contextScanType, $contextReason)
        if ($context.ProcessPath -or $context.ProcessImage) {
            $processDisplay = if ($context.ProcessPath) { $context.ProcessPath } else { $context.ProcessImage }
            Write-Info ("      process: {0}" -f $processDisplay)
        }
        if ($context.RelatedFolders -and @($context.RelatedFolders).Count -gt 0) {
            $relatedSummary = @($context.RelatedFolders | ForEach-Object { "{0} ({1})" -f $_.FolderPath, $_.Duration }) -join ' | '
            Write-Info ("      related folders: {0}" -f $relatedSummary)
        }
    }
    Write-Host "  +--------------------------------------------------------------------" -ForegroundColor White
}

# ===============================================================================
#  STEP 7 - EXCLUSION SUGGESTIONS
# ===============================================================================
Write-Section "7 - Exclusion Suggestions"

if ($ValidateLoad) {
    Write-Warn "Synthetic workload was enabled. This recording is for validation only."
    Write-Info "Synthetic workload mode: $SyntheticWorkloadMode"
}
if ($contextualExclusionsSupported) {
    Write-Info "Contextual exclusions are supported. Review narrowly scoped candidates first."
}

# Report the CPU gate and any held candidates before the verdict.
$script:gateBlocking = Test-DefenderGateBlocking -Screen $screen -Pressure $pressure
foreach ($note in @(Get-DefenderGateMessages -Screen $screen -Pressure $pressure -Summary $resourceSummary `
        -SamplingDisabled:$NoResourceSampling -SamplerFailed:$samplerFailed)) {
    if ($note.Level -eq 'Warn') { Write-Warn $note.Text } else { Write-Info $note.Text }
}

# Display suggestions
if ($script:suggestions.Count -eq 0) {
    if ($script:suppressedSuggestions.Count -gt 0) {
        Write-Info "No live exclusion recommendations were promoted from this run."
        Write-Info "Validation-only exclusion candidates were captured for review below."
    }
    elseif ($script:gateBlocking) {
        Write-Warn "No exclusion candidate was promoted from this sample. See the CPU gate notes above."
    }
    else {
        Write-OK "No exclusion change recommended from this sample."
    }
}
else {
    $sorted = $script:suggestions

    Write-Warn "$($script:suggestions.Count) review candidate(s). No settings have been applied."
    Write-Host ""

    $idx = 0
    foreach ($s in $sorted) {
        $idx++
        $colour = Get-ImpactColour $s.Impact
        $riskTag = if ($s.Risk -and $s.Risk -ne 'SAFE') { " [$($s.Risk)]" } else { '' }
        Write-Host "  $idx. [$($s.Impact)]$riskTag $($s.Type): $($s.Value)" -ForegroundColor $colour
        Write-Host "     Reason : $($s.Reason)" -ForegroundColor Gray
        if ($s.Scope) {
            Write-Host "     Scope  : $($s.Scope)" -ForegroundColor DarkGray
        }
        if ($s.Preference) {
            Write-Host "     Pref   : $($s.Preference)" -ForegroundColor Cyan
        }
        if ($null -ne $s.RelativeSharePercent) {
            Write-Host "     Share  : $($s.RelativeSharePercent)% $($s.RelativeShareBasis)" -ForegroundColor DarkGray
        }
        if ($null -ne $s.ConcentrationPercent) {
            Write-Host "     Focus  : $($s.ConcentrationPercent)% $($s.ConcentrationBasis)" -ForegroundColor DarkGray
        }
        if ($s.Advisory) {
            Write-Host "     >> $($s.Advisory)" -ForegroundColor Yellow
        }
        if (@($s.Fallbacks).Count -gt 0) {
            Write-Host "     Fallback: $($s.Fallbacks[0])" -ForegroundColor DarkYellow
            foreach ($fallback in (@($s.Fallbacks) | Select-Object -Skip 1)) {
                Write-Host "               $fallback" -ForegroundColor DarkYellow
            }
        }
        Write-Host "     Review : $($s.Command)" -ForegroundColor DarkCyan
        Write-Host ""
    }

    Write-Host "  +============================================================+" -ForegroundColor Yellow
    Write-Host "  |  WARNING: Review each suggestion before applying.          |" -ForegroundColor Yellow
    Write-Host "  |  Excluding items reduces Defender security coverage.        |" -ForegroundColor Yellow
    Write-Host "  |  Never exclude system paths or scripting engines.           |" -ForegroundColor Yellow
    Write-Host "  +============================================================+" -ForegroundColor Yellow
}

if ($script:suppressedSuggestions.Count -gt 0) {
    $sortedSuppressed = $script:suppressedSuggestions | Sort-Object {
        switch ($_.Impact) { 'HIGH' { 0 } 'MEDIUM' { 1 } 'LOW' { 2 } default { 3 } }
    }

    Write-Host ""
    Write-Warn "$($script:suppressedSuggestions.Count) validation-only candidate(s) were intentionally suppressed from live recommendations:"
    Write-Host ""

    $idx = 0
    foreach ($s in $sortedSuppressed) {
        $idx++
        $colour = Get-ImpactColour $s.Impact
        Write-Host "  $idx. [$($s.Impact)] $($s.Type): $($s.Value)" -ForegroundColor $colour
        Write-Host "     Reason    : $($s.Reason)" -ForegroundColor Gray
        if ($s.Scope) {
            Write-Host "     Scope     : $($s.Scope)" -ForegroundColor DarkGray
        }
        if ($s.Preference) {
            Write-Host "     Pref      : $($s.Preference)" -ForegroundColor Cyan
        }
        if ($null -ne $s.RelativeSharePercent) {
            Write-Host "     Share     : $($s.RelativeSharePercent)% $($s.RelativeShareBasis)" -ForegroundColor DarkGray
        }
        if ($null -ne $s.ConcentrationPercent) {
            Write-Host "     Focus     : $($s.ConcentrationPercent)% $($s.ConcentrationBasis)" -ForegroundColor DarkGray
        }
        if ($s.Evidence) {
            Write-Host "     Evidence  : $($s.Evidence)" -ForegroundColor DarkGray
        }
        if ($s.SuppressedBecause) {
            Write-Host "     Suppressed: $($s.SuppressedBecause)" -ForegroundColor Yellow
        }
        if (@($s.Fallbacks).Count -gt 0) {
            Write-Host "     Fallbacks : $($s.Fallbacks[0])" -ForegroundColor DarkYellow
            foreach ($fallback in (@($s.Fallbacks) | Select-Object -Skip 1)) {
                Write-Host "                 $fallback" -ForegroundColor DarkYellow
            }
        }

        Write-Host "     Observed  : $(Format-Duration $s.EvidenceMs) - $($s.EvidenceBasis)" -ForegroundColor DarkGray

        Write-Host ""
    }
}

# ===============================================================================
#  STEP 8 - PERFORMANCE IMPACT SUMMARY TABLE
# ===============================================================================
Write-Section "8 - Performance Impact Summary Table"

$highCount = @($script:impactTableRows | Where-Object { $_.Impact -eq 'HIGH' }).Count
$mediumCount = @($script:impactTableRows | Where-Object { $_.Impact -eq 'MEDIUM' }).Count
$lowCount = @($script:impactTableRows | Where-Object { $_.Impact -eq 'LOW' }).Count

if ($script:impactTableRows.Count -gt 0) {
    Write-Host ""
    Write-Host "     Impact Summary: " -NoNewline -ForegroundColor White
    Write-Host "$highCount HIGH " -NoNewline -ForegroundColor Red
    Write-Host "$mediumCount MEDIUM " -NoNewline -ForegroundColor Yellow
    Write-Host "$lowCount LOW" -ForegroundColor Green
    Write-Host ""

    $fmt = "  {0,-10} {1,-7} {2,12} {3,6}   {4}"
    Write-Host ($fmt -f "CATEGORY", "IMPACT", "DURATION", "COUNT", "ITEM") -ForegroundColor White
    Write-Host ("  " + ("-" * 78)) -ForegroundColor DarkGray

    foreach ($row in ($script:impactTableRows | Sort-Object DurationMs -Descending)) {
        $status=if ($row.Impact) { $row.Impact } else { $row.ScanState }
        $colour=if ($row.Impact) { Get-ImpactColour $row.Impact } else { 'Gray' }
        Write-Host ($fmt -f $row.Category, $status, $row.Duration, $row.Count, (Truncate $row.Item 40)) -ForegroundColor $colour
    }
    Write-Host ""
}
else {
    Write-Warn "No ranked data. Check the capture window, workload, protection status and duration filter."
}

# ===============================================================================
#  STEP 9 - SAVE FINAL REPORTS (JSON + HTML)
# ===============================================================================
Write-Section "9 - Generating Final Reports"

# Append analysis results to JSON
$jsonData['ExclusionSuggestions'] = @($script:suggestions | ForEach-Object {
        [ordered]@{
            Type = $_.Type; Value = $_.Value; Reason = $_.Reason
            Impact = $_.Impact; Command = $_.Command
            Risk = $_.Risk; Advisory = $_.Advisory; Scope = $_.Scope; Preference = $_.Preference
            EvidenceMs = $_.EvidenceMs; TierOrder = $_.TierOrder; Fallbacks = @($_.Fallbacks)
            EvidenceSource = $_.EvidenceSource; EvidenceBasis = $_.EvidenceBasis
            CategoryMs = $_.CategoryMs; TotalRankedMs = $_.TotalRankedMs
            RelativeSharePercent = $_.RelativeSharePercent; RelativeShareBasis = $_.RelativeShareBasis
            ConcentrationPercent = $_.ConcentrationPercent; ConcentrationBasis = $_.ConcentrationBasis
        }
    })
$jsonData['SuppressedCandidates'] = @($script:suppressedSuggestions | ForEach-Object {
        [ordered]@{
            Type              = $_.Type
            Value             = $_.Value
            Impact            = $_.Impact
            Reason            = $_.Reason
            SuppressedBecause = $_.SuppressedBecause
            EvidenceSource    = $_.EvidenceSource
            EvidenceBasis     = $_.EvidenceBasis
            EvidenceMs        = $_.EvidenceMs
            CategoryMs        = $_.CategoryMs
            Commands          = @($_.Commands)
            Scope             = $_.Scope
            Evidence          = $_.Evidence
            Preference        = $_.Preference
            Fallbacks         = @($_.Fallbacks)
            RelativeSharePercent = $_.RelativeSharePercent
            RelativeShareBasis   = $_.RelativeShareBasis
            ConcentrationPercent = $_.ConcentrationPercent
            ConcentrationBasis   = $_.ConcentrationBasis
        }
    })
$jsonData['ExtensionHotspots'] = @($script:extensionHotspots)
$jsonData['TopScanContexts'] = @($script:topScanContexts)
if ($ValidateLoad) {
    $inventory=New-DefenderWorkloadInventory $workloadOutput
    $jsonData['WorkloadInventory']=$inventory
    $proof=Get-LoadEvidence -Receipt $workloadOutput -Scans $script:topScanContexts -TraceStart $traceStartMs -Seconds $RecordingSeconds -Inventory $inventory -Processes @(Get-Prop $perfReport TopProcesses)
    $jsonData['LoadEvidence']=$proof
    Write-Info "Workload files=$($proof.Files), children=$($proof.Children), matching timed scans=$($proof.MatchedCount)."
    if (-not $proof.MatchedCount) { Write-Warn 'No ranked scan matched a generated file within the workload window. Attribution is inconclusive.' }
    $workloadOutput=$null
}
$jsonData['PerformanceImpactTable'] = $script:impactTableRows

$jsonData.ReportMetadata['RankedRows']=$script:impactTableRows.Count
$jsonData.ReportMetadata['AttributionStatus']=if ($ValidateLoad) { $proof.Verdict }
    elseif ($script:topScanContexts -and $script:topScanContexts.Count) { 'Scan contexts available' }
    elseif ($script:impactTableRows.Count) { 'Rankings only' }
    else { 'Inconclusive' }
$jsonData | ConvertTo-Json -Depth 15 -Compress:($null -ne (Get-Prop $cabIntel CommandHistory)) | Out-File -LiteralPath $jsonFile -Encoding UTF8 -Force -ErrorAction Stop
Write-OK "Updated JSON report: $jsonFile"

if ($AIMode) {
    Write-Section "5b - Generating AI Handoff Artifacts"

    $aiExportData = [ordered]@{
        HandoffVersion      = 1
        Purpose             = 'Validate whether Microsoft Defender Antivirus exclusion suggestions from this run are appropriate, narrow enough, supported by real workload evidence, and aligned to MDAV performance tuning rather than broader MDE policy problems.'
        OperationalContext  = [ordered]@{
            PreferredUsage              = 'Run during a real workload or performance issue, especially on servers where exclusions should be avoided unless evidence clearly supports a narrow change.'
            NoActionIsValid             = $true
            ServerBias                  = 'Bias toward no exclusion on servers unless a narrow, defensible recommendation is strongly supported by evidence.'
            SyntheticWorkloadPresent    = [bool]$ValidateLoad
            RealWorkloadEvidencePreferred = $true
        }
        ReferenceGuidance   = [ordered]@{
            UseExclusionGuidanceSources = $true
            MicrosoftDocsPriority       = 'Use Microsoft documentation in ExclusionGuidance.Sources for syntax, platform behavior, scope, and feature support.'
            CloudbrothersPriority       = 'Use the Cloudbrothers reference in ExclusionGuidance.Sources for practical exclusion-scope guidance, caution principles, and real-world Defender tuning judgment.'
            ConflictHandling            = 'If the run evidence conflicts with the reference guidance, call out the conflict explicitly instead of smoothing it over.'
        }
        ReviewRules         = @(
            'Treat exclusions as a last resort.'
            'A valid outcome is that no Microsoft Defender Antivirus exclusion should be recommended from this run.'
            'Prefer evidence gathered during a real workload issue over synthetic validation activity.'
            'If the run contains synthetic workload evidence, do not promote synthetic-only candidates into live exclusions.'
            'On servers, bias toward avoiding exclusions unless the evidence strongly supports a narrow and defensible recommendation.'
            'Prefer exact third-party process paths over broader controls when the issue is process-specific.'
            'Prefer contextual exclusions when supported and the exact process path is trusted.'
            'When one extension in one safe folder is the issue, prefer file-pattern path exclusions such as C:\App\Cache\*.cache over excluding the whole folder.'
            'Use full folder exclusions only when multiple relevant file types in one safe folder justify that broader scope.'
            'Do not propose global extension exclusions.'
            'Do not recommend process or contextual exclusions for Windows or other system binaries.'
            'Do not recommend exclusions based solely on Windows/system processes, system folders, temporary validation paths, or synthetic-only evidence.'
            'If the issue is really automated investigation, ASR, CFA, or indicator related, say MDAV exclusions are the wrong control.'
            'Protect excluded folders with restrictive ACLs and avoid local admin merge in managed environments.'
        )
        ReportMetadata      = $jsonData.ReportMetadata
        ExclusionValidation = $jsonData.ExclusionValidationDetails
        ExclusionDiscovery  = $jsonData.ExclusionDiscovery
        ExclusionGuidance   = $jsonData.ExclusionGuidance
        CABIntelligence     = [ordered]@{
            EffectiveConfig      = Get-Prop $cabIntel 'EffectiveConfig'
            PlatformVersions     = Get-Prop $cabIntel 'PlatformVersions'
            HealthState          = Get-Prop $cabIntel 'HealthState'
            NetworkProtection    = Get-Prop $cabIntel 'NetworkProtection'
            DeviceControl        = Get-Prop $cabIntel 'DeviceControl'
            MPLogHighlights      = Get-Prop $cabIntel 'MPLogHighlights'
            SignatureUpdateStub  = Get-Prop $cabIntel 'SignatureUpdateStub'
            ScanSkips            = Get-Prop $cabIntel 'ScanSkips'
            RecentDetections     = Get-Prop $cabIntel 'RecentDetections'
        }
        ResourceSummary = $resourceSummary
        ResourcePressure = $pressure
        ExclusionSuggestions = $jsonData.ExclusionSuggestions
        SuppressedCandidates = $jsonData['SuppressedCandidates']
        TopScanContexts      = @($script:topScanContexts | Select-Object -First 12)
        ExtensionHotspots    = @($script:extensionHotspots | Select-Object -First 12)
        PerformanceImpact    = @($script:impactTableRows | Sort-Object DurationMs -Descending | Select-Object -First 25 | ForEach-Object {
                [ordered]@{
                    Category   = $_.Category
                    Item       = $_.Item
                    Duration   = $_.Duration
                    DurationMs = $_.DurationMs
                    Count      = $_.Count
                    Impact     = $_.Impact
                }
            })
    }

    $aiPrompt = @"
# Defender AI Review Prompt

Use the attached AI export JSON as the source of truth for this run.

Primary objective:
Validate whether each Microsoft Defender Antivirus exclusion suggestion is appropriate for the actual purpose of this tool: diagnosing Defender performance hotspots during a real workload issue and proposing the narrowest safe MDAV-compatible fix only when justified.

Review rules:
1. Treat exclusions as a last resort.
2. A valid conclusion is that no Microsoft Defender Antivirus exclusion should be recommended from this run.
3. Reject suggestions that are broader than the evidence supports.
4. Prefer a contextual file-pattern candidate when supported. Do not propose global extension exclusions.
5. Do not recommend process or contextual exclusions for Windows/system binaries or Windows/system folders.
6. If synthetic workload data is present, use the whole run for validation only.
7. On servers, bias toward avoiding exclusions unless the evidence strongly supports a narrow and defensible recommendation.
8. If the underlying issue is better solved by Defender for Endpoint automation exclusions, indicators, ASR configuration, CFA configuration, or some non-MDAV control, say so explicitly.
9. For every accepted MDAV exclusion, explain why the scope is narrow enough and cite the exact supporting evidence from the export.
10. If the export only supports investigation and not an exclusion, say that explicitly.

Reference guidance:
11. Use `ExclusionGuidance.Sources` from the export as review references.
12. Prioritize Microsoft documentation for syntax, platform behavior, and feature scope.
13. Use the Cloudbrothers reference for practical exclusion-scope judgment and caution principles.
14. If the export evidence conflicts with the guidance sources, say so explicitly.

Return format:
## Executive Verdict
State one of:
- No MDAV exclusion recommended
- MDAV exclusion may be justified
- Better solved by non-MDAV control

## Findings
## Validated Exclusions
## Rejected Or Unsafe Suggestions
## Better Non-MDAV Controls
## Open Questions

For each accepted or rejected suggestion, include:
- verdict
- confidence (`high`, `medium`, or `low`)
- evidence cited from the export
- whether the evidence came from real workload behavior, synthetic validation activity, or both

When proposing PowerShell:
- Use only concrete paths present in the export.
- Prefer `Add-MpPreference -ExclusionPath 'C:\Folder\*.ext'` over excluding the whole folder when the evidence is extension-specific.
- Use exact process paths only.
- Do not invent commands when the correct answer is to make no exclusion change.

Reference sources from the export:
$((@($jsonData.ExclusionGuidance.Sources) -join "`n"))

Attached export file:
$aiExportFile

Main report JSON:
$jsonFile

HTML report:
$htmlFile
"@

    try {
        $aiExportData | ConvertTo-Json -Depth 15 | Out-File -LiteralPath $aiExportFile -Encoding UTF8 -Force
        Write-OK "AI export saved   : $aiExportFile"
    }
    catch {
        Write-Warn "Could not save AI export: $_"
    }

    try {
        $aiPrompt | Out-File -LiteralPath $aiPromptFile -Encoding UTF8 -Force
        Write-OK "AI prompt saved   : $aiPromptFile"
    }
    catch {
        Write-Warn "Could not save AI prompt: $_"
    }
}

try {
    Export-MsDefenderDashboard -ReportPath $jsonFile -OutputPath $htmlFile -Force | Out-Null
    Write-OK "HTML report saved : $htmlFile"
}
catch {
    Write-Bad "Could not save HTML report: $_"
    Exit-Script 1
}

# ===============================================================================
#  FINAL SUMMARY
# ===============================================================================
Write-Section "COMPLETE"

Write-Host ""
Write-Info "Performance recording   : $etlFile"
Write-Info "JSON report             : $jsonFile"
Write-Info "HTML report             : $htmlFile"
if ($AIMode) {
    Write-Info "AI export               : $aiExportFile"
    Write-Info "AI prompt               : $aiPromptFile"
}
Write-Info "Transcript log          : $script:transcriptFile"
Write-Info "Exclusion source        : $exclusionSource"
Write-Host ""

if (-not $script:impactTableRows.Count) {
    Write-Warn "Inconclusive. No ranked scans were returned. Check active real-time protection, workload timing and filters."
}
elseif ($highCount -gt 0) {
    if ($script:suggestions.Count -gt 0) {
        Write-Warn "$highCount HIGH-impact item(s) detected. Review the scan evidence before considering any change."
    }
    elseif ($script:suppressedSuggestions.Count -gt 0) {
        Write-Warn "$highCount HIGH-impact item(s) detected -- live exclusions were not promoted, but validation-only candidates were captured for review."
    }
    else {
        Write-Warn "$highCount HIGH-impact item(s) detected -- investigate the high-impact scan contexts above."
    }
}
elseif ($script:suggestions.Count -gt 0) {
    Write-Warn "$($script:suggestions.Count) exclusion suggestion(s) -- minor improvements possible."
}
elseif ($script:suppressedSuggestions.Count -gt 0) {
    Write-Info "No live exclusions were promoted, but validation-only candidates were captured for review."
}
elseif ($script:gateBlocking) {
    Write-Warn "No exclusion change was promoted. Candidates were held or the CPU gate could not be evaluated -- see Step 7."
}
else {
    Write-OK  "No exclusion change recommended. Verify that the workload was captured."
}

Write-Host ""
Write-Host "  Tip: Open the HTML report for a visual dashboard, or pipe the" -ForegroundColor DarkGray
Write-Host "       JSON into monitoring tools for automated analysis." -ForegroundColor DarkGray
Write-Host ""

# Open HTML report in default browser
if (-not $NoOpenReport) {
    try { Open-ReportFile -Path $htmlFile } catch {}
}

# ETL trace is kept for deeper analysis -- uncomment below to auto-clean:
# Remove-Item $etlFile -Force -ErrorAction SilentlyContinue

Close-RunTranscript
# A non-fatal external diagnostic may have set LASTEXITCODE earlier.
exit 0
