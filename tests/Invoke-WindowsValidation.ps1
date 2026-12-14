#Requires -Version 5.1
<#
.SYNOPSIS
    Check the Windows load generator and selected Defender events. No policy writes.
.DESCRIPTION
    Requires active Defender Antivirus. Runs one strict Mixed workload by default.
    The separate custom scan is limited to generated data. EICAR is off unless
    explicitly requested. -EicarEventLog checks an existing two-record EVTX.
    Logs, reports and a SHA-256 manifest stay under a new local directory.
.EXAMPLE
    .\tests\Invoke-WindowsValidation.ps1 -Mode Mixed,NativeExe,PowerShell -IncludeCustomScan
.EXAMPLE
    .\tests\Invoke-WindowsValidation.ps1 -EventsOnly -EicarEventLog C:\Evidence\pair.evtx
#>
[CmdletBinding(DefaultParameterSetName='Ordinary')]
param(
    [ValidateSet('Mixed','NativeExe','PowerShell')][string[]]$Mode=@('Mixed'),
    [ValidateRange(10,120)][int]$RecordingSeconds=30,
    [switch]$IncludeCustomScan,
    [switch]$EventsOnly,
    [Parameter(Mandatory,ParameterSetName='Fresh')][switch]$Eicar,
    [Parameter(Mandatory,ParameterSetName='Saved')][string]$EicarEventLog,
    [string]$OutputRoot,
    [switch]$ProbeOnly
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if ($env:OS -ne 'Windows_NT') {throw 'Live validation requires Windows and Microsoft Defender Antivirus.'}
if ($EventsOnly -and ($IncludeCustomScan -or $PSBoundParameters.ContainsKey('Mode'))) {
    throw 'EventsOnly cannot include a workload or custom scan.'
}
if (-not $Mode.Count -or @($Mode|Sort-Object -Unique).Count -ne $Mode.Count) {throw 'Select each workload mode at most once.'}
if ($EicarEventLog) {
    $incoming=Get-Item -LiteralPath $EicarEventLog -ErrorAction Stop
    if ($incoming.PSIsContainer -or $incoming.Extension -ne '.evtx' -or
        $incoming.Length -gt 64MB -or $incoming.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Use an existing, filtered EVTX file with the two EICAR records.'
    }
}
$repo=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'validation/WindowsEvidence.ps1')
Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
$before=Get-ValidationState
if ($before.Status.AMRunningMode -ne 'Normal' -or -not $before.Status.AntivirusEnabled -or -not $before.Status.RealTimeProtectionEnabled) {
    throw 'Active Defender Antivirus and real-time protection required. No test started.'
}
if (-not $EventsOnly) {
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'The Windows recording requires an elevated session.'}
    Get-Command New-MpPerformanceRecording,Get-MpPerformanceReport -ErrorAction Stop|Out-Null
}
if ($ProbeOnly) {
    $state=Get-ValidationProtection $before (Get-ValidationState -Finish)
    if (-not $state.Verified) {throw 'Could not verify the protection and configuration window.'}
    Write-Host "[PASS] Protection, $($state.Checked) preferences and the Defender event window are available. No workload, scan or detection test was run."
    return
}
if (-not $OutputRoot) { $OutputRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Defender2\runs' }
$base=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot)
if ($base.StartsWith('\\') -or $base -notmatch '^[A-Za-z]:\\' -or
    [IO.DriveInfo]::new([IO.Path]::GetPathRoot($base)).DriveType -eq [IO.DriveType]::Network) {
    throw 'Use a private local output directory.'
}
foreach ($skip in $repo,$env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer) {
    if ($skip -and ($base.TrimEnd('\')+'\').StartsWith(($skip.TrimEnd('\')+'\'),[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Keep validation files outside the repository and OneDrive.'
    }
}
$runName='win_'+[datetime]::UtcNow.ToString('yyyyMMdd_HHmmss')+'_'+[guid]::NewGuid().ToString('N').Substring(0,8)
$dir=(New-Item -ItemType Directory -Path (Join-Path $base $runName) -ErrorAction Stop).FullName
$failures=[Collections.Generic.List[string]]::new()
$captures=[Collections.Generic.List[object]]::new()
$traceAtStart=$env:TEMP
$tmpAtStart=$env:TMP
$summary=[pscustomobject][ordered]@{
    SchemaVersion=1;Status='Incomplete';StartedUtc=[datetime]::UtcNow.ToString('o');FinishedUtc=$null
    Protection=$null;Captures=@();OrdinaryEvents=0;Eicar=$null;ResponseSource='Not requested';Failures=@()
}
function Read-LocalResult([string]$Path) {
    & (Get-Module MSDefender) {param($inputPath) Read-DefenderReport $inputPath} $Path
}
function Import-SelectedEvents([string]$Path,[string]$Destination,[string]$Name='report') {
    $saved=Import-MsDefenderSupportBundle -Path $Path -OutputPath $Destination -WarningAction SilentlyContinue
    $data=Read-LocalResult $saved.JsonReport
    if ($data.ReportMetadata.SourceSha256 -ne (Get-FileHash -LiteralPath $Path).Hash -or
        $data.SupportBundle.Activity.Limited -or $data.SupportBundle.Activity.Rejected) {throw 'Event archive coverage incomplete.'}
    [IO.File]::Move($saved.HtmlReport,(Join-Path $Destination ($Name+'.html')))
    return $data
}
function Write-ValidationProblem([string]$Stage,$Failure) {
    $type=$Failure.Exception.GetBaseException().GetType().Name
    $failures.Add("$Stage ($type)")
    $Failure|Out-String|Out-File -LiteralPath (Join-Path $dir 'errors.log') -Encoding UTF8 -Append
    Write-Warning "$Stage failed. Review the local errors.log."
}
try {
    $scratch=[IO.Directory]::CreateDirectory((Join-Path $dir 'temp')).FullName
    # Keep temporary traces for this process and its children inside this run.
    $env:TEMP=$scratch
    $env:TMP=$scratch
    $cases=@(if (-not $EventsOnly) {
        foreach ($choice in $Mode) { [pscustomobject]@{Mode=$choice;Custom=$false;Seconds=$RecordingSeconds} }
        if ($IncludeCustomScan) { [pscustomobject]@{Mode='Mixed';Custom=$true;Seconds=[math]::Max(45,$RecordingSeconds)} }
    })
    foreach ($case in $cases) {
        $number=$captures.Count+1
        $sub=Join-Path $dir ('run-{0:00}' -f $number)
        try {
            [void][IO.Directory]::CreateDirectory($sub)
            $check=@{OutputRoot=$sub;RecordingSeconds=$case.Seconds;Mode=$case.Mode;ScanGeneratedFiles=$case.Custom;RequireAttribution=$true;PassThru=$true}
            Write-Host "Validating $($case.Mode) for $($case.Seconds) seconds. Custom scan requested=$($case.Custom)"
            $capture=& (Join-Path $PSScriptRoot 'Test-Capture.ps1') @check 6> (Join-Path $sub 'validation.log')
            $deep=Import-MsDefenderRecording -Path $capture.Recording -OutputPath $sub -RecordingSeconds $case.Seconds -TopN 100 -ScanLimit 50000 -WarningAction SilentlyContinue
            $joined=Join-MsDefenderTrace -AuditPath $capture.AuditPath -ReplayPath $deep.JsonReport -OutputPath $sub
            $details=Read-LocalResult $joined.JsonReport
            $row=Get-ValidationCapture $details $case.Mode $case.Custom
            if ($row.RecordingSha256 -ne $capture.RecordingSha256) {throw 'Trace changed between capture and review.'}
            if ($case.Custom) {
                $start=[long]$capture.StartRecord
                $end=[long]$capture.EndRecord
                $control=Join-Path $sub 'control.evtx'
                $query="*[System[(EventRecordID=$start or EventRecordID=$end)]]"
                [Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.ExportLog(
                    'Microsoft-Windows-Windows Defender/Operational',[Diagnostics.Eventing.Reader.PathType]::LogName,$query,$control)
                $saved=Import-SelectedEvents $control $sub 'scan'
                $activity=$saved.SupportBundle.Activity
                $scan=$activity.Incidents[0]
                if ($saved.SupportBundle.Events.Count -ne 2 -or $activity.Incidents.Count -ne 1 -or
                    $scan.StartId -ne 1000 -or $scan.EndId -ne 1001 -or $scan.Outcome -ne 'Completed' -or
                    $scan.StartRecord -ne $start -or $scan.EndRecord -ne $end -or
                    [guid]$scan.Link -ne [guid]$capture.ScanId -or $null -eq $scan.ElapsedMs -or $scan.ElapsedMs -lt 0) {
                    throw 'Custom scan replay did not match the live records.'
                }
                $row.ScanElapsedMs=$scan.ElapsedMs
            }
            [IO.File]::Move($joined.HtmlReport,(Join-Path $sub 'trace.html'))
            $captures.Add($row)
            Write-Host "[PASS] $($row.Mode) files=$($row.Generated), ranked matches=$($row.Ranked), deeper replay=$($row.Replayed), cleaned=$($row.Cleaned)."
        } catch {
            Write-ValidationProblem "Workload $number ($($case.Mode))" $_
            # A recorder or the generator may still be busy. Do not start a second capture.
            break
        }
    }
    try {
        $normal=[IO.Directory]::CreateDirectory((Join-Path $dir 'ordinary')).FullName
        $log=Join-Path $normal 'selected.evtx'
        & (Join-Path $PSScriptRoot 'Test-EventArchive.ps1') -SaveEventLog $log 6> (Join-Path $normal 'validation.log')
        $ordinary=Import-SelectedEvents $log $normal
        $bundle=$ordinary.SupportBundle
        if (-not $bundle.Events.Count -or $bundle.Detections.Count -or $bundle.Activity.ProtectiveResponses) {
            throw 'Unexpected result from non-threat events.'
        }
        $summary.OrdinaryEvents=$bundle.Events.Count
        Write-Host "[PASS] Ordinary events=$($bundle.Events.Count). No false detection."
    } catch { Write-ValidationProblem 'Ordinary event replay' $_ }
    if ($Eicar -or $EicarEventLog) {
        try {
            $test=[IO.Directory]::CreateDirectory((Join-Path $dir 'eicar')).FullName
            $pair=Join-Path $test 'pair.evtx'
            if ($Eicar) {
                if ($failures.Count) {throw 'A prior validation step failed. No live EICAR test started.'}
                $summary.ResponseSource='Fresh test'
                & (Join-Path $PSScriptRoot 'Test-Detection.ps1') -Eicar -SaveEventLog $pair 6> (Join-Path $test 'validation.log')
            } else {
                $summary.ResponseSource='Saved replay'
                [IO.File]::Copy($incoming.FullName,$pair,$false)
            }
            $saved=Import-SelectedEvents $pair $test
            $summary.Eicar=Get-ValidationResponse $saved (Get-FileHash -LiteralPath $pair).Hash
            Write-Host "[PASS] $($summary.ResponseSource). Matched 1116 and 1117, elapsed=$($summary.Eicar.ElapsedMs) ms."
        } catch { Write-ValidationProblem 'EICAR evidence' $_ }
    }
} catch { Write-ValidationProblem 'Windows checks' $_ }
finally {
    $env:TEMP=$traceAtStart
    $env:TMP=$tmpAtStart
    try {
        $summary.Protection=Get-ValidationProtection $before (Get-ValidationState -Finish)
    } catch { Write-ValidationProblem 'Final protection check' $_ }
    $summary.FinishedUtc=[datetime]::UtcNow.ToString('o')
    $summary.Captures=$captures.ToArray()
    $summary.Failures=$failures.ToArray()
    if (-not $failures.Count) {
        $summary.Status=if ($summary.Protection.Verified) { 'Passed' } else { 'Review required' }
    }
    $summary|ConvertTo-Json -Depth 10|Out-File -LiteralPath (Join-Path $dir 'summary.json') -Encoding UTF8 -NoClobber
    $page=Join-Path $dir 'index.html'
    Write-ValidationPage $summary $page
    $digest=Write-ValidationManifest $dir
    $verification=Test-ValidationManifest $dir $digest
    Write-Host "Local validation report at $page"
    Write-Host "Verified $($verification.Files) files. Manifest SHA-256 $digest"
}
if ($summary.Status -ne 'Passed') {throw 'Validation incomplete or protection changed. Inspect the local report.'}
[pscustomobject]@{Directory=$dir;Report=$page;ManifestSha256=$digest;VerifiedFiles=$verification.Files;Status=$summary.Status}
