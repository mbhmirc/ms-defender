#Requires -Version 5.1
<#
.SYNOPSIS
    Check live recording and report generation without changing Defender settings.
.DESCRIPTION
    Log only test milestones.  Keep machine-specific evidence in a new local
    results directory and never publish it as a CI artifact.
#>
[CmdletBinding()]
param([string]$OutputRoot, [switch]$ProbeOnly, [ValidateSet('Mixed','PowerShell','NativeExe')][string]$Mode='Mixed', [switch]$ScanGeneratedFiles, [switch]$RequireAttribution, [ValidateRange(10,120)][int]$RecordingSeconds=20, [switch]$PassThru)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
$state = if ($service) { [string]$service.Status } else { 'Unavailable' }
$cmdlets = @(Get-Command New-MpPerformanceRecording, Get-MpPerformanceReport -ErrorAction SilentlyContinue)
$ready = $admin -and $state -eq 'Running' -and $cmdlets.Count -eq 2
Write-Host "Elevated=$admin DefenderService=$state PerformanceCmdlets=$($cmdlets.Count)"
$active=try { (Get-MpComputerStatus -ErrorAction Stop).RealTimeProtectionEnabled -eq $true } catch { $false }
Write-Host "Real-time protection confirmed active=$active"
if ($RequireAttribution -and -not $active) { throw 'Attribution needs active real-time protection. No capture was started.' }
if ($ProbeOnly) {
    if ($env:GITHUB_OUTPUT) { "ready=$($ready.ToString().ToLowerInvariant())" | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append }
    if (-not $ready) { Write-Warning 'Live trace unavailable on this image. Capture skipped.' }
    return
}
if (-not $ready) { throw 'Capture requires an elevated session, running Defender Antivirus and both performance cmdlets.' }

$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'validation/LocalOutput.ps1')
if (-not $OutputRoot) { $OutputRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Defender2\runs' }
$OutputRoot=Resolve-ValidationOutput $OutputRoot $root
$path = Join-Path $OutputRoot ('capture_' + [guid]::NewGuid().ToString('N'))
$dir = (New-Item -ItemType Directory -Path $path -ErrorAction Stop).FullName
$log = Join-Path $dir 'audit.log'
# Catch parse errors before any trace. Include only the stage and line in logs.
Get-ChildItem -LiteralPath $root -Recurse -File | Where-Object { $_.Extension -in '.ps1','.psm1','.psd1' } | ForEach-Object {
    $errors=$null
    $null=[Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$errors)
    if ($errors) { throw "Preflight syntax failure in $($_.Name) at line $($errors[0].Extent.StartLineNumber)" }
}
Import-Module (Join-Path $root 'MSDefender\MSDefender.psd1') -Force
$probe=Get-MsDefenderResourceSample -Detail
Write-Host "[PASS] Preflight. CPU counter present=$($null -ne $probe.DefenderCpu)."
$global:LASTEXITCODE = 0
try {
    & (Join-Path $root 'defender-single-run.ps1') -RecordingSeconds $RecordingSeconds -TopN 100 -ValidateLoad -SyntheticWorkloadMode $Mode -ScanGeneratedFiles:$ScanGeneratedFiles -AIMode -NoOpenReport -OutputRoot $dir *> $log
}
catch {
    $errorType = $_.Exception.GetType().Name
    $line = $_.InvocationInfo.ScriptLineNumber
    throw "Audit threw $errorType at line $line. Raw evidence kept local."
}
$summaryFile=Join-Path $dir 'run_summary.json'
$summary=if (Test-Path -LiteralPath $summaryFile) { [IO.File]::ReadAllText($summaryFile) | ConvertFrom-Json }
if ($global:LASTEXITCODE -or ($summary -and $summary.ExitCode)) {
    $phase = Get-Content -LiteralPath $log | Select-String '^\|\s+(\d+\w?) - ' | Select-Object -Last 1
    $name = if ($phase) { $phase.Matches[0].Groups[1].Value } else { 'unknown' }
    $outcome=if (Get-ChildItem -LiteralPath $dir -Filter '*.etl' -File) { 'ETL present' } else { 'no ETL' }
    $code=if ($summary) { $summary.ExitCode } else { $global:LASTEXITCODE }
    throw "Audit failed in phase $name with exit code $code ($outcome). Raw evidence kept local."
}

$reports = @(Get-ChildItem -LiteralPath $dir -Filter 'DefenderPerf_*.json' | Where-Object Name -NotLike '*.ai-export.json')
if ($reports.Count -ne 1) { throw 'Expected a single full audit report.' }
$report = Get-Content -LiteralPath $reports[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
$meta = $report.ReportMetadata
if (-not $meta.SyntheticWorkload -or $meta.ExclusionValidation -or @($report.ExclusionSuggestions).Count) {
    throw 'Unexpected validation or recommendation state.'
}
foreach ($file in $meta.RecordingFile, $meta.TranscriptLog, $meta.AIExportFile, $meta.AIPromptFile, ([IO.Path]::ChangeExtension($reports[0].FullName, 'html'))) {
    if (-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file).Length -eq 0) {
        throw 'A required recording or report output is missing or empty.'
    }
}
if ($meta.MinDurationMs -ne 0) { throw 'Default collection filtered short scans.' }
if ($meta.RecordingSha256 -ne (Get-FileHash -LiteralPath $meta.RecordingFile -Algorithm SHA256).Hash) {
    throw 'The audit lacks a matching trace digest.'
}
$rows = @($report.PerformanceImpactTable | Where-Object { $null -ne $_ })
Write-Host "[PASS] ETL, JSON, HTML, transcript and AI outputs present. Ranked rows=$($rows.Count). Fresh CAB=$($meta.CABSnapshot.Fresh)."
if (-not $rows.Count) { Write-Warning 'Defender returned no ranked scans. Live attribution is inconclusive.' }

$summary = Get-Content -LiteralPath (Join-Path $dir 'run_summary.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if ($summary.ExitCode -or $summary.JsonReport -ne $reports[0].FullName -or $summary.MinDurationMs -ne 0) {
    throw 'Single-run summary does not match the capture.'
}
$rankedScans = @($rows | Where-Object Category -EQ 'Scan')
if ($rankedScans.Count) {
    $raw = Get-MpPerformanceReport -Path $meta.RecordingFile -TopScans 100 -Raw -ErrorAction Stop
    $expectedMs = [TimeSpan]::FromTicks([long]$raw.TopScans[0].Duration).TotalMilliseconds
    if ([Math]::Abs($rankedScans[0].DurationMs - $expectedMs) -gt 0.001) {
        throw 'Reported scan time did not match the independent ETL replay.'
    }
    Write-Host "[PASS] ETL replay confirmed the top scan duration. Scan rows=$($rankedScans.Count)."
}

if ($report.ResourceSummary.DefenderCpuSamples -lt 3 -or $report.ResourceSummary.HostCpuSamples -lt 3 -or
    $report.ResourceSummary.DefenderMiBSamples -lt 3 -or $report.ResourceSummary.DefenderIoMiBsSamples -lt 3) {
    throw 'Insufficient CPU, RAM or I/O readings in the trace window.'
}
if (@($report.ResourceSamples | Where-Object { $_.AtMs -lt $meta.RecordingStartUnixMs -or
    $_.AtMs -gt $meta.RecordingStartUnixMs + 1000*$meta.RecordDuration }).Count) {
    throw 'Unexpected reading outside the recording.'
}
Write-Host "[PASS] Defender and host counters verified in the recording window. Samples=$($report.ResourceSummary.DefenderCpuSamples)."
Import-Module (Join-Path $root 'MSDefender\MSDefender.psd1') -Force
try {
    $replay=Import-MsDefenderRecording -Path $meta.RecordingFile -OutputPath (Join-Path $dir replay) -TopN 100 -RecordingSeconds $RecordingSeconds -WarningAction SilentlyContinue
    $saved=Get-Content -LiteralPath $replay.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
    $scans=@($saved.PerformanceImpactTable | Where-Object Category -EQ 'Scan')
    if ($scans.Count -ne $rankedScans.Count -or -not (Test-Path -LiteralPath $replay.HtmlReport)) { throw 'Replay mismatch' }
    foreach ($field in 'SourceRows','ReportedTotal','Measured','Skipped','TotalMs','BusyMs','OverlapMs','PeakParallel','P95Ms','StartUnixMs','StartRemainderTicks') {
        if ($null -eq $report.ScanProfile -or $saved.ScanProfile.$field -ne $report.ScanProfile.$field) {throw "Scan profile mismatch for $field"}
    }
    if ($saved.SourceInfo.Sha256 -ne $meta.RecordingSha256) {throw 'Replay digest mismatch'}
    Write-Host "[PASS] Trace digest, scan timing and coverage agree with replay."
    $aligned=@($saved.TopScanContexts | Where-Object { $_.StartUnixMs -ge $meta.RecordingStartUnixMs -and $_.StartUnixMs -le $meta.RecordingStartUnixMs + 1000*($RecordingSeconds+2) })
    Write-Host "[PASS] Existing trace replayed offline. Timed scan starts in window=$($aligned.Count)."
} catch {
    $type=$_.Exception.GetType().Name
    $line=$_.InvocationInfo.ScriptLineNumber
    throw "Offline replay failed at line $line ($type). Raw evidence kept local."
}

$proof=$report.LoadEvidence
if ($proof.CustomScan -ne [bool]$ScanGeneratedFiles -or $proof.Mode -ne $Mode -or -not $proof.CleanupVerified -or $proof.OverlapMs -lt 1000 -or
    $proof.Children -lt 1 -or $proof.Files -lt 1 -or $proof.Bytes -lt 1 -or
    $proof.NativeHelper -ne ($Mode -ne 'PowerShell')) { throw 'Insufficient generator activity or a missing helper.' }
Write-Host "[PASS] Generator mode=$Mode files=$($proof.Files) children=$($proof.Children) bytes=$($proof.Bytes) overlapMs=$($proof.OverlapMs) cleaned=$($proof.CleanupVerified)"
$scanId=$null
$startRecord=$null
$endRecord=$null
if ($ScanGeneratedFiles) {
    $from=[datetimeoffset]::FromUnixTimeMilliseconds($proof.StartMs).LocalDateTime
    $query=@{LogName='Microsoft-Windows-Windows Defender/Operational';ProviderName='Microsoft-Windows-Windows Defender';Id=1000,1001,1002;StartTime=$from}
    $completed=$false
    $records=@(Get-WinEvent -FilterHashtable $query -MaxEvents 100 -ErrorAction SilentlyContinue | Sort-Object RecordId)
    foreach ($event in $records) {
        try {
            $data=[xml]$event.ToXml()
            $argsByName=@{}
            foreach ($value in $data.Event.EventData.Data) { $argsByName[$value.GetAttribute('Name').Replace(' ','')]=$value.InnerText }
            $resource=([string]$argsByName['ScanResources']).Trim().TrimEnd('\')
            if ($event.Id -eq 1000 -and $resource.EndsWith("\$($proof.Folder)\project",[StringComparison]::OrdinalIgnoreCase) -and $argsByName['ScanID']) {
                $scanId=$argsByName['ScanID']
                $startRecord=[long]$event.RecordId
                $endRecord=$null
                $completed=$false
            }
            if ($scanId -and $event.Id -in 1001,1002 -and $argsByName['ScanID'] -eq $scanId) {
                $endRecord=[long]$event.RecordId
                $completed=$event.Id -eq 1001 -and $endRecord -gt $startRecord
            }
        } finally { $event.Dispose() }
    }
    if ($completed) { Write-Host '[PASS] Operational events 1000 and 1001 linked to the generated project by scan ID.' }
    else { Write-Warning "Custom scan events inconclusive. Records=$($records.Count), start linked=$([bool]$scanId)." }
}
function Get-TestPathHash([string]$Path) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $name=$Path.Replace('/','\').ToUpperInvariant()
        if ($name.StartsWith('\\?\')) { $name=$name.Substring(4) }
        return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($name))).Replace('-','')
    } finally { $sha.Dispose() }
}
$inventory=$report.WorkloadInventory
if ($inventory.Version -ne 1 -or $inventory.Sha256 -ne $proof.InventorySha256 -or $inventory.PathHashes.Count -ne $proof.Files -or
    @($inventory.PathHashes | Sort-Object -Unique).Count -ne $proof.Files -or
    ([bool]$inventory.HelperHash -ne $proof.NativeHelper)) { throw 'Workload inventory mismatch.' }
$verified=0
$verifiedHelper=0
foreach ($hit in $proof.Matches) {
    $original=$report.TopScanContexts[$hit.Rank-1]
    $again=@($saved.TopScanContexts | Where-Object {
        $_.TargetPath -eq $original.TargetPath -and $_.StartUnixMs -eq $original.StartUnixMs -and $_.DurationMs -eq $original.DurationMs -and
        $_.ProcessPath -eq $original.ProcessPath -and $_.SkipReason -eq $original.SkipReason -and $_.ScanType -eq $original.ScanType
    })
    if (-not $again.Count -or $original.TargetPath -notlike "*\$($proof.Folder)\*" -or
        $original.DurationMs -le 0 -or $original.SkipReason -notin 'Not skipped','NotSkipped','0','None' -or
        $original.ScanType -match 'skip' -or (Get-TestPathHash $original.TargetPath) -notin $inventory.PathHashes -or
        [IO.Path]::GetFileName($original.TargetPath) -ne $hit.File -or
        $original.StartUnixMs -lt $proof.StartMs -or $original.StartUnixMs -ge $proof.EndMs -or
        $original.StartUnixMs -lt $meta.RecordingStartUnixMs -or $original.StartUnixMs -ge ($meta.RecordingStartUnixMs+1000*$RecordingSeconds)) {
        throw 'Generated file did not match independent replay.'
    }
    if ($inventory.HelperHash -and (Get-TestPathHash $original.ProcessPath) -eq $inventory.HelperHash) { $verifiedHelper++ }
    $verified++
}
if ($verified -ne $proof.MatchedCount) { throw 'Generated file evidence count mismatch.' }
if ($verifiedHelper -ne $proof.Helper.MatchedScans -or ($Mode -eq 'PowerShell' -and $proof.Helper.ThisRun)) { throw 'Workload helper identity mismatch.' }
Write-Host "[PASS] Inventory matched. Timed file scans by this helper=$verifiedHelper. Other ranked helpers=$($proof.Helper.Other)."
if ($verified) { Write-Host "[PASS] Matched $verified timed scans of generated data files in the original trace and offline replay." }
else {
    $targets=@($report.TopScanContexts | Where-Object TargetPath -like "*\$($proof.Folder)\*")
    $files=@($rows | Where-Object { $_.Category -eq 'File' -and $_.Item -like "*\$($proof.Folder)\*" })
    $helper=@($report.TopScanContexts | Where-Object { $inventory.HelperHash -and (Get-TestPathHash $_.ProcessPath) -eq $inventory.HelperHash })
    $why=$proof.Rejected
    Write-Host "Rejected scans by reason. Other target=$($why.OtherTarget), untimed=$($why.MissingTime), outside window=$($why.OutsideWindow), skipped=$($why.Skipped), unconfirmed=$($why.Unconfirmed)."
    Write-Warning "Inconclusive. Generated folder targets=$($targets.Count), file rows=$($files.Count), helper scans=$($helper.Count), verified matches=0."
}
if ($RequireAttribution -and (-not $rankedScans.Count -or -not $aligned.Count -or -not $verified)) {
    throw 'Attribution requires a timed scan of an inventoried generated file.'
}
if ($RequireAttribution -and $ScanGeneratedFiles -and -not $completed) {
    throw 'The requested custom scan also needs linked start and completion records.'
}
if ($PassThru) {
    [pscustomobject]@{
        AuditPath=$reports[0].FullName;Recording=$meta.RecordingFile;RecordingSha256=$meta.RecordingSha256
        ScanId=$scanId;StartRecord=$startRecord;EndRecord=$endRecord
    }
}
