#Requires -Version 5.1
<#
.SYNOPSIS
    Check live recording and report generation without changing Defender settings.
.DESCRIPTION
    Log only test milestones.  Keep machine-specific evidence in a new local
    results directory and never publish it as a CI artifact.
#>
[CmdletBinding()]
param([string]$OutputRoot, [switch]$ProbeOnly)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$service = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
$state = if ($service) { [string]$service.Status } else { 'Unavailable' }
$cmdlets = @(Get-Command New-MpPerformanceRecording, Get-MpPerformanceReport -ErrorAction SilentlyContinue)
$ready = $admin -and $state -eq 'Running' -and $cmdlets.Count -eq 2
Write-Host "Elevated=$admin DefenderService=$state PerformanceCmdlets=$($cmdlets.Count)"
if ($ProbeOnly) {
    if ($env:GITHUB_OUTPUT) { "ready=$($ready.ToString().ToLowerInvariant())" | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append }
    if (-not $ready) { Write-Warning 'Live trace unavailable on this image. Capture skipped.' }
    return
}
if (-not $ready) { throw 'Capture requires an elevated session, running Defender Antivirus and both performance cmdlets.' }

$root = Split-Path -Parent $PSScriptRoot
if (-not $OutputRoot) { $OutputRoot = Join-Path $PSScriptRoot 'results' }
$path = Join-Path $OutputRoot ('capture_' + [guid]::NewGuid().ToString('N'))
$dir = (New-Item -ItemType Directory -Path $path -ErrorAction Stop).FullName
$log = Join-Path $dir 'audit.log'
$LASTEXITCODE = 0
try {
    & (Join-Path $root 'defender.ps1') -RecordingSeconds 20 -TopN 15 -ValidateLoad -AIMode -NoOpenReport -ReportPath $dir *> $log
}
catch {
    $errorType = $_.Exception.GetType().Name
    $line = $_.InvocationInfo.ScriptLineNumber
    throw "Audit threw $errorType at line $line. Raw evidence kept local."
}
if ($LASTEXITCODE) {
    $phase = Get-Content -LiteralPath $log | Select-String '^\|\s+(\d+\w?) - ' | Select-Object -Last 1
    $name = if ($phase) { $phase.Matches[0].Groups[1].Value } else { 'unknown' }
    throw "Audit failed in phase $name with exit code $LASTEXITCODE. Raw evidence kept local."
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
$rows = @($report.PerformanceImpactTable | Where-Object { $null -ne $_ })
Write-Host "[PASS] ETL, JSON, HTML, transcript and AI outputs present. Ranked rows=$($rows.Count). Fresh CAB=$($meta.CABSnapshot.Fresh)."
if (-not $rows.Count) { Write-Warning 'No scans met the duration filter. Attribution was not exercised.' }
