#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Run one validation cycle in an approved Windows lab.
.DESCRIPTION
    This uses the existing live harness. It creates a temporary Defender test
    exclusion, checks discovery, removes it and performs a second cleanup check.
    Use Test-Capture.ps1 for a recording without a configuration change.
#>
[CmdletBinding()]
param(
    [switch]$ValidateExclusions,
    [ValidateSet('NativeExe','PowerShell','Mixed')][string]$Mode = 'NativeExe',
    [string]$OutputRoot
)

$ErrorActionPreference = 'Stop'
if (-not $ValidateExclusions) { throw 'This lab test needs explicit temporary exclusion validation.' }
. (Join-Path $PSScriptRoot 'validation/LocalOutput.ps1')
. (Join-Path $PSScriptRoot '..\analysis\ExclusionValidation.ps1')
# A test exclusion left by an earlier run would hide whether this run cleans
# up. Refuse to start and print the cleanup command. Never remove it here.
$before = @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ })
$stale = @(Find-StaleValidationExclusion $before)
if ($stale.Count) {
    Write-Warning "$($stale.Count) test exclusion(s) from an earlier run are still present. Review them, then remove them in an elevated PowerShell:"
    Write-Warning (Get-StaleValidationCleanupCommand)
    throw 'Remove the earlier test exclusions before running the lab test.'
}
# Live reports list exclusions and CAB settings. Keep them out of the checkout and OneDrive.
$repo = Split-Path -Parent $PSScriptRoot
if (-not $OutputRoot) { $OutputRoot = Get-DefenderPrivateOutputRoot 'runs' }
$path = Join-Path (Resolve-ValidationOutput $OutputRoot $repo) ('lab_' + [guid]::NewGuid().ToString('N'))
if ([IO.Directory]::Exists($path)) { throw 'Lab output folder already exists.' }
$dir = New-PrivateOutputDirectory -Path $path -Repository $repo
$scriptPath = Join-Path $PSScriptRoot '..\defender-validation-loop.ps1'
$log = Join-Path $dir 'validation.log'
$LASTEXITCODE = 0
try {
    & $scriptPath -OutputRoot $dir -RecordingSeconds 20 -TopN 25 -MinDurationMs 0 -StrictCAB -AIMode -Iterations 1 -WaitMinutes 0 -SyntheticWorkloadMode $Mode *> $log
    $code = $LASTEXITCODE
}
finally {
    $after = @((Get-MpPreference -ErrorAction Stop).ExclusionPath | Where-Object { $_ })
    $residual = @(Find-StaleValidationExclusion $after)
    if ($residual.Count) { throw "$($residual.Count) test exclusion(s) remain. Check the local validation log, then run: $(Get-StaleValidationCleanupCommand)" }
}

$results = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter 'test_result_*.json')
$reports = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter 'DefenderPerf_*.json' | Where-Object Name -NotLike '*.ai-export.json')
if ($results.Count -eq 1) {
    $verdict = Get-Content -LiteralPath $results[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    Write-Host "Lab $Mode passed=$($verdict.Passed) failed=$($verdict.Failed) warnings=$($verdict.Warned)"
    # Emit short test labels only. Details can contain host data.
    for ($i = 0; $i -lt $verdict.Tests.Count; $i++) {
        $test = $verdict.Tests[$i]
        if ($test.Result -ne 'PASS') {
            $label = $test.Name.Trim()
            if ($label -notmatch '^[A-Za-z0-9 ()/._-]{1,70}$') { $label = 'See local report' }
            Write-Host "Check $i $($test.Result) $label"
        }
    }
}
if ($code -or $reports.Count -ne 1 -or $results.Count -ne 1 -or $verdict.Failed -or
    -not (Test-Path -LiteralPath (Join-Path $dir 'loop_summary.json'))) {
    throw 'Lab harness failed. Review the local validation log.'
}
$audit = Get-Content -LiteralPath $reports[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
$validation = $audit.ExclusionValidationDetails
if (-not $validation.Executed -or $validation.CleanupVerified -ne $true -or
    -not $validation.TemporaryPath -or $validation.TemporaryPath -in $after) {
    throw 'Temporary exclusion validation or independent cleanup confirmation unavailable.'
}
if (-not $audit.ReportMetadata.CABSnapshot.Fresh -or @($audit.ExclusionSuggestions).Count) {
    throw 'Expected a fresh CAB and no live recommendations.'
}
Write-Host "[PASS] Lab $Mode discovery=$($validation.WorkingMethods)/$($validation.TotalMethods) cleanup verified. Ranked rows=$(@($audit.PerformanceImpactTable).Count)."
