[CmdletBinding()]
param(
    [switch]$ContinueOnFailure
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Resolve the repo root regardless of where the script is invoked from.
$script:RepoRoot = Resolve-Path (Join-Path $PSScriptRoot '..') | Select-Object -ExpandProperty Path
$script:Stages   = [System.Collections.Generic.List[object]]::new()
$script:Failures = [System.Collections.Generic.List[string]]::new()

function Add-Stage {
    param(
        [Parameter(Mandatory)] [string]   $Name,
        [Parameter(Mandatory)] [scriptblock] $Action
    )
    $script:Stages.Add([pscustomobject]@{ Name = $Name; Action = $Action }) | Out-Null
}

function Invoke-Stages {
    foreach ($stage in $script:Stages) {
        Write-Host ''
        Write-Host ('=' * 64) -ForegroundColor DarkGray
        Write-Host "[stage] $($stage.Name)" -ForegroundColor Cyan
        Write-Host ('=' * 64) -ForegroundColor DarkGray
        try {
            & $stage.Action
        } catch {
            $script:Failures.Add("$($stage.Name): $_") | Out-Null
            Write-Host "[fail] $($stage.Name): $_" -ForegroundColor Red
            if (-not $ContinueOnFailure) { break }
        }
    }

    Write-Host ''
    Write-Host ('=' * 64) -ForegroundColor DarkGray
    if ($script:Failures.Count -gt 0) {
        Write-Host "[summary] FAILED: $($script:Failures.Count) stage(s)" -ForegroundColor Red
        foreach ($f in $script:Failures) { Write-Host "  - $f" -ForegroundColor Red }
        exit 1
    }
    Write-Host "[summary] OK: all $($script:Stages.Count) stage(s) passed" -ForegroundColor Green
    exit 0
}

# Stages are added below. Order matters — fastest checks first so failures surface quickly.
# Stages 1-4 ship in PR 1. Stages 5-8 are added in later PRs per the Phase 1 spec.

Invoke-Stages
