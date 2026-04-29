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

function Test-RepoPathExcluded {
    param([Parameter(Mandatory)] [string] $FullPath)
    # Generated/output trees that hand-written code never lives in.
    $excludedSegments = @(
        [IO.Path]::DirectorySeparatorChar + 'tests' + [IO.Path]::DirectorySeparatorChar + 'results' + [IO.Path]::DirectorySeparatorChar
    )
    foreach ($seg in $excludedSegments) {
        if ($FullPath -like "*$seg*") { return $true }
    }
    return $false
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

Add-Stage 'parse-all-powershell-files' {
    $files = @(Get-ChildItem -Path $script:RepoRoot -Recurse -Include '*.ps1', '*.psm1', '*.psd1' -File |
        Where-Object { -not (Test-RepoPathExcluded $_.FullName) })
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $files) {
        $tokens = $null
        $parseErrors = $null
        try {
            # Discard the AST; we only want $parseErrors. Tokens/AST aren't used by this stage.
            [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$parseErrors)
        } catch {
            $errors.Add("$($file.FullName):1:1 I/O error reading file: $_") | Out-Null
            continue
        }
        if ($parseErrors.Count -gt 0) {
            foreach ($e in $parseErrors) {
                $col = if ($e.Extent -and $e.Extent.StartColumnNumber) { $e.Extent.StartColumnNumber } else { 1 }
                $line = if ($e.Extent -and $e.Extent.StartLineNumber) { $e.Extent.StartLineNumber } else { 1 }
                $errors.Add("$($file.FullName):${line}:${col} $($e.Message)") | Out-Null
            }
        }
    }
    if ($errors.Count -gt 0) {
        foreach ($e in $errors) { Write-Host "  $e" -ForegroundColor Red }
        throw "$($errors.Count) parse error(s)"
    }
    Write-Host "  parsed $($files.Count) file(s) cleanly"
}

Add-Stage 'psscriptanalyzer-baseline' {
    $settingsPath = Join-Path $script:RepoRoot 'PSScriptAnalyzerSettings.psd1'
    if (-not (Test-Path $settingsPath)) {
        throw "settings file not found: $settingsPath"
    }
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        throw "PSScriptAnalyzer module not installed. Install with: Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force"
    }

    Import-Module PSScriptAnalyzer -ErrorAction Stop
    $files = @(Get-ChildItem -Path $script:RepoRoot -Recurse -Include '*.ps1', '*.psm1', '*.psd1' -File |
        Where-Object { -not (Test-RepoPathExcluded $_.FullName) })
    $findings = @()
    foreach ($file in $files) {
        $findings += @(Invoke-ScriptAnalyzer -Path $file.FullName -Settings $settingsPath)
    }
    if ($findings.Count -gt 0) {
        foreach ($f in $findings) {
            $col = if ($f.Column) { $f.Column } else { 1 }
            Write-Host ("  {0}:{1}:{2} [{3}] {4}" -f $f.ScriptPath, $f.Line, $col, $f.RuleName, $f.Message) -ForegroundColor Red
        }
        throw "$($findings.Count) lint finding(s)"
    }
    Write-Host "  no findings against the baseline rule set"
}

Add-Stage 'module-import-and-exports' {
    $manifestPath = Join-Path $script:RepoRoot 'MSDefender\MSDefender.psd1'
    $psm1Path     = Join-Path $script:RepoRoot 'MSDefender\MSDefender.psm1'
    if (-not (Test-Path $manifestPath)) {
        throw "module manifest not found: $manifestPath"
    }
    if (-not (Test-Path $psm1Path)) {
        throw "module psm1 not found: $psm1Path"
    }

    # Read the manifest's expected exports without importing.
    $manifestData = Import-PowerShellDataFile -Path $manifestPath
    $expected     = @($manifestData.FunctionsToExport)
    if ($expected.Count -eq 0) {
        throw "manifest declares no FunctionsToExport"
    }

    # Manifest import: Get-Command returns the FunctionsToExport-filtered set,
    # so this catches functions declared in the manifest but not actually
    # defined / exported by the .psm1 ($missing below).
    $imported = & {
        Import-Module $manifestPath -Force -ErrorAction Stop
        try {
            Get-Command -Module MSDefender | Select-Object -ExpandProperty Name
        } finally {
            Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
        }
    }

    # Direct .psm1 import bypasses the FunctionsToExport whitelist, so
    # Get-Command returns Export-ModuleMember's full output. This is what
    # makes the $extras check meaningful — through the manifest, the filter
    # would mask any undeclared exports.
    $exportedByPsm1 = & {
        Import-Module $psm1Path -Force -ErrorAction Stop
        try {
            Get-Command -Module MSDefender | Select-Object -ExpandProperty Name
        } finally {
            Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
        }
    }

    $missing = @($expected | Where-Object { $imported -notcontains $_ })
    if ($missing.Count -gt 0) {
        foreach ($m in $missing) { Write-Host "  missing exported function: $m" -ForegroundColor Red }
        throw "$($missing.Count) missing export(s)"
    }

    $extras = @($exportedByPsm1 | Where-Object { $expected -notcontains $_ })
    if ($extras.Count -gt 0) {
        foreach ($e in $extras) { Write-Host "  exported but not declared in manifest: $e" -ForegroundColor Red }
        throw "$($extras.Count) undeclared export(s)"
    }

    Write-Host "  module imported; all $($expected.Count) declared function(s) present"
}

Add-Stage 'offline-fixture-suite' {
    $fixtureScript = Join-Path $script:RepoRoot 'defender-offline-fixture-tests.ps1'
    $output        = Join-Path $script:RepoRoot 'tests\results\ci'
    if (-not (Test-Path $fixtureScript)) {
        throw "fixture script not found: $fixtureScript"
    }
    & pwsh -NoProfile -ExecutionPolicy Bypass -File $fixtureScript -OutputRoot $output
    if ($LASTEXITCODE -ne 0) {
        throw "fixture suite exited $LASTEXITCODE"
    }
    Write-Host "  fixture suite passed; output at $output"
}

Add-Stage 'workload-helper-binary-provenance' {
    $exePath    = Join-Path $script:RepoRoot 'defender-workload-helper.exe'
    $hashPath   = Join-Path $script:RepoRoot 'defender-workload-helper.exe.sha256'
    $buildPath  = Join-Path $script:RepoRoot 'tools\build-workload-helper.ps1'
    $sourcePath = Join-Path $script:RepoRoot 'defender-workload-helper.cs'

    if (-not (Test-Path $exePath))    { throw "binary not found: $exePath" }
    if (-not (Test-Path $hashPath))   { throw "hash sidecar not found: $hashPath" }
    if (-not (Test-Path $sourcePath)) { throw "source not found: $sourcePath" }

    # Always required: committed binary must match committed hash.
    $expected = (Get-Content $hashPath -Raw).Trim().ToUpperInvariant()
    $actual   = (Get-FileHash -Algorithm SHA256 $exePath).Hash.ToUpperInvariant()
    if ($expected -ne $actual) {
        Write-Host "  expected: $expected" -ForegroundColor Red
        Write-Host "  actual  : $actual"   -ForegroundColor Red
        throw "binary hash does not match sidecar; either re-record the hash if intentional, or restore the binary from git"
    }
    Write-Host "  hash verified: $actual"

    # Best-effort rebuild. Always required in CI; warning-only locally.
    if (-not (Test-Path $buildPath)) {
        throw "build script not found: $buildPath"
    }

    # Keep toolchain detection in sync with tools/build-workload-helper.ps1::Find-RoslynCsc.
    $haveDotnet = [bool](Get-Command dotnet -ErrorAction SilentlyContinue)
    $haveRoslynCsc = $false
    $cscOnPath = Get-Command csc.exe -ErrorAction SilentlyContinue
    if ($cscOnPath -and ($cscOnPath.Source -notmatch '\\Microsoft\.NET\\Framework(64)?\\v')) {
        $haveRoslynCsc = $true
    }
    if (-not $haveRoslynCsc) {
        $vsRoots = @(
            "$env:ProgramFiles\Microsoft Visual Studio",
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio"
        ) | Where-Object { $_ -and (Test-Path $_) }
        foreach ($vsRoot in $vsRoots) {
            $found = Get-ChildItem -Path $vsRoot -Recurse -Filter 'csc.exe' -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\Roslyn\\' } | Select-Object -First 1
            if ($found) { $haveRoslynCsc = $true; break }
        }
    }

    $inCi = [bool]$env:GITHUB_ACTIONS

    if (-not ($haveRoslynCsc -or $haveDotnet)) {
        if ($inCi) {
            throw "no C# build toolchain (Roslyn csc.exe or dotnet) found in CI; cannot verify source compiles"
        }
        Write-Warning "no C# build toolchain found locally; skipping rebuild verification (this would FAIL in CI)"
        return
    }

    # Run the build script in a way that does not disturb the committed binary.
    # csc.exe path overwrites the .exe — snapshot/restore around the call.
    $scratch = Join-Path ([IO.Path]::GetTempPath()) ("defender-build-{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    New-Item -ItemType Directory -Path $scratch -Force | Out-Null
    $backup = Join-Path $scratch 'committed-binary.exe'
    try {
        Copy-Item $exePath $backup -Force

        & pwsh -NoProfile -ExecutionPolicy Bypass -File $buildPath -Configuration Release
        if ($LASTEXITCODE -ne 0) {
            throw "build script exited $LASTEXITCODE"
        }
        Write-Host "  source compiles cleanly (best-effort rebuild)"
    } finally {
        if (Test-Path $backup) {
            Copy-Item $backup $exePath -Force
        }
        if (Test-Path $scratch) {
            Remove-Item $scratch -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    # Final integrity check after rebuild — committed binary unchanged.
    $finalActual = (Get-FileHash -Algorithm SHA256 $exePath).Hash.ToUpperInvariant()
    if ($finalActual -ne $expected) {
        throw "internal error: committed binary hash drifted during stage; expected $expected, got $finalActual"
    }
}

Add-Stage 'pester' {
    $pesterRoot = Join-Path $script:RepoRoot 'tests\pester'
    if (-not (Test-Path $pesterRoot)) {
        throw "pester directory not found: $pesterRoot"
    }

    if (-not (Get-Module -ListAvailable Pester | Where-Object { $_.Version -ge [version]'5.0.0' })) {
        throw "Pester 5+ not installed. Install with: Install-Module -Name Pester -Scope CurrentUser -Force -SkipPublisherCheck"
    }

    Import-Module Pester -MinimumVersion 5.0.0 -ErrorAction Stop

    $pesterConfig = New-PesterConfiguration
    $pesterConfig.Run.Path           = $pesterRoot
    $pesterConfig.Run.Exit           = $false
    $pesterConfig.Run.PassThru       = $true
    $pesterConfig.Output.Verbosity   = 'Detailed'
    $pesterConfig.TestResult.Enabled = $false

    $result = Invoke-Pester -Configuration $pesterConfig
    if ($result.FailedCount -gt 0) {
        throw "Pester reported $($result.FailedCount) failure(s) out of $($result.TotalCount)"
    }
    Write-Host "  pester: $($result.PassedCount) passed, $($result.SkippedCount) skipped (of $($result.TotalCount))"
}

Invoke-Stages
