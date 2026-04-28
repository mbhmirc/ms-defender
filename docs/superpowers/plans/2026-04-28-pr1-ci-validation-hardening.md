# PR 1 — CI / Local-Validation Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Land `tools/run-local-ci.ps1` (a 4-stage validation gate that mirrors what GitHub Actions runs) plus stale-fixture-results cleanup, so every subsequent Phase 1 PR has a reliable local pre-push verifier.

**Architecture:** A single PowerShell script accumulates failures across four stages — syntax parse, PSScriptAnalyzer lint, module import, offline fixture suite — and exits non-zero on any failure. `PSScriptAnalyzerSettings.psd1` defines a permissive baseline (only a few core security rules); rule tightening is reserved for PR 9. `.github/workflows/ci.yml` becomes a thin wrapper that calls the same script.

**Tech Stack:** PowerShell 5.1+ / pwsh 7+, `PSScriptAnalyzer` module, GitHub Actions on `windows-latest`.

**Spec:** [docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md](../specs/2026-04-28-defender-recommendations-implementation-design.md) — PR 1 of 10.

**Recs covered:** #9 (CI is too thin) and #14 (stale fixture results accumulate).

**Branch:** branch from `main` as `feature/pr1-ci-hardening` (or wherever the spec doc is — adjust if the spec hasn't merged yet).

---

## File Structure

| Path | New / Modified | Responsibility |
|---|---|---|
| `tools/run-local-ci.ps1` | New | Run all validation stages in order; aggregate failures; exit non-zero on any failure |
| `PSScriptAnalyzerSettings.psd1` | New | Permissive lint baseline used by stage 2 |
| `defender-offline-fixture-tests.ps1` | Modified | Clean stale `tests/results/` content at start (rec #14) |
| `.github/workflows/ci.yml` | Modified | Replace inline fixture invocation with call to `tools/run-local-ci.ps1` |
| `README.md` | Modified | One-paragraph note pointing developers at `tools/run-local-ci.ps1` |

---

## Task 1: Add PSScriptAnalyzerSettings.psd1 (permissive baseline)

**Files:**
- Create: `PSScriptAnalyzerSettings.psd1`

**Why:** Stage 2 of the local CI script needs a settings file so we can tighten rules later (PR 9) without touching every call site. We start with only critical security rules so PR 1 doesn't get blocked by pre-existing style issues.

- [ ] **Step 1: Confirm PSScriptAnalyzer is installable**

Run:

```powershell
Get-Module -ListAvailable PSScriptAnalyzer
```

Expected: a version number is printed. If empty, install with:

```powershell
Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force
```

Re-run `Get-Module -ListAvailable PSScriptAnalyzer` and expect a version number now.

- [ ] **Step 2: Create the settings file**

Create `PSScriptAnalyzerSettings.psd1` with this exact content:

```powershell
@{
    # Permissive baseline for PR 1.
    # Spec: docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md
    # Rule tightening lives in PR 9a-9d per the spec; this file expands there.

    Severity     = @('Error', 'Warning')

    IncludeRules = @(
        'PSAvoidUsingInvokeExpression',
        'PSAvoidUsingPlainTextForPassword',
        'PSAvoidUsingConvertToSecureStringWithPlainText',
        'PSAvoidUsingUserNameAndPasswordParams',
        'PSAvoidUsingComputerNameHardcoded'
    )
}
```

- [ ] **Step 3: Verify the settings file passes today**

Run from the repo root:

```powershell
Invoke-ScriptAnalyzer -Path . -Recurse -Settings .\PSScriptAnalyzerSettings.psd1
```

Expected: no output (zero findings). If anything fires, that's a real issue worth investigating before continuing — the rules in this baseline are intentionally narrow.

- [ ] **Step 4: Commit**

```bash
git add PSScriptAnalyzerSettings.psd1
git commit -m "Add permissive PSScriptAnalyzer baseline

Enables only critical security rules. Rule tightening lives in PR 9
per the Phase 1 spec."
```

---

## Task 2: Bootstrap `tools/run-local-ci.ps1` with the stage framework

**Files:**
- Create: `tools/run-local-ci.ps1`

**Why:** The script needs an extensible stage-runner that aggregates failures, prints a clear summary, and exits non-zero on any failure. Subsequent tasks add stages on top of this framework.

- [ ] **Step 1: Create the directory and the file**

```powershell
New-Item -ItemType Directory -Path tools -Force | Out-Null
```

Create `tools/run-local-ci.ps1` with this exact content:

```powershell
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
```

- [ ] **Step 2: Run the empty script to confirm the framework executes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected output: `[summary] OK: all 0 stage(s) passed` and `$LASTEXITCODE` is `0`.

- [ ] **Step 3: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Add tools/run-local-ci.ps1 stage framework

Empty stage runner that aggregates failures, prints a summary, and
exits non-zero on any failure. Stages added in subsequent commits."
```

---

## Task 3: Add Stage 1 — syntax parse for every `.ps1` / `.psm1`

**Files:**
- Modify: `tools/run-local-ci.ps1` (insert before `Invoke-Stages`)

**Why:** A typo or unclosed brace can hide for hours otherwise. `[Parser]::ParseFile` is cheap and catches it instantly.

- [ ] **Step 1: Add the helper and the stage**

A `Test-RepoPathExcluded` helper (inserted between `Add-Stage` and `Invoke-Stages`) returns `$true` for any path under `tests/results/`, keeping generated artifacts out of parse and lint checks. Stage 1 filters through it via `Where-Object`.

In `tools/run-local-ci.ps1`, insert the helper immediately after the `Add-Stage` function definition and before `Invoke-Stages`:

```powershell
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
```

Then, **immediately before** the line `Invoke-Stages` (and after the comment block about stages), insert the stage:

```powershell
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
```

- [ ] **Step 2: Run the script and confirm the stage passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: `[stage] parse-all-powershell-files`, then `parsed N file(s) cleanly` (N is the count of `.ps1`/`.psm1`/`.psd1` in the repo), then `[summary] OK: all 1 stage(s) passed`. Exit 0.

- [ ] **Step 3: Inject a syntax error and confirm the stage fails**

Make a temp copy of a small file:

```powershell
Copy-Item .\extract_cab.ps1 .\extract_cab.ps1.bak
Add-Content -Path .\extract_cab.ps1 -Value "function broken { @{ no = closing"
```

Run the script:

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: a parse-error line printed for `extract_cab.ps1`, `[summary] FAILED: 1 stage(s)`, exit code `1`.

Restore the file:

```powershell
Move-Item -Force .\extract_cab.ps1.bak .\extract_cab.ps1
```

Run again to confirm clean state:

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit code `0`.

- [ ] **Step 4: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: stage 1 — parse every .ps1/.psm1/.psd1

Catches syntax errors (typos, unclosed braces) before any other
stage runs. Confirmed by intentionally injecting a parse error
and verifying the stage fails with exit 1."
```

---

## Task 4: Add Stage 2 — PSScriptAnalyzer with the new settings file

**Files:**
- Modify: `tools/run-local-ci.ps1` (insert before `Invoke-Stages`, after Stage 1)

**Why:** The settings file from Task 1 is useless without something running it. This stage enforces the (permissive) lint baseline.

- [ ] **Step 1: Add the stage**

In `tools/run-local-ci.ps1`, immediately after the `Add-Stage 'parse-all-powershell-files' { ... }` block, insert:

```powershell
Add-Stage 'psscriptanalyzer-baseline' {
    $settingsPath = Join-Path $script:RepoRoot 'PSScriptAnalyzerSettings.psd1'
    if (-not (Test-Path $settingsPath)) {
        throw "settings file not found: $settingsPath"
    }
    if (-not (Get-Module -ListAvailable PSScriptAnalyzer)) {
        throw "PSScriptAnalyzer module not installed. Install with: Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force"
    }

    Import-Module PSScriptAnalyzer -ErrorAction Stop
    # Enumerate files explicitly so Test-RepoPathExcluded can filter them.
    # Invoke-ScriptAnalyzer -Recurse cannot be path-filtered after the fact.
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
```

- [ ] **Step 2: Run the script and confirm the stage passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: stage 1 passes, then `[stage] psscriptanalyzer-baseline`, then `no findings against the baseline rule set`, then `[summary] OK`. Exit 0.

- [ ] **Step 3: Inject a real violation and confirm the stage fails**

Add a use of `Invoke-Expression` (forbidden by `PSAvoidUsingInvokeExpression`):

```powershell
Add-Content -Path .\extract_cab.ps1 -Value "Invoke-Expression 'Get-Date'"
```

Run:

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: stage 2 fails with a `PSAvoidUsingInvokeExpression` finding, exit code `1`.

Restore:

```powershell
git checkout -- .\extract_cab.ps1
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit code `0`.

- [ ] **Step 4: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: stage 2 — PSScriptAnalyzer with permissive baseline

Enforces only critical security rules from
PSScriptAnalyzerSettings.psd1. Tightening is PR 9 per spec."
```

---

## Task 5: Add Stage 3 — module import + exported-function presence

**Files:**
- Modify: `tools/run-local-ci.ps1` (insert before `Invoke-Stages`, after Stage 2)

**Why:** The MSDefender module manifest lists 9 exported functions. If any go missing or a typo is introduced, the module silently degrades. This stage catches that immediately.

- [ ] **Step 1: Add the stage**

In `tools/run-local-ci.ps1`, immediately after the Stage 2 `Add-Stage` block, insert:

```powershell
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
```

Stage 3 runs two checks:

1. **Missing check** — imports via the manifest (which applies the `FunctionsToExport` whitelist), then asserts every declared name is present. Catches functions listed in the manifest that the `.psm1` doesn't actually define or export.
2. **Extras check** — imports the `.psm1` directly (bypassing the manifest filter), then asserts every name returned by `Export-ModuleMember` is also declared in the manifest. Catches functions the `.psm1` silently exports without the manifest knowing.

- [ ] **Step 2: Run the script and confirm the stage passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: stages 1 and 2 pass, then `module imported; all 9 declared function(s) present`, then `[summary] OK`. Exit 0.

- [ ] **Step 3: Inject bugs and confirm the stage fails**

**Missing check:** Edit `MSDefender/MSDefender.psd1` and rename `Test-MsDefenderOfflineFixtures` to `Test-MsDefenderOfflineFixturesXYZ` in the `FunctionsToExport` list. Save. Run CI. Expected: stage 3 fails with `missing exported function: Test-MsDefenderOfflineFixturesXYZ`. Exit 1. Restore: `git checkout -- MSDefender/MSDefender.psd1`.

**Extras check:** Add `function ExtraTest-NotInManifest { 'hello' }` near the top of `MSDefender/MSDefender.psm1` and add `ExtraTest-NotInManifest,` to the `Export-ModuleMember` list at the bottom. Run CI. Expected: stage 3 fails with `exported but not declared in manifest: ExtraTest-NotInManifest`. Exit 1. Restore: `git checkout -- MSDefender/MSDefender.psm1`.

- [ ] **Step 4: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: extras check via direct .psm1 import (Stage 3)

Re-introduces the undeclared-export check that was dropped in 797ff13
as dead code. The new version imports MSDefender.psm1 directly to
bypass the manifest's FunctionsToExport whitelist, so the comparison
against \$expected is meaningful: a function exported via
Export-ModuleMember in the .psm1 that is not also listed in the
manifest now fails Stage 3.

Confirmed by adding a test export not declared in the manifest and
verifying Stage 3 reports 'exported but not declared in manifest'."
```

---

## Task 6: Add Stage 4 — offline fixture suite

**Files:**
- Modify: `tools/run-local-ci.ps1` (insert before `Invoke-Stages`, after Stage 3)

**Why:** The existing `defender-offline-fixture-tests.ps1` is the authoritative test for CAB parsing, recommendation ranking, and compare mode. The local CI script just calls it.

- [ ] **Step 1: Add the stage**

In `tools/run-local-ci.ps1`, immediately after the Stage 3 `Add-Stage` block, insert:

```powershell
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
```

- [ ] **Step 2: Run the script and confirm all four stages pass**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: all four stages pass, `[summary] OK: all 4 stage(s) passed`. Exit 0.

- [ ] **Step 3: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: stage 4 — offline fixture suite

Delegates to defender-offline-fixture-tests.ps1 (the existing
authoritative offline test). Output goes to tests/results/ci."
```

---

## Task 7: Fix rec #14 — clean stale fixture results at the start of the fixture run

**Files:**
- Modify: `defender-offline-fixture-tests.ps1` (around line 12-15)

**Why:** Today the script writes timestamped output dirs but never cleans up. Over many local CI runs, `tests/results/` accumulates clutter. We clean only the **default** parent (`tests/results/`) when no explicit `-OutputRoot` is given — explicit paths are user-controlled and we don't touch them.

- [ ] **Step 1: Read the current top of the file**

```powershell
Get-Content .\defender-offline-fixture-tests.ps1 -TotalCount 20
```

You should see the existing lines that compute `$OutputRoot` and call `New-Item ...`.

- [ ] **Step 2: Replace the `$OutputRoot` initialisation block**

In `defender-offline-fixture-tests.ps1`, find this block (around lines 12-15):

```powershell
if (-not $OutputRoot) {
    $OutputRoot = Join-Path $scriptDir ("tests\results\offline_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
```

Replace it with:

```powershell
$resultsRoot = Join-Path $scriptDir 'tests\results'
$outputRootExplicit = $PSBoundParameters.ContainsKey('OutputRoot') -and $OutputRoot
if (-not $outputRootExplicit) {
    # No explicit -OutputRoot. Clean prior local runs (timestamped offline_* folders only)
    # to keep the working tree tidy. Explicit paths from CI / users are never touched.
    if (Test-Path $resultsRoot) {
        Get-ChildItem -Path $resultsRoot -Directory -Filter 'offline_*' |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }
    $OutputRoot = Join-Path $resultsRoot ("offline_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
```

- [ ] **Step 3: Verify with two consecutive default-path runs**

```powershell
.\defender-offline-fixture-tests.ps1
.\defender-offline-fixture-tests.ps1
Get-ChildItem .\tests\results -Directory -Filter 'offline_*'
```

Expected: only **one** `offline_*` directory remains (the one from the second run). Prior `offline_*` content was cleaned by the second invocation.

- [ ] **Step 4: Verify with explicit -OutputRoot, multiple runs accumulate**

```powershell
.\defender-offline-fixture-tests.ps1 -OutputRoot .\tests\results\manual-A
.\defender-offline-fixture-tests.ps1 -OutputRoot .\tests\results\manual-B
Get-ChildItem .\tests\results -Directory
```

Expected: both `manual-A` and `manual-B` exist (and one auto `offline_*` from earlier). Explicit paths were not touched.

Cleanup the manual ones:

```powershell
Remove-Item -Recurse -Force .\tests\results\manual-A, .\tests\results\manual-B
```

- [ ] **Step 5: Verify the local CI script still passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit `0`.

- [ ] **Step 6: Commit**

```bash
git add defender-offline-fixture-tests.ps1
git commit -m "Clean stale offline_* results at the start of default-path runs

Only the default tests/results/offline_* pattern is cleaned;
explicit -OutputRoot values are never touched. Addresses rec #14."
```

---

## Task 8: Update `.github/workflows/ci.yml` to call `tools/run-local-ci.ps1`

**Files:**
- Modify: `.github/workflows/ci.yml`

**Why:** Local and CI paths must run the same script — that's the entire point of the local-CI-first architecture. Drift between them is a defect.

- [ ] **Step 1: Replace the workflow file**

Overwrite `.github/workflows/ci.yml` with this exact content:

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  validation:
    name: Local CI script (windows-latest)
    runs-on: windows-latest

    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Install PSScriptAnalyzer
        shell: pwsh -NoProfile -ExecutionPolicy Bypass {0}
        run: |
          Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force -ErrorAction Stop

      - name: Run local CI script
        shell: pwsh -NoProfile -ExecutionPolicy Bypass {0}
        run: |
          & "${{ github.workspace }}\tools\run-local-ci.ps1"

      - name: Upload fixture results
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: offline-fixture-results
          path: tests/results/ci/
          if-no-files-found: warn
```

- [ ] **Step 2: Verify the workflow YAML parses**

PowerShell can validate YAML via the `powershell-yaml` module if installed; the simpler check is to invoke `actionlint` if available, otherwise rely on the next push to validate. Since the user is rate-limited, perform a structural visual check:

```powershell
Get-Content .\.github\workflows\ci.yml
```

Expected: identical to what was written. No tabs, two-space indentation throughout.

- [ ] **Step 3: Verify the local-CI script still passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit `0`.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "CI: invoke tools/run-local-ci.ps1 instead of running fixtures inline

Local and remote validation now share one script. The workflow
installs PSScriptAnalyzer first since stage 2 requires it."
```

---

## Task 9: Update README — point developers at the local CI gate

**Files:**
- Modify: `README.md` (insert a new short section)

**Why:** Anyone landing in the repo should know the pre-push gate exists.

- [ ] **Step 1: Find an insertion point**

Grep for the "License" header, which is near the end:

```powershell
Select-String -Path .\README.md -Pattern '^## License' | Select-Object LineNumber, Line
```

You should see one match, e.g., line 558.

- [ ] **Step 2: Insert a "Local CI" section above License**

Find the line that begins `## License` and **immediately above it**, insert this content (with a blank line above and below). Note: the block below uses four-backtick fences so the embedded three-backtick PowerShell example reproduces correctly when pasted.

````markdown
## Local CI

A pre-push validation gate lives at [tools/run-local-ci.ps1](./tools/run-local-ci.ps1). It runs the same stages GitHub Actions runs:

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
```

Stages:

1. Parse every `.ps1` / `.psm1` / `.psd1` for syntax errors.
2. Run PSScriptAnalyzer with [PSScriptAnalyzerSettings.psd1](./PSScriptAnalyzerSettings.psd1).
3. Import `MSDefender` and confirm every declared `FunctionsToExport` is present.
4. Run the offline fixture suite (`defender-offline-fixture-tests.ps1`).

Run it before every push. CI runs the same script — keep them in sync, never bypass.

````

- [ ] **Step 3: Verify the README still renders cleanly**

Read the inserted region:

```powershell
Select-String -Path .\README.md -Pattern '^## (Local CI|License)' -Context 1, 1
```

Expected: `## Local CI` immediately precedes `## License` with a blank line between.

- [ ] **Step 4: Verify local CI still passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit `0`.

- [ ] **Step 5: Commit**

```bash
git add README.md
git commit -m "Document tools/run-local-ci.ps1 in the README"
```

---

## Task 10: Final manual-smoke checklist (per the spec)

**Files:** none (verification only)

**Why:** The spec defines a manual-smoke checklist for every PR. PR 1's is short — just confirm the gate works on a clean repo and clearly fails on intentional breakage.

- [ ] **Step 1: Clean-state run**

```powershell
git status
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: `git status` clean, exit code `0`, `[summary] OK: all 4 stage(s) passed`.

- [ ] **Step 2: Inject a parse error and confirm it fails clearly**

```powershell
Copy-Item .\extract_cab.ps1 .\extract_cab.ps1.bak
Add-Content -Path .\extract_cab.ps1 -Value "function broken { @{ no = closing"
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
Move-Item -Force .\extract_cab.ps1.bak .\extract_cab.ps1
```

Expected: parse error reported, exit `1`. Then file restored.

- [ ] **Step 3: Confirm clean state again**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo $LASTEXITCODE
```

Expected: exit `0`.

- [ ] **Step 4: PR description**

When opening the PR, paste the spec's PR 1 manual-smoke checklist into the description and mark each item complete:

> - [x] `pwsh tools/run-local-ci.ps1` exits 0 on a clean checkout
> - [x] Intentional syntax error → stage 1 fails, exit 1
> - [x] Restored file → exit 0 again

---

## Self-Review Checklist (run after writing code, before opening PR)

- [ ] **Spec coverage:** PR 1 covers recs #9 (CI thin) and #14 (stale fixtures). Both addressed.
- [ ] **No new global state:** the local CI script uses `$script:` scope only, no globals.
- [ ] **Cleanup hygiene:** all intentional-failure tests (parse error, lint violation, missing export) restored the file before moving on.
- [ ] **Path portability:** every path is built from `$script:RepoRoot` or `$PSScriptRoot`; no hard-coded `C:\` paths.
- [ ] **Exit-code propagation:** every stage that calls an external `pwsh` checks `$LASTEXITCODE`.
- [ ] **README link is relative:** `./tools/run-local-ci.ps1`, not absolute.

---

## Out of Scope for PR 1

- Pester (PR 3) — not yet present.
- Helper-binary hash check (PR 2) — adds stage 5.
- Schema-version check (PR 5) — adds stage 7.
- Tightened lint rules (PR 9) — expands `PSScriptAnalyzerSettings.psd1`.
- Module ↔ script parity tests (PR 7) — done with Pester.
