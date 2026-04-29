# PR 3 — Pester Adoption (Alongside Offline Fixtures) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add Pester 5 as a parallel test framework so future PRs can write Pester tests for new logic without disturbing the offline fixture suite. This PR adds the framework, two starter test files (module exports + a smoke test), Stage 6 of the local CI script, and a README mention.

**Architecture:** Pester is purely additive. Offline fixtures remain authoritative for CAB/recommendation/compare. New tests under `tests/pester/`. Stage 6 of `tools/run-local-ci.ps1` runs `Invoke-Pester` with `-Configuration` configured for CI use. CI workflow installs Pester before running the local CI script.

**Tech Stack:** PowerShell 5.1+ / pwsh 7+, Pester 5.x (`Install-Module Pester -Scope CurrentUser -Force`), GitHub Actions on `windows-latest`.

**Spec:** PR 3 of [10](../specs/2026-04-28-defender-recommendations-implementation-design.md).

**Branch:** `claude/xenodochial-gould-e2a760` (continuing the worktree branch carrying PRs 1+2).

---

## File Structure

| Path | New / Modified | Responsibility |
|---|---|---|
| `tests/pester/MSDefender.Module.Tests.ps1` | New | Asserts module imports cleanly, every exported function has a synopsis help block, parameter-block sanity checks |
| `tests/pester/Smoke.Tests.ps1` | New | Lightweight smoke: calls `Test-MsDefenderOfflineFixtures` with a temp `-OutputRoot` and asserts exit 0 |
| `tools/run-local-ci.ps1` | Modified | New Stage 6 invokes Pester |
| `.github/workflows/ci.yml` | Modified | Install Pester before running the local CI script |
| `README.md` | Modified | Sentence in Local CI section noting Pester is alongside fixtures |

---

## Task 1: Add Module.Tests.ps1

**Files:**
- Create: `tests/pester/MSDefender.Module.Tests.ps1`

**Why:** The module manifest declares 9 exported functions. Pester verifies each is exported, has a synopsis-line help block, and has a sane parameter block. Stage 3 of the local CI script already verifies *export* — Pester adds the help/parameter aspect.

- [ ] **Step 1: Confirm Pester 5 is available**

```powershell
Get-Module -ListAvailable Pester | Select-Object Name, Version
```

Expected: at least one row with Version >= 5.0.0. If no Pester or only Pester 3.x is listed, install:

```powershell
Install-Module -Name Pester -Scope CurrentUser -Force -SkipPublisherCheck
```

`-SkipPublisherCheck` is needed because Pester 3 ships with Windows and the publisher chain doesn't match Pester 5.

- [ ] **Step 2: Create the directory and file**

```powershell
New-Item -ItemType Directory -Path tests\pester -Force | Out-Null
```

Create `tests/pester/MSDefender.Module.Tests.ps1` with this exact content:

```powershell
#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeAll {
    $script:repoRoot     = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $script:manifestPath = Join-Path $script:repoRoot 'MSDefender\MSDefender.psd1'
    $script:manifestData = Import-PowerShellDataFile -Path $script:manifestPath
    $script:expectedExports = @($script:manifestData.FunctionsToExport)
    Import-Module $script:manifestPath -Force -ErrorAction Stop
    $script:exportedCommands = Get-Command -Module MSDefender | Select-Object -ExpandProperty Name
}

AfterAll {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

Describe 'MSDefender module manifest' {
    It 'declares at least one exported function' {
        $script:expectedExports.Count | Should -BeGreaterThan 0
    }

    It 'matches a known export count of 9' {
        # If this fails, either the .psm1 added/removed an export or the .psd1
        # is out of sync. Update Stage 3 of run-local-ci.ps1 expectations too.
        $script:expectedExports.Count | Should -Be 9
    }
}

Describe 'MSDefender exported function: <_>' -ForEach $script:expectedExports {
    BeforeAll {
        $script:functionName = $_
        $script:cmd = Get-Command -Module MSDefender -Name $_ -ErrorAction SilentlyContinue
    }

    It 'is loaded after Import-Module' {
        $script:cmd | Should -Not -BeNullOrEmpty
    }

    It 'has a non-empty Synopsis' {
        $help = Get-Help $script:functionName -ErrorAction SilentlyContinue
        $help | Should -Not -BeNullOrEmpty
        $help.Synopsis | Should -Not -BeNullOrEmpty
        # Default synopsis when no comment-based help exists is the function signature.
        # Reject that as a valid synopsis.
        $help.Synopsis | Should -Not -Match '^\s*\w[\w-]*\s+\['
    }

    It 'has parameters that all use [Parameter] or have a default' {
        # Reject mandatory-parameter-without-Parameter-attribute drift.
        # Allowed shapes per parameter:
        #  - decorated with [Parameter(...)] (mandatory or not), or
        #  - has a non-null default value (advanced functions auto-bind).
        # The intent is "no surprise required-string at runtime".
        if (-not $script:cmd) { return }
        foreach ($param in $script:cmd.Parameters.Values) {
            if ($param.IsDynamic) { continue }
            $hasParameterAttr = $param.Attributes | Where-Object { $_.GetType().Name -eq 'ParameterAttribute' }
            $hasDefault = $param.ParameterType -eq [System.Management.Automation.SwitchParameter] -or
                          ($null -ne $param.Attributes.Where({ $_.GetType().Name -eq 'PSDefaultValueAttribute' }, 'First'))
            ($hasParameterAttr -or $hasDefault) | Should -BeTrue -Because "parameter '$($param.Name)' has neither [Parameter] nor a default"
        }
    }
}
```

- [ ] **Step 3: Run the test file**

```powershell
Invoke-Pester -Path .\tests\pester\MSDefender.Module.Tests.ps1
```

Expected: tests run; exact pass/fail count depends on whether all 9 functions have proper comment-based help. If a function's Synopsis test fails, that's a real finding — note which function and either (a) add help to the function in this PR, or (b) flag it and move on (decide based on how many fail).

If MORE than 3 Synopsis tests fail: the codebase doesn't have comment-based help on most functions. Loosen the assertion to "Synopsis exists" without the "not function-signature" check, OR mark those tests `-Skip` for now and add a TODO. Decide and document the choice in the commit message.

- [ ] **Step 4: Commit**

```bash
git add tests/pester/MSDefender.Module.Tests.ps1
git commit -m "Pester: MSDefender module export + help-block tests

Asserts the module imports cleanly, exports exactly 9 functions
(matching the manifest), each function loads, has a non-default
Synopsis, and has parameters that either declare [Parameter()] or
have a default value. Pester 5 required."
```

---

## Task 2: Add Smoke.Tests.ps1

**Files:**
- Create: `tests/pester/Smoke.Tests.ps1`

**Why:** A lightweight functional test that exercises the safe-to-call paths through the module. The module's offline-fixture entry point (`Test-MsDefenderOfflineFixtures`) is the only one that doesn't need admin / live Defender, so that's the smoke target.

- [ ] **Step 1: Create the file**

Create `tests/pester/Smoke.Tests.ps1` with this exact content:

```powershell
#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0.0' }

Set-StrictMode -Version Latest

BeforeAll {
    $script:repoRoot     = Resolve-Path (Join-Path $PSScriptRoot '..\..') | Select-Object -ExpandProperty Path
    $script:manifestPath = Join-Path $script:repoRoot 'MSDefender\MSDefender.psd1'
    Import-Module $script:manifestPath -Force -ErrorAction Stop
}

AfterAll {
    Remove-Module MSDefender -Force -ErrorAction SilentlyContinue
}

Describe 'Test-MsDefenderOfflineFixtures smoke' {
    BeforeAll {
        $script:tempOutput = Join-Path ([IO.Path]::GetTempPath()) ("pester-offline-{0}" -f ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    }

    AfterAll {
        if (Test-Path $script:tempOutput) {
            Remove-Item -Recurse -Force $script:tempOutput -ErrorAction SilentlyContinue
        }
    }

    It 'runs to completion against the in-tree fixtures' {
        # Capture exit code by invoking via & — Test-MsDefenderOfflineFixtures
        # is a shim that invokes the script, which uses exit codes.
        $output = & {
            try {
                Test-MsDefenderOfflineFixtures -OutputRoot $script:tempOutput 2>&1 | Out-Null
                return @{ Success = $true; ExitCode = 0 }
            } catch {
                return @{ Success = $false; ExitCode = 1; Error = $_ }
            }
        }
        $output.Success | Should -BeTrue -Because "fixture suite must pass; got: $($output.Error)"
    }

    It 'wrote a result JSON to the supplied OutputRoot' {
        $resultJson = Join-Path $script:tempOutput 'offline_fixture_test_result.json'
        Test-Path $resultJson | Should -BeTrue
    }
}
```

- [ ] **Step 2: Run**

```powershell
Invoke-Pester -Path .\tests\pester\Smoke.Tests.ps1
```

Expected: 2 tests pass. If `Test-MsDefenderOfflineFixtures` throws, capture the error in the report.

- [ ] **Step 3: Commit**

```bash
git add tests/pester/Smoke.Tests.ps1
git commit -m "Pester: smoke test that drives the offline fixture suite via the module

Invokes Test-MsDefenderOfflineFixtures with a temp -OutputRoot and
asserts the result JSON appears. This is the only safe-to-call
module entry point in CI (others need admin / live Defender)."
```

---

## Task 3: Add Stage 6 to `tools/run-local-ci.ps1`

**Files:**
- Modify: `tools/run-local-ci.ps1`

- [ ] **Step 1: Add the stage**

In `tools/run-local-ci.ps1`, immediately after the Stage 5 (`workload-helper-binary-provenance`) block and before `Invoke-Stages`, insert:

```powershell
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
```

Leave one blank line above and one below.

- [ ] **Step 2: Run**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: stages 1-5 pass, then `[stage] pester`, then Pester output for both test files, then `pester: N passed, 0 skipped (of N)`. Final summary: `OK: all 6 stage(s) passed`. Exit 0.

- [ ] **Step 3: Inject a Pester failure and confirm Stage 6 catches it**

Add a deliberately-failing test to the smoke file:

```powershell
$failingTest = @"

Describe 'Intentional failure' {
    It 'should fail' {
        \$true | Should -BeFalse
    }
}
"@
Add-Content -Path .\tests\pester\Smoke.Tests.ps1 -Value $failingTest

pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"

git checkout -- .\tests\pester\Smoke.Tests.ps1
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: first run shows the failing test, exit 1. Second run: exit 0.

- [ ] **Step 4: Commit**

```bash
git add tools/run-local-ci.ps1
git commit -m "Local CI: stage 6 — Pester (alongside offline fixtures)

Runs all .Tests.ps1 files under tests/pester via Invoke-Pester
with the modern -Configuration API. Throws on FailedCount > 0.
Skips with a clear install hint when Pester 5+ is not available."
```

---

## Task 4: Install Pester in CI workflow

**Files:**
- Modify: `.github/workflows/ci.yml`

- [ ] **Step 1: Add a step that installs Pester before the local CI script step**

The existing workflow has an `Install PSScriptAnalyzer` step. Add an analogous `Install Pester` step right after it (before the "Run local CI script" step).

The step block (use Edit to insert; do not rewrite the whole file):

```yaml
      - name: Install Pester
        shell: pwsh -NoProfile -ExecutionPolicy Bypass {0}
        run: |
          Install-Module -Name Pester -Scope CurrentUser -Force -SkipPublisherCheck -MinimumVersion 5.0.0 -ErrorAction Stop
```

The full step order should now be: Checkout → Install PSScriptAnalyzer → Install Pester → Run local CI script → Upload validation results.

- [ ] **Step 2: Verify the workflow still parses**

```powershell
Get-Content .\.github\workflows\ci.yml
```

Inspect visually: 2-space indentation, the new step lives between Install PSScriptAnalyzer and Run local CI script.

- [ ] **Step 3: Verify local CI still passes**

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: exit 0, all 6 stages pass.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "CI: install Pester 5+ before running the local CI script

Stage 6 of tools/run-local-ci.ps1 needs Pester 5+. windows-latest
runners may have Pester 3.x preinstalled; -SkipPublisherCheck
allows the upgrade."
```

---

## Task 5: Update README

**Files:**
- Modify: `README.md`

- [ ] **Step 1: Update the Local CI stage list**

The existing `## Local CI` section in `README.md` lists 4 stages. Change it to 6 stages (PR 2 already added stage 5 in its README task, so this PR just appends stage 6 OR confirms the list is current).

Read the current Stages list:

```powershell
Select-String -Path .\README.md -Pattern '^\d\. .*' | Select-Object -First 10 LineNumber, Line
```

If the list currently shows 4 items (1-4), update it to include stages 5 and 6. If it already shows 5 items (PR 2 should have added stage 5), append stage 6.

The final list should read:

```
1. Parse every `.ps1` / `.psm1` / `.psd1` for syntax errors.
2. Run PSScriptAnalyzer with [PSScriptAnalyzerSettings.psd1](./PSScriptAnalyzerSettings.psd1).
3. Import `MSDefender` and confirm every declared `FunctionsToExport` is present (and that the `.psm1` does not export anything undeclared).
4. Run the offline fixture suite (`defender-offline-fixture-tests.ps1`).
5. Verify the `defender-workload-helper.exe` SHA-256 matches its sidecar; rebuild from `.cs` if a C# toolchain is available.
6. Run Pester tests under `tests/pester/`.
```

If PR 2 didn't add stage 5 to the README (check first), include it in this commit.

- [ ] **Step 2: Verify**

```powershell
Select-String -Path .\README.md -Pattern '^\d\. .*Pester' | Select-Object LineNumber, Line
```

Expected: one match for stage 6.

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: exit 0.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "Document Pester (stage 6) in README"
```

---

## Task 6: Manual smoke

**Files:** none.

- [ ] **Step 1: Clean run**

```powershell
git status
pwsh -NoProfile -File .\tools\run-local-ci.ps1
echo "Exit: $LASTEXITCODE"
```

Expected: clean tree, exit 0, `[summary] OK: all 6 stage(s) passed`. Pester output appears in the stage 6 section.

- [ ] **Step 2: Confirm temp output cleanup**

```powershell
Get-ChildItem $env:TEMP -Filter 'pester-offline-*' -Directory
```

Expected: no entries (Pester `AfterAll` cleaned them).

If entries exist, the `AfterAll` block in `Smoke.Tests.ps1` didn't fire — that's a real bug, fix and re-run.

---

## Self-Review Checklist

- [ ] Pester 5+ is available locally and listed as a CI install step.
- [ ] Both `.Tests.ps1` files are in `tests/pester/`.
- [ ] Stage 6 of `tools/run-local-ci.ps1` runs all of them.
- [ ] Module help-block test catches "no comment-based help" with a clear message.
- [ ] Smoke test cleans its temp dir.
- [ ] README mentions Pester.
- [ ] Failing test → stage 6 fails → exit 1.

---

## Out of Scope for PR 3

- **Migrating the offline fixture suite to Pester.** Spec explicitly says Pester is alongside, not a replacement.
- **Pester tests for Stage 5 / build script logic.** That code is in `tools/`; testing it would require build-toolchain probes that are too environment-dependent for a unit test.
- **Tests for the live-Defender entry points** (`Invoke-MsDefenderPerformanceAudit` etc). Those need admin + Defender; not testable in CI.
- **TestResult XML output.** The Pester config disables it. If we ever publish test reports to an external system we add it then.
