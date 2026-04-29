# Contributing

This is a Windows-only PowerShell tool for Microsoft Defender performance and exclusion analysis. This file describes the local development loop.

## Quick start

```powershell
git clone <repo-url>
cd ms-defender
pwsh -NoProfile -File .\tools\run-local-ci.ps1
```

The local CI script runs the same six stages GitHub Actions runs:

1. PowerShell parse over every `.ps1` / `.psm1` / `.psd1`.
2. PSScriptAnalyzer with [PSScriptAnalyzerSettings.psd1](./PSScriptAnalyzerSettings.psd1).
3. Module import + exported-function presence (and `.psm1`-vs-manifest export drift).
4. Offline fixture suite (`defender-offline-fixture-tests.ps1`).
5. `defender-workload-helper.exe` SHA-256 vs sidecar; rebuild from `.cs` if a C# toolchain is available.
6. Pester (`tests/pester/`).

If `pwsh tools/run-local-ci.ps1` exits 0, your branch is ready to push. If GitHub is rate-limiting you, the local script is the authoritative gate — CI runs the same script.

## Required tools

- PowerShell 7+ (`pwsh`) — install from <https://aka.ms/powershell>.
- PSScriptAnalyzer module (auto-prompted if missing): `Install-Module -Name PSScriptAnalyzer -Scope CurrentUser -Force`.
- Pester 5+ (auto-prompted if missing): `Install-Module -Name Pester -Scope CurrentUser -Force -SkipPublisherCheck`.
- For PR 2's binary-rebuild stage: a Roslyn `csc.exe` (Visual Studio 2019+) OR `dotnet` SDK 6+. Without either, the rebuild step is skipped locally with a warning; CI requires one to be present.

## Manual smoke before merge

The four-stage local CI catches mechanical issues. For changes touching the live Defender entry points (`defender.ps1`, `defender-test.ps1`, the wrappers), do a manual run on a real elevated PowerShell:

```powershell
.\defender.ps1 -RecordingSeconds 30 -ValidateLoad -SyntheticWorkloadMode NativeExe -NoOpenReport
```

For wrapper changes (`defender-single-run.ps1`, `defender-validation-loop.ps1`), test the UAC-cancel path: launch the wrapper, deny the UAC prompt, and confirm the wrapper exits with code 1223 (Windows STATUS_CANCELLED).

## Style and lint baseline

`PSScriptAnalyzerSettings.psd1` controls which rules Stage 2 enforces. The current baseline is intentionally narrower than the PSSA defaults; rules are tightened incrementally as the codebase passes them. Three rule families are deliberately deferred:

- `PSUseShouldProcessForStateChangingFunctions` — would require -WhatIf/-Confirm plumbing on the add/remove exclusion functions.
- `PSUseSingularNouns` — would rename public API surface (breaking change).
- `PSAvoidUsingWriteHost` — `Write-Host` is intentionally used throughout for user-facing console output.

If you add a new function that legitimately needs to use one of these patterns, add a `[Diagnostics.CodeAnalysis.SuppressMessageAttribute]` with a clear `Justification`. Don't suppress globally.

## Tests

- **Offline fixture suite** (`tests/fixtures/`, `defender-offline-fixture-tests.ps1`): authoritative for CAB parsing, recommendation ranking, and compare-mode diffing. New fixtures land here.
- **Pester** (`tests/pester/`): module shape, parameter parity, smoke tests. New unit tests for module-level logic land here.

For most changes, both will exercise. New behaviour should leave at least one of them behind to catch regressions.

## Commits and PRs

- Frequent, focused commits.
- Each PR matches one section of [docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md](docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md) (during Phase 1) or the active spec for Phase 2 work.
- Manual smoke checklist in the PR description for changes touching live Defender code paths.

## Phase 2 (deferred)

Refactoring `defender.ps1` (~5,000 lines) into smaller well-bounded units is reserved for Phase 2. Phase 1 (PRs 1–10) sets up Pester, lint, and module-shim parity so Phase 2 can refactor safely.
