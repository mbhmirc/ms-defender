# CLAUDE.md

Project guide for Claude Code agents working in this repo.

## What this is

A Windows-only PowerShell tool for Microsoft Defender Antivirus performance analysis, exclusion discovery, configuration review, and validation. The main entry point is `defender.ps1`; helper scripts at the repo root drive scheduled runs, validation loops, comparison of two reports, and synthetic workload generation. A reusable `MSDefender` PowerShell module is a thin shim over the `.ps1` entry points.

The codebase is Windows-only and depends on Microsoft Defender Antivirus cmdlets (`Get-MpPreference`, `Add-MpPreference`, `New-MpPerformanceRecording`, `Get-MpPerformanceReport`).

## Repo layout

| Path | Purpose |
|---|---|
| `defender.ps1` | Main 5,000-line entry script (audit + recording + reporting). Phase 2 will refactor. |
| `defender-single-run.ps1` | Self-elevating one-shot wrapper. |
| `defender-validation-loop.ps1` | Self-elevating loop wrapper that runs the test harness multiple times. |
| `defender-test.ps1` | Test harness around `defender.ps1`. |
| `defender-compare.ps1` | Compares two report JSONs; refuses on `ReportSchemaVersion` mismatch. |
| `defender-workload.ps1` | Synthetic workload generator; writes `.synthetic-marker` into its `WorkDir`. |
| `defender-workload-helper.cs` / `.exe` / `.exe.sha256` | C# helper used in `NativeExe` workload mode; binary is hash-verified. |
| `defender-report-lib.ps1` | Shared report-rendering library, dot-sourced by several scripts. |
| `defender-offline-fixture-tests.ps1` | Authoritative offline test suite for CAB parsing, recommendation ranking, compare mode. |
| `extract_cab.ps1` | Standalone helper for extracting `MpSupportFiles.cab`. |
| `_shared.ps1` | Helpers shared between the two self-elevating wrappers. |
| `MSDefender/` | PowerShell module manifest + script module. |
| `tools/` | Local CI script (`run-local-ci.ps1`), workload-helper build script, csproj for fallback build. |
| `tests/fixtures/` | Deterministic offline fixtures (CAB, recommendation ranking, report compare). |
| `tests/pester/` | Pester unit/contract tests (module shape, parameter parity, smoke). |
| `subagents/` | Reusable AI-agent briefs — see [AGENTS.md](AGENTS.md). |
| `docs/superpowers/specs/` | Active specs (current: Phase 1 implementation design). |
| `docs/superpowers/plans/` | Per-PR implementation plans (PRs 1–4 have committed plan docs; PRs 5–10 worked from inline dispatches). |
| `.github/workflows/ci.yml` | Thin GitHub Actions wrapper around `tools/run-local-ci.ps1`. |

## How to run the local CI gate

```powershell
pwsh -NoProfile -File .\tools\run-local-ci.ps1
```

If it exits 0, the branch is mergeable from a mechanical-validation standpoint. Manual smoke is required for changes touching live Defender entry points (the script can't reach them).

The script's six stages and what each catches: see `CONTRIBUTING.md`.

## How to run individual test layers

- Offline fixtures: `pwsh .\defender-offline-fixture-tests.ps1`
- Pester only: `Invoke-Pester -Path .\tests\pester`
- A single Pester file: `Invoke-Pester -Path .\tests\pester\<file>.Tests.ps1`

## Architectural notes

- **`MSDefender` module is currently a shim over the `.ps1` files.** Each module entry function (e.g., `Invoke-MsDefenderPerformanceAudit`) calls the corresponding `.ps1` via `Invoke-MsDefenderScript`. The Phase 1 spec contemplates inverting this; Phase 2 does the work.
- **`defender.ps1`** has a long helpers section (~lines 1–800) followed by main flow. It is currently too large; Phase 2 will split it. Until then, modify with care.
- **Error format `path:line:col message`** is used by Stages 1 and 2 for editor-clickable output. New stages should follow.
- **`tests/results/`** is gitignored. The default-path fixture run cleans `offline_*` subdirs at the start; explicit `-OutputRoot` is never touched.

## Phase 1 / Phase 2

Phase 1 (PRs 1–10, complete) added validation infrastructure: local CI script, lint, module parity tests, Pester, schema versioning, helper-binary provenance, observability hooks. See [CHANGELOG.md](CHANGELOG.md) for the per-PR breakdown and [docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md](docs/superpowers/specs/2026-04-28-defender-recommendations-implementation-design.md) for the full spec.

Phase 2 (deferred) will refactor `defender.ps1` into smaller well-bounded units, with the module taking ownership of the logic and the `.ps1` files becoming thin shims. Phase 1 puts the safety-net pieces in place so Phase 2 can move safely.

## When working in this repo

- Run `pwsh tools/run-local-ci.ps1` before claiming work is complete.
- For changes to recommendation logic, also update or add a fixture under `tests/fixtures/`.
- For changes to module exports, the parity tests in `tests/pester/Shims.Tests.ps1` will catch drift; both the module shim AND the `.ps1` parameter block must match.
- Don't push `.exe` / `.json` outputs that match the gitignored patterns; they're generated artifacts.
- Don't suppress lint rules globally — use `[Diagnostics.CodeAnalysis.SuppressMessageAttribute]` with a Justification at the function level.
