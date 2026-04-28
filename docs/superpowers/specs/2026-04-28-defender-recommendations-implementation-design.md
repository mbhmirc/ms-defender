# Defender Repo Recommendations — Implementation Design

**Date:** 2026-04-28
**Status:** Design approved during brainstorm; written spec pending user review
**Owner:** mbhmirc

## Background

A full code review of this repo produced 15 prioritized recommendations across CI, parsing robustness, binary provenance, wrapper de-duplication, report schema, and polish. This document specifies how those 15 recommendations will be delivered and validated.

The full review is captured in conversation history; the recommendations are restated below for self-containment.

## Goals

1. Land all 15 review recommendations in a small number of focused, independently revertable PRs.
2. Make local validation the primary feedback loop, with GitHub Actions as the backstop.
3. Leave a fixture or check behind for every recommendation that can be tested offline.

## Non-Goals

- Refactoring `defender.ps1` for size.
- Replacing PowerShell with anything else.
- Authenticode signing of the helper `.exe` (future, requires cert).
- Migrating fixture suite to Pester.
- Adding `CONTRIBUTING.md`, `CHANGELOG.md`, `CLAUDE.md` (separate small PR if desired).

## The 15 Recommendations

| # | Severity | Summary |
|---|---|---|
| 1 | High | CAB extraction failure swallowed in `defender.ps1:1116-1129` |
| 2 | High | Brittle regex parsing with silent empty results in `defender.ps1` (CAB / MPLog / WSCInfo) and `defender-report-lib.ps1` |
| 3 | High | Committed `defender-workload-helper.exe` without build provenance |
| 4 | Medium | Duplicated helpers across `defender-single-run.ps1` and `defender-validation-loop.ps1` |
| 5 | Medium | Elevation exit code never captured in self-elevating wrappers |
| 6 | Medium | Module path brittleness in `MSDefender/MSDefender.psm1` |
| 7 | Medium | No JSON schema version on report output |
| 8 | Medium | `SyntheticOnly` detection by path string match |
| 9 | Medium | CI is too thin — no PSScriptAnalyzer, module import, or syntax parse |
| 10 | Low | HTML report doesn't re-escape JSON inside `<code>` |
| 11 | Low | Cleanup-verification race window in exclusion-validation flow |
| 12 | Low | `.gitignore` may not cover all generated artifacts |
| 13 | Low | Hardcoded recommendation tier numbers scattered through `defender.ps1` |
| 14 | Low | Stale fixture results accumulate under `tests/results/` |
| 15 | Low | Coverage gaps in offline fixtures (malformed CAB, zero-duration, contradictory ranking) |

## Resolved Decisions

- **Delivery shape:** themed PRs (option C from brainstorm) — 6 PRs, each on a focused area.
- **Binary helper:** option B — keep the `.exe` in git, add a `defender-workload-helper.exe.sha256` next to it, CI rebuilds from the `.cs` source and verifies the hash.
- **Validation bar:** local-CI green first (mirrors what GitHub Actions runs), then targeted manual smoke per PR. GitHub Actions is the backstop, not the primary loop, because the user is currently rate-limited.

## PR Breakdown

| # | PR title | Recs covered | Severity |
|---|---|---|---|
| 1 | `ci: local-and-remote validation hardening` | 9, 14 | Med + Low |
| 2 | `helper: binary provenance via build script + sha256` | 3 | High |
| 3 | `parsing: observability for CAB / MPLog / WSC misses` | 1, 2, 8, 15 | High + Med |
| 4 | `report: schema version + tier-table refactor` | 7, 13 | Med + Low |
| 5 | `wrappers: de-dup + capture elevation exit code` | 4, 5, 6 | Med |
| 6 | `polish: html escaping, gitignore, race-window` | 10, 11, 12 | Low |

### Order rationale

- **PR 1 first** so PRs 2–6 inherit new local CI script + lint coverage.
- **PR 2 second** because the binary issue is the most defensible "supply chain" win and it's mechanically simple.
- **PR 3 next** — biggest correctness improvement; benefits from PR 1 being available and from new fixtures landing alongside.
- **PR 4** — schema versioning is a one-shot file-format decision worth doing before more report-touching code.
- **PR 5** — wrapper rewrite isolated from report-touching work.
- **PR 6** last — pure cleanup, can ship anytime.

## Validation Strategy

### Local CI script — `tools/run-local-ci.ps1`

Lands in PR 1, grows over PRs 2 and 4. Mirrors what GitHub Actions runs so the developer can validate before push without hitting the rate limit.

| Stage | What it does | Added in PR |
|---|---|---|
| 1. Syntax parse | `[System.Management.Automation.Language.Parser]::ParseFile` over every `.ps1` / `.psm1` — catches typos and unclosed blocks instantly | PR 1 |
| 2. PSScriptAnalyzer | Run with `PSScriptAnalyzerSettings.psd1` (start permissive, tighten in follow-ups) | PR 1 |
| 3. Module import | `Import-Module .\MSDefender\MSDefender.psd1; Get-Command -Module MSDefender` — fails if any exported function is missing | PR 1 |
| 4. Offline fixtures | `defender-offline-fixture-tests.ps1 -OutputRoot tests/results/ci` | PR 1 |
| 5. Helper hash check | Compare `defender-workload-helper.exe` SHA-256 to `defender-workload-helper.exe.sha256`; rebuild from `.cs` and re-verify | PR 2 |
| 6. Schema-version check | Validate fixture report JSONs declare `ReportSchemaVersion`; run a compare across versions and assert refusal | PR 4 |

The script exits non-zero on any failure. It's the authoritative pre-push gate.

### `.github/workflows/ci.yml` follows behind

CI invokes `tools/run-local-ci.ps1` directly so local and remote loops stay in sync. No drift. When rate limit clears, push and CI runs the same script the developer just ran.

### Per-PR manual smoke

| PR | Manual smoke (real Windows + Defender) |
|---|---|
| 1 | `pwsh tools/run-local-ci.ps1` exits 0 on a clean checkout; intentionally introduce a syntax error and confirm exit non-zero |
| 2 | Delete `defender-workload-helper.exe`, run the build script, confirm hash matches; run `defender.ps1 -ValidateLoad -SyntheticWorkloadMode NativeExe -RecordingSeconds 30` end-to-end |
| 3 | Run `defender.ps1 -ValidateLoad -ValidateExclusions -VerboseCAB` against a real `MpSupportFiles.cab`; confirm new "parse miss" log lines appear when expected sections are absent and don't appear in the happy path |
| 4 | Run two real recordings, diff with `defender-compare.ps1`; manually edit one JSON to bump `ReportSchemaVersion` and confirm compare refuses with a clear message |
| 5 | Cancel UAC prompt for both wrappers; confirm both exit non-zero with a clear message. Then accept UAC and confirm both still work end-to-end |
| 6 | Generate an HTML report containing a value with `</code>` in it; open in browser and confirm rendering isn't broken. `git status` after a full run shouldn't show generated artifacts |

### How a PR ships

1. Branch from `main`.
2. Make changes, including any new fixtures.
3. `pwsh tools/run-local-ci.ps1` — must exit 0.
4. Run the PR's manual-smoke checklist on a real elevated PowerShell.
5. Push when rate limit allows; CI runs the same script.
6. Merge.

## Per-PR Detail

### PR 1 — `ci: local-and-remote validation hardening`

**Recs:** 9, 14
**Files added:**
- `tools/run-local-ci.ps1`
- `PSScriptAnalyzerSettings.psd1`
**Files changed:**
- `defender-offline-fixture-tests.ps1` — add cleanup at start to address rec #14
- `.github/workflows/ci.yml` — replace inline test invocation with call to `tools/run-local-ci.ps1`

**Risk mitigation:** PSScriptAnalyzer settings start permissive — only the rules already passing today are enforced. Tighter rules become follow-up work.

### PR 2 — `helper: binary provenance via build script + sha256`

**Rec:** 3 (option B — keep + hash + rebuild verify)
**Files added:**
- `tools/build-workload-helper.ps1` — probes for `csc.exe`, falls back to `dotnet build`
- `defender-workload-helper.exe.sha256`
- `tools/defender-workload-helper.csproj` — minimal csproj used by the `dotnet build` fallback path; always committed so the fallback works without scaffolding
**Files changed:**
- `tools/run-local-ci.ps1` — add stage 5 (hash check + rebuild verify)
- `README.md` — short note on how the binary is built

**Risk mitigation:** the hash-check stage skips with a warning (not failure) when the build toolchain is absent locally; always fails in CI. So contributors without .NET locally can still run the rest of the local CI script.

### PR 3 — `parsing: observability for CAB / MPLog / WSC misses`

**Recs:** 1, 2, 8, 15
**Files changed:**
- `defender.ps1` — wrap CAB extraction with explicit "extracted at least one expected file" check; emit `Write-Verbose` parse-miss messages around CAB / MPLog / WSCInfo regex blocks; promote specific high-value misses to `Write-Warning`; replace path-string-match `SyntheticOnly` detection with a marker file written by `defender-workload.ps1`
- `defender-workload.ps1` — write a `synthetic-marker` file into the work folder
- `defender-report-lib.ps1` — same parse-miss observability where applicable
- `tests/fixtures/cab-malformed/` — new fixture for truncated/missing-section CAB
- `tests/fixtures/recommendation-ranking/cases.json` — new cases for zero-duration and contradictory-evidence ranking
- `defender-offline-fixture-tests.ps1` — assert new fixtures + assert specific parse-miss messages fire

**Risk mitigation:** parse-miss logging at `Write-Verbose` by default — silent unless requested. Promoted-to-warning misses are a small curated list. Fixtures land in the same PR so happy-path stays green.

### PR 4 — `report: schema version + tier-table refactor`

**Recs:** 7, 13
**Files changed:**
- `defender.ps1` — write `ReportSchemaVersion: "1.0"` into report JSON; introduce a single tier-definition table (e.g., `$script:RecommendationTiers`) and consume it everywhere instead of hardcoded numbers
- `defender-compare.ps1` — read `ReportSchemaVersion`; treat absent/`"1.0"` as compatible; refuse on explicit mismatch with a clear message
- `tests/fixtures/report-compare/` — add a "schema mismatch" case
- `defender-offline-fixture-tests.ps1` — assert refusal

**Risk mitigation:** backward-compat by default — only refuses when the version exists and differs. Tier-table refactor is mechanical: introduce the table, replace literals with table lookups in one pass.

### PR 5 — `wrappers: de-dup + capture elevation exit code`

**Recs:** 4, 5, 6
**Files added:**
- `_shared.ps1` — extracted helpers including `Test-IsAdministrator`, `Get-PowerShellHostExecutable`, `Resolve-ScheduledStart`, `Wait-UntilScheduledStart`, and any other duplicated helpers identified during a side-by-side diff of the two wrapper scripts
**Files changed:**
- `defender-single-run.ps1`, `defender-validation-loop.ps1` — dot-source `_shared.ps1`; capture elevated process exit code via `Start-Process -Wait -PassThru` and propagate; remove duplicated helpers
- `MSDefender/MSDefender.psm1` — keep the existing dot-sourcing pattern but add a clearer error message when the repo-relative path resolution fails

**Decision:** helpers go into `_shared.ps1`, not `MSDefender.psm1`, so the module's standalone-installable goal is preserved.

**Risk mitigation:** wrappers' external behavior unchanged except for one new failure mode: UAC cancelled → exit non-zero with a clear message. Manual smoke explicitly covers this.

### PR 6 — `polish: html escaping, gitignore, race-window`

**Recs:** 10, 11, 12
**Files changed:**
- `defender.ps1` — HTML-escape JSON values when embedded inside `<code>` blocks (rec #10); tighten the cleanup-verification race window by retrying with a small backoff (rec #11)
- `.gitignore` — audit for `*.ai-export.json`, `*.ai-prompt.md`, `*.transcript.log`, any other generated artifacts (rec #12)

**Risk mitigation:** one commit per item so partial revert is trivial.

## Open Questions Captured

- Whether `Test-MsDefenderOfflineFixtures` cmdlet exists and is exported from `MSDefender.psm1`. Will be verified during PR 1 work and fixed in-line if broken.

## Success Criteria

- All 6 PRs merged.
- `tools/run-local-ci.ps1` exits 0 on `main` after each merge.
- New fixtures cover: malformed/truncated CAB, zero-duration ranking, contradictory-evidence ranking, schema-version mismatch.
- Manual smoke checklists from every PR have been run on a real elevated PowerShell session and signed off in the PR description.
- `.github/workflows/ci.yml` is a thin wrapper around `tools/run-local-ci.ps1`.
