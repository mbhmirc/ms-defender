# Defender Repo Recommendations — Implementation Design

**Date:** 2026-04-28
**Status:** Approved during brainstorm; ready for implementation planning
**Owner:** mbhmirc

## Background

A full code review of this repo produced 15 prioritized recommendations across CI, parsing robustness, binary provenance, wrapper de-duplication, report schema, and polish. During brainstorming the user expanded scope to also include: Pester adoption, PSScriptAnalyzer rule tightening, script/module parity (so the PowerShell module becomes the source of truth), and supporting docs. Refactoring `defender.ps1` itself (~5,000 lines) is deferred to **Phase 2**, with its own brainstorm/design/plan, because doing it safely requires the test coverage and module structure that Phase 1 puts in place.

The full review is captured in conversation history; the recommendations are restated below for self-containment.

## Goals (Phase 1)

1. Land all 15 review recommendations in focused, independently revertable PRs.
2. Make local validation the primary feedback loop, with GitHub Actions as the backstop.
3. Leave a fixture or Pester test behind for every change that can be tested offline.
4. Make the PowerShell module (`MSDefender`) the **source of truth**; script entrypoints become thin shims.
5. Tighten PSScriptAnalyzer rules incrementally so each PR ships clean code.
6. Add the missing supporting docs.
7. Set up Phase 2 (refactor) so it can be done safely later.

## Non-Goals (Phase 1)

- Refactoring `defender.ps1` for size — deferred to Phase 2.
- Replacing PowerShell with anything else.
- Authenticode signing of the helper `.exe` — out of scope; would require an org cert.
- Migrating the offline fixture suite to Pester. Pester is added *alongside* fixtures.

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

- **Delivery shape:** themed PRs — 10 PRs in Phase 1, each on a focused area.
- **Binary helper (rec #3):** keep the `.exe` in git, add `defender-workload-helper.exe.sha256`, CI rebuilds from the `.cs` source and verifies the hash.
- **Validation bar:** local-CI green first (mirrors GitHub Actions), then targeted manual smoke per PR. GitHub Actions is the backstop, not the primary loop, because the user is currently rate-limited.
- **Refactor (`defender.ps1` size):** deferred to Phase 2 with its own brainstorm/design/plan.
- **Module/script parity:** module is the source of truth; `defender.ps1` and friends become thin shims that import the module and forward `$PSBoundParameters`.
- **Pester:** added alongside offline fixtures, not as a replacement; new logic gets Pester tests where appropriate, existing fixtures stay authoritative for CAB/recommendation/compare.
- **PSScriptAnalyzer rules:** start permissive in PR 1; tighten in a series of small PRs (PR 9a, 9b, ...) once code shape has stabilised.

## Phase 1 PR Breakdown

| # | PR title | Recs covered | Severity |
|---|---|---|---|
| 1 | `ci: local-and-remote validation hardening` | 9, 14 | Med + Low |
| 2 | `helper: binary provenance via build script + sha256` | 3 | High |
| 3 | `tests: adopt Pester alongside offline fixtures` | (new) | n/a |
| 4 | `parsing: observability for CAB / MPLog / WSC misses` | 1, 2, 8, 15 | High + Med |
| 5 | `report: schema version + tier-table refactor` | 7, 13 | Med + Low |
| 6 | `wrappers: de-dup + capture elevation exit code` | 4, 5, 6 | Med |
| 7 | `module: script entrypoints become thin shims; module is source of truth` | (new) | n/a |
| 8 | `polish: html escaping, gitignore, race-window` | 10, 11, 12 | Low |
| 9 | `lint: PSScriptAnalyzer rule-tightening series` | (new) | n/a |
| 10 | `docs: CONTRIBUTING, CHANGELOG, CLAUDE.md, AGENTS.md` | (new) | n/a |

### Order rationale

- **PR 1 first** so PRs 2–10 inherit new local CI script + lint coverage.
- **PR 2 second** because the binary issue is the most defensible "supply chain" win and is mechanically simple.
- **PR 3 (Pester) early** so PRs 4–7 can choose Pester for any new test logic. Offline fixtures stay; nothing migrates.
- **PR 4 (parsing observability)** — biggest correctness improvement. Benefits from PR 1 + PR 3 already being available.
- **PR 5 (schema + tier table)** — one-shot file-format decision worth doing before more report-touching code.
- **PR 6 (wrappers de-dup)** — wrapper rewrite isolated from report-touching work.
- **PR 7 (script/module parity)** — natural follow-up to PR 6: PR 6 rationalises wrappers, PR 7 puts the module at the centre. Together they leave a clean shim-over-module architecture that Phase 2 refactor will lean on.
- **PR 8 (polish)** — pure low-severity cleanup, ships anytime after PR 1.
- **PR 9 (rule tightening)** — multiple staggered PRs (9a/9b/9c/9d). Held until after the code shape has stabilised so we don't tighten rules on code about to move.
- **PR 10 (docs)** last so `CHANGELOG.md` can reference everything that shipped.

## Validation Strategy

### Local CI script — `tools/run-local-ci.ps1`

Lands in PR 1, grows over PRs 2, 3, 5, and 9. Mirrors what GitHub Actions runs so the developer can validate before push without hitting the rate limit.

| Stage | What it does | Added in PR |
|---|---|---|
| 1. Syntax parse | `[System.Management.Automation.Language.Parser]::ParseFile` over every `.ps1` / `.psm1` | PR 1 |
| 2. PSScriptAnalyzer | Run with `PSScriptAnalyzerSettings.psd1` (start permissive) | PR 1 |
| 3. Module import | `Import-Module .\MSDefender\MSDefender.psd1; Get-Command -Module MSDefender` | PR 1 |
| 4. Offline fixtures | `defender-offline-fixture-tests.ps1 -OutputRoot tests/results/ci` | PR 1 |
| 5. Helper hash check | Compare `defender-workload-helper.exe` SHA-256 to sidecar; rebuild from `.cs` and re-verify | PR 2 |
| 6. Pester tests | Run Pester suite from `tests/pester/` | PR 3 |
| 7. Schema-version check | Validate fixture report JSONs declare `ReportSchemaVersion`; assert compare refuses on mismatch | PR 5 |
| 8. Tightened-rule lint | PSScriptAnalyzer with progressively tighter settings | PR 9a–9d |

The script exits non-zero on any failure. It's the authoritative pre-push gate.

### `.github/workflows/ci.yml` follows behind

CI invokes `tools/run-local-ci.ps1` directly so local and remote loops stay in sync. No drift. When rate limit clears, push and CI runs the same script the developer just ran.

### Per-PR manual smoke

| PR | Manual smoke (real Windows + Defender) |
|---|---|
| 1 | `pwsh tools/run-local-ci.ps1` exits 0 on a clean checkout; intentionally introduce a syntax error and confirm exit non-zero |
| 2 | Delete `defender-workload-helper.exe`, run the build script, confirm hash matches; run `defender.ps1 -ValidateLoad -SyntheticWorkloadMode NativeExe -RecordingSeconds 30` end-to-end |
| 3 | Pester suite runs locally; intentionally break an exported function's help block and confirm a Pester test fails |
| 4 | Run `defender.ps1 -ValidateLoad -ValidateExclusions -VerboseCAB` against a real `MpSupportFiles.cab`; confirm new "parse miss" log lines appear when expected sections are absent and don't appear in the happy path |
| 5 | Run two real recordings, diff with `defender-compare.ps1`; manually edit one JSON to bump `ReportSchemaVersion` and confirm compare refuses with a clear message |
| 6 | Cancel UAC prompt for both wrappers; confirm both exit non-zero with a clear message. Then accept UAC and confirm both still work end-to-end |
| 7 | Run every shim entrypoint (`defender.ps1`, `defender-single-run.ps1`, `defender-validation-loop.ps1`, `defender-compare.ps1`, `defender-test.ps1`, `defender-offline-fixture-tests.ps1`) with representative args and confirm identical behaviour to pre-PR baseline |
| 8 | Generate an HTML report containing a value with `</code>` in it; open in browser and confirm rendering isn't broken. `git status` after a full run shouldn't show generated artifacts |
| 9 (each) | Local CI green with the cluster's tighter rules enforced; spot-check a previously-noisy file is now clean |
| 10 | Lint the new Markdown files; verify links resolve; verify the README links to `CONTRIBUTING.md` |

### How a PR ships

1. Branch from `main`.
2. Make changes, including new fixtures and/or Pester tests.
3. `pwsh tools/run-local-ci.ps1` — must exit 0.
4. Run the PR's manual-smoke checklist on a real elevated PowerShell.
5. Push when rate limit allows; CI runs the same script.
6. Merge.

## Per-PR Detail

### PR 1 — `ci: local-and-remote validation hardening`

**Recs:** 9, 14
**Files added:**
- `tools/run-local-ci.ps1`
- `PSScriptAnalyzerSettings.psd1` (permissive baseline)
**Files changed:**
- `defender-offline-fixture-tests.ps1` — clean `tests/results/` at start (rec #14)
- `.github/workflows/ci.yml` — call `tools/run-local-ci.ps1`

**Risk mitigation:** PSScriptAnalyzer settings start permissive; only the rules already passing today are enforced. Tightening becomes PR 9.

### PR 2 — `helper: binary provenance via build script + sha256`

**Rec:** 3
**Files added:**
- `tools/build-workload-helper.ps1` — probes for `csc.exe`, falls back to `dotnet build`
- `defender-workload-helper.exe.sha256`
- `tools/defender-workload-helper.csproj` — minimal csproj for the `dotnet build` fallback; always committed
**Files changed:**
- `tools/run-local-ci.ps1` — add stage 5 (hash check + rebuild verify)
- `README.md` — short note on how the binary is built

**Risk mitigation:** the hash-check stage skips with a warning (not failure) when build toolchain is absent locally; always fails in CI.

### PR 3 — `tests: adopt Pester alongside offline fixtures`

**Recs:** (new)
**Files added:**
- `tests/pester/MSDefender.Module.Tests.ps1` — asserts module imports cleanly, every exported function has a help block, every parameter has either a default or `Mandatory`
- `tests/pester/Smoke.Tests.ps1` — invokes each module cmdlet with no-op args (e.g., `-WhatIf`-style probes where applicable)
**Files changed:**
- `tools/run-local-ci.ps1` — add stage 6 (Pester)
- `README.md` — Pester is now the test framework for new logic; offline fixtures remain authoritative for CAB/recommendation/compare

**Risk mitigation:** purely additive — nothing in existing fixtures or scripts changes.

### PR 4 — `parsing: observability for CAB / MPLog / WSC misses`

**Recs:** 1, 2, 8, 15
**Files changed:**
- `defender.ps1` — wrap CAB extraction with explicit "extracted at least one expected file" check; emit `Write-Verbose` parse-miss messages around CAB / MPLog / WSCInfo regex blocks; promote a curated short list of high-value misses to `Write-Warning`; replace path-string-match `SyntheticOnly` detection with a marker file written by `defender-workload.ps1`
- `defender-workload.ps1` — write a `synthetic-marker` file into the work folder at start; remove on exit
- `defender-report-lib.ps1` — same parse-miss observability where applicable
- `tests/fixtures/cab-malformed/` — new fixture for truncated/missing-section CAB
- `tests/fixtures/recommendation-ranking/cases.json` — new cases for zero-duration and contradictory-evidence ranking
- `defender-offline-fixture-tests.ps1` — assert new fixtures + assert specific parse-miss messages fire
- `tests/pester/Parsing.Tests.ps1` — new Pester tests around the marker-file detection path

**Risk mitigation:** parse-miss logging at `Write-Verbose` by default — silent unless requested. Promoted-to-warning misses are a small curated list. Fixtures and Pester tests land in the same PR so happy-path stays green.

### PR 5 — `report: schema version + tier-table refactor`

**Recs:** 7, 13
**Files changed:**
- `defender.ps1` — write `ReportSchemaVersion: "1.0"` into report JSON; introduce `$script:RecommendationTiers` (a single tier-definition table) and replace hardcoded tier numbers with table lookups
- `defender-compare.ps1` — read `ReportSchemaVersion`; treat absent/`"1.0"` as compatible; refuse on explicit mismatch with a clear message
- `tests/fixtures/report-compare/` — add a "schema mismatch" case
- `tests/pester/Schema.Tests.ps1` — Pester test around the tier table
- `tools/run-local-ci.ps1` — add stage 7 (schema-version check)

**Risk mitigation:** backward-compat by default — only refuses when the version exists and differs.

### PR 6 — `wrappers: de-dup + capture elevation exit code`

**Recs:** 4, 5, 6
**Files added:**
- `_shared.ps1` — extracted helpers (`Test-IsAdministrator`, `Get-PowerShellHostExecutable`, `Resolve-ScheduledStart`, `Wait-UntilScheduledStart`, plus any other duplicated helpers found by side-by-side diff)
**Files changed:**
- `defender-single-run.ps1`, `defender-validation-loop.ps1` — dot-source `_shared.ps1`; capture elevated process exit code via `Start-Process -Wait -PassThru` and propagate; remove duplicated helpers
- `MSDefender/MSDefender.psm1` — clearer error message when repo-relative path resolution fails

**Decision:** helpers go into `_shared.ps1`, not `MSDefender.psm1`. PR 7 will reverse this if appropriate; for now the goal is just to de-dup safely.

**Risk mitigation:** wrappers' external behavior unchanged except for one new failure mode: UAC cancelled → exit non-zero with a clear message.

### PR 7 — `module: script entrypoints become thin shims; module is source of truth`

**Status (2026-04-29):** PR 7 shipped a minimal version. The current architecture (module shims over .ps1 entrypoints) is preserved and documented. Phase 1 PR 7 ships parity tests in `tests/pester/Shims.Tests.ps1` that catch drift. The full module-owns-logic inversion is rolled into Phase 2's refactor work because doing it safely on `defender.ps1` (5000+ lines) requires the broader Phase 2 plan.

**Recs:** (new) — sets up Phase 2 refactor.

**Goal:** the `MSDefender` module owns *all* operational logic. Every `.ps1` file at the repo root becomes a small shim (10–30 lines) that imports the module and forwards `$PSBoundParameters` to a module cmdlet.

**Files changed:**
- `MSDefender/MSDefender.psm1` (and possibly new files in `MSDefender/Private/` and `MSDefender/Public/`) — absorb the bodies of `Invoke-MsDefenderPerformanceAudit`, `Invoke-MsDefenderSingleRun`, `Compare-MsDefenderPerformanceReport`, `Test-MsDefenderOfflineFixtures`, plus the workload, validation, and test runners
- `defender.ps1`, `defender-single-run.ps1`, `defender-validation-loop.ps1`, `defender-compare.ps1`, `defender-test.ps1`, `defender-offline-fixture-tests.ps1`, `defender-workload.ps1` — reduced to thin shims
- `_shared.ps1` (introduced in PR 6) — fold contents into the module if they are no longer needed at the script level
- `tests/pester/Shims.Tests.ps1` — for each shim, assert parameter parity with the corresponding module cmdlet (catches drift)

**Risk mitigation:**
- Each shim is mechanically derived from the existing script: copy parameter block verbatim, body becomes `Import-Module + Invoke-MsDefenderXxx @PSBoundParameters`.
- Pester `Shims.Tests.ps1` runs in CI and fails any time a shim's params drift from the module cmdlet's params.
- This is the highest-risk PR in Phase 1; expect one or two follow-up touch-up commits before merge.

### PR 8 — `polish: html escaping, gitignore, race-window`

**Recs:** 10, 11, 12
**Files changed:**
- `defender.ps1` — HTML-escape JSON values when embedded inside `<code>` blocks (rec #10); tighten the cleanup-verification race window with a small backoff retry (rec #11)
- `.gitignore` — audit for `*.ai-export.json`, `*.ai-prompt.md`, `*.transcript.log`, any other generated artifacts (rec #12)

**Risk mitigation:** one commit per item so partial revert is trivial.

### PR 9 — `lint: PSScriptAnalyzer rule-tightening series`

**Recs:** (new). A series of small PRs, each enabling one rule cluster and fixing the resulting findings:
- **9a:** `PSAvoidUsingCmdletAliases`, `PSUseDeclaredVarsMoreThanAssignments`
- **9b:** `PSUseShouldProcessForStateChangingFunctions` (relevant for `Add-MpPreference` calls)
- **9c:** `PSAvoidGlobalVars`, `PSUseSingularNouns`
- **9d:** any remaining default rules not yet enabled

Each sub-PR updates `PSScriptAnalyzerSettings.psd1`, fixes resulting violations in one pass, and adds the new rule cluster to stage 8 of the local CI script.

**Risk mitigation:** small, mechanical, one rule cluster at a time. If a cluster turns up too noisy, that sub-PR alone is reverted.

### PR 10 — `docs: CONTRIBUTING, CHANGELOG, CLAUDE.md, AGENTS.md`

**Recs:** (new)
**Files added:**
- `CONTRIBUTING.md` — clone, run `tools/run-local-ci.ps1`, run a PR's manual smoke, open a PR
- `CHANGELOG.md` — keep-a-changelog format; seeded with entries for PRs 1–9
- `CLAUDE.md` — project guide for Claude Code agents working here: what the tool does, layout, how to run local CI, where fixtures live, where the module lives, the Phase 1/Phase 2 distinction
- `AGENTS.md` — how to invoke the shipped subagents (`subagents/*.md`); cross-referenced from `CLAUDE.md`
**Files changed:**
- `README.md` — link to `CONTRIBUTING.md` and `CHANGELOG.md`

**Risk mitigation:** docs only, no code changes.

## Phase 2 — Refactor `defender.ps1` (deferred)

Out of scope for Phase 1. Captured here so the user has a written commitment.

**Pre-conditions for Phase 2 (all delivered by Phase 1):**
- Pester suite in place (PR 3) — provides the safety net.
- Module owns logic (PR 7-deferred portion) — moves substantive logic into MSDefender/Private/, making the module the true source of truth rather than a shim layer.
- Schema versioning (PR 5) — makes report-shape changes traceable.
- Tightened lint rules (PR 9) — prevents new code-smell during the refactor.

**Phase 2 starts with its own brainstorm → design → plan.** Likely structure: split the module into private files under `MSDefender/Private/` along responsibility lines (parsing, recording, recommendations, reporting, scheduling), with each split landing as its own PR.

## Open Questions Captured

- Whether `Test-MsDefenderOfflineFixtures` cmdlet exists and is exported from `MSDefender.psm1`. Will be verified during PR 1 and fixed in-line if broken.

## Success Criteria (Phase 1)

- All 10 Phase 1 PRs merged (PR 9 sub-PRs included).
- `tools/run-local-ci.ps1` exits 0 on `main` after each merge, with all 8 stages active.
- Pester suite passes; module-shim parity is enforced.
- New fixtures cover: malformed/truncated CAB, zero-duration ranking, contradictory-evidence ranking, schema-version mismatch.
- Manual smoke checklists from every PR have been run on a real elevated PowerShell session and signed off in the PR description.
- `.github/workflows/ci.yml` is a thin wrapper around `tools/run-local-ci.ps1`.
- `defender.ps1` and friends are thin shims over the module.
- `CONTRIBUTING.md`, `CHANGELOG.md`, `CLAUDE.md`, `AGENTS.md` are present and current.
- The repo is **ready for Phase 2 refactor**.
