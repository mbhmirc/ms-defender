# Changelog

All notable changes to this project are documented here. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project does not yet follow semver.

## [Unreleased]

### Phase 1 — Validation infrastructure (PRs 1–10)

#### Added

- **Local CI script** `tools/run-local-ci.ps1` (PR 1) — six-stage validation gate that GitHub Actions also invokes:
  1. PowerShell parse over every `.ps1` / `.psm1` / `.psd1`.
  2. PSScriptAnalyzer baseline (`PSScriptAnalyzerSettings.psd1`).
  3. Module import + exported-function presence + `.psm1`-vs-manifest drift detection.
  4. Offline fixture suite.
  5. `defender-workload-helper.exe` SHA-256 verification + best-effort rebuild from source.
  6. Pester.
- **`PSScriptAnalyzerSettings.psd1`** (PR 1) — permissive baseline; PR 9 expanded the enforced rule set to 10.
- **`tests/results/` cleanup** (PR 1) — default-path fixture runs now clean prior `offline_*` outputs.
- **Helper binary provenance** (PR 2) — `defender-workload-helper.exe.sha256` sidecar, `tools/build-workload-helper.ps1` (probes Roslyn `csc.exe` / falls back to `dotnet build`), `tools/defender-workload-helper.csproj`. Stage 5 verifies the committed binary matches the sidecar; CI also rebuilds from source.
- **Pester** (PR 3) — `tests/pester/` with Module export/help/parameter tests and a Smoke test that drives the offline fixture suite via the module entry.
- **Synthetic marker file** (PR 4) — `defender-workload.ps1` writes `.synthetic-marker` into its `WorkDir`; `defender.ps1`'s `Test-SyntheticPath` reads marker presence to mark synthetic-only activity (replaces brittle path-string matching).
- **CAB extraction empty-output guard** (PR 4) — Method-3 CAB path now warns loudly when `expand.exe` produces zero files, instead of silently parsing an empty extract dir.
- **`ReportSchemaVersion`** (PR 5) — every report JSON now carries `ReportSchemaVersion = "1.0"`.
- **`$script:RecommendationTiers`** (PR 5) — canonical tier-ladder reference table (the recommendation engine still uses inline tier numbers; the table documents the contract).
- **`_shared.ps1`** (PR 6) — six helpers extracted from `defender-single-run.ps1` and `defender-validation-loop.ps1` (was duplicated verbatim in both).
- **Module-shim parity tests** (PR 7) — `tests/pester/Shims.Tests.ps1` asserts every module parameter exists on the corresponding `.ps1` entrypoint.
- **HTML-escape helper** (PR 8) — `ConvertTo-DefenderHtmlSafe` applied at `<code>` / `<pre>` emit sites in the report.

#### Changed

- **`.github/workflows/ci.yml`** (PR 1, PR 2, PR 3) — now invokes `tools/run-local-ci.ps1` (was inline fixture invocation), installs PSScriptAnalyzer + Pester first, has `timeout-minutes: 15`, uploads as `validation-results`.
- **`defender-compare.ps1`** (PR 5) — refuses with a clear error when the two reports declare different `ReportSchemaVersion` values; treats absent or `"1.0"` as compatible.
- **Wrappers** (PR 6) — `defender-single-run.ps1` and `defender-validation-loop.ps1` now capture the elevated process's exit code; UAC cancellation surfaces as exit 1223 with a clear message.
- **`MSDefender/MSDefender.psm1`** (PR 6, PR 7) — clearer error when in-repo paths can't be resolved; header comment block documents the current shim-over-script architecture.
- **`defender.ps1` cleanup verification** (PR 8) — bounded retry with exponential backoff (250ms → 4s) replaces the single 1-second sleep.
- **Lint rule set** (PR 9) — 10 rules now enforced: `PSAvoidUsingInvokeExpression`, `PSAvoidUsingPlainTextForPassword`, `PSAvoidUsingConvertToSecureStringWithPlainText`, `PSAvoidUsingUserNameAndPasswordParams`, `PSAvoidUsingComputerNameHardcoded`, `PSAvoidUsingCmdletAliases`, `PSUseDeclaredVarsMoreThanAssignments`, `PSAvoidGlobalVars`, `PSAvoidUsingPositionalParameters`, `PSUseConsistentIndentation`, `PSUseConsistentWhitespace`, `PSAvoidTrailingWhitespace`, `PSPlaceCloseBrace`, `PSPlaceOpenBrace`, `PSAlignAssignmentStatement`. Deferred: `PSUseShouldProcessForStateChangingFunctions` (6 violations), `PSUseSingularNouns` (17), `PSAvoidUsingWriteHost` (220, intentional).
- **`.gitignore`** (PR 8) — covers `MpSupportFiles*.cab` extracts and `single_run_*/` working dirs in addition to existing patterns.

#### Fixed

- **Drift in `Invoke-MsDefenderValidationLoop`** (PR 7) — the module shim declared `AIMode`, `NoOpenReport`, `NoAutoClose` (none on the `.ps1`) and missed `StopOnFailure` (on the `.ps1` but not the shim). Caught by the new parity tests; shim updated to match the `.ps1` exactly.

#### Deferred

- **Module-owns-logic inversion** (PR 7 full scope) — the spec contemplated moving `defender.ps1`'s logic into `MSDefender/Private/` with the `.ps1` becoming a shim. Doing this safely on a 5,000-line file requires Phase 2's broader refactor work; PR 7 shipped only the parity tests.
- **Comprehensive parse-miss `Write-Verbose` sprinkling** (PR 4 full scope) — the focused PR 4 added the marker-file mechanism and the CAB-empty guard. Sprinkling `Write-Verbose` at every regex section in `defender.ps1` / `defender-report-lib.ps1` is queued for a follow-up.
- **New malformed-CAB / zero-duration / contradictory-evidence ranking fixtures** (rec #15) — independent of the observability work, queued for a follow-up fixture-coverage PR.
- **Three lint rule families** (PR 9) — `PSUseShouldProcessForStateChangingFunctions`, `PSUseSingularNouns`, `PSAvoidUsingWriteHost` (see above for reasons).

[Unreleased]: https://github.com/mbhmirc/ms-defender
