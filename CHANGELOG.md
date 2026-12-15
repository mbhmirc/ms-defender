# Changelog

Notable changes to this project are summarised here by theme.  The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).  Version numbers are the `ModuleVersion` in [`MSDefender/MSDefender.psd1`](MSDefender/MSDefender.psd1).  Use `git log` for individual commits.

## [Unreleased]

### In progress on separate branches

These changes are under review and are not part of any commit listed below.

- **Recommendation safety guardrails.**  Reject suggestions under Temp and other user-writable locations, including 8.3 short-name spellings of those paths.  Withhold the processes and extensions that Microsoft lists as exclusions to avoid.  Allow build hosts only as the process qualifier of a Tier 1 contextual file pattern, never as a process exclusion.  Quote suggested commands so that typographic quotes cannot break or change them.  The process exclusion advisory explains that the exclusion also applies to attack surface reduction rules and network protection.
- **Support CAB reading.**  Validate CAB extraction results and parse the MPRegistry layout.
- **Elevation wrappers.**  Propagate the exit code of the elevated run and report a cancelled UAC prompt as exit code 1223.
- **Exclusion discovery validation.**  Retry temporary exclusion cleanup a bounded number of times and score only the discovery methods that apply to the machine.
- **Offline checks.**  Fix gate failures and add a test that the module and script entry points stay in step.
- **Comparison.**  `defender-compare.ps1` refuses reports with incompatible schemas instead of comparing them.

### Added on the investigations branch

The following work is on the branch that ends at commit `10ac168`.  It has not been merged into `main` and the module still reports version 0.3.0.

- **Recording replay and trace joins.**  `Import-MsDefenderRecording` replays saved ETL files in more depth, with `-LocalOnly` and an optional platform reader.  `Join-MsDefenderTrace` combines an original audit with a replay and `Test-MsDefenderTrace` rechecks the result.  `Export-MsDefenderScanBatch` replays several recordings, with CSV-only output and an optional desktop picker.  `Import-MsDefenderScanBreakdown` drills down from rankings to individual scans and, with `-ProviderDetails`, to process and thread IDs.
- **Live and historical scan views.**  `Watch-MsDefenderScan` follows Windows stream requests, `Watch-MsDefenderScanHistory` collects consecutive recording windows and `Watch-MsDefenderEngineTime` shows a console CPU meter.  `Import-MsDefenderWatchHistory` reads saved Defender Watch history.
- **Workload measurement.**  `Measure-MsDefenderDeveloperBaseline`, `Measure-MsDefenderBuildTimings`, `Import-MsDefenderBuildTimings`, `Import-MsDefenderTrialTrace` and `Measure-MsDefenderWorkload -RecordTrials` link timed operations to scan requests.  `Watch-MsDefenderFileIo`, `Import-MsDefenderFileIo` and `Measure-MsDefenderFileBaseline` measure file operation latency, including AvProfiler v1 captures.  `Measure-MsDefenderWorkstation` and `Import-MsDefenderWorkstation` record or read memory pressure and CPU together.  `Get-MsDefenderBuildProfile` traces build costs to ranked files and processes.
- **Saved evidence readers.**  Support bundle import covers Defender service logs, `MpCmdRun.log`, `MpSigStub.log`, the registry export, Operational event exports, SQLite journals and deep ETL, WPP and EVTX indexes.  Client Analyzer results add connectivity, certificate, Security Center, component health, sensor identity and configuration origin evidence.  `Import-MsDefenderPerformanceReport` reads saved Defender raw JSON, DefenderLens 1.0 and Linux `mdatp` counters, hot sources, eBPF tables and Troubleshooter sessions.  `ConvertFrom-MsDefenderMacSample` and `ConvertFrom-MsDefenderWindowsSample` turn two process readings into a CPU interval sample.
- **Policy and configuration.**  `Import-MsDefenderPolicy` reads exploit protection and Device Control XML.  `Export-MsDefenderPreferenceSnapshot`, `Compare-MsDefenderPreference`, `Get-MsDefenderPreferenceChange` and `Get-MsDefenderPreferenceEvent` compare preference snapshots with event and Windows Update records.  `Get-MsDefenderFirewallRule`, `Import-MsDefenderFirewallLog` and `Get-MsDefenderFirewallEvent` review Windows Firewall rules and traffic logs.
- **Detections, versions and remediation.**  `Get-MsDefenderResponseReview` cross-checks response records against Windows events.  `Get-MsDefenderVersionReference` and `Compare-MsDefenderVersion` compare platform, engine and intelligence versions with a saved release page.  `Import-MsDefenderRemediation` compares assessment periods.  Exposure reports can join saved KEV, EPSS and NVD files offline.
- **Fleet.**  Fleet reports measure CPU capacity, process families and worker comparisons.
- **Dashboard.**  New views include Impact explorer, Build costs, Preference history, Firewall rules, Firewall logs, Command logs, Intelligence updates and Remediation review.  The offline page is assembled in one pass and its scripts are checked by hash.
- **Windows validation.**  The [validation guide](docs/windows-validation.md) describes saved-run rechecks against an evidence manifest.  EICAR verification requires Defender Operational records.

### Changed on the investigations branch

- Private outputs are checked before writing.  Validation evidence is refused inside the repository and OneDrive, and redacted, comparison and fleet destinations are checked before summaries are created.
- Saved inputs are validated more strictly on reopen, including duplicate JSON keys, incomplete UTF-8 and gzip data, schemas and internal totals.  CSV exports guard formula-like labels.
- Windows PowerShell 5.1 handling of dates, UTC precision, decimals and null values now matches PowerShell 7.

## [0.3.0] - 2026-12-13

Merged as pull requests #2 and #3.

### Added

- `Import-MsDefenderSupportBundle` reads support CABs, Client Analyzer result ZIPs, EVTX files and extracted directories offline.  Reports show per-file coverage, limitations and the reported source of each exclusion.
- Resource sampling during recordings, correlated with timed scans, and treemap views.
- Performance history with `Watch-MsDefenderPerformance`, `Export-MsDefenderHistory` and the `defender-monitor.ps1` notification area icon.
- `Measure-MsDefenderWorkload` for workload comparisons, `Invoke-MsDefenderFleet` for fleet reports, `Export-MsDefenderWorkbook` for Excel workbooks, `Import-MsDefenderExposure`, `New-MsDefenderReview`, `Export-MsDefenderDiagnostics` and `Import-MsDefenderRecording`.
- Generated workload files are inventoried and checked against timed scan records and ETL replay.  `-ScanGeneratedFiles` requests a custom scan of the generated tree as a positive control.
- Detection and action evidence in endpoint and archive reports.
- Opt-in Windows checks described in [docs/windows-validation.md](docs/windows-validation.md), the [field guide](docs/field-guide.md), cross-platform CI with a macOS sampler job and archive safety tests.
- `AGENTS.md` with repository validation rules.

## [0.2.0] - 2026-12-13

Merged as pull request #1.

### Added

- Offline HTML dashboard in `dashboard`, `Export-MsDefenderDashboard` for multi-run dashboards and `-Redact` for redacted exports.
- `-MinDurationMs` on the capture scripts.  The default of 0 keeps short scans.
- Synthetic sample dashboard generator in `examples`, a redacted demo in `docs/demo.html` and browser tests.
- Tests run in both Windows PowerShell 5.1 and PowerShell 7.

### Changed

- Scan attribution was corrected and reporting is shared with the fixture suite.
- Synthetic workload files are isolated in a new `DefenderWorkload_<GUID>` folder.  The workload helper executable is no longer committed and is built locally from `defender-workload-helper.cs`.

## [0.1.1] - 2026-04-09

Tagged `v0.1.1`.  The module manifest at this tag reports 0.1.0.

### Added

- `defender.ps1` performance audit: exclusion discovery, support CAB diagnostics, a Defender performance recording, JSON and HTML reports and narrow-first exclusion suggestions.
- The `MSDefender` module, scheduled start options, synthetic workload modes, the single-run and validation loop wrappers, `defender-compare.ps1`, the offline fixture suite and the GitHub Actions workflow.
