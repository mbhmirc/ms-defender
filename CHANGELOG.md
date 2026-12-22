# Changelog

Notable changes to this project are summarised here by theme.  The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).  Version numbers are the `ModuleVersion` in [`MSDefender/MSDefender.psd1`](MSDefender/MSDefender.psd1).  Use `git log` for individual commits.

## [Unreleased]

Fixes from the rest of the review and from an independent check of the 0.4.0 release.  None of them changes Defender configuration.

### Security

- **AI export.**  The `-AIMode` files are built from an allowlist and carry `HandoffVersion` 2.  The computer name, the report, trace and transcript paths, scan comments and raw log text are left out.  Existing exclusions become counts.  Account names, server names and SIDs inside scanned paths become labels such as `<user-1>`.  The export and its prompt tell the model that names from the machine are untrusted data.  A notice prints before the files are written.
- **Sync folders.**  Private output and evidence input are refused in synced SharePoint and Teams libraries and in the usual Dropbox, Google Drive and iCloud folders, as they already were in OneDrive.  The check reads the settings of the account that runs the command.
- **Diagnostics.**  SENSE and EDP events keep their ID, level and time only.  Their message text is not read into the report.
- **Remote collection.**  The fleet collector removes its per-run folder from each server, also after a failed capture, and warns when a recording remains there.
- **Script folder warning.**  An elevated audit or monitor warns when an account outside Administrators owns or can change the scripts it is about to run, and names that account.  The run continues.
- **Workload helper.**  In an elevated shell the workload folder is created for Administrators and SYSTEM only, and the compiled helper is held open so that it cannot be replaced.  The helper is started once before the timed run.  Mixed mode falls back to PowerShell when it cannot start, and an unused helper is no longer counted as a generated file.
- **Registry history.**  Entries under every ASR-only exclusion key are withheld when support files are read.

### Changed

- **Scheduling.**  `-StartAtTime` is resolved by the elevated run, so a late UAC approval schedules the next occurrence.  UTC `-StartAt` values are converted to local time, and the README documents ISO 8601 input.
- **Validation loop.**  Each cycle runs in the PowerShell edition that started the loop, and the edition and version are recorded.
- **Opening reports.**  An elevated run opens its report through Windows Explorer in the normal desktop session.
- **Registry exclusion discovery** reads each list on its own.  A list that cannot be read is reported as unknown instead of discarding the others, and discovery then stops at that store.
- **Updated readers.**  A session that still holds compiled readers from an older copy stops with "Restart PowerShell to load the updated readers".
- **Dashboard tables** search the values of each row, not its field names, and print at most 1,000 rows with a notice.  Only the two finding worklists limit printed columns, and they say so.  The resource view pauses live updates while you work in it.
- **Redacted export.**  A label such as **Process 01** means the same item in every report and table of one export.  File I/O labels read **Folder** and **Extension**.
- **Resource sampling** follows a fixed schedule.  Early or clustered readings are left out one by one and counted, instead of discarding the whole host.
- **Windows validation.**  `Invoke-WindowsValidation.ps1` returns its result for every completed run and reports a status other than Passed through an error and exit code 1.  `Test-CabStructure.ps1` needs `-ReplaceSupportCab`.
- Audit and diagnostics reports record the module version.
- Scan skip codes are shown as `0x` followed by upper-case digits.

### Fixed

- **Refusals say why.**  `defender.ps1` stops with the reason when `-ReportPath` is inside the checkout, a sync folder or a network path, or when two options cannot be combined.  It used to report that `Close-RunTranscript` was not recognized.  `defender-monitor.ps1` checks `-HistoryDirectory` at start-up, turns **Record now** off with the reason, and refuses `-RecordEveryMinutes` for such a folder.
- **CPU gate.**  A live history applies the audit's core thresholds when every reading carries the same logical processor count, and `Get-MsDefenderRecommendationResult` keeps the core figures in `ResourcePressure`.  The workstation history report still uses the percentages alone.
- **Log readers.**  Dotted dates such as `17.03.2026` are read day first.  `MpCmdRun` commands are read without `.exe` or quotes.  Digits outside ASCII no longer stop an import.
- **Evidence readers.**  Device Control Allow entries accept the file evidence options.  ASR action 5 reads "Not configured".  A capture over the block limit reports minimum counts and the status Truncated.  Analyzer connectivity is Limited only when a row was dropped.  File signatures are matched by case.  A KEV catalog older than the review day is flagged.  Synthetic workload folders are matched by whole path segment.
- **Treemap and scan stream** keep share and extended-length roots such as `\\server\share` as one folder root.
- **Trials.**  An operation over one hour stops the trial log with a warning.  The CSV, report and earlier trials are still saved.
- **Export.**  The timestamp fallback rejects every repeated key.
- Paths with brackets work in the wrappers, harness and loop.  Module commands start the console host by its full path.
- **Documentation.**  The README says that each audit replaces the Defender support CAB and how to keep a copy, and corrects the monitor exit step, the parameter tables and the Device Control example.  The field guide explains how to stop a leftover trace session.  The validation guide names the real capture folder.
- **Tests.**  Assertions that could not fail were strengthened across the offline suite.  The browser test prints browser errors when a check fails, saves the page and a screenshot, requires the Windows fixtures and refuses `python -O`.

## [0.4.0] - 2026-12-22

This release merges the investigations branch and a review of it.  Defaults for output locations changed; see **Changed**.

### Security

- **Recommendation safety.**  Folder and process suggestions are refused under Temp, Downloads, Desktop, Public, `C:\Temp`, profile and AppData roots, drive roots and the Recycle Bin, including 8.3 short-name spellings.  Folders under Program Files are not suggested either.  Interpreters, shells, LOLBins, debuggers, browsers, Office and mail clients are never suggested as process exclusions.  Build hosts such as `dotnet`, `node`, `python` and `msbuild` qualify only a Tier 1 contextual file pattern.  Archives, images, disk images, macro documents and other types on Microsoft's avoid list are not suggested.  A dangerous dominant process no longer escalates to an all-process file pattern.  Suggested commands are quoted so typographic quotes cannot break out of them.  The process exclusion advisory now says that attack surface reduction rules and network protection also stop inspecting the process.
- **Private output.**  `defender.ps1`, the single-run and validation-loop wrappers, `defender-test.ps1`, `extract_cab.ps1` and the lab test write to `%LOCALAPPDATA%\Defender2` by default.  New output folders are created with a protected ACL (SYSTEM, Administrators and the current user).  Output inside the checkout, in OneDrive or on a network drive is refused.  `Export-MsDefenderDiagnostics -Detailed` output is treated as private.
- **Exclusion validation.**  `-ValidateExclusions` adds its temporary exclusion on a random path inside a new folder under `%ProgramData%` that only SYSTEM and Administrators can change, and prints its name only if removal fails or cannot be verified.  Removal runs after errors and Ctrl+C.  Test exclusions and folders left by an earlier run are reported with cleanup commands but never removed automatically.
- **Support CABs.**  A support CAB is used only when it is in Defender's own support folder or its configured `SupportLogLocation`, and is owned by SYSTEM, Administrators, TrustedInstaller or the Defender service.  A CAB in `%TEMP%` is ignored.  Without `-StrictCAB` an older CAB can still be used and is marked as stale.  Extraction is validated against the cabinet header and member table.
- **Exported recommendations.**  `Get-MsDefenderRecommendationResult` applies the same review gate as an audit.  Candidates without enough verified evidence appear in `WithheldEvidence` without a command.
- **Lab commands.**  `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop` ask for confirmation and support `-WhatIf`.  `Invoke-MsDefenderPerformanceAudit` and `Invoke-MsDefenderSingleRun` ask when `-ValidateExclusions` is given.  The unattended orchestrator brief no longer allows them.

### Added

- **Recording replay and trace joins.**  `Import-MsDefenderRecording` replays saved ETL files in more depth, with `-LocalOnly` and an optional platform reader.  `Join-MsDefenderTrace` combines an original audit with a replay and `Test-MsDefenderTrace` rechecks the result.  `Export-MsDefenderScanBatch` replays several recordings, with CSV-only output and an optional desktop picker.  `Import-MsDefenderScanBreakdown` drills down from rankings to individual scans and, with `-ProviderDetails`, to process and thread IDs.
- **Live and historical scan views.**  `Watch-MsDefenderScan` follows Windows stream requests, `Watch-MsDefenderScanHistory` collects consecutive recording windows and `Watch-MsDefenderEngineTime` shows a console CPU meter.  `Import-MsDefenderWatchHistory` reads saved Defender Watch history.
- **Workload measurement.**  `Measure-MsDefenderDeveloperBaseline`, `Measure-MsDefenderBuildTimings`, `Import-MsDefenderBuildTimings`, `Import-MsDefenderTrialTrace` and `Measure-MsDefenderWorkload -RecordTrials` link timed operations to scan requests.  `Watch-MsDefenderFileIo`, `Import-MsDefenderFileIo` and `Measure-MsDefenderFileBaseline` measure file operation latency, including AvProfiler v1 captures.  `Measure-MsDefenderWorkstation` and `Import-MsDefenderWorkstation` record or read memory pressure and CPU together.  `Get-MsDefenderBuildProfile` traces build costs to ranked files and processes.
- **Saved evidence readers.**  Support bundle import covers Defender service logs, `MpCmdRun.log`, `MpSigStub.log`, the registry export, Operational event exports, SQLite journals and deep ETL, WPP and EVTX indexes.  Client Analyzer results add connectivity, certificate, Security Center, component health, sensor identity and configuration origin evidence.  `Import-MsDefenderPerformanceReport` reads saved Defender raw JSON, DefenderLens 1.0 and Linux `mdatp` counters, hot sources, eBPF tables and Troubleshooter sessions.  `ConvertFrom-MsDefenderMacSample` and `ConvertFrom-MsDefenderWindowsSample` turn two process readings into a CPU interval sample.
- **Policy and configuration.**  `Import-MsDefenderPolicy` reads exploit protection and Device Control XML.  `Export-MsDefenderPreferenceSnapshot`, `Compare-MsDefenderPreference`, `Get-MsDefenderPreferenceChange` and `Get-MsDefenderPreferenceEvent` compare preference snapshots with event and Windows Update records.  `Get-MsDefenderFirewallRule`, `Import-MsDefenderFirewallLog` and `Get-MsDefenderFirewallEvent` review Windows Firewall rules and traffic logs.
- **Detections, versions and remediation.**  `Get-MsDefenderResponseReview` cross-checks response records against Windows events.  `Get-MsDefenderVersionReference` and `Compare-MsDefenderVersion` compare platform, engine and intelligence versions with a saved release page.  `Import-MsDefenderRemediation` compares assessment periods.  Exposure reports can join saved KEV, EPSS and NVD files offline.
- **Fleet.**  Fleet reports measure CPU capacity, process families and worker comparisons.
- **Dashboard.**  New views include Impact explorer, Build costs, Preference history, Firewall rules, Firewall logs, Command logs, Intelligence updates and Remediation review.  The offline page is assembled in one pass and its scripts are checked by hash.
- **Windows validation.**  The [validation guide](docs/windows-validation.md) describes saved-run rechecks against an evidence manifest.  EICAR verification requires Defender Operational records.
- `tests/Test-RecommendationSafety.ps1`, `Test-CabExclusions.ps1`, `Test-ValidationScoring.ps1`, `Test-Elevation.ps1`, `Test-OfflineGate.ps1`, `Test-FixtureCleanup.ps1`, `Test-ModuleParity.ps1`, `Test-PrivateOutput.ps1` and further offline checks, plus an advisory PSScriptAnalyzer configuration.
- `CONTRIBUTING.md` and this changelog.

### Changed

- **Default output locations moved** from the checkout to `%LOCALAPPDATA%\Defender2`.  Pass `-ReportPath` or `-OutputRoot` to choose another private folder.
- **Defender CPU gate** is measured in cores as well as machine-wide percentage, so a few busy cores on a large host are not hidden.  Logical processors are counted across all processor groups.  Held candidates are printed on the console and in the report, and a gate that could not be evaluated is no longer reported as "no change recommended".
- **Comparison.**  `defender-compare.ps1` refuses reports of different kinds or with a newer schema version than it supports, and flags legacy reports.
- **Elevation wrappers** return the elevated run's exit code, return 1223 when the UAC prompt is cancelled, quote relaunch arguments correctly, let Ctrl+C stop the wait and relaunch through the console host when started from the ISE.
- Private outputs are checked before writing.  Validation evidence is refused inside the repository and OneDrive, and redacted, comparison and fleet destinations are checked before summaries are created.
- Saved inputs are validated more strictly on reopen, including duplicate JSON keys, incomplete UTF-8 and gzip data, schemas and internal totals.  CSV exports guard formula-like labels.
- Windows PowerShell 5.1 handling of dates, UTC precision, decimals and null values now matches PowerShell 7.

### Fixed

- Support CAB exclusions are read from both `MPRegistry.txt` layouts.  Hidden exclusion placeholders are no longer read as entries, and partly read lists are marked Partial.  CAB extraction works when `%TEMP%` is an 8.3 short path, and its temporary files are removed.
- Exclusion validation retries its cleanup check and scores only the discovery methods that apply to the machine.
- Timestamps, journal day stamps and retention use the invariant culture, so the dashboard timeline and resource retention work on hosts with other regional formats.  Older reports with a dot time separator still load.
- The offline gate catches fixture failures from any caller, skips linked folders and leaves a zero exit code after a passing run.
- Setting the console encoding no longer stops scripts in hosts without a console.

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
