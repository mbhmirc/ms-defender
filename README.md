# Microsoft Defender Antivirus performance advisor

Find which processes, files and extensions account for Defender scan time during a slow build, backup or server workload.  Compare recordings, inspect individual scans and review protection settings in one portable HTML file.

**[Redacted demo in this revision](docs/demo.html)** · [How to interpret the results](#how-to-interpret-the-results) · [Field guide](docs/field-guide.md) · [Peer comparison and test evidence](docs/peer-review.md) · [Windows validation](docs/windows-validation.md) · [Parameter reference](#parameter-reference)

![Offline dashboard showing a fictional five-minute build with ranked processes, time by extension and attribution coverage](docs/dashboard.png)

## Design intent

This is a Defender performance advisor, not an exclusion wizard.

- **Run it during the real slow workload** on the affected machine, such as a build, backup, restore, packaging, indexing or archive job.  Capture evidence before anyone adds an exclusion.  The synthetic workload (`-ValidateLoad`) is for testing the tool, not for troubleshooting.
- **Exclusions are a last resort.**  Investigate avoidable file churn and workload configuration first.  For developer build folders, Microsoft's preferred option is a [Dev Drive](https://learn.microsoft.com/en-us/windows/dev-drive/) protected by [Microsoft Defender Antivirus performance mode](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-endpoint-antivirus-performance-mode), which defers scans until after file operations complete.  Consider that before any exclusion.
- **Narrow first.**  When the evidence supports a change, the report shows the narrowest suggestion first and lists broader fallbacks in order:
  1. Tier 1: contextual file pattern.  Files of one extension in one folder, on-access scans only, for one exact process path.
  2. Tier 2: contextual folder.  The same folder, including its subfolders, and process, without the extension limit.
  3. Tier 3: file pattern.  Files of one extension in one folder, for all scan types.
  4. Tier 4: exact process.  This applies to every file the process opens.

  Broad folder exclusions stay manual.  The advisor does not generate global extension exclusions.  It withholds suggestions for Windows system binaries, script hosts, the Windows and Temp folders and executable or script extensions.
- **Synthetic evidence is shown but never promoted.**  Results from the validation workload appear for review and are withheld from live suggestions.
- **Nothing is applied automatically.**  Suggestions are commands for a person to review with the security team.  The standard audit never changes Defender configuration.  Only the lab option `-ValidateExclusions` does, by adding and then removing a temporary test exclusion.

The tool supports Microsoft Defender Antivirus performance tuning.  It does not replace attack surface reduction rules, controlled folder access, indicators or other Defender for Endpoint controls.

## Requirements and first run

- Windows 10, Windows 11 or Windows Server with Microsoft Defender Antivirus active.  A live capture needs the `New-MpPerformanceRecording` and `Get-MpPerformanceReport` cmdlets.
- Windows PowerShell 5.1 or PowerShell 7.  Keep the repository folders together and run commands from the repository root.
- **Live capture requires elevation.**  Start PowerShell with **Run as administrator** before running `defender.ps1`.  The demo, dashboard export and most saved-evidence imports run without administrator rights.
- **Use a protected folder for elevated runs.**  Scripts run as administrator, so keep the repository where only administrators can change files, such as a folder under `C:\Program Files`.  A new folder directly under `C:\` usually lets every signed-in user change its contents.  Copy the folder there from an elevated session; a move on the same drive keeps the old permissions.  Elevated runs of `defender.ps1`, its wrappers and `defender-monitor.ps1` print a warning that names these groups, then continue.
- **Execution policy.**  Windows PowerShell 5.1 on Windows client editions blocks scripts by default.  Allow scripts for the current session only, without changing the machine or user policy:

  ```powershell
  Set-ExecutionPolicy -Scope Process Bypass
  ```

  Alternatively, start each script with `powershell -NoProfile -ExecutionPolicy Bypass -File .\defender.ps1` and add its parameters.
- **Downloaded ZIP.**  If you used GitHub's **Download ZIP** instead of `git clone`, Windows marks the extracted files as downloaded from the internet, and PowerShell can refuse to run them.  Unblock the files once from the repository root before running anything:

  ```powershell
  Get-ChildItem -Recurse | Unblock-File
  ```
- **After an update, start a new PowerShell session.**  PowerShell cannot replace compiled readers that a session has already loaded.  Importing or using an updated copy in the same session stops with **Restart PowerShell to load the updated readers**.

## Capture a real workload

Use an elevated PowerShell session on a Windows machine with Microsoft Defender Antivirus, `New-MpPerformanceRecording` and `Get-MpPerformanceReport` available.  Keep the `dashboard` folder, module and supporting scripts in their original locations.  Run from the repository root and write the reports to an access-controlled directory outside the checkout.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\reports'
.\defender.ps1 -RecordingSeconds 300 -TopN 30 -ReportPath $out
```

Without `-ReportPath`, the audit writes to `%LOCALAPPDATA%\Defender2\reports`.  The reports and transcript list exclusions that Defender hides from standard users, so the audit and its wrappers refuse the checkout, known sync folders and network paths.  A folder the script creates is readable only by SYSTEM, Administrators and the current user.  When the single-run or validation-loop wrapper elevates with a different administrator account, "the current user" is that account, so the account that started the run cannot open the results.  An existing folder keeps its permissions, and the script warns if Users, Authenticated Users, Interactive or Everyone can read it.  Before recording, the audit reviews exclusion visibility and Defender settings and collects support diagnostics, which can take some time.  Start or repeat the affected workload when the console shows **3 - Capturing Performance Recording**.

The audit includes short scans by default so frequent low-cost operations are represented.  Use `-MinDurationMs 100` to match the previous filter when comparing with an older run.  The audit records a trace and writes a timestamped JSON report, HTML dashboard and transcript.  The ETL is retained for investigation in `%TEMP%`, and its path is printed at the end.  Use `-NoOpenReport` for unattended runs.

> [!WARNING]
> Every audit runs `MpCmdRun.exe -GetFiles`, which replaces an existing `MpSupportFiles.cab` in `%ProgramData%\Microsoft\Windows Defender\Support`, or in the folder set by `SupportLogLocation`.  `-ValidateExclusions` runs it again.  This also applies to the single-run wrapper, tray monitor recordings, fleet audits, `tests/Test-Capture.ps1` and the combined Windows validation.  No switch turns it off.  If a CAB matters to an incident or a Microsoft support case, copy it somewhere private first.

```powershell
$cab = Join-Path $env:ProgramData 'Microsoft\Windows Defender\Support\MpSupportFiles.cab'
$keep = [IO.Directory]::CreateDirectory((Join-Path $env:LOCALAPPDATA 'Defender2\incident')).FullName
Copy-Item -LiteralPath $cab -Destination (Join-Path $keep ('MpSupportFiles-{0:yyyyMMdd-HHmmss}.cab' -f (Get-Item -LiteralPath $cab).LastWriteTime))
```

For an overnight recording, the single-run wrapper can prompt for elevation immediately and wait until the next occurrence of the specified local time.

```powershell
.\defender-single-run.ps1 -StartAtTime '23:30' -RecordingSeconds 300 -TopN 30 -OutputRoot (Join-Path $env:LOCALAPPDATA 'Defender2\runs\night')
```

Use `-StartAt` for one specific future local date and time.  Write it in ISO 8601 form, such as `-StartAt '2027-02-01T23:30'`.  PowerShell reads `01/02/2027` as 2 January in every region.  UTC values are converted to local time.  With `-StartAtTime`, a UAC approval after the chosen time schedules the next day.  Choose only one scheduling option per invocation.  For recurring capture, use Windows Task Scheduler with an appropriate account.

> [!IMPORTANT]
> The standard audit never applies suggested exclusions.  **`-ValidateExclusions` temporarily changes Defender configuration.**  The live test harness and validation loop enable this option automatically, including their module commands `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop`.  These two commands ask for confirmation before they start, and `Invoke-MsDefenderPerformanceAudit` and `Invoke-MsDefenderSingleRun` ask when you pass `-ValidateExclusions`; use `-WhatIf` to see what would run.  Reserve these tests for an approved lab.  The test exclusion is a random path inside a new folder under `%ProgramData%` that only SYSTEM and Administrators can change.  Its name is printed only if removal fails or cannot be verified, so that you can remove it by hand.  Removal runs even after an error or Ctrl+C, but not if the process is killed.  That folder is deleted once removal is verified, or when the add was refused and the exclusion is not listed; otherwise keep it until the exclusion is gone.  A run warns about test exclusions and `DefenderPerfTest-*` folders left by an earlier run and prints cleanup commands, but never removes them itself; `tests/Test-LabValidation.ps1` refuses to start while a test exclusion remains.  Hidden exclusions can make discovery inconclusive.

Use the [Windows validation guide](docs/windows-validation.md) to verify generated file scans, test real EVTX imports or opt into an EICAR alert without changing Defender settings.  The **Generated workload** table links ranked scans to files created by that run.  In detailed endpoint and support reports, filter **Defender detections and responses** by detection ID to follow a recorded action.

## Try it without administrator rights

Download the demo and open the HTML file locally in a modern browser.  The three fictional builds have numbered aliases.  This preview includes Overview, Impact explorer, Treemap, Resources, Compare runs and Fleet.  Select **Compare runs**, choose two recordings and switch between processes, files and extensions.  The report works offline without a server, CDN or installed dashboard software.

To explore the full fictional dataset with scan contexts and endpoint settings, keep the repository together and run this from its root in Windows PowerShell 5.1 or PowerShell 7 on Windows.

```powershell
$page = .\examples\New-SampleDashboard.ps1
Invoke-Item -LiteralPath $page.FullName
```

The generator writes three JSON reports and a dashboard to `tests\results\demo`.  It uses fictional data and makes no Defender calls.

## Reopen or compare saved reports

Open a full dashboard and use **Open JSON** or drop full `DefenderPerf_*.json` audit files onto the page.  Imported files stay in the current tab.  Reloading restores the embedded reports.  For a persistent multi-run dashboard, use the module in a regular PowerShell session.  Replace `before.json` and `after.json` with your saved audit files.

```powershell
Import-Module .\MSDefender\MSDefender.psd1
$out = [IO.Directory]::CreateDirectory((Join-Path $env:LOCALAPPDATA 'Defender2\reports')).FullName
$reports = (Join-Path $out 'before.json'), (Join-Path $out 'after.json')
Export-MsDefenderDashboard -ReportPath $reports -OutputPath (Join-Path $out 'review.html')
Export-MsDefenderDashboard -ReportPath $reports -OutputPath (Join-Path $out 'review-redacted.html') -Redact
```

Supply full audit JSON files in chronological order.  The last file opens first.  The exporter protects existing files unless `-Force` is specified.  AI exports, comparison summaries and raw ETL files are separate formats.

For a machine-readable comparison and the interactive view together, run the following command.

```powershell
.\defender-compare.ps1 -BaselineReport $reports[0] -CurrentReport $reports[1] -OutputPath (Join-Path $out 'comparison') -NoOpenReport
```

The `DefenderPerfCompare_*.json` output includes changes to exclusion discovery, suggestions, suppressed candidates, hotspots, scan contexts and support diagnostics.  Check `Summary.ComparisonWarnings` before using it in automation.  The command refuses two reports of different kinds, such as an audit and a support bundle, and a report written with a newer `ReportMetadata.SchemaVersion` than it supports.  Audit and diagnostics reports also record the module version that wrote them in `ReportMetadata.ModuleVersion`.  The field is optional and older reports remain valid.  A report without a schema version is compared with a warning and `Summary.LegacySchema` set.  A missing hotspot has a null duration delta.  Use the HTML view to change the baseline or investigate individual processes and files.

### How to interpret the results

| View | What to check |
| --- | --- |
| Overview | Switch between scan time and count.  Select a process or extension to investigate the rows behind it. |
| Impact explorer | Compare [category ranks, relative costs and duration distributions](docs/field-guide.md#read-ranked-costs). Search across tables and export all filtered scans as CSV. |
| Build costs | [Trace folder and process costs](docs/field-guide.md#trace-build-costs) to their original rankings, review recorded list evidence and inspect unassigned time. |
| Treemap | Explore scan time or counts by process, file, extension or folder.  Select a tile for its supporting records. |
| Resources | Compare CPU, memory and I/O in the recording window.  Select a point to inspect process groups and nearby scans. |
| Fleet | Compare CPU shares, workload groups, process rankings and coverage. Review host outliers, failed inputs and configuration differences. |
| Endpoint | Review available settings, ASR policies, event samples, proxy and firewall evidence. |
| [Preference history](docs/field-guide.md#preference-history) | Compare private snapshots and inspect selected local configuration and Windows Update records with their coverage. |
| [Firewall rules](docs/field-guide.md#windows-firewall-rule-inventory) | Inspect rule conditions and compare the active and persistent stores by rule ID. |
| [Firewall logs](docs/field-guide.md#windows-firewall-traffic) | Filter local or saved traffic by both ends of a connection, examine logging gaps and export the selected rows. |
| Command logs | [Inspect command history](docs/field-guide.md#review-recorded-commands), errors, timing and local source records. |
| Intelligence updates | [Trace an update](docs/field-guide.md#trace-a-security-intelligence-update) through inventory, package discovery, patching and validation. |
| Support bundle | Review source evidence, coverage and Client Analyzer findings. |
| Remediation review | [Compare two days](docs/field-guide.md#compare-saved-assessment-periods), distinguish device follow-up from missing evidence, inspect support dates, check saved hunting coverage and export the complete worklist locally. |
| Exposure | Compare full inventories, review affected devices per update, and [cross-check records against saved KEV, EPSS and NVD data](docs/field-guide.md#compare-an-inventory-with-saved-advisory-files). |
| Scan activity | Inspect the returned scans and their context.  The duration filter and the top-N limit can omit scans. |
| Compare runs | Look for higher scan frequency or a higher mean duration per scan.  Check warnings about workload, host, filter and recording length. |
| Exclusions | Keep discovered settings, review candidates and withheld evidence separate.  A failed discovery method can hide existing policy. |
| Diagnostics | Review support CAB freshness, configuration, protection state, scan skips and other available evidence. |

**Scan time can overlap.**  Process, extension, file and scan lists describe different views of the same activity.  Never add the views together.  The displayed process sum covers only returned rows.  It cannot establish CPU consumption, user wait time or expected savings.

**Compare like workloads.**  A process with 12,000 ms of reported scans over two minutes and 30,000 ms over five minutes has the same rate of 6,000 ms per minute.  Rate normalisation corrects for window length only.  Use equivalent inputs, cache state, top-N limits and filters, then measure the actual workload independently.  An item missing from a ranked list may simply have fallen below the cut-off.

**Check attribution.**  Coverage is the share of reported extension scan time that could be assigned to folders.  Low or unavailable coverage weakens conclusions about a particular folder.  A high impact label only flags time for investigation.  The default medium and high thresholds are 1,000 ms and 5,000 ms.

**Review scope before changing policy.**  Investigate avoidable file churn and workload configuration first.  The advisor prioritises narrow file patterns and contextual scope where supported.  A process fallback can apply to many files.  Review ownership, write permissions, risk and rollback with the security team.  Synthetic evidence is withheld from live recommendations.  The advisor does not generate global extension exclusions.  See [Microsoft's performance analyser guidance](https://learn.microsoft.com/en-us/defender-endpoint/performance-analyzer-reference).

### Protect the reports

Treat the original JSON, HTML, ETL, CAB, logs, CSV and optional AI files as sensitive.  They can include hostnames, file paths, policy details and commands.  The ordinary HTML contains embedded data even when a section is hidden on screen.  `-AIMode` writes an export and a prompt for review by an AI service.  The export is built from a fixed list of fields.  It leaves out the computer name, report, trace and transcript locations, raw log text and existing exclusion entries, which become counts.  Account names, server names and SIDs inside paths are replaced with labels such as `<user-1>`.  Other folder, file and process names remain because the review needs them, so read both files before you share them.  The prompt tells the model to treat every name in the export as untrusted data and to flag any that read like instructions.

`-Redact` builds a separate dashboard from a limited set of numeric and status fields.  It aliases hosts, processes, files, folders and extensions and omits original dates, scan details, diagnostics, exclusion data and commands.  Within one export, a label such as **Process 01** means the same item in every report and table.  File I/O and scan stream rows keep spellings that differ only in case apart, for example **Process 01 (variant 2)**.  Watch history aliases each path segment and has its own **Segment** and **Suffix** labels.  The redacted view disables further file imports.  An unredacted export of a report that lists exclusions refuses network paths and known sync folders: OneDrive, synced SharePoint and Teams libraries, and the usual Dropbox, Google Drive and iCloud folders.  Other sync clients and custom locations are not detected.  The check uses the settings of the account that runs the command, so an administrator account does not see the sync folders of another user.  The originals remain untouched.  Distinctive numbers may still identify a workload.  Inspect the exported file before sharing it.

## Investigate a saved recording

Use the original audit JSON and its ETL from the same recording. The example creates a new local directory, keeps the original rankings and adds a deeper replay. It requires the Windows Defender performance cmdlets. Replace the two input paths with your files.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
$local = Join-Path $env:LOCALAPPDATA ('Defender2\review-' + [guid]::NewGuid().ToString('N'))
$deep = Import-MsDefenderRecording -Path .\capture.etl -TopN 100 -ScanLimit 50000 -OutputPath $local -LocalOnly
$review = Join-MsDefenderTrace -AuditPath .\audit.json -ReplayPath $deep.JsonReport -OutputPath $local
Export-MsDefenderWorkbook -ReportPath $review.JsonReport -OutputPath (Join-Path $local 'review.xlsx')
Invoke-Item -LiteralPath $review.HtmlReport
```

Use [standalone replay](docs/field-guide.md#replay-and-verify-a-recording) for a fresh shell. Add `-PlatformReader` for repeated or wide Windows queries. To recheck a joined report in memory, run `Test-MsDefenderTrace` with the original audit, replay and optionally the ETL. Add `-RequireInventory` to verify generator matches against the private path list. For full Windows test runs, [recheck the saved evidence](docs/windows-validation.md#recheck-the-recorded-observations) from the run directory and its manifest digest.

- **Scan timing** separates summed durations from elapsed time covered by one or more scans. Overlapping scans can make the sum exceed the duration of a recording. Check coverage, skipped rows, P95 and peak concurrency before interpreting a ranking.
- **[File I/O latency](docs/field-guide.md#check-file-operation-latency)** records file activity in a selected Windows folder, shows when scans overlap those operations, measures a local reference, checks AvProfiler v1 captures and compares operations by process, folder, extension, file or operation. It keeps storage latency separate from scan time.
- **Workload evidence** matches inventoried files inside both the workload and recording windows. Deep replay includes qualifying ranked rows. Adding the two counts would double-count scans. A custom scan is a separate control.
- **Event review** links native detection and response events by identifier, log, source and record order. It also distinguishes completed scans, update failures and [Windows mitigation events](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection). Text logs, digest matches and recorded blocks cannot establish a successful antivirus response.
- **[Response history](docs/field-guide.md#response-history)** cross-checks individual service records against Windows events. Use `Get-MsDefenderResponseReview` to investigate conflicting success and error flags without changing protection.
- **Support bundles** show file digests, settings and their reported sources, command history, skipped scans, process estimates, cache references, event indexes and Client Analyzer coverage. Unknown sources and incomplete samples remain visible. Use `Import-MsDefenderSupportBundle` with a local CAB, ZIP, EVTX, saved `MpSigStub.log`, `MpCmdRun.log`, [Defender service log](docs/field-guide.md#inspect-defender-service-logs) or directory. Add `-IncludeServiceLogs` to index the service records in a bundle.
- **Local policy review** supports `Import-MsDefenderPolicy -Format ExploitProtection` and `-Format DeviceControl`. Supply a saved XML file with `-Path`, a private `-OutputPath` and, for separate group definitions, `-GroupPath`. [Review a hypothetical device request](docs/field-guide.md#review-a-windows-device-control-request) by access bit, entry and condition. Policy snapshots cannot establish which settings applied when a past event occurred.

[Import a saved Microsoft raw JSON or DefenderLens 1.0 export](docs/field-guide.md#check-a-saved-performance-export) to inspect its rankings and sampling limits. [Compare the saved configurations](docs/field-guide.md#read-the-comparison-and-workbook) to check which observations the reports share.

Treat the JSON, HTML, workbook and source files as private. Keep them outside version control and synced folders. The [Windows validation guide](docs/windows-validation.md) explains how to verify the evidence manifest and replay an existing EICAR pair without generating another alert.

## Inspect a support CAB or Client Analyzer ZIP

Import an existing support package without starting a recording.  Use the Microsoft Client Analyzer **result ZIP** from an endpoint.  Native CAB and event-log extraction require Windows.  An already extracted directory also works.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
$report = Import-MsDefenderSupportBundle -Path .\MpSupportFiles.cab -OutputPath C:\DefenderReports
Invoke-Item -LiteralPath $report.HtmlReport

Import-MsDefenderSupportBundle -Path .\MDEClientAnalyzerResult.zip -OutputPath C:\DefenderReports
```

Use `-RecordingMember` to select one compatible Defender ETL from the archive by its exact inventory path. The diagnostics can include saved connectivity tests, HTTP results per proxy method, certificate checks and Windows Security Center observations. Bundle import reads the archive locally without launching the Analyzer or contacting the endpoints.

Open **Support bundle** for recorded Analyzer options, per-file coverage, Client Analyzer findings and exclusion evidence.  Filter **File signals** for DLP diagnostics, firewall, TLS, PerfMon, Process Monitor and other [optional collections](docs/field-guide.md#which-client-analyzer-outputs-can-i-investigate).  **Diagnostics** shows effective settings with reported source labels, scan skips, event 5007 changes and process impact estimates.  A source for an entire list cannot identify the writer of every member.  The [field guide](docs/field-guide.md) explains the evidence, limits and archive safety checks.

## Monitor and compare

Open a [live Windows request stream](docs/field-guide.md#follow-windows-stream-requests) from an elevated 64-bit PowerShell console. The viewer shows per-process timing, concurrent requests, retention, coverage gaps and CPU readings. It opens saved ETLs with `-ReplayPath`. The console CPU meter works separately.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
$out = Join-Path $env:LOCALAPPDATA 'Defender2\reports'
Watch-MsDefenderScan -OutputPath $out -DurationSeconds 60
Watch-MsDefenderEngineTime -DurationSeconds 15 -Chart
Watch-MsDefenderScanHistory -WindowCount 3 -RecordSeconds 30 -IntervalSeconds 180 -OutputPath $out
```

[Compare saved ETL recordings](docs/field-guide.md#compare-saved-etl-recordings) to see scan time, overlap, rank changes and coverage per file. Use `-CsvOnly` when you only need the exports or `-Pick` to choose recordings on the Windows desktop.

```powershell
$traces = @((Join-Path $out 'before.etl'), (Join-Path $out 'after.etl'))
Export-MsDefenderScanBatch -Path $traces -OutputPath $out -IncludeRoundedCsv
```

[Explore one recording](docs/field-guide.md#explore-native-rankings) down to the processes, files and scans inside each ranking. On 64-bit Windows, add `-ProviderDetails` for scanned process IDs, thread IDs and secondary operation timings.

```powershell
Import-MsDefenderScanBreakdown -Path $traces[0] -OutputPath $out -TopN 25 -Nested 10 -ScansPerGroup 10
```

[Measure a Windows developer baseline](docs/field-guide.md#measure-developer-operations) with verified file, assembly and command operations. Keep its device and protection observations private.

```powershell
$run = Measure-MsDefenderDeveloperBaseline -OutputPath $out -Iterations 50
```

[Link timed operations to scan requests](docs/field-guide.md#link-trials-to-scan-requests) with `Import-MsDefenderTrialTrace`. Pair a private Windows trial log with a saved ETL or native raw JSON. For a trusted workload, `Measure-MsDefenderWorkload -TrialTarget $exe -RecordTrials` adds timing boundaries and a dedicated recording. Use the same capture mode when comparing runs.

[Compare build steps](docs/field-guide.md#compare-build-steps) with `Import-MsDefenderBuildTimings` for saved Windows or Unix timings, or `Measure-MsDefenderBuildTimings` for an ordered sequence of trusted local operations. The report separates matching steps, changes and gaps. Imported command text is never executed.

For longer-running counter history, use the local journal.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
Watch-MsDefenderPerformance -HistoryDirectory C:\DefenderReports -LiveDashboard -Detail
```

Use `-IncludeProcesses` to retain application names and counters. [Compare recorded workers](docs/field-guide.md#compare-recorded-workers) for CPU and memory shares, I/O, coverage, outliers, application rankings and a local workbook. Use `-Redact` on fleet exports to omit process names.

For a Windows notification area icon, run `.\defender-monitor.ps1`.  Open the live HTML under `DefenderHistory` from the tray icon.  **Record now** saves under `-HistoryDirectory`, which must be a private local folder outside the checkout and sync folders.  Otherwise the monitor still shows CPU history, turns **Record now** off and says why.  To stop collection, choose **Exit** from the tray menu.  Exit waits for an active recording to finish.  Do not rely on Ctrl+C in the console.  [Reopen history, benchmark an actual task, analyse a fleet or export an Excel workbook](docs/field-guide.md).  A reviewed change can have an owner, ticket, due date, rollback plan and evidence hashes.  The review command never changes policy.

[Review Linux diagnostics](docs/field-guide.md#review-linux-activity) from saved real-time counters, hot sources, eBPF rankings or a complete Linux Troubleshooter session. The data opens locally in the same dashboard.

For saved [Defender Watch history](docs/field-guide.md#reopen-defender-watch-history), use `Import-MsDefenderWatchHistory -DataDirectory C:\DefenderWatchHistory -OutputPath $out`. Review the CPU timeline and the recording windows together, then select an item to see which windows contributed its scan time.

Check whether Defender changed during a recording and [compare the platform, engine and intelligence versions](docs/field-guide.md#check-defender-versions) against a saved release page. Version checks are read-only and can run offline.

### Check memory pressure and CPU together

Use the [workstation sampler](docs/field-guide.md#check-workstation-pressure) for a short Windows recording without a trace or policy change. Open a sample in **Counter alignment** under **Resources** to inspect both clocks. The optional workbook includes both views.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
$out = Join-Path $env:LOCALAPPDATA 'Defender2\reports'
$run = Measure-MsDefenderWorkstation -OutputPath $out -Samples 15 -IntervalSeconds 2 -IncludeWorkbook
Invoke-Item -LiteralPath $run.CombinedHtml
```

Add `-IncludeProcesses` only if you want to keep process names locally. `Import-MsDefenderWorkstation` also reads [seven existing CSV layouts](docs/peer-review.md#workstation-pressure-and-counter-alignment) from memory and foreground response to pool tags and event exports. Keep those files and their reports private.

## Parameter reference

The [MSDefender module](MSDefender) also exposes commands for capture, comparison, analysis of extracted support files, workload generation and testing.  Run `Get-Command -Module MSDefender` after import for the complete list.  `Invoke-MsDefenderPerformanceAudit`, `Invoke-MsDefenderSingleRun`, `Invoke-MsDefenderValidationLoop`, `Invoke-MsDefenderSyntheticWorkload`, `Test-MsDefenderPerformanceAudit`, `Compare-MsDefenderPerformanceReport` and `Test-MsDefenderOfflineFixtures` start the matching scripts in a child process with the same parameters.  `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop` are lab-only: they change Defender exclusions and ask for confirmation unless you pass `-Confirm:$false`.  `Invoke-MsDefenderPerformanceAudit` and `Invoke-MsDefenderSingleRun` run without a prompt, but ask first when you add `-ValidateExclusions`.  All four accept `-WhatIf`.  `Test-MsDefenderOfflineFixtures` is the read-only check.  When passing serialised raw durations to `Get-MsDefenderRecommendationResult`, use `-RawTicks` for 100 ns ticks if type information was lost.  Previously exported duration fields in milliseconds should stay in milliseconds.  This command applies the same review gate as an audit.  `Suggestions` holds only candidates with at least 2000 ms of verified evidence and 20% of the ranked category while Defender CPU was elevated.  The rest appear in `WithheldEvidence` with a reason and without a command.  Pass the audit's `ResourcePressure` object with `-ResourcePressure`.  A saved report's own `ResourcePressure` is used when the parameter is omitted.  Without either, every candidate is withheld.  A supplied object cannot lower the 2000 ms or 20% floor.

### [`defender.ps1`](defender.ps1)

Capture and analyse performance during a workload.  Requires elevation.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-RecordingSeconds` | `int` | `600` | Length of the Defender performance recording in seconds. Valid range: `10` to `900`. |
| `-TopN` | `int` | `25` | Number of top items to show in each impact category. Valid range: `5` to `100`. |
| `-MinDurationMs` | `int` | `0` | Minimum scan duration in milliseconds, from 0 to 900,000.  Zero includes short scans. |
| `-SampleIntervalSeconds` | `int` | `2` | Resource sampling interval, 1 to 60 seconds. |
| `-NoResourceSampling` | `switch` | off | Skip the sampling job.  The CPU gate cannot be evaluated, so every candidate is withheld and listed in Step 7 with the reason. |
| `-IncludeProcesses` | `switch` | off | Save all sampled process names and grouped counters.  Requires resource sampling. |
| `-IncludeDiagnostics` | `switch` | off | Add recent event, proxy, management and firewall evidence. |
| `-ReportPath` | `string` | `%LOCALAPPDATA%\Defender2\reports` | Directory where JSON, HTML, transcript, and related outputs are written.  The checkout, known sync folders and network paths are refused.  New folders get a private DACL. |
| `-StartAt` | `datetime` | immediate | Exact future local date and time for a one-off scheduled start. |
| `-StartAtTime` | `string` | immediate | Daily local time-of-day for the next occurrence, such as `23:30`. |
| `-StrictCAB` | `switch` | off | Forces the run to bind itself to one fresh `MpSupportFiles.cab` snapshot and stop if only stale CAB data is available.  With or without it, only a CAB in Defender's support folder or `SupportLogLocation` that SYSTEM, Administrators, TrustedInstaller or the Defender service owns is used, and the reason for rejecting one (such as its owner SID) is reported.  A CAB in `%TEMP%` is never used. |
| `-ValidateLoad` | `switch` | off | Runs the synthetic workload during the recording so the tool has meaningful test data. |
| `-ScanGeneratedFiles` | `switch` | off | With `-ValidateLoad`, request an on-demand scan of just the generated project tree. |
| `-SyntheticWorkloadMode` | `string` | `Mixed` | Selects the synthetic workload type used with `-ValidateLoad`: `Mixed`, `PowerShell`, or `NativeExe`. Use `NativeExe` to exercise attribution to a compiled process. |
| `-ValidateExclusions` | `switch` | off | Creates a temporary exclusion inside a new administrator-only folder, checks discovery methods, and verifies cleanup.  Warns about test exclusions and administrator-only folders left by earlier runs. |
| `-VerboseCAB` | `switch` | off | Print more details from the parsed support CAB. |
| `-NoOpenReport` | `switch` | off | Prevents the generated HTML report from opening automatically.  An elevated run opens the report through Windows Explorer, in your normal desktop session.  If UAC used a different account, that session may not be allowed to read the report; its path is printed at the end of the run. |
| `-AIMode` | `switch` | off | Generates an AI export JSON and review prompt alongside the normal report outputs. |

### [`defender-single-run.ps1`](defender-single-run.ps1)

Request elevation, run one audit and write a UTF-8 log and `run_summary.json`.  After a UAC prompt the original window waits for the elevated run and exits with its exit code, or with 1223 if the prompt is cancelled.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-RecordingSeconds` | `int` | `120` | Recording duration passed to `defender.ps1`. |
| `-TopN` | `int` | `25` | Top item count passed to `defender.ps1`. |
| `-MinDurationMs` | `int` | `0` | Minimum scan duration in milliseconds, from 0 to 900,000.  Zero includes short scans. |
| `-SampleIntervalSeconds` | `int` | `2` | Resource sampling interval, 1 to 60 seconds. |
| `-NoResourceSampling` | `switch` | off | Skip the sampling job.  The CPU gate cannot be evaluated, so every candidate is withheld and listed in Step 7 with the reason. |
| `-IncludeProcesses` | `switch` | off | Save all sampled process names and grouped counters.  Requires resource sampling. |
| `-IncludeDiagnostics` | `switch` | off | Add recent event, proxy, management and firewall evidence. |
| `-OutputRoot` | `string` | timestamped folder under `%LOCALAPPDATA%\Defender2\runs` | Root folder for the run log, summary, and reports.  The checkout, known sync folders and network paths are refused. |
| `-StartAt` | `datetime` | immediate | Exact future local date and time to pass into the main script. |
| `-StartAtTime` | `string` | immediate | Daily local time-of-day for the next scheduled run, such as `23:30`. |
| `-StrictCAB` | `switch` | off | Passes `-StrictCAB` through to the main script. |
| `-ValidateLoad` | `switch` | off | Enables synthetic workload during the run. |
| `-ScanGeneratedFiles` | `switch` | off | With `-ValidateLoad`, request an on-demand scan of just the generated project tree. |
| `-SyntheticWorkloadMode` | `string` | `Mixed` | Passes the synthetic workload profile through to `defender.ps1`. |
| `-ValidateExclusions` | `switch` | off | Enables structured exclusion validation during the run. |
| `-AIMode` | `switch` | off | Enables AI export and AI prompt generation. |
| `-NoOpenReport` | `switch` | off | Prevents the final HTML report from opening automatically. |

### [`defender-compare.ps1`](defender-compare.ps1)

Read two complete saved audits and write a comparison JSON and dashboard.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-BaselineReport` | `string` | required | Older or reference report JSON file. |
| `-CurrentReport` | `string` | required | Newer report JSON file to compare against the baseline. |
| `-OutputPath` | `string` | current report folder | Folder where compare JSON and HTML outputs are written. |
| `-NoOpenReport` | `switch` | off | Prevents the generated HTML compare report from opening automatically. |
| `-MinCpuImprovementPoints` | `double` | `5` | Drop in host CPU, in percentage points, that counts as better between two benchmarks.  A rise of the same size counts as worse.  Valid range: `0.1` to `100`. |
| `-MinCpuImprovementPct` | `double` | `15` | Relative drop in host CPU, in percent, that also counts as better if the drop is at least one point.  Valid range: `0.1` to `100`. |
| `-MaxRamIncreasePoints` | `double` | `5` | Rise in host RAM use, in percentage points, that counts as worse.  Valid range: `0.1` to `100`. |

### [`defender-offline-fixture-tests.ps1`](defender-offline-fixture-tests.ps1)

Check parsing, recommendation scope, comparisons and reporting without elevation or a live trace.  See the [test instructions](docs/peer-review.md#reproduce).

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-OutputRoot` | `string` | timestamped folder under `tests\results` | Folder where the fixture result JSON and compare-mode outputs are written. |

### [`defender-workload.ps1`](defender-workload.ps1)

Generate test files inside a newly created `DefenderWorkload_<GUID>` child of the specified parent.  Cleanup removes only that child.  `NativeExe` builds the [C# helper](defender-workload-helper.cs) there with the Windows .NET Framework compiler.  The helper is started once before the timed run.  `Mixed` continues with PowerShell if the helper cannot be compiled or started, and `NativeExe` stops.  In an elevated shell only administrators and SYSTEM can open the child folder.  Use `PowerShell` if local policy prohibits compiled helpers.

```powershell
.\defender-workload.ps1 -DurationSeconds 30 -Mode PowerShell
```

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-DurationSeconds` | `int` | `30` | Length of the synthetic workload run. |
| `-PassThru` | `switch` | off | Return the activity window, local inventory, child process count and cleanup result. |
| `-ScanGeneratedFiles` | `switch` | off | Request a custom Defender scan of this run's generated project tree. |
| `-WorkDir` | `string` | `%TEMP%` | Parent directory for the unique workload folder. |
| `-Mode` | `string` | `Mixed` | Chooses the synthetic workload profile: `Mixed`, `PowerShell`, or `NativeExe`. |

### [`defender-test.ps1`](defender-test.ps1)

**Lab only.**  Runs a synthetic workload and temporarily adds a Defender exclusion to test discovery, then checks the report and writes `test_result_*.json`.  Requires elevation.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-RecordingSeconds` | `int` | `20` | Recording duration for the test run. |
| `-TopN` | `int` | `15` | Top item count for the test run. |
| `-MinDurationMs` | `int` | `0` | Minimum scan duration in milliseconds, from 0 to 900,000.  Zero includes short scans. |
| `-OutputRoot` | `string` | `%LOCALAPPDATA%\Defender2\runs` | Root folder for test logs, reports, and validation result JSON.  The checkout, known sync folders and network paths are refused. |
| `-StartAt` | `datetime` | immediate | Exact future local date and time to pass into the main script. |
| `-StartAtTime` | `string` | immediate | Daily local time-of-day for the next scheduled validation run. |
| `-StrictCAB` | `switch` | off | Runs the validation harness against strict fresh-CAB enforcement. |
| `-SyntheticWorkloadMode` | `string` | `Mixed` | Selects the synthetic workload profile to pass into `defender.ps1`. |
| `-AIMode` | `switch` | off | Enables AI export generation during the test run. |
| `-NoAutoClose` | `switch` | off | Keeps the harness window open at the end. |
| `-NoOpenReport` | `switch` | off | Prevents the generated HTML report from opening. |

### [`defender-validation-loop.ps1`](defender-validation-loop.ps1)

**Lab only.**  Requests elevation and runs the live test harness repeatedly, including its temporary exclusion change.  Each cycle has a separate directory.  The loop writes `loop_summary.json`.  Cycles run in the PowerShell edition that started the loop, and the summary records the edition and version of each cycle.  Run the loop from both Windows PowerShell and PowerShell 7 to validate both.  Like the single-run wrapper, the original window exits with the elevated loop's exit code, or 1223 if UAC is cancelled.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-Iterations` | `int` | `2` | Number of validation cycles to run. Valid range: `1` to `20`. |
| `-RecordingSeconds` | `int` | `180` | Recording duration per cycle. |
| `-TopN` | `int` | `25` | Top item count per cycle. |
| `-MinDurationMs` | `int` | `0` | Minimum scan duration in milliseconds, from 0 to 900,000.  Zero includes short scans. |
| `-WaitMinutes` | `int` | `15` | Delay between validation runs. Valid range: `0` to `240`. |
| `-OutputRoot` | `string` | timestamped folder under `%LOCALAPPDATA%\Defender2\runs` | Folder where cycle subfolders and `loop_summary.json` are written.  The checkout, known sync folders and network paths are refused. |
| `-StartAt` | `datetime` | immediate | Exact future local date and time for the first validation cycle. |
| `-StartAtTime` | `string` | immediate | Daily local time-of-day for the next first-cycle start. |
| `-StrictCAB` | `switch` | off | Passes `-StrictCAB` through to each validation cycle. |
| `-SyntheticWorkloadMode` | `string` | `Mixed` | Passes the synthetic workload profile through to each validation cycle. |
| `-StopOnFailure` | `switch` | off | Stops the loop after the first failed cycle. |
| `-AIMode` | `switch` | off | Generate local AI review files for each cycle. |

### [`extract_cab.ps1`](extract_cab.ps1)

Extract and inventory a Defender support CAB in a temporary directory.  The cabinet header, member table and extracted files are checked, because `expand.exe` also exits 0 for an empty or non-cabinet file.  Access to the support CAB may require elevation.  The resulting log can contain sensitive data.

| Parameter | Type | Default | Purpose |
| --- | --- | --- | --- |
| `-CabPath` | `string` | `C:\ProgramData\Microsoft\Windows Defender\Support\MpSupportFiles.cab` | CAB file to extract. |
| `-LogPath` | `string` | `%LOCALAPPDATA%\Defender2\cab\cab_contents.log` | Output log file for the extraction report.  The checkout, known sync folders and network paths are refused. |

## Maintenance

[Engineering review and tests](docs/engineering-review.md) · [Reusable review briefs](subagents/README.md) · [MIT licence](LICENSE)

See the [changelog](CHANGELOG.md) for release history and [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
