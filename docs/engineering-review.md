# Engineering review for 0.2.0

For the 0.3 feature matrix, live results and remaining differences, see the [current review](peer-review.md).

This review covers the [starting revision](https://github.com/mbhmirc/ms-defender/tree/dc7e7259034d984e9bc414322b153d3f534dd976), including live collection, support CAB parsing, workload generation, the module, scheduled wrappers, comparison, reporting and tests.

## What other tools do well

The comparison uses published project documentation.  These tools address different parts of a Defender investigation.  No head-to-head runtime or accuracy benchmark was performed.

| Reference | Capability worth keeping | Design decision here |
| --- | --- | --- |
| [JetBrains Defender Performance Tool](https://github.com/JetBrains/defender_performance_tool) | Live ETW visualisation, per-process charts, treemap, offline snapshots and CSV | Keep drill-down and filtered export in a portable report.  Compare time per recorded minute and distinguish scan frequency from mean duration.  Use JetBrains for live monitoring or opening ETL snapshots directly. |
| [MDE Troubleshooter](https://github.com/v3rtho/MDE-troubleshooter) | A central place to check endpoint configuration, logs and performance | Put the support evidence beside the scan data.  Show changes in product state, discovered settings and the age of the evidence across captures. |
| [Defender Vulnerability Reporting Dashboard](https://github.com/nathanmcnulty/defender-reporting) | PowerShell-generated, self-contained HTML and PDF reporting for vulnerability management | Make a direct-open report for a single endpoint investigation.  Support local multi-run analysis, print, CSV and a separate reduced export for sharing. |
| [Microsoft Defender Antivirus performance analyser](https://learn.microsoft.com/en-us/defender-endpoint/tune-performance-defender-antivirus) | Supported recording and ranked report cmdlets | Keep the Microsoft capture pipeline.  Label the sample boundaries and retain the original ETL for deeper analysis. |

The most useful addition is a repeatable investigation.  Open the [redacted demo](demo.html) locally, compare the oldest and newest runs and inspect the recording-length warning.  Change the baseline to the middle run to compare equal windows.  Inspect the largest matched change.  In a full report, also review the diagnostic differences before attributing the result to policy.

## Findings and changes

| Area | Finding | Change |
| --- | --- | --- |
| Capture and fixtures | Separate implementations could produce different results for the same scan data. | Both paths use [the shared report library](../defender-report-lib.ps1) for timing, context, folder attribution, CAB parsing and recommendations. |
| Units | Defender raw durations can be unsigned 100 ns ticks.  Reading these as milliseconds inflates the result by a factor of 10,000. | Convert the raw values once.  Preserve duration metadata and support replay with `-RawTicks` after JSON deserialisation. |
| Attribution | One scan can appear in both a per-extension list and the global top scans. | Use extension scan evidence first and fall back to matching contexts when needed.  Show how much of the reported total has folder evidence. |
| Comparison | Missing items can look like zero-cost results.  Single-row arrays and product state changes were easy to lose. | Preserve array boundaries, distinguish one-sided rows and keep unknown deltas null.  Include rates and warnings alongside absolute changes. |
| Recommendations | Synthetic activity and broad suggestions could be mistaken for production advice. | Suppress synthetic recommendations, drop global extension commands and avoid expanding one expensive file into a folder exclusion.  Separate withheld evidence in the dashboard. |
| Capture failure | Cancelling an existing recorder can interrupt another investigation. | Retry without cancelling another trace.  Surface failed background jobs. |
| Validation | A failed cleanup or an exclusion hidden by policy can make a validation result unreliable. | Attempt removal in `finally`.  Verify with a method that could see the test entry.  Retain uncertainty when visibility is insufficient. |
| Workload and CAB files | Cleaning up a caller-supplied workload root could affect unrelated files.  A checked-in helper executable could drift from its source. | Create unique temporary directories, check ownership before cleanup and compile the helper from source inside the workload directory. |
| Scheduling | Entry points could resolve the same schedule differently. | Use one [schedule resolver](../Resolve-ScheduledStart.ps1) across the audit and wrappers. |
| Report handling | Captured values can contain markup, spreadsheet formula prefixes or sensitive identifiers. | Escape embedded JSON, insert display data as text and restrict scripts with a content security policy.  Protect CSV cells and build the reduced export from a field allowlist. |

## Reading a change

For the same item present in both samples, scan time per recorded minute is total duration in milliseconds multiplied by 60 and divided by recording seconds.  For example, 300 scans averaging 20 ms over two minutes give 3,000 ms per minute.  If a second run records 600 scans at the same mean over two minutes, the increase is explained by frequency.  A shift in the files entering the ranked sample can also change the mean.

A gap in the top scans can reflect the collection threshold.  Earlier versions filtered at 100 ms.  Version 0.2 defaults to 0 ms and records the selected `-MinDurationMs` in report metadata.  Each category is truncated at the configured top-N limit and the capture requests up to three scan details per ranked file, process or extension.  Older reports may lack filter metadata.  Compare CPU and workload completion time independently when checking whether a change helped.

## Verification

Run the full offline gate from the repository root in both Windows PowerShell 5.1 and PowerShell 7.  No Defender access or administrator rights are needed.  It includes the 0.2.0 fixture, isolation and sample checks and creates every fixture that the browser test opens.  The isolation test compiles the helper with the Windows .NET Framework compiler and creates temporary files.

```powershell
pwsh -NoProfile -File .\tests\Invoke-OfflineChecks.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Invoke-OfflineChecks.ps1
```

The fixture verdict is in `tests\results\ci\offline_fixture_test_result.json`.  The isolation test hashes an existing file in a parent folder and checks the contents after each workload mode.  The sample can be regenerated independently of CI.

The browser test requires Python, Playwright and installed Chrome.  Run it after the gate.

```powershell
python -m pip install --require-hashes -r tests/requirements.txt
python tests/test_dashboard.py --fixtures tests/results/ci
```

The test disables browser networking and exercises the six views, keyboard dismissal, chart navigation, sorting, search, pagination, CSV, print layout, mobile width, comparison, redaction and missing data.  It checks for script errors and HTTP requests.

## Live validation

The offline suite cannot establish ETW availability, local policy visibility, support CAB freshness or real-world overhead.  `tests/Test-Capture.ps1 -ProbeOnly` checks for administrator access, a running Defender service and both recording cmdlets.  When available, `tests/Test-Capture.ps1` runs a 20-second synthetic trace without changing protection settings.  It checks the generated files and logs only the outcome.  A skipped capture or empty set of ranked rows does not verify scan attribution.  Before relying on the results for production changes, use an approved Windows test machine.

1. Record a representative workload twice without changing policy.  Preserve the ETLs and independently record workload duration.
2. Compare several raw scan durations and counts against the [Microsoft report cmdlet](https://learn.microsoft.com/en-us/defender-endpoint/performance-analyzer-reference) with matching filters.  Check actual protection state and CAB timestamps on the host.
3. Repeat with a different recording length and verify the rate comparison.  Check any sampling and visibility warnings before drawing conclusions.
4. Only in a lab where a temporary configuration change is approved, exercise exclusion validation and independently confirm cleanup.  The test harness and loop include this operation.  `tests/Test-LabValidation.ps1 -ValidateExclusions` runs one strict-CAB lab cycle and checks the visible exclusion list afterwards.  It writes to a new folder under `%LOCALAPPDATA%\Defender2\runs` unless `-OutputRoot` names another private local folder, and refuses the checkout and OneDrive.
