# Peer review and verification scope

This review compares documented workflows. A controlled head-to-head benchmark remains open.  The last column identifies differences, dependencies and capabilities still unproved.  Security configuration is deliberately outside the automated performance workflow.

| Project reviewed | Capabilities compared | Implemented here | Limits and evidence |
| --- | --- | --- | --- |
| [JetBrains/defender_performance_tool](https://github.com/JetBrains/defender_performance_tool/tree/d86785ebdedc77dd62739b3ca711412307fc0afa) | Process timelines, CPU display, treemap, snapshot replay and CSV | Process-stacked scan chart, aligned CPU/RAM/I/O samples, drill-down treemap with time/count and folder depth, multi-file ETL reanalysis on Windows, JSON drag and drop and filtered CSV | Live process events are shown after trace processing.  The live dashboard streams counter samples.  There is no native ETW event viewer or exclusion editor. |
| [v3rtho/MDE-troubleshooter](https://github.com/v3rtho/MDE-troubleshooter/tree/0bc9956c21d0c82b9e87cc1978f386d47e6c2598) | Endpoint status, ASR, exclusions, updates, event logs, proxy, firewall, troubleshooting and connectivity | Searchable snapshots, IP exclusions, ASR actions, management fields, recent events, default firewall log, profile and rule samples, support cabinet settings, imported Client Analyzer results | No WPF console, policy writes, signature update execution, tamper controls or direct connectivity probes.  Includes per-rule ASR exceptions and exported exploit protection flags. Effective policy attribution still needs management evidence. |
| [nathanmcnulty/defender-reporting](https://github.com/nathanmcnulty/defender-reporting/tree/2310f8d002d0289453fc9d2860fc120cb6ceac96) | Device vulnerability reporting, multi-file imports, web analytics and distribution | CSV, JSON, JSONL and gzip imports, deduplication, affected-device counts, update coverage, filterable findings, workbook, CSV and browser print/PDF | No tenant ingestion, NVD enrichment, Azure provisioning, hosted large-data service or unattended PDF delivery.  Local imports have size and memory limits. |
| [Cyb5r4Gene/DefenderLens](https://github.com/Cyb5r4Gene/DefenderLens/tree/1288e53d3c07822a6f1d5ede09c276b6171300d4) | Portable offline findings, relative rankings and simple report opening | Self-contained HTML, drag and drop for the project's JSON schema, data tables, share-by-category treemaps, comparison and redaction | Includes a reader for supported DefenderLens 1.0 exports. Other schemas require an explicit adapter. |
| [Tsora-Pop/DefenderAV-PerformanceAutoAssess](https://github.com/Tsora-Pop/DefenderAV-PerformanceAutoAssess/tree/deea253fd4decbe0b8e31e79afa48116837bc7fd) | CPU and target thresholds, risk, audit, controlled trials, before/after and macOS | Pressure and evidence gates, separate withheld evidence, matched repeated task timings, resource deltas, owner, ticket, rollback plan, expiry and SHA-256 linkage, macOS CPU and RSS | No automatic exclusion trial or rollback.  The macOS host sampler was tested on a hosted Mac.  Defender for Mac telemetry was simulated. |
| [theTd/defender-watch](https://github.com/theTd/defender-watch/tree/6eb62489a850ace4c550f5baa816856578b24ccf) | Live monitoring, history, alerts, depth controls, time windows and scheduling | Live HTML, bounded memory chart, retention and daily journals, CPU warnings, 15-minute to seven-day windows, exact-entry badges, folder depth 2–6, scheduled audit wrapper, Windows tray menu and recording interval | The tray needs a desktop session.  Automated tests cover the menu state and exit path.  Continuous counter history does not itself replay scans. |
| [guykru/Defender-Perf-Analyzer](https://github.com/guykru/Defender-Perf-Analyzer/tree/cc3605cc64159d25335c3a758a2d35922cda98db) | Multi-worker analysis, resource groups, policy drift, DLP, CSV and Excel | Parallel authorised sessions, partial failure manifest, grouped counters, last-loaded host matrix, drift reference, optional existing Purview session, local Open XML workbook | Fleet tests use saved reports or injected session responses.  No live Citrix/WinRM estate or Purview tenant was available.  No remote watchdog installation, central ETL transfer or 100-worker capacity claim. |

## Additional workflows reviewed

| Reference | Local implementation and scope |
| --- | --- |
| [BrandonMiyazaki](https://github.com/BrandonMiyazaki/DefenderForEndpoint_MDAV_PerformanceAnalyzer_Scripts) and [ETDucky.AvProfiler](https://github.com/trucule/ETDucky.AvProfiler) | Repeatable recording, workload identity, elapsed time, timing spread and P95. File operation latency and antivirus scan duration measure different things. |
| [Defender Toolbox](https://github.com/typicaldao/Defender-Toolbox) | Separate update families and errors, gaps between recorded successes, saved Linux and macOS statistics. A later success may be a different transaction. |
| [Device Control Analyzer](https://github.com/gegoameric/device-control-analyzer) | Read exported XML, resolve group references and inspect rule entries and conditions. An offline rule match cannot prove device access. |
| [Workstation forensics](https://github.com/LZong-tw/workstation-forensics) | Review CPU pressure windows and nearby scan timing. Simultaneous activity alone cannot explain a slowdown. |
| [Defender parser](https://github.com/Cyber-Experts/defender-parser) | Read active and backup logs, preserve source lines and use hashes to trace records to files. Text timestamps without a time zone stay separate from UTC event correlation. |
| [xancatos](https://github.com/xancatos/windows_defender_performance_tool) and [michael-hawker](https://github.com/michael-hawker/windows_defender_performance_tool) | Review process and file rankings in the context of trace coverage and overlapping scans. Native live ETW viewer workflows remain separate. |

The historical hosted results below describe those jobs. A local validation directory has its own independent result, source hashes and time window. Use [the Windows workflow](windows-validation.md) to check a different machine. Local validation files are excluded from this repository.

## Direct tests

| Environment | Result and boundary |
| --- | --- |
| [Windows Server 2022 and 2025](https://github.com/mbhmirc/ms-defender/actions/runs/49146399187) | Each produced a fresh CAB, ETL, ten counter samples, HTML, JSON and replay.  Neither returned ranked scans at a zero-duration filter.  Server attribution remains inconclusive. |
| [Windows 11 ARM64](https://github.com/mbhmirc/ms-defender/actions/runs/49146993776) | Protection active.  A 30-second trace returned 15 ranked rows, 15 resource samples and five individual scans inside the recording window.  Independent replay matched the first duration.  This measured concurrent scans.  It did not establish which files the generator caused Defender to scan. |
| [Strict mixed workload](https://github.com/mbhmirc/ms-defender/actions/runs/49158498007/job/151221572544) | Hosted Windows 11 ARM64 generated 1,509 files and ran seven children.  The generator overlapped the trace by 24.756 seconds and cleaned up.  Five timed scans, zero verified generated file matches.  Strict attribution failed. |
| [On-demand project scan](https://github.com/mbhmirc/ms-defender/actions/runs/49159376684/job/151224404823) | A new run generated 1,483 files and ran eight children.  Events 1000 and 1001 linked the project scan by ID.  Of 17 timed scans, one targeted the run folder and zero met all file attribution checks.  The strict test failed. |
| [EICAR](https://github.com/mbhmirc/ms-defender/actions/runs/49159026888/job/151223267807) and [separate on-demand control](https://github.com/mbhmirc/ms-defender/actions/runs/49159507714/job/151224818427) | Both verified the official test file.  Neither observed a new matching detection in 75 seconds.  The second logged scan start and completion, zero matching 1116/1117 events and a file still present before cleanup.  These hosted jobs did not verify detection and response. |
| [Ordinary EVTX replay](https://github.com/mbhmirc/ms-defender/actions/runs/49160017112/job/151226460128) | Hosted Windows 11 ARM64 created the endpoint report and reimported two real non-threat events from a ZIP.  Provider, event ID and record ID matched.  The reader returned zero false detections.  Positive detection and action pairs are covered by synthetic XML and browser tests. |
| [Server and Windows 11 CAB schema inspection](https://github.com/mbhmirc/ms-defender/actions/runs/49147699245) | 483 and 479 settings, respectively.  Verified the settings array and source fields without logging values or uploading any customer data. |
| [Fresh CAB comparison](https://github.com/mbhmirc/ms-defender/actions/runs/49149001087) | Checked 483 source labels on Server 2025 and 479 on Windows 11 ARM64.  Checked 377 scalar values on each against an independent extraction.  No parser warnings. |
| [Server 2025 support job](https://github.com/mbhmirc/ms-defender/actions/runs/49151395464/job/151198872061) and [ARM64 support job](https://github.com/mbhmirc/ms-defender/actions/runs/49151395464/job/151198871916) | Both CAB checks passed.  Independently verified all member counts, source labels, scalar values and the digest.  See the coverage breakdown below.  The same run's separate fixture jobs found an open Windows file handle when rejecting a DTD.  Both early exits now explicitly dispose the reader. |
| Windows PowerShell 5.1 and PowerShell 7 | CI parses scripts, runs deterministic scenarios, checks all three workload modes for cleanup and exercises the support bundle reader including native CAB and ZIP-with-CAB. |
| Offline Chrome | Exercises light/dark layouts and narrow screens, CSV and print, file loading, resource timeline, treemap, policy and archive views, failure states and hostile strings.  Fails on HTTP requests or page errors. |
| macOS | Native process samples, live page and journal reimport.  No Defender agent installation or settings changes. |

### What the CAB reader actually recovered

These are two individual snapshots.  Every member is counted once.  Routing to the shared parser means that file was supplied to it.  A status of analysed can refer to filtered fields and counts.  Neither implies full interpretation of the original file.

| Result | Server 2025 | Windows 11 ARM64 |
| --- | ---: | ---: |
| Analysed | 23 | 22 |
| Shared Defender parser | 16 | 15 |
| ETL samples | 9 | 4 |
| Metadata and SHA-256 only | 48 | 46 |
| Literal counts from incomplete XML | 3 | 3 |
| Line count only | 2 | 3 |
| Truncated event index | 1 | 1 |
| Empty file | 1 | 0 |
| **Total members** | **103** | **94** |

The [Client Analyzer package](https://learn.microsoft.com/en-us/defender-endpoint/overview-client-analyzer) reviewed had SHA-256 `139dc66c7dbe52b04ee94ee3b61f5d531f8323c1bc09cd61413d7bdd9ed3c2e5`.  The static package test checked 20 option mappings across 42 spellings against the actual Windows parameter declarations.  To reproduce with a local copy of the Microsoft tool ZIP, run `.\tests\Test-AnalyzerPackage.ps1 -Path .\MDEClientAnalyzer.zip`.  Archive tests use simulated results patterned on the script and report stylesheet, native cabinets and a Windows counter log where supported.  The test suite does not run the optional Microsoft collectors.  There is no tenant-sourced Client Analyzer result ZIP in this repository.

The tests use realistic synthetic input where deployed services are unavailable.  MDE policy assignments, effective ownership, remote cleanup and scale require a separate representative environment.  No real-world speedup is inferred from the example build timings.

## Reproduce

Run `tests/Invoke-OfflineChecks.ps1` on Windows.  Install the Playwright version listed in the [workflow](../.github/workflows/ci.yml) and run `python tests/test_dashboard.py --fixtures tests/results/ci`.  The default browser channel is Chrome.  The tests accept an absolute browser executable path with `--channel`.  Use an isolated output directory.  The original documents for the 0.2 baseline remain in the [engineering review](engineering-review.md).

The [local Windows checks](windows-validation.md) separate generator activity, timed attribution, scan completion, ordinary EVTX replay and an opt-in EICAR test.  `-RequireAttribution` now requires an inventoried data file inside both time windows and a matching ETL replay.  The CAB structure check generates a new local support archive and compares the import with the original settings.  These live tests keep support files local and separate from CI artifacts.  The legacy lab validation harness changes exclusions and is not part of this test matrix.
