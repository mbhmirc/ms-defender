# Peer review and verification scope

This review covers 21 public tools, scripts and workload examples. The links pin the revisions reviewed. The tables compare documented workflows with local behavior and identify gaps. The tests below compare revisions, supported data formats and the ETL readers on two identical inputs. They do not establish a performance ranking across products.

| Project reviewed | Capabilities compared | Implemented here | Limits and evidence |
| --- | --- | --- | --- |
| [JetBrains/defender_performance_tool](https://github.com/JetBrains/defender_performance_tool/tree/d86785ebdedc77dd62739b3ca711412307fc0afa) | Process timelines, CPU display, treemap, snapshot replay and CSV | Process-stacked scan chart, aligned CPU/RAM/I/O samples, drill-down treemap with time/count and folder depth, [batch ETL comparison](#multi-recording-csv-comparison), Windows ETL selection, JSON drag and drop and filtered CSV | Live native ETW pairing, process bars, CPU times, replay, event loss, redaction and bounded drill-down were tested on Windows. The viewer has no policy editor. |
| [v3rtho/MDE-troubleshooter](https://github.com/v3rtho/MDE-troubleshooter/tree/0bc9956c21d0c82b9e87cc1978f386d47e6c2598) | Endpoint status, ASR, exclusions, updates, event logs, proxy, firewall, troubleshooting and connectivity | Searchable snapshots, [preference history](#preference-and-update-evidence), [release comparison](#published-component-versions), IP exclusions, ASR actions, management fields, recent events, [firewall traffic and coverage](#windows-firewall-traffic), [rule and filter inventory](#windows-firewall-rule-inventory), profile status, support cabinet settings, imported Client Analyzer results | No WPF console, policy writes, signature update execution, tamper controls or direct connectivity probes.  Includes per-rule ASR exceptions and exported exploit protection flags. Effective policy attribution still needs management evidence. |
| [nathanmcnulty/defender-reporting](https://github.com/nathanmcnulty/defender-reporting/tree/4fd23310c765129d6c5b27b2caae3a4fbeeb3ee5) | Device vulnerability reporting, multi-file imports, web analytics and distribution | [Period comparisons](#assessment-history-and-scope-comparisons), ranked worklist, device scopes, [saved hunting coverage](#saved-hunting-coverage), support dates, update coverage, local workbook, CSV and browser print/PDF | Saved KEV, EPSS and NVD data, including META verification and cache compatibility. No tenant ingestion, Azure provisioning, hosted service or unattended PDF delivery. Local imports have size and memory limits. |
| [Cyb5r4Gene/DefenderLens](https://github.com/Cyb5r4Gene/DefenderLens/tree/1288e53d3c07822a6f1d5ede09c276b6171300d4) | Portable offline findings, relative rankings and simple report opening | Self-contained HTML, drag and drop for the project's JSON schema, data tables, share-by-category treemaps, comparison and redaction | Includes a reader for supported DefenderLens 1.0 exports. Other schemas require an explicit adapter. |
| [Tsora-Pop/DefenderAV-PerformanceAutoAssess](https://github.com/Tsora-Pop/DefenderAV-PerformanceAutoAssess/tree/deea253fd4decbe0b8e31e79afa48116837bc7fd) | CPU and target thresholds, risk, audit, controlled trials, before/after and macOS | Pressure and evidence gates, separate withheld evidence, matched task timings and weighted host counters, configurable CPU and RAM decisions, P95 warnings, owner, ticket, rollback plan, expiry and SHA-256 linkage, macOS CPU, RAM and RSS | No automatic exclusion trial or rollback. Earlier process sampling ran on a hosted Mac. The new interval reader used saved synthetic observations and injected command responses. Live Mac verification remains open. |
| [theTd/defender-watch](https://github.com/theTd/defender-watch/tree/6eb62489a850ace4c550f5baa816856578b24ccf) | Live monitoring, history, alerts, depth controls, time windows and scheduling | Live HTML, bounded memory chart, retention and daily journals, CPU warnings, 15-minute to seven-day windows, exact-entry badges, saved scan windows and CPU journals, folder depth 1–12, scheduled audit wrapper, Windows tray menu and recording interval | The tray needs a desktop session.  Automated tests cover the menu state and exit path.  Saved intervals preserve scan totals and flag blind spots. There is no evidence for individual scan timestamps in window aggregates. |
| [guykru/Defender-Perf-Analyzer](https://github.com/guykru/Defender-Perf-Analyzer/tree/cc3605cc64159d25335c3a758a2d35922cda98db) | Multi-worker analysis, resource groups, policy drift, DLP, CSV and Excel | Parallel authorised sessions, partial failure manifest, paired counters, group and process rankings, weighted worker matrix, drift reference, optional existing Purview session, local Open XML workbook | [Matched arithmetic and 1,024 saved workers](#capacity-across-recorded-workers) tested. The session path used simulated responses. No live Citrix/WinRM estate, Purview tenant, remote watchdog installation or central ETL transfer was tested. |

## Additional workflows reviewed

| Reference | Local implementation and scope |
| --- | --- |
| [BrandonMiyazaki](https://github.com/BrandonMiyazaki/DefenderForEndpoint_MDAV_PerformanceAnalyzer_Scripts/tree/c68df2ce32ee3f7c299c28ef330f6e100ef76c2e) and [ETDucky.AvProfiler](https://github.com/trucule/ETDucky.AvProfiler/tree/b91b4af542bb73b48736eb5c49a52703d02bd9c6) | Repeatable recording, workload identity, elapsed time, timing spread and P95. Directory-scoped live file recording, a local reference workload, AvProfiler v1 file-operation imports, percentile and failure tables, excess above a supplied reference and comparison of shared groups. File operation latency and antivirus scan duration measure different things. |
| [Defender Toolbox](https://github.com/typicaldao/Defender-Toolbox/tree/9793fd41a0c3a1bfece517787e8a40bb9aa363f5) | Operational event headers, paired settings, scoped registry values, command and signature logs, separate update families and errors, gaps between recorded successes, saved Linux and macOS statistics. A later success may be a different transaction. |
| [Device Control Analyzer](https://github.com/gegoameric/device-control-analyzer/tree/ca68b2568d60e309691076c47f530d3f4d6a7a24) | Review exported XML, group scope, conditions and entry order. Inspect and export a separate trace for each of seven access bits, conditional outcomes, conflicts and audit options. Saved rules cannot prove device access. |
| [Workstation forensics](https://github.com/LZong-tw/workstation-forensics/tree/cde25e16bcee0be9f9ae7be0083065877e0dc19f) | [Workstation CSV review and Windows sampling](#workstation-pressure-and-counter-alignment) link CPU and memory observations, mark conflicting counters and keep desktop process lifetimes separate. A concurrent scan does not establish cause. |
| [Defender parser](https://github.com/Cyber-Experts/defender-parser/tree/fa49cecd5695234c625a82d250595df284d821bb) | Read active and backup logs, preserve source lines and use hashes to trace records to files. Text timestamps without a time zone stay separate from UTC event correlation. |
| [xancatos](https://github.com/xancatos/windows_defender_performance_tool/tree/62ecc590c506abe24edf1b4a8158082db982e98b) and [michael-hawker](https://github.com/michael-hawker/windows_defender_performance_tool/tree/8bef84d54e52ff1db3eaefc4c8bb7f85ef4be591) | [Direct batch comparison](#multi-recording-csv-comparison) on identical inputs, six grouping dimensions, exact timings, overlapping intervals and coverage. The viewer supports time selection. It does not edit exclusions or automatically scan dropped items. |
| [Defender Performance Analysis](https://github.com/corbett-npo/defender-performance/tree/d8662723b35506bbc49738c9cdbe7d9dca0507c6) and [Defender Performance Analyzer logs](https://github.com/sudheerroy/Defender--Performance-Analyzer-logs-/tree/223f37633400cba2fcc1466220cd86288a58c8b3) | Compare [developer operation timings](#developer-operations-on-windows), host status, capture prerequisites, ranked recordings and per-process costs. Two recordings taken under different conditions cannot establish a change in latency. |
| [MDE Troubleshooter for Linux](https://github.com/v3rtho/MDE-Troubleshooter-for-Linux/tree/ae80f69a16347c2f76562e6ae01a675b83ab47ee) | Review saved real-time statistics, file and executable hot sources, eBPF and [complete Troubleshooter sessions](#linux-diagnostic-exports). Live sensor collection still requires an authorised Linux host. |
| [CheckDevHealth](https://github.com/marcpems/CheckDevHealth/tree/5d8fe848ddf19ca3f6b292b105cda4d992ed68e2) | [Group file and process costs](#developer-folders-and-process-costs), inspect workload labels, saved list entries and supporting rankings. Workstation administration, Dev Drive configuration and third-party installers remain outside the read-only comparison. |
| [Meteor on Windows](https://github.com/ayewo/meteor-windows-performance/tree/0eb69677dc2d29a720800ebb839f5608fe0d39a0) and [CsCmdLine](https://github.com/citelao/CsCmdLine/tree/b5974e75ad4b9e231120ed28ad85512a584cd2f7) | We compared both [published step files](#build-steps-from-two-published-sources) and linked [repeated launches](#timed-launches-with-windows-recording) to individual scan requests. A build, command launch and synthetic generator exercise different operations. |

## Workstation pressure and counter alignment

The comparison used [workstation-forensics at cde25e1](https://github.com/LZong-tw/workstation-forensics/tree/cde25e16bcee0be9f9ae7be0083065877e0dc19f). We inspected the writers and checked all 114 header fields against the pinned source. The CSVs in this compatibility test were generated independently with known answers. No upstream collector ran on the test PC.

| Source script | Layout | Original fields | What to check |
| --- | --- | ---: | --- |
| `kernel-pool-log.ps1` | Memory | 26 | Commit percentage, headroom and the difference between available memory and standby plus free pages |
| `ui-response-log.ps1` | Response | 14 | Unanswered share and probe counts. A window with multiple foreground names stays unattributed |
| `dwm-growth-sample.ps1` | Desktop | 22 | Process lifetime boundaries, desktop memory and CPU in cores |
| `load-attrib2-log.ps1` | Cpu | 24 | Accounted CPU and differences against the source's 16-processor scale and the recorded processor count |
| `pool-tags.ps1` | Pool | 16 | Four-byte tag identities, duplicate times, signed allocation counters and size changes |
| `capture-slow-moment.ps1` | Processes | 7 | Per-name totals and instance identities within a snapshot |
| `collect-freeze-evidence.ps1` | Events | 5 | Time labels, providers, event IDs and quoted multiline messages |

On each of four PowerShell runtimes, an independent reader checked 1,080 records, 22,301 source fields, 2,972 calculations, 431 trends and 26 groups. This included 268 records with review flags. Offline Chrome exercised 93 metric selections and 22 full or filtered CSV exports with 48,684 data cells. A separate workbook reader checked 44,313 cells on 13 sheets. Tests also cover short historical headers, UTF-16LE, CSV quoting, missing counters and repeated local times. Calculations are checked again on reopening. Only the original file can confirm a recorded digest.

The separate [Windows sampler](field-guide.md#check-workstation-pressure) uses local memory and process counters. It provides the memory layout and a subset of the desktop fields. The tests paired clocks by [Windows performance time](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-perfrawdata) because the two providers' wall clocks could differ. In four five-interval tests on Windows 11, the software matched 8,960 process pairs and left four unmatched. The memory reading preceded its process endpoint by approximately 90–106 ms. A separate reader compared all 41,752 workbook data cells and the browser checked 900 clock table cells in standalone and combined views. Each of the four PowerShell versions also reopened every version's capture. The tests do not establish that Defender caused a stall. The sampler does not probe foreground windows, hook the desktop compositor, record GPU or hardware performance counters, collect dumps or install a watcher.

## Local response records

The pinned [MDE Troubleshooter log view](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L2772-L2778) reads the most recent 100 channel events. Its [beta log view](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-Troubleshooter-Beta.ps1#L2764-L2770) reads 50. The comparison ran those two read-only queries and projections on the same local Windows channel with stable record boundaries. An independent query restricted to IDs 1116–1119 checked every retained record number and event ID against the response history. All four PowerShell runtimes returned the full reference set. The unfiltered 50- and 100-record windows included only subsets. A dedicated response history and a general event viewer serve different questions.

The [response review](field-guide.md#response-history) adds separate service and threat views, record-level links, error and chronology checks and local workbook export. Synthetic tests include repeated events, unsigned error conversion, service flags, clocks, incomplete providers, identifiers above the browser integer precision limit and malformed saved reports. No peer GUI, corrective action or quarantine operation ran. This comparison measures coverage of retained response records on one Windows system.

Threat activity links each summary to cases with complete threat identifiers. Tests cover two distinct 64-bit identifiers that round to the same JavaScript number, mixed active flags, duplicate service records, repeated events, missing IDs and backdated results. In a separate Windows snapshot, 859 individual comparisons agreed with the original service and event queries. An independent calculation reproduced every grouped field and the offline CSV. Each of four PowerShell versions produced a workbook matching all 1,778 checked cells. These tests establish how the report represents Windows records. They cannot establish whether a file ran or whether a device is clean.

## Assessment history and scope comparisons

The comparison used the [period and queue calculations](https://github.com/nathanmcnulty/defender-reporting/blob/2310f8d002d0289453fc9d2860fc120cb6ceac96/templates/dashboard/87-review-workflows.js), device identity, date and activity rules and non-date filters from the pinned revision. The reference ran offline with synthetic rows and a substitute update title. This exercise covers the calculations below. It excludes title formatting, live tenant collection, hosting and distribution.

On 4,637 assessment rows, 345 devices and 4,238 installations, the reference and the [saved period review](field-guide.md#compare-saved-assessment-periods) agreed on 1,409 newly observed, 714 continuing, 284 reappeared, 412 absent with later device activity and 675 absent without enough follow-up. Seven scopes gave 63 matching totals. Six queue selections per scope gave 8,353 ordered entries and 50,118 matching identity, date and signal fields per runtime. Offline Chrome reproduced all 42 selections from the generated reports. A separate reader checked 240,247 workbook cells in a two-report sample per runtime.

| Synthetic findings | Reference queue | Reference period comparison | Local full CSV and period comparison |
| ---: | ---: | ---: | ---: |
| 4,000 | 4,000 | 4,000 | 4,000 |
| 4,001 | Limit | 4,001 | 4,001 |
| 20,000 | Limit | 20,000 | 20,000 |
| 20,001 | Limit | Limit | 20,001 |

The reference returned no queue or comparison result beyond its respective limit. These limits apply to these two functions. The local scale test used 15,000 synthetic devices and 525,000 findings in a 271,031,250-byte decoded export. After four smaller runs, the importer wrote JSON, HTML with 120 detail rows per table, and a complete 525,000-row CSV in 15.0 to 16.6 seconds across four Windows PowerShell runtimes. Every output identity and source row was checked. The larger run had no reference timing. This is a local capacity measurement.

The reference treated the [inventory status](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-inventory) values `EOS Version` and `EOS Software` as unflagged without a date. The local review separates both from upcoming support changes and withholds conflicting status. A separate day-by-day calculation used 58,947 shuffled observations in both orders with grace periods of 0, 1, 7, 30 and 365 days. Across four runtimes, 401,304 exported entries and 17,080 daily values agreed with that calculation.

### Saved hunting coverage

The [current revision](https://github.com/nathanmcnulty/defender-reporting/tree/4fd23310c765129d6c5b27b2caae3a4fbeeb3ee5) retained the same period comparison script. The following checks used this revision's [saved test exports](https://github.com/nathanmcnulty/defender-reporting/tree/4fd23310c765129d6c5b27b2caae3a4fbeeb3ee5/tests/fixtures) and two [record type and inventory key functions](https://github.com/nathanmcnulty/defender-reporting/blob/4fd23310c765129d6c5b27b2caae3a4fbeeb3ee5/src/powershell/Shared/Stores/MachineStore.ps1#L1646-L1717).

Both the two daily files and the compressed current and prior rows yielded the same findings, devices, actions, inventory and daily counts. Each matched the two advisory rows. The separate empty hunting export contributed zero rows. The test read complete rows directly and did not rebuild the upstream database from its reference files.

| Local test | Result |
| --- | --- |
| Synthetic record types against the upstream function | 4,608 of 4,608 agreed. Each class had 1,536 rows. |
| Support joins against a separate expected list | 1,107 applied, 310 unmatched and 119 later. 276 installations had ended support. |
| Device and advisory coverage | 1,200 matches each. No account or advisory text in the report. |
| Two products with a vertical bar in different fields | The upstream key function returned one identical key. The local join kept the tuples separate. |

The upstream functions ran in PowerShell 7.7. The local checks used Windows PowerShell 5.1 and PowerShell 7.4, 7.6 and 7.7. They covered original and reopened HTML, CSV and workbook output. The collision test concerns the key function alone. No tenant, live hunting query, identity reporting or hosted workflow was tested.

## Preference and update evidence

The [Troubleshooter file hashing check](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L1198-L1214) ran against simulated read-only registry calls. Each branch was absent, zero or one. Of the nine combinations, the reference reported enabled for each of the three with zero under policy and for a local zero with policy absent. The local reader separates the two DWORDs from the Defender preference. It reports conflicting registry readings explicitly. With three possible preference readings for each registry pair, all 27 assessments matched the expected result in each of four PowerShell runtimes. The [documented setting](https://learn.microsoft.com/windows/client-management/mdm/defender-csp#configurationenablefilehashcomputation) uses zero for disabled.

The same Windows 11 computer exposed 141 preferences to Windows PowerShell 5.1 and PowerShell 7.4, 7.6 and 7.7. Comparing the earlier JSON fingerprints directly across editions produced 20 differences from serialization alone, covering 16 nulls and four intervals. The [typed reader](field-guide.md#preference-history) matched an independent digest calculation for all 141 fields in each runtime. Each compared the same four files with no spurious changes across 423 adjacent comparisons.

An older guard series spanned a Windows platform and intelligence update. The first interval showed three additional preference names and one boolean change. The next interval showed none. An independent query matched all 47 selected Defender and Windows Update records in each runtime. The guard files recorded only bookmark numbers. This supports a sequence of observations and does not identify a policy owner. Synthetic checks additionally covered a one-tick discrepancy at either bookmark, a missing interior record, a daylight-saving boundary and a failed provider. No live policy or update command was used for this comparison.

## Windows Firewall rule inventory

The comparison isolated the [Troubleshooter rule joins](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L3579-L3605) and [list filters](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L1922-L1961). Both readers received the same saved rule, port and application tables. The Windows sample contained 657 rules from each local store. A synthetic sample added 576 rules with reordered filter tables.

In Windows PowerShell 5.1 and PowerShell 7, all nine shared fields agreed for all 1,890 rule observations per edition. Each input used 432 combinations of display name or program text, action, enabled state, direction and explicit profile. All 2,592 selections agreed in order. Across both editions this covered 90,768 selected rows including repetitions. The browser checks compared downloaded records with the same selections. An empty selection disables export.

A second synthetic set contained eight rules with five incomplete or ambiguous joins. The reference assigned a default or used the last matching entry. The [local reader](field-guide.md#windows-firewall-rule-inventory) identified all five partial rows and withheld the affected fields. It also distinguishes a missing observation from a different recorded value, and a single comma-containing interface name from two separate interfaces.

A separate Windows provider check queried all six associated filter types for every rule in both stores. All 7,884 associations matched the local joins. A later four-runtime capture read 14 tables per run, with 1,314 rule rows, 657 paired identifiers and no partial matches on this computer. The earlier saved sample and the synthetic ambiguity checks are separate observations.

## Windows Firewall traffic

The [Troubleshooter log reader](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L3644-L3660) and its [filter logic](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L2106-L2128) ran in isolation in Windows PowerShell 5.1 and PowerShell 7. The [local reader](field-guide.md#windows-firewall-traffic) matched all ten shared fields on 1,200 synthetic traffic lines and a fixed Windows sample of 18,319 traffic lines in each edition. The Windows sample also contained 13 loss markers. The local reader keeps these out of traffic totals.

All 144 combinations of action, protocol, direction and address text returned the same ordered selections in each edition. The checks compared the selected rows, including Chrome CSV downloads. Reordering the field declarations and alternating tabs with repeated spaces introduced a deliberate format variation. The reference returned 600 records and none matched all ten fields. The local reader followed the headers and recovered all 1,200 records. This variation tests robustness outside the normal Windows layout.

The parser timing used the same saved Windows sample. The reference received prepared data lines and the local reader received the decoded text, including headers. File I/O, digest calculation, compilation, presentation and export were outside the timed interval. Two warm-ups preceded nine alternating measurements per reader. Local medians on this PC were as follows.

| PowerShell edition | Troubleshooter reader | Local reader |
| --- | ---: | ---: |
| Windows PowerShell 5.1 | 1,172 ms | 210 ms |
| PowerShell 7 | 369 ms | 245 ms |

The full reports also underwent separate live checks. Each of four overlapping snapshots matched its own byte prefix, SHA-256 digest, independent field projection and browser CSV. The two combined snapshots also matched the preview row by row. The standalone redacted HTML and workbook omitted the original device name, file name, digest, addresses and times. These checks cover saved evidence and local reads only. No firewall setting changed as part of the tests.

## Linux diagnostic exports

The [Microsoft Linux performance guide](https://learn.microsoft.com/en-us/defender-endpoint/linux-support-perf) supplied six example inputs covering real-time statistics, both hot-source modes in text and JSON, and eBPF. Both Windows PowerShell 5.1 and PowerShell 7 returned the listed paths, counts, explicit scan times and syscall IDs. The two event formats are separate snapshots. Counts from different examples need not match.

For the comparison with the [Linux Troubleshooter](https://github.com/v3rtho/MDE-Troubleshooter-for-Linux/blob/ae80f69a16347c2f76562e6ae01a675b83ab47ee/MDE-Troubleshooter-Linux.sh#L488-L594), only its original capture, escaping and HTML export functions ran in Bash on Windows. The commands supplied synthetic saved data. No sensor, administration or configuration code ran. The larger HTML report carried five measurements, one malformed response and one explicit failure. Both PowerShell editions imported 36,020 source records and 3,000 syscall records, preserved both unavailable outcomes, and kept all seven step positions. An independent check compared source data, rankings, grouped and full CSV, and both workbook exports. The browser ran offline.

The peer retains command text. This importer separates the rankings, checks the recorded sums, preserves partial coverage, and exports searchable rows with step numbers. Its typed view discards unrecognised text. The original file remains the record of that content. Linux host collection, performance and behaviour under active sensor changes remain untested here.

## Published component versions

The comparison used the [MDE Troubleshooter release parsing code](https://github.com/v3rtho/MDE-troubleshooter/blob/0bc9956c21d0c82b9e87cc1978f386d47e6c2598/MDE-troubleshooter.ps1#L1152-L1193) in isolation. Its parsers read saved Microsoft release notes and the updates page. The new reader used the updates page alone. Both returned the same platform, engine and security intelligence numbers in Windows PowerShell 5.1 and PowerShell 7. A second check compared the component readings in two measured runs and one diagnostic snapshot per edition. All 18 decisions agreed across the command, offline HTML export and workbook. The peer's GUI, update actions, policies and network probes were outside this test.

Each reference preserves its read time, the page's displayed release time and a digest. A newer published intelligence release appeared during testing. The [version checks](field-guide.md#check-defender-versions) distinguish changes between the measured runs from differences against a later publication. Neither comparison establishes a need for a policy change.

## Direct reader comparison

The offline comparison used the [JetBrains ETL reader](https://github.com/JetBrains/defender_performance_tool/blob/d86785ebdedc77dd62739b3ca711412307fc0afa/src/DefenderPerformanceTool/EtwListener.cs) and its TraceEvent 3.1.16 dependency. Its file mode and this project's native reader ran in the same .NET 8 Release process. Both read the same local ETL on each trial. The trial measured reader creation through delivery of the completed requests. It excluded generating the fixture, matching outputs, UI rendering, PowerShell compilation and report export. Each test used four warm-up pairs followed by 24 measured pairs with alternating order.

| Input | Equality check on every trial | Native median | Reference median |
| --- | --- | ---: | ---: |
| Synthetic ETL with interleaved requests | 2,000 of 2,000 | 2.65 ms | 5.65 ms |
| Recorded Windows workload | 1,786 of 1,786 | 25.27 ms | 35.11 ms |

The check compared multisets of full file path, process leaf name and duration in 100 ns ticks. The synthetic fixture used a dedicated provider and a test-only reader binding. A separate Windows Event Log reader verified event timestamps and activity IDs. The recorded workload had one unmatched stop. An independent check recomputed the interval union, overlap, peak and percentiles. The native reader was faster in all 24 measured pairs on each input on this PC. Timings on another machine may differ. The measurements do not rank full applications, assess the cost of live capture or establish a change in workload speed.

## Multi-recording CSV comparison

The [batch command](field-guide.md#compare-saved-etl-recordings) reads complete matched distributions within explicit limits. The comparison used the pinned JetBrains, xancatos and michael-hawker exporters linked above. Each ran the original `EtlBatchExporter.ExportCsvAsync` and ETL listener on the same five local Windows recordings. All three returned the same 8,635 matched requests. The xancatos comparison retained native paths. The other two used matching local volume assignments. All 35 shared values per exporter matched, including leaders, times and filenames. This comparison covers those fixtures. Pairing rules, rounding at exact midpoints and spreadsheet protection can produce different outputs on others.

The native reader preserves the SHA-256, file order, original file keys and the mappings used. It also reports unmatched stops, pending starts, concurrency, percentiles and named and omitted work. An independent event reader verified 1,026 retained rankings across the two path modes. The offline dashboard and workbook reader check the totals and reject inconsistent saved labels. File hashes identify inputs. They do not authenticate a report.

| Exporter used for comparison | Branch median | Reference median | Faster branch runs |
| --- | ---: | ---: | ---: |
| JetBrains | 135.84 ms | 274.53 ms | 24/24 |
| xancatos | 136.02 ms | 186.84 ms | 24/24 |
| michael-hawker | 140.15 ms | 276.83 ms | 24/24 |

Each row used a single .NET 8 Release process, four warm-up pairs and 24 measured pairs with alternating order. The branch replayed up to three inputs together, hashed each recording, ranked the top 20 per dimension, checked the evidence and wrote a rounded CSV. The reference ran its own export routine. The harness compared the CSV values after each trial. The timings exclude PowerShell startup and command handling, path checks, additional reports, rendering and output comparisons. The earlier sequential reader had a slower median than xancatos. These measurements describe a five-file export on this PC. Single-file speed, interactive response and other hardware can differ.

The Windows picker supports file selection, local file drops and reordering before replay. The tests used in-process Windows Forms drag, button and keyboard events on hidden controls. They did not exercise Explorer or the operating system file chooser.

In separate PowerShell command trials, one and three readers produced byte-identical full and rounded CSVs in every measured pair across Windows PowerShell 5.1 and PowerShell 7.4, 7.6 and 7.7. Mixed batches included repeated recordings and an unreadable input. Independent synthetic checks covered 768 inputs across six ranking depths, including a 76,800-row report, exact time values beyond the JavaScript safe integer range, the two-million-pair boundary and all three collector limits. These capacity cases did not record two million live requests.

## Native scan rankings on the same recordings

The [scan breakdown](field-guide.md#explore-native-rankings) adds nested rankings, exact scan clocks and links to secondary operations. The comparison used five saved ETLs from the same Windows 11 PC. We reproduced the read-only Performance Analyzer queries in the pinned projects. The comparison excludes their setup, UI, scan loops and policy actions.

| Reference | Queries reproduced |
| --- | --- |
| [MDAV troubleshooting](https://github.com/BrandonMiyazaki/DefenderForEndpoint_MDAV_PerformanceAnalyzer_Scripts/tree/c68df2ce32ee3f7c299c28ef330f6e100ef76c2e) | Top three processes, scans and paths, five files per process, overview |
| [Performance Analyzer logs](https://github.com/sudheerroy/Defender--Performance-Analyzer-logs-/tree/223f37633400cba2fcc1466220cd86288a58c8b3) | Top ten files, extensions, processes and scans in one query |
| [Workstation forensics](https://github.com/LZong-tw/workstation-forensics/tree/cde25e16bcee0be9f9ae7be0083065877e0dc19f) | Separate top 25 files, extensions, processes and scans |
| [CsCmdLine](https://github.com/citelao/CsCmdLine/tree/b5974e75ad4b9e231120ed28ad85512a584cd2f7) | Top ten files, ten scans for the first file, ten processes per file with ten scans per process |

- Thirteen scopes on five traces yielded 65 PowerShell results per output format on both Windows PowerShell 5.1 and PowerShell 7.7. The wider queries matched the 7,845 values present in the narrower raw results. Each individual scan had a duration. The group count and group total duration fields used in the workstation script were absent on all 125 top scan rows.
- The module re-imported all 65 raw reports on each of four PowerShell runtimes. Separate ETL tests used a top limit of 25, ten nested groups, ten scan examples and three path levels. Eight additional cases included duration filtering, one-level and empty results. The cross-check followed each parent and position, including repeated labels.
- Standard replay retained 3,456 groups and 13,455 scan appearances. Direct platform replay retained 3,804 groups and 15,463 appearances, including 348 additional folder-by-extension groups. All 24,192 common group values and 121,095 common scan values agreed after normalizing missing reason text. Additional appearances can represent the same operation.
- On this platform, 691 common entries carried a caller token of `-1`. The two PowerShell hosts differed in whether they derived image names for those entries. Direct replay kept the token, separate scanned-process IDs and 595 secondary activities with their timing. The PowerShell reader instead supplied 543 comments derived from the underlying activity records.
- Both readers preserve each query’s duplicate-start warning count. The dashboard and workbook verify timing bounds, feasible medians, group relationships and example coverage. These structural checks cannot prove a report was never tampered with. Compare the input hash and rerun a trusted recording when provenance matters.

PowerShell 5.1, 7.4, 7.6 and 7.7 ran the synthetic checks and generated offline Chrome and workbook exports. The platform-specific comparison depends on the active Microsoft binary and the recordings. It establishes feature coverage for the four query sets, without comparing full product runtimes or protection quality.

## File operations on the same input

The offline comparison used the [AvProfiler aggregator](https://github.com/trucule/ETDucky.AvProfiler/blob/b91b4af542bb73b48736eb5c49a52703d02bd9c6/Services/HotEntryAggregator.cs), [v1 exporter](https://github.com/trucule/ETDucky.AvProfiler/blob/b91b4af542bb73b48736eb5c49a52703d02bd9c6/Services/ResultExporter.cs), associated model types and the original excess-time calculation. The fixture used its JSON writer with synthetic paths, mixed case, missing fields, four status classes, six operation types and calibration values of 112, 22, 17 and 42 microseconds for create, read, write and delete. The reference's collector, probing and recommendation code did not run.

| Input | Reader median | Reference median | Reader faster | Median bytes allocated here / reference |
| --- | ---: | ---: | ---: | ---: |
| 16,000 operations | 44.18 ms | 56.75 ms | 11/16 | 16,339,344 / 35,328,096 |
| 100,000 operations | 274.95 ms | 315.98 ms | 13/16 | 105,410,356 / 221,411,264 |

In a single .NET 8 Release process, four warm-up pairs preceded sixteen measured pairs in alternating order. Each path opened the same JSON, loaded raw events and recalculated the top 25 directories, processes and extensions and the positive latency excess. This reader also checked the supplied summary and computed file and operation rankings. Key, count, sum, integer mean, nearest-rank P95 and weighted ratio matched for all 57 shared groups on every trial. The measurement excluded input generation, hashing, cross-checks, PowerShell and rendering. Allocation figures use the managed bytes allocated on that thread during the operation, which differ from peak memory.

A separate check matched every raw record and 234 aggregate rows per input at a group limit of 100. Fractional means preserved additional precision in all 57 shared groups. The larger fixture totalled 78,879,948 µs and included 1,613 errors, 1,158 warnings and 1,887 missing paths. Offline Chrome exported every operation, all error rows and 16,808 operations for the largest group by summed time. The combined workbook for the 16,000-row inputs from both shells matched 523,372 cells. Another fixture supplied 10,000 rows per source ranking. Both shells verified all 30,000 groups even when the displayed limit was two per dimension. Redaction preserved all 100,000 operations and used distinct aliases for the 79,721 nonempty file names. These measurements describe the synthetic replay. They do not measure an AV slowdown.

A separate Windows validation captured a mixed eight-second workload in two simultaneously active, read-only sessions. File events and scan requests each covered all 155 generated files. All 11,029 file completions went through the same pinned upstream aggregation and export code with this machine's measured reference. All 39 shared groups agreed on keys, counts, sums, integer means, P95 and weighted ratios. A separate calculation verified all 144 displayed groups, including the additional file and operation dimensions. The upstream live collector did not run. The two event sources had different scopes. Their totals are not interchangeable. Neither session reported buffer or event loss, and both closed.

After adding in-session process identification, a separate Windows PowerShell run matched all 213 generated files to both providers. Process names were verified for 12,677 of 12,686 operations. The remaining nine kept their PIDs without an unverified label. The pinned aggregator matched all 43 shared groups. Offline Chrome exported every operation, all 277 error statuses and the largest operation group of 3,662 rows.

The joined recording uses two event sources. A third, separate engine session observed the same workload to test timing sensitivity. In one complete example the generator created 129 files. Both sources saw all of them. The file window kept 7,802 operations including 172 requests with explicit stream syntax. Both engine sessions produced 266 intervals for those retained paths, but their independently stamped endpoints differed. The joined recording found 671 concurrent operations and the separate session found 670. A ten-microsecond sensitivity check included the one disputed operation. Independent interval arithmetic reproduced all counts and covered ticks for each recording. All 43 shared groups agreed with the pinned file aggregator. The identified and redacted dashboards exported all operation links without a network request.

A synthetic stress check used 100,000 positive operations and 100,000 overlapping scans of one file. It checked the counts and covered ticks of every resulting row. The cumulative interval index counted 10 billion intersections and 15 billion covered operation ticks without enumerating every combination. This tests the join algorithm only.

## Defender Watch history on the same input

The pinned [collector projection](https://github.com/theTd/defender-watch/blob/6eb62489a850ace4c550f5baa816856578b24ccf/collector/collector.ps1) converted a Windows recording and the project's public fixture in Windows PowerShell 5.1 and PowerShell 7. The test used labelled example times and 121 generated CPU readings. No upstream collector service was installed. Both imports preserved all 436 observations and 420 distinct subjects. The two sources reported 60.0165968 seconds across roots and 59.7472348 seconds in the paths they listed.

The [reference viewer](https://github.com/theTd/defender-watch/blob/6eb62489a850ace4c550f5baa816856578b24ccf/web/defender-core.js) supplied the comparison. For each edition, offline Chrome exported all four rankings at depths 2 through 6 over two ranges. All 2,700 shared rows agreed on item, count, duration, maximum and share. All 1,350 path rates agreed. The exports also retained 15 unlabelled rows across those selections. Both complete-history CPU decisions matched. Two isolated high readings five minutes apart would have triggered the reference alert. This viewer marked that interval as insufficient.

A separate generated week comprised 3,360 windows, 561,120 measurements and 120,960 processor samples. Independent calculations matched every time series total, per-window CPU mean and peak, all sample decisions and 1,857 episodes. The full and aliased dashboards opened with networking off. The ranking measurements below used the same generated input in memory and alternated the order for 12 measured pairs per range after four warmups. Each pass produced all four tables at depth four.

| Range | Shared rows per pass | Reference median | This reader median | Lower elapsed time |
| --- | ---: | ---: | ---: | ---: |
| 15 minutes | 217 | 2.67 ms | 0.54 ms | 12 / 12 |
| 6 hours | 331 | 15.16 ms | 0.93 ms | 12 / 12 |
| All 7 days | 331 | 454.75 ms | 3.70 ms | 12 / 12 |

These timings exclude file import, collection, browser drawing and interactive details. The reference traverses window lists and checks its exclusion flags against an empty configuration. This reader searches pre-indexed series and calculates the selected rollups. It does not import the peer's exclusion settings. Results apply to this fixture, runtime and machine.

### Live Windows recording series

Two further runs paired the local mixed workload generator with two ten-second Windows recordings each. The native reader and the original window projection read the same four retained ETLs. SHA-256 digests agreed before and after each replay. All 562 source measurements, 71 CPU observations and 2,027 shared ranking rows passed independent checks. The browser paused on search, resumed to the completed dashboard and opened the aliased view offline. Reopening the window and CPU folders reproduced the same series, clocks and totals after matching source IDs by digest.

| PowerShell | Files seen / generated | Matching measured records | Matching skipped records | Distinct files with a measured record | Shared ranking rows |
| --- | ---: | ---: | ---: | ---: | ---: |
| 5.1 | 286 / 286 | 414 | 79 | 272 | 1,065 |
| 7 | 290 / 290 | 381 | 204 | 274 | 962 |

Some generated files had only skipped records. The test matched exact file paths within the generator's recorded interval. These observations cannot establish the cost of the same workload without protection. The independent replays checked the window projection. The peer’s scheduler and notifications were outside the comparison.

## Service records on the same input

The pinned [defender-parser MPLog reader](https://github.com/Cyber-Experts/defender-parser/blob/fa49cecd5695234c625a82d250595df284d821bb/lib/defender/mplog.ts) processed the same five UTF-16 files as the service index. The test ran the TypeScript text and MPLog readers in Node with a numeric Windows file-time conversion in place of the separate utility import. It exercised the saved-file parser, excluding the application and quarantine modules. The comparison used line positions, contiguous spans, clock readings and selected scalar fields. Neither reader's load time represents the speed of an antivirus scan.

- All 138,636 shared record positions, spans and millisecond clock readings agreed in both Windows shells. This included when a time or zone was absent. All 35,026 records with named reference types matched their corresponding categories.
- Of 103,610 entries marked “other” in the reference, the service index assigned 103,593 to message families. These include 42,644 skipped-scan records and 6,527 device-control messages. A family label is a parsing decision, never proof that an operation succeeded.
- Across 177,308 physical lines, the index retained 162,468 records including blank lines. It classified another 22,901 nonblank lines outside the reference entries. The index left 17 timestamped messages and 173 other fragments unclassified. It identified one interrupted block.
- The scalar comparison matched 154,503 shared values. A separate check against the input lines verified 116,583 additional values. The checks included all 19,136 process impact records, all 97 five-part version inventories and counters for three cache families in 114 real-time performance blocks. Raw paths, arguments and unrestricted field values were outside the comparison.
- A disconnected browser checked 230,949 CSV rows per shell across full and filtered views, a JSON reload and the source and category tables. An independent workbook check matched 1,999,540 cells. Synthetic tests cover all 26 named reference families, timestamps with nine fractional digits, clipped blocks, corrupt input, duplicate suppression and rejected edits. Coverage on these inputs does not guarantee coverage on other builds or languages.

A separate in-memory timing run alternated the readers over all five files, with two initial passes followed by 12 measured pairs per shell. The service index included source hashing on every pass. The TypeScript harness checked the input digest once before timing. The table excludes disk access, application startup and report generation. The first call includes the service reader's on-demand compilation. The original code had already been loaded in Node. The service index was faster in each of the 24 warm pairs and slower on both first calls.

| Service index host | First call, service index / Node | Warm median, service index / Node |
| --- | ---: | ---: |
| PowerShell 7 | 1,617 / 874 ms | 291 / 864 ms |
| Windows PowerShell 5.1 | 1,379 / 773 ms | 715 / 936 ms |

## Developer operations on Windows

The [Corbett project](https://github.com/corbett-npo/defender-performance/tree/d8662723b35506bbc49738c9cdbe7d9dca0507c6) ran twice from its original .NET 8 source in separate private temporary directories. Each run reported five averages for 50 iterations. We checked its computer and CPU fields, privilege, real-time protection, on-access protection and behavior monitoring against separate local reads.

A second .NET 8 experiment checked the return values of the project's five partial-name lookups with the same DLL suffixes. All 250 returned null on the tested runtime. Full framework identities resolved the expected name and public key token in 250 of 250 attempts. This result is specific to the tested runtime. The [partial-name API](https://learn.microsoft.com/en-us/dotnet/api/system.reflection.assembly.loadwithpartialname) is obsolete. The project's assembly average therefore cannot establish successful loading or provide a speed baseline for verified binds.

[Measure developer operations](field-guide.md#measure-developer-operations) checks each file round trip, assembly binding and fixed command result. Two 50-cycle runs in each of four PowerShell versions produced 3,600 checked intervals, with the same five aggregate categories and individual assembly distributions. Independent calculations from counter ticks verified every summary and each comparison. Offline CSV and workbook reads covered the raw observations. The tests detected altered identities, incomplete outcomes, inconsistent counters, invalid boundaries and reversed clocks. The original and revised commands ran separately, so differences in absolute speed cannot be attributed to either project or to a protection setting.

## Build steps from two published sources

The [Meteor project](https://github.com/ayewo/meteor-windows-performance/tree/0eb69677dc2d29a720800ebb839f5608fe0d39a0) includes separate [Unix](https://github.com/ayewo/meteor-windows-performance/blob/0eb69677dc2d29a720800ebb839f5608fe0d39a0/linux/timings.csv) and [Windows](https://github.com/ayewo/meteor-windows-performance/blob/0eb69677dc2d29a720800ebb839f5608fe0d39a0/windows/timings.csv) files. We verified their Git blob identities and recomputed every duration from source timestamps. The Unix durations agree with the rounded README table. The Windows file uses a version-pinned install command and its measurements differ from that table. There is no protection-state field in either file.

| Time in seconds | Unix file | Windows file |
| --- | ---: | ---: |
| Five commands | 228.422889 | 626.990318 |
| Between commands | 0.319878 | 30.869155 |
| Total span | 228.742766 | 657.859473 |
| Four matching commands | 209.285964 | 508.505510 |

The [step comparison](field-guide.md#compare-build-steps) includes only positions two through five in the matched total. The first step has different text. These are elapsed times on different systems and dates. They cannot establish a protection-related slowdown or a performance advantage for either tool.

All four PowerShell versions imported the files in both orders and the Windows file alone. Per version, independent checks covered 480 report values, 687 workbook cells, 572 exported CSV cells and 25 browser detail views. A separate 4,096-step test produced 3,080 exact matches, 504 changed commands and 28,672 missing steps across 64 runs. The reader refused a 4,097th step. An ordered in-memory sequence with three operations and twelve passes per runtime matched all 144 time intervals to a separate trial log. Recording lifecycle tests used a stand-in. The peer's cloud deployment, package installation and policy scripts did not run.

## Timed launches with Windows recording

The [CsCmdLine sample](https://github.com/citelao/CsCmdLine/tree/b5974e75ad4b9e231120ed28ad85512a584cd2f7) times a .NET executable and inspects three native scan rankings. On a Windows 11 PC we published the original source for self-contained x64 .NET 9 with Native AOT disabled. The four combinations of trimming and ReadyToRun used separate directories. The four application hosts had the same digest, while the managed entry assemblies differed. All 518 file hashes stayed unchanged during the experiment. Windows [Native AOT build prerequisites](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/?tabs=windows) were unavailable, so these results cover managed builds only.

Each build ran six times in rotating order with no warm-ups. All 24 invocations exited successfully with the expected greeting. A separate collector bracketed each launch with precise UTC observations and a high-resolution counter inside a single Defender performance recording. Each timed interval included the sample's `Measure-Command` call. The table uses the enclosing counter, expressed in milliseconds.

| Self-contained build | First launch (ms) | Median of five repeats (ms) |
| --- | ---: | ---: |
| Neither option | 218.54 | 112.61 |
| Trimmed | 312.26 | 227.14 |
| ReadyToRun | 182.53 | 89.99 |
| Both options | 258.02 | 85.92 |

The [trial view](field-guide.md#link-trials-to-scan-requests) matched all 24 windows when reading the ETL and a separate raw scan export. A direct event read matched all 97 real-time requests on time, duration and paths. The full native ranking had eight additional process and on-demand entries. The reference's three file and process drill-down queries were also checked on the same recording.

| Scan list on that recording | All time intersections | Related trial windows | Related measured / skipped intersections |
| --- | ---: | ---: | ---: |
| Longest 10 individual requests | 9 | 5 | 5 / 1 |
| All 105 individual requests | 78 | 22 | 5 / 18 |

These two list limits are a separate sensitivity test. They differ from the reference's top ten **files** query. The 23 related intersections matched the target file, the target as requesting process or a file in its output directory. Their measured intervals covered 203.50 ms in total after clipping and merging within each trial. Skipped requests covered 15.69 ms. No shortening of application latency follows from these numbers. First observation does not establish a cold cache.

The raw and ETL imports, saved report recalculation, offline tables, filters, CSVs and workbook cells were checked in four PowerShell versions. The single-command recorder was separately exercised with a simulated trace and an actual native stderr warning. It still needs an end-to-end live test on a suitable Windows host. Mixed recording modes prevented a favorable timing, CPU or review decision even with a non-overlapping 20% drop in median time.

## Developer folders and process costs

The test used CheckDevHealth's [folder and process aggregation](https://github.com/marcpems/CheckDevHealth/blob/5d8fe848ddf19ca3f6b292b105cda4d992ed68e2/src/CheckDevHealth/Services/DefenderHotspot/DefenderHotspotService.cs#L136-L194), [name classifier](https://github.com/marcpems/CheckDevHealth/blob/5d8fe848ddf19ca3f6b292b105cda4d992ed68e2/src/CheckDevHealth/Services/DefenderHotspot/DefenderHotspotClassifier.cs), data models and tick conversion in isolation. No collector, settings operation or installer from the reference ran. An independent calculation grouped inputs using Windows directory components, literal matches and integer ticks.

| Check | Result |
| --- | --- |
| 174 generated recordings with 16,608 file and 6,090 process rows | Same names, scan counts and times on all 3,822 shared folders and 6,090 process groups. Another 330 folders remained visible past the reference's first 25 per report. |
| Ordinary cases | All 7,080 comparable rows agreed on both labels and list flags. |
| Deliberate boundary cases | The reference tagged 192 similarly named sibling directories and missed 176 markers. It also reported 192 literal prefix matches without a directory boundary. The local reader matched the independently specified results. |
| Browser parity | 337,524 values agreed on the generated reports. A separate set of 282 cases included all 59 folder and 127 executable markers, unsupported expressions, malformed numbers and missing evidence. |

On 16 saved Windows 11 reports, 1,600 file rows and 214 process rows reconciled to their respective durations. Totals and counts agreed on the 100 common folders and 156 common processes. Eight shared groups received additional workload hints. The reference also emitted 12 folder and 58 process results for labels that could not establish a parent or executable. The local view retained the underlying 94 rows separately, including process references, PowerShell labels and placeholders. These reports supplied no comparable exclusion lists. Literal matches were tested on the generated data only. For each of Windows PowerShell 5.1 and PowerShell 7, a separate reader checked 23,554 cells and an offline browser checked 8,268 exported fields from the saved reports.

## Capacity across recorded workers

The comparison used [Defender Perf Analyzer's resource calculation](https://github.com/guykru/Defender-Perf-Analyzer/blob/cc3605cc64159d25335c3a758a2d35922cda98db/DefenderPerfAnalyzer-GUI.ps1#L1910-L2096) and its display helpers. The fixture supplied matched aggregate counters to that routine and the corresponding 6,480 raw samples to this project's [fleet analysis](field-guide.md#compare-recorded-workers). It covered 144 workers, seven workload groups, 51,840 process family observations and three missing inputs.

All 144 decisions agreed at the 15% warning level, including 113 warnings. Each shell passed 85,262 checks against the reference's published precision and 7,200 independent checks from raw values. The reference rounds some chart heights to integers. The check kept those display values separate from the underlying shares.

| Shell | Reference calculation | Local calculation |
| --- | ---: | ---: |
| Windows PowerShell 5.1 | 2,953.76 ms | 570.41 ms |
| PowerShell 7 | 1,434.91 ms | 465.92 ms |

These are medians of five warm, alternating in-memory runs on one Windows 11 PC. The two functions start from different representations and produce different supporting detail. Times exclude collection, reading, rendering and export. They cannot establish a collection speed or a capacity limit for a remote estate.

An independent set of 480 generated Windows intervals exercised 8,647 process observations and 52,758 checks per shell, including changing process IDs, churn, gaps, resets and clock conflicts. Two 30-second local recordings retained 58 paired readings across 26,842 observed process instances. Two group totals conflicted with the host totals and were withheld. The raw and redacted dashboards passed 43,135 exported value checks.

A second fixture used 1,024 saved workers with 64 repeated short names across 16 domains, six readings each and three missing files. Both shells reported all 800 expected warnings. A separate reader checked 750,836 workbook cells per shell and the offline browser checked 486,554 CSV fields per shell. The end-to-end import, analysis, HTML, manifest and workbook run took 37.35 seconds in Windows PowerShell 5.1 and 41.70 seconds in PowerShell 7. Earlier runs with the original worksheet routing took 147.53 and 61.59 seconds respectively. These are individual timings on that PC. A separate fixture with 126 populated sheet types yielded byte-identical XML before and after the routing change.

## Host impact on identical numbers

The comparison used the pinned [Windows](https://github.com/Tsora-Pop/DefenderAV-PerformanceAutoAssess/blob/deea253fd4decbe0b8e31e79afa48116837bc7fd/Defender-AutoAssess.ps1#L1016-L1118) and [macOS](https://github.com/Tsora-Pop/DefenderAV-PerformanceAutoAssess/blob/deea253fd4decbe0b8e31e79afa48116837bc7fd/defender-autoassess-mac.sh#L751-L829) decision functions. Only the arithmetic and formatting routines ran against generated numbers. A local JavaScript harness supplied the macOS routine with in-memory records. This does not exercise a macOS collector, apply an exclusion or establish a real-world performance gain.

| Input | Cases | Result |
| --- | ---: | --- |
| CPU and memory grid | 995 | Same outcomes in both projects |
| Varying thresholds | 640 | Same outcomes in both projects |
| Near the cutoffs | 124 | 73 agreed. Rounding before comparison changed 51 decisions in each reference routine. |

Independent integer arithmetic in thousandths of a point specified the expected outcomes. The local PowerShell and browser functions matched all 1,759 cases. In 20 of the 51 differences the reference returned worse where exact arithmetic gave better, in 16 it returned worse within the tolerance, and in 15 it returned better within the tolerance. For example, a RAM rise of 4.999 points is below a five-point limit. A displayed value rounded to 5.00 can obscure that distinction.

A separate calibration on Windows 11 used four local compress, decompress and digest checks of the same 8 MiB input per iteration. Two matched runs each in Windows PowerShell 5.1 and PowerShell 7 gave 48 timed repetitions and 48 paired CPU and RAM readings. Coverage ranged from 94.005% to 95.669%. All four used a warm-up. Neither comparison gave a directional elapsed-time result or a material host change at the default thresholds. The independent check verified 808 values across the saved evidence, spreadsheets and offline browser exports. Protection remained enabled. The [field guide](field-guide.md#compare-the-task-and-the-host) describes the evidence requirements.

A second stress test generated 500 varied windows with 14,603 readings. Windows PowerShell, PowerShell 7 and browser logic agreed on 57,556 fields. Of those windows, 262 met the evidence requirements. A warm, in-memory 100,000-reading calculation took 0.41 seconds on Windows PowerShell and 0.28 seconds on PowerShell 7 on the test PC. These single measurements exclude JSON loading, reader compilation and export. They compare two local implementations of the same calculation and do not measure other products.

### macOS host and process counters

Two [AutoAssess arithmetic routines](https://github.com/Tsora-Pop/DefenderAV-PerformanceAutoAssess/blob/deea253fd4decbe0b8e31e79afa48116837bc7fd/defender-autoassess-mac.sh#L288-L343) ran in isolation on 300 generated sample pairs. The shared fields agreed within the reference's published precision on 960 ordinary readings and 170 comparable readings in partial cases. The new reader also matched 1,800 independent checks per PowerShell edition tested against these cases. No Mac endpoint was queried.

The reference returned another 70 values that this reader withheld. Forty paired missing host fields with earlier output or used a single host frame. Thirty used process counters after an ID was reused, a counter reset or a process disappeared. The new [reader](field-guide.md#inspect-macos-process-intervals) preserves the distinction between absent data and a measured zero. Browser and spreadsheet tests verify the interval and process counts.

## Windows Device Control

The comparison used the [pinned JavaScript policy reader](https://github.com/gegoameric/device-control-analyzer/blob/ca68b2568d60e309691076c47f530d3f4d6a7a24/server.js) on local synthetic XML. The server and file upload routes never ran. The same nine files went through Windows PowerShell 5.1 and PowerShell 7.6. Chrome reopened each saved report offline. Each edition passed 4,869 exported row checks, including filtered traces. A separate workbook reader verified 7,168 cells across three inputs.

- On 6,069 shared cases, the two readers agreed on 485,520 group membership checks and 291,312 rule scope checks. These are repeated combinations of 17 vendors, 17 products, seven identifier formats and three XML encodings. Each scenario supplied a removable media device. A separate expectation for each access bit matched 42,483 decisions, including 336 scenarios where the reference returned one mixed result.
- Another 252 cases targeted open vendor or product fields, negative match modes, an explicit device class and a group with a name. Of the 1,260 comparable group checks, 567 agreed and 693 differed. The differences were 252 open halves, 378 negative-mode checks and 63 cases where a group title was treated as a descriptor. The local results matched the test expectations derived from [Microsoft's documented group and entry semantics](https://learn.microsoft.com/en-us/defender-endpoint/device-control-policies). Neither implementation was tested against an applied Windows policy.
- On the same Node process, the local preview was faster on all 26 paired trials at both 64 rules and 256 rules. The one-rule case varied, with 14 of 26 faster. These trials compare repeated requests. The local preview operates on imported rows and the reference analyzes XML anew. Loading a policy and building the HTML are separate costs.

The projection separates audit options from access decisions and leaves incompatible or incomplete evidence unresolved. It never tests a physical device or infers group membership from the reviewing PC.

## SQLite journal structure

The deep archive pass follows the [SQLite WAL format](https://www.sqlite.org/fileformat2.html#walformat) and [wal-index format](https://www.sqlite.org/walformat.html). A separate binary reader checked the rolling checksums, companion headers and page references in one private journal and eight generated by SQLite. The fixtures covered page sizes from 512 to 65,536 bytes, including a 7,344-frame file with a second page-map block. The independent reader, SQLite's checkpoint counts for the generated files, and both Windows shells agreed. All 8,394 frames and page references matched. The private file had 1,001 frames, 243 commit markers and 33 distinct pages.

The synthetic vectors in `tests/Test-ArchiveJournals.ps1` also exercise both checksum byte orders, incomplete and corrupted frames, uncommitted tails, older and mismatched indexes, digest mismatches and invalid page sizes. The workbook check verified 617 cells. Each offline browser run checked 378 exported cells including JSON reload. These structural checks leave the main database and page content uninterpreted.

## Operational exports on the same input

On two local exports totalling 204,774 lines, the [Defender Toolbox event converter](https://github.com/typicaldao/Defender-Toolbox/blob/9793fd41a0c3a1bfece517787e8a40bb9aa363f5/Convert-MpOperationalEventLogTxt.ps1) returned unknown identifiers for the UTF-16LE file without a byte order mark and stopped on the backup's opening separator. The new reader indexed both original files in Windows PowerShell 5.1 and PowerShell 7. It retained 15,715 headers, including two end fragments, a damaged separator and one malformed execution field. Of the clocks, 6,346 admitted two calendar dates. The index preserves that ambiguity.

A second comparison used marked UTF-16LE copies with the leading separator and incomplete trailing header removed, a final separator supplied, and US culture for the original converter. All 15,712 identifiable reference events matched in order by ID, severity and wall time, ignoring the offset added by the reviewing computer. The index also found two platform-update headers with no separate detail fields. A separate reader checked 116,147 measurements directly against the original text. Of these, 116,144 matched fields exposed by the converter, one appeared in its description and two came from the platform updates.

All 3,718 old and new sides of the 1,859 configuration events matched the source text and reference fields. The new reader compared 1,420 numeric and ten version changes at matching keys. It also distinguishes different keys, omitted payloads and blank sides. These are historical observations. The competing output includes raw descriptions, identities and paths deliberately omitted here. The browser checks covered 37,329 rows per shell including filters and JSON reload. An independent reader verified 305,781 workbook cells. Synthetic coverage is in `tests/Test-OperationalLog.ps1`.

### Configuration history and exclusion sources

The shorter registry field view previously stopped after the first 1,000 observations in the current export. The same files yielded 1,151 registry fields in the current copy and 2,297 in the backup. All 3,448 matched the source member, event and field line in the detailed index. Eleven setting names were withheld. The 3,718 sides in the full index include blanks and other forms without a registry field. The reader keeps ambiguous dates and distinguishes the two copies. Across Windows PowerShell 5.1 and PowerShell 7.4, 7.6 and 7.7, an independent reader checked 34,480 field values and 7,436 header values per shell. The browser checked 83,386 CSV values per shell. The workbook check covered 359,369 cells per shell.

The same files provided no visible exclusion entries. A separate generated archive supplied 124 entries, 910 observations and 15 policy arrays across paths, processes, extensions, addresses and ASR-only exceptions. Of 288 policy items, 258 matched an effective member in the same record, 15 were unlisted and 15 unreadable. Each shell matched all 10,920 observation fields and 90 policy counts and positions. The offline checks covered 32,852 browser CSV values and 18,433 workbook cells per shell. This establishes behavior on generated lists. It cannot establish the controlling policy on a managed endpoint.

`tests/Test-ChangeHistory.ps1` and `tests/Test-ExclusionTrail.ps1` cover damaged headers, duplicate backups, incomplete scopes, unsupported items and altered source links. [The field guide](field-guide.md#find-the-source-of-a-recorded-change) explains how to follow the links.

### Timing the two event readers

A seven-round local trial alternated the two readers on the same marked copies in PowerShell 7. Both wrote their own expanded JSON. The first call took 1,680 ms locally and 15,971 ms in Toolbox. The next six medians were 429 and 13,164 ms respectively. The local reader was faster in each round on this PC. Its restricted output used 6.95 MB against 13.07 MB for Toolbox. These times exclude archive extraction, the legacy summary and dashboard generation.

## Registry exports on the same input

Both Windows shells read a private 2,965-line MPRegistry export. The pinned [Defender Toolbox converter](https://github.com/typicaldao/Defender-Toolbox/blob/9793fd41a0c3a1bfece517787e8a40bb9aa363f5/Convert-MpRegistrytxtToJson.ps1) emitted 1,960 leaves. Of those, 1,945 matched a source key, name and value after trimming trailing spaces and treating null markers as empty. The other 15 were truncated nested objects. The new index preserved 2,070 typed positions, including 125 without such a match. A separate reader checked every line, key location and stored number. All 1,230 shared numbers agreed. Two more were readable directly. The index deliberately omits string and binary payloads and withheld a further 134 numbers behind private labels. The Toolbox output includes values omitted here.

The paired configuration had 508 settings. All 378 comparable numbers under effective policy agreed. In other Defender stores, 90 agreed and four differed. Those differences do not establish which policy controls the machine. Independent checks covered 38,791 workbook cells and 4,871 browser rows per shell including filtered exports. Synthetic checks in `tests/Test-Registry.ps1` cover damaged input, hidden labels, scope ambiguity, duplicates, integer boundaries and altered reports.

An alternating local timing trial included reading that one registry file and writing each converter's own JSON, with modules loaded and the source digest available to verify. It excluded effective configuration, archive handling and dashboard generation. The first call included compilation of the local reader. The local reader was faster on the first and all 12 warm runs per shell. The formats differ in depth, whitespace, encoding and retained data. This observation applies to this file and computer only.

| Shell | First, local / Toolbox | Warm median, local / Toolbox |
| --- | ---: | ---: |
| PowerShell 7 | 963 / 2,195 ms | 39 / 1,559 ms |
| Windows PowerShell 5.1 | 1,006 / 2,336 ms | 57 / 1,998 ms |

## Command logs on the same input

The pinned [Defender Toolbox command reader](https://github.com/typicaldao/Defender-Toolbox/blob/9793fd41a0c3a1bfece517787e8a40bb9aa363f5/Read-MpCmdRunLog.ps1) read the same five saved logs in both Windows shells. It needed a matching process culture for each log, including German day and month abbreviations for March. This comparison matched timestamps as written, excluding offsets inferred on the reviewing computer. The local reader handled both languages in one pass without a locale change.

Across 401,436 lines, all 28,467 recorded commands agreed on verb, option names, wall-clock start and end, detail-line count, severity and explicit return code. This included 34,079 named options, 988 blocks with error markers, 211 recorded returns and six end markers appended to another line. No argument values were compared. The 1,532 error and warning lines were checked against their source and parent identifiers.

A second comparison used [defender-parser's text and command readers](https://github.com/Cyber-Experts/defender-parser/blob/fa49cecd5695234c625a82d250595df284d821bb/lib/defender/mpcmdrun.ts). All 28,467 header positions agreed. Its narrower categories classified 4,057 verbs separately from “other” and interpreted 33 starts and 28 ends in this bilingual input. The new reader recognised all 28,467 verbs and both clock labels in each block. This comparison covered verb categories and parsed clocks. The original viewer can also show unrestricted command lines.

The combined import matched the six source logs in the separate cabinet, including 85 signature updates. Each shell's offline browser checks covered 33,323 CSV rows including filters and a JSON reload. An independent workbook reader verified 776,847 cells. These tests cover the observed records and the synthetic edge cases in `tests/Test-CommandLog.ps1`. They cannot establish that an operation changed the device.

An alternating timing trial measured the readers directly after module import. The first call used the 33-command log. The five-file totals include that call and one read per remaining file. Six more reads of the small log supplied the warm medians. The standalone reader compiles on first use, which made it slower on the first small input in both shells. Ten of eleven measured reads per shell were faster on this PC. Timings exclude dashboards and export.

| Shell | First small input, new / Toolbox | Warm small median, new / Toolbox | Five-file total, new / Toolbox |
| --- | ---: | ---: | ---: |
| PowerShell 7 | 847 / 440 ms | 5.33 / 353.85 ms | 1.83 / 64.72 s |
| Windows PowerShell 5.1 | 771 / 564 ms | 5.67 / 435.50 ms | 2.40 / 235.93 s |

## Signature updates on the same input

The pinned [Defender Toolbox signature reader](https://github.com/typicaldao/Defender-Toolbox/blob/9793fd41a0c3a1bfece517787e8a40bb9aa363f5/Read-MpSigStubLog.ps1) and this reader processed the same saved UTF-16 log in two Windows shells. The 6,006 input lines contained 85 attempts. An independent comparison checked 5,595 shared values in each shell, including timestamps, version pairs, identifiers, flags and recorded package digests. The private comparison enabled log context to check source locations. No differences were found in those values. The default import produced the same structured observations and omitted the 597 private context lines.

The new history covered 765 component observations, 664 file operations and 173 before/after pairs. Three pairs were outside the reference reader's two delta categories. Each of those three was checked against its original line. Synthetic tests include contradictory statuses, truncation, duplicate sources and a downgrade. They cannot establish how every localized or historical log format behaves.

| Reader timing on this PC | New reader median | Toolbox median | First call, new / Toolbox |
| --- | ---: | ---: | ---: |
| Windows PowerShell 5.1 | 32.46 ms | 16,797.19 ms | 340.69 / 17,475.92 ms |
| PowerShell 7 | 15.05 ms | 4,047.78 ms | 678.35 / 7,980.90 ms |

Each shell ran an initial pair and six more pairs in alternating order. Reader calls included the original script's internal work with console output discarded and this reader's source hash check and private context. Every pair agreed on 340 selected fields. The new reader had a lower elapsed time in each measured pair. File caching, runtime compilation and the two implementations' output structures affect the result. HTML, workbook and CAB extraction were outside this timing. Separate browser checks covered filtered CSV exports including focused attempts. Workbook validation covered 98,006 cells across four reports.

## Saved advisory conversion

For a direct comparison, use [the upstream NVD exporter](https://github.com/nathanmcnulty/defender-reporting/blob/2310f8d002d0289453fc9d2860fc120cb6ceac96/src/powershell/Shared/Enrichment/NvdExport.ps1) with its local helper functions. The test isolated the record converter and its five dependencies from the pinned source. It exercised no collector or tenant code. The same 1,200 synthetic advisory records included multiple rating versions, primary and secondary sources, scores of zero, 53 unscored entries, multilingual descriptions and CISA dates. Eleven fields were checked per record.

| Check | Result on this PC |
| --- | --- |
| Read the converter's gzip cache | 13,200 of 13,200 normalized field values agreed |
| Read the original NVD-format input | 12,913 values agreed. All 287 other values were v2 severity labels present on the metric and missing from the converter's output. Each matched the original source. |
| Read both files together | 1,200 duplicate rows reconciled, zero conflicts, original inventory scores unchanged |
| Offline browser | Every advisory and inventory row in the exported CSV agreed with the report. The differing-score filter returned 1,136 rows. |

For the conversion timing, both paths used the same uncompressed local JSON file and PowerShell 7 process. The reference read the JSON as text, parsed it and projected all records with the upstream functions. Defender 2.0 streamed the file, hashed it, projected the same records and attached ratings to an already loaded inventory. The comparison excluded startup, inventory preparation, file verification between trials and report rendering. Two warm-up pairs preceded twelve measured pairs in alternating order. Median times were 127.78 ms here and 1,182.56 ms for the reference on this PC. All twelve pairs produced the same field comparison. This result is specific to local conversion and the fixture.

An additional check used a saved [NIST data feed](https://nvd.nist.gov/vuln/data-feeds) and its matching META file. Its decoded size was 40,766,882 bytes. A synthetic inventory covering every identifier produced 7,186 scored, 1,241 unscored and 89 rejected records in both Windows PowerShell 5.1 and PowerShell 7. A separate reader checked the dates, codes, rating selection, scores and inventory linkage. Offline Chrome exported all 8,516 records and the filtered subsets. This test used public reference data and synthetic device names. It provides no evidence about the exposure of any actual device or tenant.

A separate 122,358,967-byte synthetic feed exercised the streaming reader in both shells. Of 31,200 records, only the 1,200 inventory identifiers were retained. All output rows agreed with the smaller fixture and the report contained none of the unrelated advisory text. A separate gzip check used 850 generated inputs in each shell. Both accepted all 90 valid inputs, matched the decoded digests and rejected the remaining 760 damaged, concatenated or extended inputs. Additional tests cover malformed JSON, unpaired Unicode escapes, invalid score precision, inconsistent file links, tied ratings and disputed text.

## Checks using the same recording

For a paired comparison, archive [the upstream revision](https://github.com/mbhmirc/ms-defender/tree/444cddf16f73edfbf2ef884dea85dae63516688e) and the revision under test. Import the same local ETL with each module in separate PowerShell processes. Hold the input hash, shell, `-TopN 20`, `-Nested 3` and recording duration constant. Measure the import including both report files after loading the module. Warm up each version, alternate execution order and keep the individual observations.

The Windows comparison used 16 pairs after warm-up. Every pair matched the five ranked tables and all 20 scan identities. Compare the earlier rounded times to a tolerance of 0.005 ms. This branch also retains the input digest, coverage, classification and interval statistics. The revision with measured-only rankings and indexed extension evidence took a median 1,470.25 ms versus 1,480.38 ms upstream. It was faster in seven of the sixteen pairs. The median of the paired differences was 9.32 ms slower. The timing ranges overlap, so the results do not establish an overall speed improvement. This measures report generation on one machine. It cannot measure application speed or the effect of a policy change.

For a separate stress test of extension matching, each of 160 synthetic scans had two comments. Some scans were skipped or had unknown status. Without nested attribution, the earlier implementation parsed each comment again for every extension. The new index parses comments once. Two warm-up pairs preceded ten measured pairs in alternating order in one PowerShell process. All 1,600 rows agreed on every pre-existing field, including the folder evidence. Median processing time fell from 3,797.01 ms to 109.04 ms. This result applies to that fallback step alone.

### Repeated queries with the signed platform reader

The [local replay command](field-guide.md#replay-and-verify-a-recording) can use either the PowerShell cmdlet or the installed signed Microsoft reader. This comparison measured the import and both output files in a loaded module at revision `be80150`. Each setting used one initial pair and 12 further pairs on the same saved Windows 11 recording. The order alternated. The input digest stayed fixed. The two readers share a Microsoft component, so agreement is a check of the projections and calculations. It cannot establish independent detection accuracy.

| Shell | Rows in replay | First cmdlet call, ms | First platform call, ms | Cmdlet median after warm-up, ms | Platform median after warm-up, ms | Median paired saving, ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| PowerShell 7.7 | 20 | 1,615.47 | 2,873.65 | 825.51 | 646.51 | 180.20 |
| PowerShell 7.7 | 1,819 | 5,469.16 | 4,377.65 | 2,067.36 | 954.23 | 1,117.94 |
| Windows PowerShell 5.1 | 20 | 2,628.01 | 2,239.60 | 985.45 | 669.99 | 319.61 |
| Windows PowerShell 5.1 | 1,819 | 10,536.48 | 2,943.07 | 8,487.67 | 1,378.12 | 7,100.28 |

The 20-row case used `-TopN 20 -Nested 3 -ScanLimit 20`. The wider case used `-TopN 100 -Nested 10 -ScanLimit 50000`. The signed reader finished sooner in all 48 warm pairs. The first small query on PowerShell 7.7 took longer with the signed reader. This is a result for repeated queries on one machine. Neither execution time nor capture overhead generalises to all workloads.

Across five saved recordings and 14 query configurations on each of four PowerShell versions, checks covered 1,981 ranking rows, 641 ranked contexts, 272 extension groups and 9,150 requests per version. Of those requests, 8,680 included a caller ID. The remaining requests included 22 with only a target ID and 448 with neither ID. The dashboard preserves those roles and leaves an unknown caller unassigned.

### Reproducing saved generator evidence

Four Windows 11 captures included mixed, native and PowerShell loads plus a separate mixed workload with a requested custom scan. The deeper replay retained 7,190 requests. Of those, 5,539 met the generated-file, measured-state and timing criteria. A separate count of 381 matches came from the initial rankings. They overlap the deeper results. The sum of distinct files per run was 3,449. The four reports attributed 3,062 matches to the path of that run's helper.

The [saved-run verifier](windows-validation.md#recheck-the-recorded-observations) compares the original audit, inventory, recording hash, replay and investigation. On the four runs it checked 1,180,724 JSON fields. Filtering a report in offline Chrome preserved every source rank across 12,729 full and filtered observations per PowerShell version. An independent workbook reader checked 1,737,925 data positions on 172 sheets per version, including 1,476,603 stored cells and expected blanks. Those were exports of the same four recordings. They represent four workloads, regardless of how many times the reader or dashboard was exercised.

The original 77-file workload run used an earlier saved EICAR pair. A separate 10-file run recorded a fresh pair. All four shells rejected 16 altered copies of the event-only evidence, including a substituted response, a one-tick timing change, a mismatched report header and a contradictory protection summary. Each altered copy had a newly calculated manifest. An intact manifest identifies file contents, while the separate replay checks whether the observations agree.

### Direct DefenderLens comparison

The test isolated the two report calls and JSON conversion from the pinned [DefenderLens collector](https://github.com/Cyb5r4Gene/DefenderLens/blob/1288e53d3c07822a6f1d5ede09c276b6171300d4/DefenderLens-Collector.ps1). They ran against a saved Windows ETL with synthetic session labels. No third-party live recording or setup code ran. A separate offline browser check used the [viewer's normalization, naming, duration and relative-cost functions](https://github.com/Cyb5r4Gene/DefenderLens/blob/1288e53d3c07822a6f1d5ede09c276b6171300d4/DefenderLens.html) from the same commit.

- Windows PowerShell 5.1 and PowerShell 7 each produced 20 process, 20 file, 20 extension and 1,000 individual rows. Each import matched all 80 ranked items at `-TopN 20`, 240 supplied aggregate statistics and all 1,000 scan records. The checks included relative bands, duration, scan counts, source times, reasons and absent fields. Eleven scans lacked a path and 22 lacked a process ID.
- Nineteen process entries had a path. The reference name function returned six labels on these exports. The importer used all nineteen paths and marked the remaining item unknown. The reference viewer renders its first 200 scan rows. The new table pages, filters and exports all 1,000. Offline CSV comparison matched the full selection and all 979 low-relative-cost scans. A combined workbook was checked across 31,628 data cells.
- A separate [Microsoft raw-format](https://learn.microsoft.com/en-us/defender-endpoint/tune-performance-defender-antivirus) comparison included path rankings. The raw import and direct ETL replay agreed on all 100 ranked records, including 320 supplied statistics in 100 ns units. The longer ETL query returned 1,819 scans, of which 1,244 were measured and 575 skipped. Use the same sample limit when comparing distributions. Formatted local dates cannot establish an exact recording clock.

A separate synthetic boundary test reads 100,000 scan rows, including 80,000 measured and 20,000 skipped. It checks every path, process, state, offset and duration, recomputes overlapping intervals and checks filtered CSV in offline Chrome. The importer refuses a 100,001st scan, an input over 64 MiB and combined sections exceeding 110,000 entries. The small regression fixtures exercise sparse fields, nested values, late timestamps, contradictory counts and null slots.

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
| Ubuntu | CI runs the offline fixtures, the sample dashboard and 93 of the 105 offline test scripts under PowerShell 7, including the mdatp and Linux export readers on synthetic data.  The other twelve need Windows facilities.  No Defender agent, sensor or host collection. |
| macOS | CI reads native process samples for four seconds, writes the live page and reimports the journal.  It checks the sample count, that the live page holds parseable sample data and that the history page exists.  No browser opens either page.  No Defender agent installation or settings changes. |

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

The [Client Analyzer package](https://learn.microsoft.com/en-us/defender-endpoint/overview-client-analyzer) reviewed had SHA-256 `139dc66c7dbe52b04ee94ee3b61f5d531f8323c1bc09cd61413d7bdd9ed3c2e5`.  The static package test checked 20 option mappings across 42 spellings against the actual Windows parameter declarations.  To reproduce with a local copy of the Microsoft tool ZIP, run `.\tests\Test-AnalyzerPackage.ps1 -Path .\MDEClientAnalyzer.zip -CheckComponentFields`.  Archive tests use simulated results patterned on the script and report stylesheet, native cabinets and a Windows counter log where supported.  The test suite does not run the optional Microsoft collectors.  There is no tenant-sourced Client Analyzer result ZIP in this repository.

The tests use realistic synthetic input where deployed services are unavailable.  MDE policy assignments, effective ownership, remote cleanup and scale require a separate representative environment.  No real-world speedup is inferred from the example build timings.

### Nested setting sources on the same input

On a Windows 11 PC, the saved settings member from a Defender support cabinet contained 508 setting records. The independent reader compared the raw JSON with the dashboard input from Windows PowerShell 5.1 and PowerShell 7.4, 7.6 and 7.7. Each import retained 185 entries in `pol` across 176 settings. Of 94 comparable values, 90 agreed with their own setting record and four differed. Five of the 94 belonged to names with multiple scopes. The reader made no global projection for those names. The other 91 entries were text or arrays outside the comparison rules.

Of 32 `impactedBy` fields, 28 linked to another setting, one was a self reference and three were unresolved. The reader kept 944 trace positions with 938 recognised labels and six withheld values. Per shell, checks covered 11,239 nested fields, 2,032 source fields, 17,738 CSV values, 12 detail views, five viewport widths and 21,783 workbook cells. These are repeated reads of the same evidence. The snapshot did not include an effective exclusion list. Individual entry labels and competing stores were tested separately with synthetic data.

On 15 December 2026 both links on [Microsoft’s Windows Client Analyzer page](https://learn.microsoft.com/en-us/defender-endpoint/run-analyzer-windows) returned the same package digest recorded above. The published and preview URLs therefore supplied one distinct package. All four PowerShell versions verified the 20 aliased parameters and 42 spellings without launching a collector.

The same package declared 63 distinct component fields across 88 literal `Write-Report` calls. The package check compares those pairs of section and field names with the import rules. Nineteen fields are withheld by default. Two older sensor field names remain supported separately. The [component tests](../tests/Test-AnalyzerComponents.ps1) exercise repeated controls, private labels, malformed values, alert retention, registration flags and the shared row limit. The [browser checks](../tests/test_dashboard.py) verify filters, source detail, rejection of altered imports and preservation of the active report.

A separate [sensor identity test](../tests/Test-SensorIdentity.ps1) covers current, onboarding and offboarding records, the two Client Analyzer XML filenames and a tenant mapping. It checks matching and conflicting copies, malformed envelopes, duplicate keys, case differences, absent values, GUID spelling and changes to a saved comparison. The [field guide](field-guide.md#compare-saved-sensor-identities) explains how to interpret the results. No active tenant or sensor policy was queried by this reader.

For a separate synthetic comparison, two XML reports used the 88 component calls found in the reviewed package. They were combined with four registration fields, two current records, two policy records, identical mapping files and a secondary ZIP with contradictory evidence. Each PowerShell version produced 180 component observations, eight identity sources, 20 readings and 15 comparisons. An independent reader checked 1,232 XML values, 140 reading fields and all 15 results. Chrome checks covered eight CSV exports, 2,860 cells, 15 comparison dialogs and five viewport widths. These checks cover saved report processing. They cannot establish how a live tenant or every Analyzer release behaves.

## Reproduce

Run `tests/Invoke-OfflineChecks.ps1` on Windows.  Install the Playwright version listed in the [workflow](../.github/workflows/ci.yml) and run `python tests/test_dashboard.py --fixtures tests/results/ci`.  The default browser channel is Chrome.  The tests accept an absolute browser executable path with `--channel`.  When a dashboard check fails, the test prints the recorded browser errors and saves them with the page HTML and a screenshot in `tests/results/browser`; CI uploads that folder.  On Windows the test stops if the skipped-event or combined firewall fixtures are missing.  Both Python tests refuse to run with `python -O`.  Use an isolated output directory.  The original documents for the 0.2 baseline remain in the [engineering review](engineering-review.md).

The large synthetic test is separate because the importer can require several GiB of memory. It creates a temporary dataset, runs the local module and checks the resulting HTML and CSV in an offline browser. It makes no Defender calls. Use one shell at a time from a session authorised to run the local module. The Python process passes that session's environment to the shell.

```powershell
python tests/test_scan_scale.py --shell powershell.exe
python tests/test_scan_scale.py --shell pwsh.exe
```

The [local Windows checks](windows-validation.md) separate generator activity, timed attribution, scan completion, ordinary EVTX replay and an opt-in EICAR test.  `-RequireAttribution` now requires an inventoried data file inside both time windows and a matching ETL replay.  The CAB structure check generates a new local support archive and compares the import with the original settings.  These live tests keep support files local and separate from CI artifacts.  The legacy lab validation harness changes exclusions and is not part of this test matrix.
