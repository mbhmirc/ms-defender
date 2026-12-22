# Defender performance and support reports · 0.3

Use a private working directory.  An original report can contain personal data, tenant identifiers, application names, security events, paths and policy information.  The examples below use the repository root as the working directory.  Keep the `analysis` and `dashboard` folders beside the scripts.

```powershell
Import-Module .\MSDefender\MSDefender.psd1 -Force
$out = [IO.Directory]::CreateDirectory((Join-Path $env:LOCALAPPDATA 'Defender2\reports')).FullName
```

## Start with the evidence you already have

| Input | Command |
| --- | --- |
| A Defender support cabinet | `Import-MsDefenderSupportBundle -Path .\MpSupportFiles.cab -OutputPath $out` |
| A completed Client Analyzer ZIP | `Import-MsDefenderSupportBundle -Path .\MDEClientAnalyzerResult.zip -OutputPath $out` |
| Saved Defender service log | `Import-MsDefenderSupportBundle -Path .\MPLog-example.log -OutputPath $out` |
| Saved command log | `Import-MsDefenderSupportBundle -Path .\MpCmdRun.log -OutputPath $out` |
| Saved intelligence update log | `Import-MsDefenderSupportBundle -Path .\MpSigStub.log -OutputPath $out` |
| An already extracted directory | `Import-MsDefenderSupportBundle -Path .\Expanded -OutputPath $out` |
| An existing trace or directory of traces on Windows | `Import-MsDefenderRecording -Path .\build.etl -SourceHost Build01 -RecordingSeconds 300 -OutputPath $out` |
| Saved JSON reports | `Invoke-MsDefenderFleet -ReportPath .\before.json,.\after.json -OutputPath $out` |
| Assessment history, devices and installed software | [Compare saved assessment periods](#compare-saved-assessment-periods) |
| Defender vulnerability export shards from one snapshot | `Import-MsDefenderExposure -Path .\devices.csv,.\machines.jsonl.gz -OutputPath $out` |
| An Excel workbook of saved performance reports | `Export-MsDefenderWorkbook -ReportPath .\before.json,.\after.json -OutputPath (Join-Path $out 'review.xlsx')` |

Use the [Client Analyzer result package](https://learn.microsoft.com/en-us/defender-endpoint/run-analyzer-windows) generated on the endpoint.  The Microsoft tool download itself has no collected device evidence.  A bundle import makes no network requests and starts no endpoint recording.  Files are staged in a new temporary directory and removed on exit.  The report shows a SHA-256 digest for an archive.  An optional `-SourceHost` names the source machine.  Leave it blank if unknown.

### Read more than the default event sample

Add `-DeepArchive` to a support import when a limited trace or event log could hide activity. The option makes another pass over staged files. It can take longer and uses more memory. It does not start collection.

- **Deep event index** reads ETL, EVTX and supported MpWpp binary trace headers on Windows. The rows retain time bounds and counts even when a read stops early. Check the read status and ungrouped count. Reaching the end of a stream says nothing about loss before the file was saved.
- **Archive event groups** groups by file, provider ID, event ID and level. A missing provider stays unknown. The reader retains up to 500,000 records and 4,096 groups per file, with archive limits of 2,000,000 records and 16,384 groups. The index omits messages. These counts overlap the trace sample and the event review. Never add them together.
- **SQLite journals** checks staged, nonempty `-wal` members and their same-directory `-shm` companion when available. Choose a journal to see the last verified commit, count of distinct pages and index comparison. The check stops at the first changed salt, invalid page or bad frame checksum. A partial final frame stays outside the verified prefix. `Last commit` requires a matching header, salt, frame checksum, committed database size and page map. `Earlier commit` can reflect collection at different times. `Backfill boundary` flags a checkpoint ending on a frame without a commit marker. When reopening a report, the reader checks that copies agree on the facts established by the same journal or index digest. `Absent` means no staged companion is available. The reader does not open the associated database or expose page contents. Checksums cannot establish authenticity or explain the database's contents.
- **Archive structures** counts filter actions in WFP snapshots and complete diagnostic rowsets in fragmented logs. Configured filter counts do not measure blocked traffic. The length check for opaque 40-character hexadecimal members verifies a framing pattern observed in support files. It cannot determine the format or meaning of the payload.

The inventory still shows what the default reader did. Use the extra tables and the corresponding workbook sheets for the additional pass. A complete index does not establish that every source was collected.

**Support bundle** shows findings and guidance from the structured MDEResults XML, component alerts, selected device registration fields, software inventory, policy metadata, certificate diagnostic counts and a comparison of the reported onboarding organisation IDs.  The comparison identifies which observations agree without copying the identifiers.  The file inventory distinguishes an unsupported source from a source with no reported issues.  Some contents vary by OS, locale, policy and the analyser version.  Guidance in an imported report belongs to the archive's author.  Verify its provenance.

**Diagnostics** includes the original support parser's device control, network protection, scan skips, platform versions, filter drivers and security centre registrations.  The settings table reads both flat configuration files and the actual `settings[]` layout.  Select a source or search by setting, CSP name or registry key.  Numeric and boolean values are shown.  Arbitrary free text outside recognised fields is omitted from this table.  The log reader covers all matching MPLogs and shows up to 500 process estimates.  A log estimate is historical evidence.  It has no direct conversion into milliseconds of ETL scan time.

### Check a saved component

Open **Support bundle → Component health** and filter by area, alert or visibility. Select a setting to see the original member name, SHA-256 and observation number. Two readings can share a field name. For example, the Analyzer uses `DefenderState` for several distinct controls. Keep the setting label with the value when comparing them.

The component table accepts five XML sections and selected join and authentication flags from `dsregcmd.txt`. A shared 5,000-row limit applies across all members. The 5,000-finding limit is separate. Check the inventory for **Truncated**. A full findings table can still have complete component evidence. The report withholds 19 known identity, organisation, proxy, policy and location fields, unfamiliar component names and ambiguous values. It retains a recognised alert even when the value is withheld. The Components worksheet includes these observations and source references.

This projection applies to the component table in newly imported reports. Other content, including filenames, findings, guidance and visible health text, can contain private information. Older reports retain the values originally saved. Keep the original archive and reports local. Reimport to apply current rules. Reopening checks internal consistency against the saved inventory and does not establish who created the archive.

### Compare saved sensor identities

Open **Support bundle → Sensor identity comparisons**. Select a result to inspect the two sets of files, their timestamps, hashes and readings. A directory group number only has meaning within the directory field of this report. Matching group numbers in separate reports have no relationship.

| Evidence | Names read from the archive | Comparisons |
|---|---|---|
| Current and onboarding policy | `RegOnboardedInfoCurrent.Json` and `RegOnboardingInfoPolicy.Json` | Organisation, data region and partner region |
| Offboarding policy | `RegOffboardingInfo.Json` | Organisation only |
| Client Analyzer XML | `MDEClientAnalyzer.xml` or `MDEClientAnalyzerResult.xml` | Organisation, Microsoft Entra directory and service connection point (SCP) directory |
| Tenant mapping | `MdeAadTenantIdMapping.json` | Organisation and directory |

**Match** and **Mismatch** compare reported strings after trimming, folding case and normalising common GUID formats. The comparison accepts short, simple labels as well as GUIDs. **Conflict** means that one side disagrees with itself or that competing mapping files were withheld. **Incomplete** covers malformed inputs, unavailable readings and mixed coverage. **Missing** indicates that a corresponding source or reading was absent. Only an unambiguous comparison of current and onboarding policy organisations can populate the onboarding match flag.

The JSON reader accepts direct records and a single onboarding body supplied as an object or JSON string, up to 4 MiB per file. It rejects duplicate keys, ambiguous wrappers and trailing values. Reopening checks both inventories when present, including member size and UTC timestamp. Readable, byte-identical copies must agree about the same field. Common placeholders and the all-zero GUID do not count as identifiers. The reader skips secondary diagnostic ZIPs and counts byte-identical tenant mappings once. The XML projection links the first component observation to the number of occurrences. Repeated conflicting IDs remain unresolved.

The workbook separates **SensorSources**, **SensorReadings** and **SensorChecks**. This view never writes an onboarding or offboarding policy. The archive can contain stale or unrelated files. Member timestamps are file metadata and cannot establish when a setting took effect. Verify current onboarding and tenant ownership separately.

### Review Operational event exports

Open `MPOperationalEvents.txt` or its `.txt.bak` copy directly. For a support cabinet, directory or ZIP, use `-IncludeOperationalLog` or `-DeepArchive`. The usual Support view still provides the smaller selected history.

```powershell
$review = Import-MsDefenderSupportBundle -Path .\MPOperationalEvents.txt -OutputPath $out
$bundle = Import-MsDefenderSupportBundle -Path .\MpSupportFiles.cab -OutputPath $out -IncludeOperationalLog
```

Open **Operational logs**. Choose an event ID in the summary, then open a record for the original line numbers, source digest, clock, recorded execution context and selected details. **Records to review** counts malformed execution fields, invalid times, repeated recognised labels, broken boundaries and missing sides of a change. It is separate from the event's own severity. Missing, truncated and damaged records should inform the confidence of an investigation.

The reader recognises tab-separated Defender headers. It keeps numeric IDs even for unfamiliar events. A slash-separated date such as `3/4/2026` remains ambiguous. A dotted date such as `3.4.2026` is read day first. The reviewing computer's locale and time zone never fill in those gaps. Health detail times with a Z retain UTC. Dotted compilation dates keep their original field order and use a T between date and time. The value in a measurement such as `2:Priority=7` is 7, on the second line after the header. Check [Microsoft's event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) for definitions of the health and update fields.

**Configuration changes** keeps both sides of each 5007 event together. A change in the same recorded field can show as a number or version comparison. Different fields, blank values, missing labels and repeated labels remain separate. `Defender` denotes the exported HKLM software branch for Defender, `Policies` the corresponding policy branch and `Default` a literal default reference. The process and thread in the event header describe execution context. They cannot establish who requested the change. The export lacks the native record IDs needed to validate a live response.

The index omits free text, machine names, user names and raw payloads. Treat the full report as private. It reads up to 250,000 physical lines per source, 500,000 combined, with an 8,192-character line limit and 512 lines per block including its separator. It stops accepting records at 50,000 headers or after 12 million measurement and setting-path characters. The digest covers all bytes. Look for sampled or failed sources and overlapping backup periods.

### Find the source of a recorded change

Open **Diagnostics** and look under **Configuration change sources**. The first table shows the current and backup exports, their read status and event counts. File digests identify exact copies. Two different files can cover the same period. Counts describe records in the exports and may include the same change more than once.

Filter **Configuration changes** by copy, registry store, side or comparison. Open a setting for its file, digest, event header and physical line. Where a detailed index exists, the report matches on file digest and header line to show both sides. A blank side or a reference to a default value can appear only in the detailed index. Earlier exports with a standalone event number or a labelled event ID can provide registry observations without a detailed pair.

The workbook links `ChangeHistory` to `ChangeEvents` and `ChangeSources` within each input. Positions start at one after the header. Check for withheld names, read errors, long lines and damaged boundaries. Missing evidence cannot establish that settings stayed unchanged.

The registry field view has separate limits of 20,000 headers, 20,000 fields or eight million characters of retained names, file references and entry text. It uses the same source line limits as the detailed index. If either view is incomplete, inspect its own source status.

### Review a Windows Device Control request

Use `Import-MsDefenderPolicy -Format DeviceControl -Path .\rules.xml -GroupPath .\groups.xml -OutputPath $out` for two files from one export. Omit `-GroupPath` for a log with the full XML. The reader accepts raw, once-encoded and twice-encoded group and rule blocks. Different snapshots need separate reports. Keep the report private because policies can include identity and network information.

1. In **Device control**, enter the known device type and properties. A vendor and product pair can be written as `0751_55E0`, `0751:55E0` or `VID_0751&PID_55E0`. Policy descriptors can leave one half open. Select `PrimaryId` to establish which operations apply. The vendor, product, combined field and recognizable USB hardware, instance and device identifiers must agree. The simulator never interprets a typed wildcard as a confirmed device identifier.
2. Open **Additional conditions** for file, network, VPN, print job and identity facts. A supplied SID or object ID can confirm a positive match. An unlisted group stays unknown. The simulator makes no device, directory or network queries.
3. Choose **Check device scope**. **Access by operation** evaluates seven independent Windows access bits. Select an operation to follow the entries behind it. The first matching enforcement entry for a bit wins within a rule. Conflicting rules remain unresolved. **Default allow** and **Default deny** describe a fallback reported with the imported policy. Neither is assumed from this PC.
4. Filter **Device entry evaluation** by operation to see entries skipped by scope, a failed condition or an earlier match. A separate column describes audit options, including suppression. An Allow entry with `Options` 8 (file evidence) or 16 (file information) is evaluated as an ordinary Allow. Download the filtered CSV for the review. Typed scenario values are omitted. Changing a field clears the previous result. Use **Clear properties** to reset the request.

The simulator models a single hypothetical request against saved evidence. The result cannot establish deployment, device state, user memberships, notification delivery or actual access. Reimport the policy to use the simulator with older reports. See [Microsoft's Device Control policy reference](https://learn.microsoft.com/en-us/defender-endpoint/device-control-policies) for entry order, access bits and conditions.

### Compare registry stores

Open a saved `MPRegistry.txt` or `MPRegistry.txt.bak` directly. For a support cabinet or an extracted directory use `-IncludeRegistryIndex` or `-DeepArchive`. Neither reads the live registry.

```powershell
$review = Import-MsDefenderSupportBundle -Path .\MPRegistry.txt -OutputPath $out
$bundle = Import-MsDefenderSupportBundle -Path .\MpSupportFiles.cab -OutputPath $out -IncludeRegistryIndex
```

Open **Registry stores** and select a store in the summary. **Differs** shows numerical differences from the effective configuration in the same import. Open a row to compare both sources, their SHA-256 digests and the reported configuration source. **Setting row** is the one-based index in `CABIntelligence.Settings`. Only a unique label and key within a store can link to a unique configuration row. An explicit `.` is the policy root. An absent key has no scope. A matching label on its own does not prove that the values agree. The comparison cannot attribute a setting to an actor, infer precedence or determine the current policy.

The index retains the recorded type, line and readable numeric values. Integers use decimal strings to preserve 64-bit precision. A pair of decimal and hexadecimal values must agree. Sensitive labels, text payloads and binary data stay out of this index. Other sections of the same private report can still contain paths. For a readable number, choose the original file in the detail panel to verify the digest and original notation locally. No file is opened automatically.

A backup on its own, distinct registry exports, conflicting configuration snapshots and incomplete reads withhold links. Byte-identical files count once. The additional Windows keys are never treated as policy. The limits are 125,000 lines per export, 250,000 combined, 8,192 characters per line and 50,000 typed values. Check the source table for clipped lines and parsing limits.

### Inspect Defender service logs

Open a saved `MPLog`, `MPDetection`, `MPScanSkip` or `MPDeviceControl` file with a `.log` or `.log.bak` extension. Dated names also work. A single supported service log opens in **Service logs**. For a cabinet, directory or ZIP, add `-IncludeServiceLogs`. The wider `-DeepArchive` pass also includes the index.

```powershell
$review = Import-MsDefenderSupportBundle -Path .\MPLog-example.log -OutputPath $out
$bundle = Import-MsDefenderSupportBundle -Path .\MpSupportFiles.cab -OutputPath $out -IncludeServiceLogs
```

Choose a category to filter the record table to that file and type. Each row points to one line or a contiguous block. Use the record panel for the original clock and any structured values. An explicit offset or Z permits a separate UTC time. Nine fractional digits are preserved. A clock without a zone, an invalid date and an absent time remain distinct. A timestamped event can interrupt a multi-line block. Check **Record issues** and the source table before drawing conclusions.

The index handles process estimates, scan skips, filter results, cloud queries, memory scans, service and configuration activity, intelligence versions, detection markers and performance blocks. It retains selected counters as recorded. Repeated cache labels are scoped to NTFS, CSVFS or ReFS, with the first value per label and scope. Recorded reasons or service flags do not describe the current policy. Service records can overlap the skip, impact, update and event views. Never sum their counts as independent operations.

Choose the original file in a record panel to see a bounded excerpt after its SHA-256 digest matches. The browser does not save that text to JSON, workbooks or CSV. Selected sensitive lines are hidden but the excerpt and other report sections can include private paths. A file that the reader could not decode to its end still opens. Lines that contain text that could not be decoded are marked `[U+FFFD]`. Only inspect trusted local files. The picker accepts up to 64 MiB. Byte-identical files contribute once. Different files can still overlap.

The index reads up to 500,000 physical lines per file, one million combined, 8,192 characters per line and 1,024 lines per block. Headers have a nine-line limit. It stops accepting lines once the encoded records reach 24 million characters. Check the source status for a sampled or failed read. A source digest covers all bytes, including unread content.

In JSON, `SupportBundle.ServiceLogs.Entries` stores seven pipe-separated values per record in this order.

| Column | Meaning |
| --- | --- |
| SourceId | Join to the same report's source ID. |
| Line and Span | One-based start and number of physical lines. |
| Kind | Message family, blank line or unclassified content. |
| Stamp | Source clock with its recorded zone, if present. |
| Status | Complete, incomplete, invalid clock or damaged. |
| Metrics | Selected name=value pairs separated by spaces. |

The workbook expands these into **ServiceRecords**, **ServiceGroups** and **ServiceSources**. In the shared source metadata, `Attempts` counts indexed records, `Ignored` counts unclassified records and `WarningLines` counts records with issues. Validation recomputes coverage and totals when reopening a report. It cannot authenticate an edited report or recover missing inputs.

### Review recorded commands

Use `Import-MsDefenderSupportBundle` with a saved `MpCmdRun.log`, `MpCmdRun-*.log`, a `.bak` copy, a support cabinet or an extracted directory. The **Command logs** page links command headers, start and end times, warnings, error lines and explicit HRESULTs. Filter by verb, severity, clock quality, return evidence, status or copy. A command can have several errors. One operation-level count will include that command once. A return code, a warning, an end marker and the effect on the machine are separate observations.

The program name can appear with or without `.exe` and an unquoted path may contain spaces. The reader handles standard English and abbreviated German calendar labels and checks any weekday against the date. Times without a zone remain local to the source. Wall-clock intervals can be distorted by clock changes. Mixed, repeated, reversed and unrecognised timestamps have no duration. A command header, a separator or the end of a member closes any preceding unfinished block. The reader accepts a valid inline end time when the preceding detail lacks a line break.

Select a command for line numbers and a source hash. Choose the exact saved log in the panel to inspect a local excerpt after SHA-256 verification. The browser reads up to 64 MiB from the selected log. It shows at most 1,000 lines up to roughly 128 KiB of text. The command header and selected sensitive lines are withheld. Lines that contain text that could not be decoded are marked `[U+FFFD]`. Other text may still be sensitive. This preview stays out of exports. Close the panel when finished.

Command tables keep known verb and switch names and omit argument values, even with `-IncludeLogContext`. The separate `-RedactionLevel None` option in the cabinet reader can retain a private error excerpt. Keep all source files and reports private. The reader accepts 250,000 lines per command log, one million lines overall, 8,192 characters per line, 50,000 commands and 50,000 signals. Duplicate files contribute once. Different logs can overlap. Unmatched signals remain separate.

### Trace a security intelligence update

Import a saved `MpSigStub.log`, its `.bak` copy, a support bundle or an extracted directory. The **Intelligence updates** view links each attempt to its product, package, installed and target versions, patched files and the original and updated pairs recorded during validation. Select an outcome, then **Focus this attempt** to restrict both the component and package tables. The CSV button exports the filtered rows. Workbook sheets retain source IDs, SHA-256, line numbers and the two failure flags.

```powershell
$history = Import-MsDefenderSupportBundle -Path .\MpSigStub.log -OutputPath $out
$history.HtmlReport
```

**Updated** requires an explicit success message in the validation phase and a complete, consistent time span. **Failed** requires a recorded failure. A zero flag or an end marker alone leaves the result **Unconfirmed**. Missing boundaries or damaged lines can make it **Incomplete**. A contradictory result, repeated field, inconsistent version or package identity can make it **Conflict**. Versions are compared numerically, including downgrades. The workbook and offline viewer check record identities, version relationships, timestamps, outcomes and context flags on reopen. These checks detect inconsistent fields but cannot authenticate a saved report. The recorded file digests describe the log. No package is downloaded or independently verified. These historical details cannot establish current protection.

The reader handles English phase labels, four-part version numbers and UTC markers. Unsupported lines appear in the unclassified count. Up to 100,000 lines per source and 250,000 total, 4,000 attempts, 50,000 file observations and 8,192 characters per line are considered. Byte-identical files contribute once. Different logs can include the same attempt. Each history has a separate source table with coverage details.

By default, the history and its compatibility summary omit command arguments, process strings and package directories. `-IncludeLogContext` explicitly includes selected private lines from signature logs, including raw commands, process identifiers and update locations. Use it only with trusted local storage. This also applies to the HTML, JSON, CSV and workbook. The context limit is 20,000 lines, 4,096 characters per line and 8,388,608 characters in total. Other support evidence can contain sensitive fields even with this option off.

### Replay and verify a recording

Use a private working folder on Windows. The standalone command loads the recording and report code without importing the rest of the module. It never starts a capture or opens a browser.

```powershell
$store = Join-Path $env:LOCALAPPDATA 'Defender2\evidence'
$out = [IO.Directory]::CreateDirectory((Join-Path $env:LOCALAPPDATA 'Defender2\reports')).FullName
$etl = Join-Path $store 'build.etl'
$audit = Join-Path $store 'audit.json'
$deep = .\defender-replay.ps1 -Path $etl -OutputPath $out -TopN 100 -Nested 10 -ScanLimit 50000 -PlatformReader
Import-Module .\MSDefender\MSDefender.psd1 -Force
$linked = Join-MsDefenderTrace -AuditPath $audit -ReplayPath $deep.JsonReport -OutputPath $out
$verify = @{
    ReportPath = $linked.JsonReport
    AuditPath = $audit
    ReplayPath = $deep.JsonReport
    RecordingPath = $etl
}
Test-MsDefenderTrace @verify
```

| Choice | What it does |
| --- | --- |
| Default reader | Uses `Get-MpPerformanceReport`. A good starting point for a single small report. |
| `-PlatformReader` | Uses the signed reader installed with Windows Defender. Reads the summary and rankings in one query. Checks the reader version, reader digest and recording digest. First use includes compilation. Useful for repeated or wide queries. Requires a local ETL up to 2 GiB. |
| `-LocalOnly` on `Import-MsDefenderRecording` | Checks local inputs and keeps outputs outside this checkout and known OneDrive roots on Windows. The standalone command and `-PlatformReader` already apply these checks. |
| `-TopN`, `-Nested` and `-ScanLimit` | Choose the size of the ranking, examples under a group and the separate scan list. The scan limit defaults to `TopN` and can reach 100,000. Lower it if a report exceeds 64 MiB. |
| `-SourceHost` and `-RecordingSeconds` | Supply the original host and requested duration if available. The comparison still checks the recording clock, and a supplied host name cannot authenticate the file. |

**Read the timing first.** A scan starts inside a window when its exact offset reaches the start and is strictly earlier than the end. The trace can begin between milliseconds. A filtered table preserves the original ranks. A scan on the timeline can appear in the initial audit and the deeper replay, so keep those counts separate. A target process ID identifies the scanned process. A missing caller ID remains unknown, even when the target ID is available.

**Check the link.** The verifier reads only the inputs you specify. It rebuilds the digest-linked investigation in memory and checks field names, values, array order and timing. It accepts a different floating-point spelling only if the saved spelling occurs at the corresponding field or replay rank in the original input and both values have the same finite representation. `SourceNumbers` counts those cases. A different exporter may calculate a different result. Keep the original module version with the evidence.

- Add `-RequireInventory` for a generator run. The original audit includes digests of the generated paths. An investigation omits that list. Reopening an investigation can check the visible matches, totals and repeated paths. Rebuilding with the original audit can also check membership of other paths against the list.
- `RecordingChecked` means the named ETL matched the linked SHA-256. The verifier hashes it without decoding it. Run the reader again for an independent interpretation.
- `DigestPinned` means you supplied `-ExpectedSha256` for the investigation. Retain the digest in a separate trusted location when you create the report. Source agreement alone cannot establish authorship.
- A legacy join based on matching ranks has no recording digest in the original audit. It cannot pass this verification. Keep the original audit, replay, investigation and ETL together for future checks.

### Check a saved performance export

Use [Get-MpPerformanceReport](https://learn.microsoft.com/en-us/defender-endpoint/tune-performance-defender-antivirus) on Windows for the original ETL. Keep the raw ticks and full FILETIME values. An ETL replay and a saved report can have different row limits. Compare like-sized samples and check the coverage label before comparing percentages or percentiles.

```powershell
$raw = Get-MpPerformanceReport -Path .\build.etl -Raw -Overview -TopFiles 20 -TopProcesses 20 -TopExtensions 20 -TopPaths 20 -TopScans 1000
ConvertTo-Json -InputObject $raw -Depth 15 | Set-Content -LiteralPath (Join-Path $out 'raw.json') -Encoding UTF8
Import-MsDefenderPerformanceReport -Path (Join-Path $out 'raw.json') -Format DefenderRaw -OutputPath $out
```

- **DefenderRaw** expects integer durations in 100 ns ticks. The time checks cover the actual scan span, any declared boundaries and the duration of a scan with no timestamp. A single scan must fit the declared window. Overlap can make totals and grouped durations larger than that window.
- **DefenderLens** accepts the [1.0 export shape](https://github.com/Cyb5r4Gene/DefenderLens/blob/1288e53d3c07822a6f1d5ede09c276b6171300d4/DefenderLens-Collector.ps1) with durations in milliseconds. Timestamps formatted as local strings do not supply a reliable clock. These rows contribute to duration summaries. Active time and concurrency require a clock.
- For either JSON format the limits are 64 MiB, 100,000 scan entries and 110,000 entries across all ranked sections, including null slots. A recording can span up to ten days. Missing total counts give a sample label. Contradictions between observed rows and independently reported counts give **Count mismatch**. A duplicate-start warning means the provider dropped evidence even when the remaining row counts agree.
- For a Linux or macOS investigation, [review saved activity](#review-linux-activity). These summaries cannot establish Windows ETL timing.

### Review Linux activity

Use existing reports from the [Linux performance diagnostics](https://learn.microsoft.com/en-us/defender-endpoint/linux-support-perf). Keep both the source and output in private local directories. The importer reads saved data and never starts the agent, collects a trace, changes a log level or alters protection.

```powershell
$reports = @(
    Import-MsDefenderPerformanceReport -Format MdatpStatistics -Path .\rtp.json -OutputPath $out
    Import-MsDefenderPerformanceReport -Format MdatpHotFiles -Path .\files.txt -OutputPath $out
    Import-MsDefenderPerformanceReport -Format MdatpHotExecutables -Path .\executables.json -OutputPath $out
    Import-MsDefenderPerformanceReport -Format MdatpEbpf -Path .\ebpf.txt -OutputPath $out
    Import-MsDefenderPerformanceReport -Format MdatpSession -Path .\session.html -OutputPath $out
)
Export-MsDefenderDashboard -ReportPath $reports.JsonReport -OutputPath (Join-Path $out 'activity.html')
Export-MsDefenderWorkbook -ReportPath $reports.JsonReport -OutputPath (Join-Path $out 'activity.xlsx')
```

Open **Activity sources**. The first table in a session shows the outcome for each original step. Use **Session measurement** to switch between successful activity checks. Selecting a ranked path limits the source rows and CSV to that exact group. Paths are case-sensitive. Steps preserve the report's local clock without supplying a time zone. Multiple checks of the same type remain separate.

| Input | Evidence retained |
| --- | --- |
| Real-time statistics | JSON process counters or English six-field text blocks. Only an explicit scan time in nanoseconds contributes to duration. |
| File and executable events | JSON counts for authorizations, notifications and process IDs or text counts from the selected console table. The header's reported total, interval and event rate stay separate from the listed rows. JSON requires the correct source type at import. |
| eBPF | The two English tables for initiator paths and syscall IDs. Each ranking uses its own listed total. A path and a syscall at the same rank have no established connection. |
| [Linux Troubleshooter session](https://github.com/v3rtho/MDE-Troubleshooter-for-Linux/tree/ae80f69a16347c2f76562e6ae01a675b83ab47ee) | HTML from the reviewed exporter. This reads the table of contents and matching cards as inert text. Log level, activity tables, empty outputs, errors, invalid records and unsupported checks are distinguished. Original wrappers, unknown labels and failure messages stay out of the report. |

Single inputs allow up to 64 MiB with at most 50,000 rows per ranking. English console files use `.txt` or `.log`. Session HTML allows up to 16 MiB, 64 checks and 100,000 retained source and syscall rows combined. Each input has a digest. A structurally incomplete session fails the import. A malformed individual measurement is marked **Invalid**. Activity counts cannot establish CPU consumption, wall-clock delay or the safety of a policy change.

In Excel use **Input** and **Step** to join `MdatpSession` with `MdatpSummary`, `MdatpSources`, `MdatpRecords`, `MdatpSyscalls` and `MdatpSyscallRows`. A standalone measurement has no step. Redaction keeps grouped counts and aliases and removes paths, PIDs, dates, log levels, digests and raw rows.

### Read ranked costs

**Impact explorer** keeps two different measures. **Impact** applies fixed duration thresholds. **Relative cost** compares with the most expensive listed item in that category. Above 50% is high, above 20% is medium and the rest are low. When the peak is zero the relative measure stays blank. Items with the same duration share a rank and cumulative share. **Listed share** uses the category's returned rows as the denominator, even after filtering. Summing categories would count overlapping scan work multiple times.

Use **Search all** to search the impact rows, individual scans and extension evidence together. Each table also has its own filters. Search matches recorded values, not field names. The recorded scans table includes all supplied rows and the scan reasons that were available. Relative scan cost uses measured records only. CSV includes every matching row. The calculated mean uses total duration divided by count. The reported minimum, mean, median and maximum retain the source statistics when present. Rounded time values can explain small differences between the means.

To retain collector labels, include `-IncludeSourceContext` with `-Format DefenderLens`. This includes the application, description, platform, version, reported time and per-scan start and end labels in the private report and workbook. The session ID and account fields are omitted. User-entered descriptions can still contain sensitive information. The application label describes the recording session and does not prove which process caused a scan. The labels never supply clock offsets for correlation.

### Trace build costs

Open **Build costs** on a full report with file or process rankings. Select a folder to see which files contribute to it. Inspect the original rows for a process image by selecting its recorded name. Each table supports search, filters and CSV. The reader works from the saved evidence, including reports dropped into the offline dashboard. It never opens a recorded target or changes Defender.

```powershell
$build = Get-MsDefenderBuildProfile -ReportPath .\report.json
$build.Summary
$build.Folders | Select-Object -First 10 Rank,Target,Label,DurationMs,SharePct,Match
$build.Processes | Select-Object -First 10 Rank,Target,Label,Scans,MeanMs
$build.Omitted | Select-Object Kind,Row,Item,DurationMs,Reason
```

- **Time and counts** use one parent per file and one group per recorded image. The same work can appear in both views. Each share uses the grouped time for that category. Equal costs share a rank and cumulative share. Mean time uses the sum of durations divided by the sum of counts. A missing or inconsistent count withholds the group mean.
- **Unassigned time** includes measured costs without usable paths. Process references, PowerShell labels and placeholders remain visible as individual rows. Their shares use unassigned time in the same category. Repeated IDs may belong to different processes. Invalid durations have no rank.
- **Workload hints** use complete directory components or an exact executable name. The closest marker wins, with a longer marker winning a tie. Windows drive and share names fold ASCII case. Absolute POSIX paths retain case. Bare executable names stay separate from full paths. Relative paths, traversal, device paths and unusually deep names cannot establish ordinary parent folders.
- **List evidence** reflects literal entries in a reported list. An ancestor must end at a component boundary. File entries are counted separately from folder entries. A process name match has less context than a complete path. The reader never expands variables or evaluates wildcard expressions. Unresolved expressions and unavailable lists remain distinct. A match cannot establish effective policy, a causal slowdown or the safety of an exclusion.

The private workbook includes **BuildSummary**, **BuildFolders**, **BuildProcesses**, **BuildMembers** and **BuildOmissions** when populated. Join a member to a group using **Input**, **Kind** and **FirstRow**. **Row** numbers start at one in the original performance table, including empty slots. Redacted exports omit these sheets and this dashboard view.

### Read the comparison and workbook

**Compare runs** shows which sections each file supplied. A missing, unreadable or misaligned list cannot establish that an entry was removed. Use **Configuration coverage** and **Reported configuration changes** to distinguish changed values and changed source labels from evidence visible on only one side. Device Control rules, groups, descriptors and entries are separate observations. The workbook **Input** column numbers the reports in command-line order, including repeated hosts with identical time labels. **AsOf** records the exposure snapshot date where available.

### Which Client Analyzer outputs can I investigate?

**Recorded Analyzer options** reads recognised switches from the command-line section of `MDEClientAnalyzer.txt`.  The importer never launches the Analyzer.  No argument values are copied.  Some collections stop before writing the log or contain files from several runs.  The related-file count is based on names.  A processed file can be a sample or a routed cabinet.  **Scenario coverage** groups the files actually present.  Use **File signals** for summary counts and **File inventory** for every member, including empty, unrecognised, oversized and damaged evidence.

The following table covers all 20 aliased parameters and their 42 accepted spellings in Microsoft's Windows package with script version `15Jul2026`.  The [Windows result list](https://learn.microsoft.com/en-us/defender-endpoint/run-analyzer-windows) and [advanced collection reference](https://learn.microsoft.com/en-us/defender-endpoint/data-collection-analyzer) explain the scenarios.  File names are examples.  Options, output and localised field names vary by release and device.

| Recorded options | Evidence to examine | How far the reader goes |
| --- | --- | --- |
| Standard collection | MDEResults XML, registration, installation CSVs, certificate logs, onboarding and offboarding JSON, management policy and EVTX | Findings, guidance as inert text, component fields, registration state, mismatched organisations, policy metadata and event index.  EVTX is limited to 500 records per log and 3,000 overall. |
| `-h` | `FullSenseClient.etl` | Windows event and provider sample.  Use a trace viewer for stacks and timing. |
| `-l` | PerfMon BLG | Up to 600 samples using Import-Counter where available.  On Windows, PowerShell 7 runs the local BLG reader through Windows PowerShell 5.1.  Host and MsMpEng peaks require matching English counter names.  The engine reading here is a sum across cores. |
| `-c`, `-b` | `Procmonlog.pml` or Process Monitor CSV, optional screen recording | PML signature and CSV operation and result counts.  Images and screen recordings remain unopened. |
| `-i`, `-n`, `-w` or `-wfp` | NetTraces, WfpDiag.cab, start and stop netstat, firewall log, ETL, PCAP and PCAPNG | Connection states, firewall actions, XML element and event counts.  Little-endian packet files expose interface, packet and captured-byte totals.  No payload or peer list is reported.  A capture with more than 1,000,000 blocks is marked **Truncated** and its totals are minimums.  The package declares `-n` and `-w` as additional aliases.  Their presence alone does not establish a capture took place. |
| `-a`, `-e`, `-v` | `merged.etl`, `PerfReport.txt`, Defender traces and MpSupportFiles.cab | Inspect the event and provider index and any recorded rankings. For a compatible Defender trace, add `-RecordingMember 'merged.etl' -ScanLimit 50000` to the bundle import on Windows. Use the exact inventory path. General WPR traces may lack Defender scan events. |
| `-t`, `-q` | DLP trace, DLPDiagnosing.log, dlppol.txt, FileEAs.txt | Troubleshooting keywords, reported modes and diagnostic codes.  No inference about actual enforcement on a particular document. |
| `-cfa` | CfaDiags.txt, Defender settings and event channels | Counts of folder references, controlled folder access state and event metadata. |
| `-o`, `-g` or `-Geo` | Connectivity checks, regional results, Schannel, enabled ciphers, URL and proxy logs | Review saved endpoint checks, individual proxy method responses, certificate observations and TLS indicators. A missing method has no result. A recorded 200 response describes the original test. No live URL probes or onboarding scripts are run. |
| `-d`, `-z`, `-k` | Existing dumps and diagnostic logs | Header recognition and size only for dumps.  These options can have serious side effects during collection.  No memory examination, crash or reboot is initiated here. |
| `-r`, `-m` | Execution context and duration options | Presence in the log only.  The actual collection duration cannot be inferred. |

Use **Recorded connectivity tests** and **Proxy method results** to inspect saved results in the [Microsoft connectivity example](https://learn.microsoft.com/en-us/defender-endpoint/verify-connectivity) format. Follow the source member, line and digest when investigating a result. The inventory can include other files from the same package even if the checks are absent. An option name alone cannot establish that its test completed.

For unknown binary members the report gives a SHA-256 digest and a tentative header classification.  It cannot decode proprietary binary records.  Additional CAB members include system build and architecture, update references, USN journal sizing, Windows proxy fields, onboarding state, registry values, mitigations and WFP filters.  For damaged diagerr.xml, diagwrn.xml or wfpstate.xml the **XML text only** fallback counts literal markers.  It never treats them as validated XML records or enforcement actions.  The reader uses a short list of recognised patterns.  A text file with no matching indicators is labelled **Line count only**.  A count of lines containing “error” can include messages such as “no error”.  Check the structured results and source before acting.  The file names, paths, detailed support findings, Defender logs and policy entries are sensitive even when file summaries omit content.

### Trace a setting to its source record

Open **Setting origins** from the evidence menu when a saved `MPSupportEffectiveConfig.json` contains source details. Select the setting name to see its key, policy field, position in the original array, member name and SHA-256. A setting row identifies the corresponding data row in the **Settings** worksheet for that input. The source position still counts unreadable records that were skipped.

- **Reported setting sources** compares the literal `org` and `configuredBy` labels. An unavailable or withheld label cannot establish agreement. Filter by reference state to see `impactedBy` names that resolve to exactly one setting or policy field. Self references and names shared across scopes have separate states. Open a linked setting to inspect its own record.
- **Recorded policy values** keeps each `pol` entry in its original position, including repeated origins. Select **Policy result → Different** to review differences. A comparison uses only the setting value in that same record. Supported pairs are safe integers, booleans or short numeric and boolean strings of the same type. A zero and a false boolean are different types. The reader shows the `mdmFlipValue` marker as recorded and never inverts values. Scoped or conflicting records stay out of the global protection summary.
- **Configuration trace** preserves the order of `tr` entries. The reader displays short `Origin_`, `Flag_` and `Info_` identifiers. Other tokens are withheld. The workbook adds **SettingOrigins**, **PolicyValues** and **SettingTrace**. Each uses the one-based setting row to link to **Settings**.

An observed `proc` field is marked present without copying its contents. Free text and arrays in policy values are withheld. This view cannot identify who assigned a policy, prove which source won or transfer an origin label to individual list members. Compare current management records with [Microsoft's guidance on settings precedence](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-settings). Use the [exclusion evidence](#what-can-be-established-about-an-exclusion) for individual entries.

If the source exceeds 4,096 setting records, 12,000 policy entries or 24,000 trace labels, the nested view reports the limit and withholds its rows. Ambiguous JSON with repeated keys cannot provide effective settings. Earlier reports without nested fields can still be opened.

### What can be established about an exclusion?

| Observation | Interpretation |
| --- | --- |
| An effective list contains an entry | The entry was listed in that snapshot.  Check snapshot freshness, scope and the workload separately. |
| An item carries its own `configuredBy` label | The report preserves that exact entry label. |
| Only the list carries `configuredBy` | The displayed source belongs to the list.  Its members may come from different writers. |
| A matching value appears under the local or policy registry branch | The report names the observed store.  A policy registry location alone cannot identify the winning GPO, management service, administrator or assignment. |
| Both registry stores contain the same entry | Both are retained.  A duplicate is not proof of precedence. |
| MPLog or event 5007 mentions a value | It goes into history.  A previous value may have been removed. |
| The archive contains different effective configuration files | The importer withholds effective settings when the files differ byte for byte.  Inspect the snapshots separately. |
| An effective list is missing or unreadable | Availability is unknown.  No empty list is inferred. |

Select **Exclusion provenance** in the support bundle or exclusions view. Open an entry to see its observations. **Exclusion sources** can filter by evidence type, entry type, saved policy label and source file. Select a member to check its SHA-256 digest and one-based source positions. CSV includes the full digest. **Exclusion policy lists** shows the sizes and overlap counts for each array. The workbook sheets `ExclusionLists` and `ExclusionCoverage` preserve counts, including withheld detail and lists without matches. The entry row in `ExclusionSources` refers to the same input's `ExclusionOrigins` list, starting at one after the header.

For a **Policy overlap**, compare the item position inside the indicated `pol` array member with the effective list from that same setting. Positions include skipped items. Matching trims outer spaces, ignores case and normalizes a leading dot for extensions. It does not expand environment variables, wildcards or paths. Repeated items stay separate. Unmatched and unreadable policy items contribute to counts without exposing their values. If any observed scope of a list is incomplete, absence is unknown.

The detailed positions are withheld together when the report exceeds 20,000 observations, 100,000 nested list items or the setting origin limits. Reopening checks links to the report inventory and consistency of the positions. Only comparison with the original archive can verify the recorded contents.

Inspect `DisableLocalAdminMerge`, exclusion visibility, automatic exclusions and tamper protection evidence alongside the list.  Microsoft documents [how local and managed lists merge](https://learn.microsoft.com/en-us/defender-endpoint/configure-local-policy-overrides-microsoft-defender-antivirus).  A CSP name describes a policy field and cannot prove an Intune assignment.  If ownership matters, compare the effective settings with your managed policy assignment and change records.  Localised event text may yield fewer recognised changes.  The operational change table reports a maximum of 1,000 recognised old/new fields.

**Windows event sources**

Use **Support bundle → Event log index** to distinguish the archive name from the channel recorded by Windows. Filter on Defender Operational or WHC and use **CSV** for the selected rows. The private workbook includes both fields in `EventHeaders`. Other channels and older reports leave the channel blank. The [EICAR replay check](windows-validation.md#replay-an-existing-eicar-pair) requires both events to come from Defender Operational.

**Archive boundaries.**  Windows handles native CAB and EVTX.  A ZIP can include one MpSupportFiles.cab and one WfpDiag.cab.  The reader also opens one level of MDMLogs.zip and ArcLogs.zip.  Secondary archives cannot supply effective Defender settings.  Other nested archives and supplied HTML, scripts and stylesheets stay unopened.  Windows expands a validated, single-part CAB into temporary storage.  Only recognised evidence is staged for analysis.  The importer rejects unsafe paths, links, duplicate names and excessive expansion.  Defaults are 64 MiB per selected member and 512 MiB in total, configurable with `-MaxFileMB` and `-MaxTotalMB`.  Oversized optional ZIP traces, event files, nested diagnostic archives and dumps stay in the inventory without being staged.  The cabinet limit covers all cabinet files.  There is a 4,096-entry limit, a 2 GiB archive limit and an ASCII name requirement for CAB members.  Untrusted large files still consume parsing time.  Use a low-privilege, isolated workstation.  Reports containing support evidence cannot use the performance-only redaction mode.

## Investigate a slowdown

```powershell
.\defender.ps1 -RecordingSeconds 300 -SampleIntervalSeconds 2 -TopN 50 -ReportPath $out
```

Open **Resources**.  Compare Defender, antivirus engine and host CPU over the same time interval.  Switch to working set or read/write throughput.  Select a sample to see the workload groups, busiest processes and nearby scan starts.  Only returned top scans are marked.  Use **Treemap** to switch between ranked time and counts, roll up sampled files to a folder depth of two to six and inspect the underlying rows.  Folders are aggregates of returned files.  An exact policy match does not establish wildcard or contextual coverage.

CPU percentages are normalised by the logical processor count across all processor groups.  Summed working sets may double count shared pages.  Process I/O is throughput, not physical disk latency.  Process groups are name-based estimates.  The collector adds measurement overhead and cannot assign all kernel activity to a process.  Unknown readings stay blank.  The live audit withholds existing candidates unless it has three valid readings, at least 70% sample coverage, a mean Defender CPU of at least 15% of the machine or one core, or a peak of at least 30% or two cores, at least two seconds for the item and at least 20% of its returned category.  These are screening thresholds, not a policy approval.  A live history applies the same core thresholds when every reading carries the same logical processor count.  The workstation history report still uses the percentages alone, so on a machine with many logical processors the same readings can show **Elevated** in an audit and **Below threshold** there.  Step 7 lists held candidates with their reasons and says when the CPU gate could not be evaluated, for example with `-NoResourceSampling` or when the sampler fails.  The HTML report and the workbook show the same thresholds, including the core-based values and the measured Defender cores, and the HTML report does not describe an unevaluated gate as a finding that no change is needed.  A recording with no ranked rows is inconclusive.

```powershell
Watch-MsDefenderPerformance -HistoryDirectory $out -IntervalSeconds 5 -RetentionDays 7 -Detail -LiveDashboard
# In another window or after stopping with Ctrl+C
Export-MsDefenderHistory -HistoryDirectory $out -Since ([datetimeoffset]::UtcNow.AddHours(-6))
```

Open `DefenderHistory\DefenderDashboard_Live_<host>.html` while watching.  It shows the last 720 samples and reloads at most once every five seconds.  Pause updates to investigate.  `-AlertCpu` defaults to 30%, with a five-minute warning cooldown.  Activity runs in the foreground until stopped or `-DurationSeconds` is reached.  No service is installed.  Retention applies to the host's own dated journals during collection.  Journal names carry the Gregorian UTC day whatever the host's culture or calendar, and a name that is not a valid day is never deleted.  Keep one writer for a host's live page.  A history export buckets readings to fit `-MaxPoints`, keeping the Defender CPU peak.  Averages in the history chart weight populated buckets equally.  History exports omit process detail.  macOS requires PowerShell 7. It reads host CPU, RAM, process CPU time and resident sizes. Windows CIM and ETW are unavailable there.

### Inspect macOS process intervals

On macOS, `Get-MsDefenderResourceSample` uses two [top](https://github.com/apple-oss-distributions/top/blob/main/top.1) frames and brackets them with [ps](https://github.com/apple-oss-distributions/adv_cmds/blob/main/ps/ps.1) observations in the C locale. The second frame supplies total CPU from the idle percentage and RAM from the displayed used and unused sizes. [Apple's global statistics](https://github.com/apple-oss-distributions/top/blob/main/globalstats.c) describe how these values are displayed. Capacity is approximate because the human-readable sizes are rounded. This figure does not measure [memory pressure](https://support.apple.com/guide/activity-monitor/view-memory-usage-actmntr1004/mac).

A sample takes about one second plus command overhead. The measured process interval uses the midpoints of the two `ps` calls. Process time is the change in accumulated CPU, normalised by elapsed time and logical processors. Identity uses PID, reported start time and exact executable path. The displayed start time has one-second resolution. Names and installation paths indicate likely components and cannot authenticate them. A reset, missing component or changed identity leaves the affected CPU value blank. The resident size uses the final snapshot and may include shared pages. Process gaps include unrelated applications.

To replay an existing sample on another computer, supply the two process snapshots, the intervening host output and the original timing. The converter reads strings and never runs the captured commands. Use files saved in a private local directory. Replace the example timestamp, elapsed milliseconds and capacity with the actual values.

```powershell
$sample = @{
    TopLines = Get-Content -LiteralPath (Join-Path $out 'top.txt')
    Before = Get-Content -LiteralPath (Join-Path $out 'ps-before.txt')
    After = Get-Content -LiteralPath (Join-Path $out 'ps-after.txt')
    AtMs = 1797240123456L
    ElapsedMs = 1120
    Cores = 8
}
ConvertFrom-MsDefenderMacSample @sample -Detail
```

The expected format is English `top -l 2 -n 0 -s 1` and `ps -axww -o pid=,lstart=,time=,rss=,comm=`. [Apple's process formatter](https://github.com/apple-oss-distributions/adv_cmds/blob/main/ps/print.c) prints accumulated CPU time to hundredths of a second. I/O remains unavailable. Select **Host RAM** in the resource timeline to distinguish the system percentage from Defender's resident size.

### Reopen Defender Watch history

Use one computer at a time. The [v1 window format](https://github.com/theTd/defender-watch/blob/6eb62489a850ace4c550f5baa816856578b24ccf/collector/collector.ps1) does not identify a machine. Point the importer at a private, local copy. It opens only window and CPU files. It ignores settings, exclusions and status.

```powershell
$history = Import-MsDefenderWatchHistory -DataDirectory C:\DefenderWatchHistory -OutputPath $out -SourceHost Build01
Export-MsDefenderDashboard -ReportPath $history.JsonReport -Redact -OutputPath (Join-Path $out 'history-private.html')
Export-MsDefenderWorkbook -ReportPath $history.JsonReport -OutputPath (Join-Path $out 'history.xlsx')
```

- Supply `windows/*.json` and optional `cpu/*.jsonl`. For individual files use `-WindowPath` and optionally `-CpuPath` instead of `-DataDirectory`. The inputs must share a clock. Identical bytes contribute once. Different files claiming the same window start or conflicting CPU values for the same instant are rejected.
- Use **Scan history** to focus on the latest recording, a preset ending at the last window or a range in seconds from the first observation. A time range includes every window that intersects it, including its endpoints. Selecting a window number isolates that recording. The input supplies no exact within-window scan times. Overlapping recordings can count the same activity more than once.
- Use **Ranked activity** to group folders by depth 1 through 12 or keep the full path. Switch to files, extensions or processes. Selecting a row shows contributions by recording. The scan totals use the reported roots. The listed paths, files and processes may cover different subsets. An unlabelled measurement still contributes its count and scan time. The workbook joins **WatchMeasurements** to **WatchWindows** and **WatchSeries** by input and ID.
- The CPU mean is an arithmetic mean of the samples in range. Rolling history uses prior samples too. The default threshold is strictly above 5% over five minutes at a five-second cadence. Change the interpretation with `-ThresholdPct`, `-AverageMinutes` and `-CadenceSeconds`. A decision needs at least two samples, 70% of the expected count and a span of at least 80% of the requested interval with no more than 30 seconds missing from the span. A gap longer than three expected sample intervals also prevents a decision until it leaves the rolling window. These are local review rules. The reader sends no notifications.
- Each source has a SHA-256 digest. The redacted view replaces names, removes digests and uses elapsed time. The report retains detailed timing and relative folder structure. Treat it as sensitive. The reader accepts up to 12,000 distinct windows, 200,000 distinct CPU samples, 400,000 sample lines, 100,000 distinct names by category, one million measurements, 13,000 input files and 512 MiB in total over 366 days. Each window is limited to 8 MiB and each CPU file to 32 MiB. Both use UTF-8.

### Record a sequence of scan windows

Run in an elevated 64-bit PowerShell console on Windows. The recorder uses the installed Microsoft performance recording cmdlets and reads local engine process time. It does not install a service, create a scheduled task or change a Defender setting.

```powershell
$sequence = Watch-MsDefenderScanHistory -OutputPath $out -WindowCount 3 -RecordSeconds 30 -IntervalSeconds 180 -CadenceSeconds 5
$sequence.HtmlReport
$copy = Import-MsDefenderWatchHistory -DataDirectory $sequence.DataDirectory -OutputPath $out -CadenceSeconds 5
```

The interval is measured between starts. A slow recording or report delays the next start. The wall-clock envelope includes the time to stop the trace and obtain rankings. Defender reports up to 60 top paths at depth six, 30 processes, 30 extensions and 60 files for each recording. An additional request for one scan allows the native reader to check warnings. The history includes the warning count and original ETL size and SHA-256. It does not contain individual scan timestamps. Use `-KeepTraces` to retain complete ETLs for subsequent replay. **Projection** measures the conversion of native rankings after the window closes. Imported v1 windows show their own `collectorSeconds` under **Collector**. Without `-KeepTraces`, the command removes only verified temporary traces after saving each window. If recording or publication fails, check the private traces directory for a preserved ETL.

Each session creates a new `ScanHistory_<id>` directory. Open `index.html` after the first preview. Searching or inspecting the view pauses refresh. The final dashboard is static. Each source file is checked before publication. Duplicate trace hashes are rejected. After an interrupted run, reopen the completed window files and CPU journals in the session directory. Unpublished temporary files are ignored. Keep them on the same machine and use the original sampling cadence. A trace contains private file, registry and process information.

- The engine readings divide the change in MsMpEng processor time by elapsed time and logical processor count. The timestamp is the end of the observation. Activity can include work outside the recordings. Missing or reset process counters stay missing. **Omitted** counts unusable readings since the previous window. **After last sample** measures the part of each window after its final CPU observation, or the whole window when no reading was available. Reaching the 200,000-observation budget leaves a warning in the saved history. Use `-NoCounters` to collect only the recording windows.
- The planned duration is limited to seven days. The source and sample limits above still apply. The session stops when the requested number of recordings completes. Choose `-PreviewEveryWindows` to control how often the page is replaced. The default publishes at most 100 previews. Larger series can take longer to render.

### Follow Windows stream requests

Use 64-bit PowerShell on Windows. The live reader needs administrator rights. It subscribes to `Microsoft-Antimalware-Engine` for the duration requested. It writes local HTML snapshots and a final JSON report under a new `ScanStream_<id>` directory. No web server or persistent trace is required.

```powershell
$run = Watch-MsDefenderScan -OutputPath $out -DurationSeconds 60 -RefreshSeconds 5
# Read a saved ETL without starting a collector or sampling the current machine.
$replay = Watch-MsDefenderScan -OutputPath $out -ReplayPath (Join-Path $out 'trace.etl')
Export-MsDefenderDashboard -ReportPath $replay.JsonReport -Redact -OutputPath (Join-Path $out 'requests.html')
```

Open the printed `index.html` path while the command runs. Select an interval or a process in the stacked chart, or open **Treemap** and follow a group back to its requests. Interacting with the live results pauses page refresh. The reader keeps running until its deadline. **Resume live updates** reloads the latest page. A stale live snapshot stops refreshing. The final page has no refresh timer.

- Use a private local folder outside OneDrive and the repository. Replay accepts a regular local ETL up to 2 GiB and checks its SHA-256 before and after the read.
- Pairing requires the supported version 1 engine start and stop events (IDs 5 and 6), a shared activity ID and a consistent request ID. The reader counts unknown layouts, incomplete activities, ambiguous pairs and lost buffers separately. A stop from a request already running at the start of capture can be unmatched.
- The live page includes at most 1,000 recent completions. The final window defaults to 20,000 pairs. Use `-Limit` for 1 to 100,000. Text budgets cap pending and retained strings at 8,388,608 and 25,165,824 UTF-16 code units respectively. The reader allows up to 32,768 pending activity IDs and expires abandoned starts after ten minutes of event time. Open **Trace details** to inspect losses, gaps and omissions.
- The session total sums all completed pairs. Percentiles use nearest ranks on the retained window. Active time counts the union of the retained intervals. Overlap counts time with at least two active requests. Each chart bar groups by start time, rounded down to a millisecond. Full timestamps and durations in 100 ns units remain available in the private request table and CSV.
- An engine request may cover work that the Performance Analyzer classifies differently. Use `Import-MsDefenderRecording` for that tool's rankings and scan states. Use repeated task timings for application impact.
- Unless `-NoCounters` is set, the live reader also samples system resources and reports the change in kernel and user time for the whole engine process. The CPU clock has its own measured interval. It includes activity outside the files in the stream. CPU markers represent sampled peaks within the corresponding start-time bins. Empty bins have no inferred CPU value.
- Redacted HTML and workbook exports replace names with aliases, use relative offsets and drop process, request and activity IDs, file hashes and absolute timestamps. The private originals stay in the output directory. Review the aliases and timings before sharing.

### Stop a leftover trace session

The live readers and `-RecordTrials` stop their own trace session on a normal exit, an error or Ctrl+C. They cannot do that if the PowerShell process is killed or its console window is closed. The session then keeps running until it is stopped or Windows restarts, and it can make a later recording fail.

First check that no live reader or trial recording is still running in another window. Then list the leftovers from an elevated prompt.

```powershell
logman query -ets | Select-String 'DefenderEvidence-','DefenderTrials-'
```

A live reader session is named `DefenderEvidence-` followed by 32 hexadecimal digits. Stop it by its full name. Its events were only in memory, so there is no file to keep.

```powershell
logman stop 'DefenderEvidence-<32 digits>' -ets
```

A trial recording belongs to Windows Performance Recorder. Its session name contains the instance name, `DefenderTrials-` followed by 32 hexadecimal digits. Pass only that part to `wpr`. This discards the unfinished recording.

```powershell
wpr -cancel -instancename 'DefenderTrials-<32 digits>'
```

Run the list command again to confirm. Do not stop sessions with other names. They can belong to Windows, Defender or another tool.

### Measure developer operations

`Measure-MsDefenderDeveloperBaseline` runs a fixed, opt-in Windows workload. Allow enough time for two protection reads and for 50 short command processes. Use a private local folder outside the repository and cloud sync.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\developer'
$first = Measure-MsDefenderDeveloperBaseline -OutputPath $out
$next = Measure-MsDefenderDeveloperBaseline -OutputPath $out
Export-MsDefenderWorkbook -ReportPath $first.JsonReport,$next.JsonReport -OutputPath (Join-Path $out 'developer.xlsx')
```

Open the first HTML locally and load the next JSON. **Compare runs** checks the recorded computer, processor inventory, runtime, volume, pacing, counter frequency, initial assembly state and protection readings. It withholds differences for overlapping runs, mismatches or missing evidence. The two status reads can miss intermediate changes. The faster share compares all pairs of current and reference timings and counts a tie as half. Background work, caching and run order affect the result.

Each cycle includes three file timings, five framework bindings and one process measurement. The test runs all file cycles first, then each assembly in turn, then all command cycles. A failure stops the report.

- **Files** use a new temporary directory and a different 10 KiB payload per cycle. The first interval includes create, write and close. The next intervals measure read and close, then deletion. Byte verification happens outside those intervals. Cleanup removes only the benchmark's files and its empty directory.
- **Assemblies** use framework display names, check each resolved identity and record whether it was already loaded. A first observation can already be cached. The pooled assembly row has five independent first observations, so it leaves first and repeat metrics empty.
- **Command startup** uses the Windows system command processor once per cycle with a fixed echo and AutoRun disabled for that invocation. The measurement ends at exit. The test checks the exit code and output and bounds the wait and cleanup.

Use `-Iterations 3` through `100` and from zero to ten initial `-Warmup` cycles. The default has no warm-up. Warm-up observations stay in **Samples** and are excluded from **Timings**. The default pauses 10 ms after each file cycle and assembly query, and 50 ms after each process. Use `-NoPacing` for a separate, unpaced experiment.

Select an operation to chart its cycles. CSVs use whole nanoseconds rounded from performance-counter ticks. The reported frequency determines actual resolution. Quantiles and median absolute deviation use the nearest rank on raw counters. Means use the raw tick sum. The two wall-clock readings must enclose the monotonic duration within a 32 ms tolerance. A reversal or shorter interval is flagged separately. All timings measure the full call. They cannot establish antivirus overhead.

The private report contains the computer name, CPU details and protection observations. It keeps the drive letter without the workload directory. No exclusion, service or policy change is required.

## Check workstation pressure

On Windows you can record a short memory series alongside host and Defender CPU, memory and I/O. Use a private, local output directory outside the checkout and sync folders. This command reads Windows counters. It leaves tasks, services, Defender settings and windows alone.

```powershell
$sample = Measure-MsDefenderWorkstation -OutputPath $out -Samples 15 -IntervalSeconds 2 -IncludeWorkbook
Invoke-Item -LiteralPath $sample.CombinedHtml
```

Open **Workstation** to check available memory, commit, pools and paging. The default flags are below 1,024 MiB available and at least 90% committed. Set `-AvailableWarningMiB` and `-CommitWarningPercent` to change the thresholds in the report. A flag is a starting point for investigation. It cannot identify the cause of a slowdown.

Switch **Active report** to **Resources**. In **Counter alignment**, open a sample number and choose **Inspect this sample**. Check host and Defender CPU, the interval length, unmatched processes and any available sampler overhead. The coverage estimate includes the primer interval and any overrun beyond the requested cadence. A reading missing from the CPU series contributes no coverage. The 70% gate uses the unrounded fraction. The memory reading can precede the process reading. The report uses the shared performance counter and the process provider's UTC clock to locate it. It keeps the original memory clock offset for review. The pairing requires overlapping intervals, matching timer frequencies and a lead of up to five seconds. The browser checks the memory CSV's recorded digest, processor capacity, record count, order and local labels when displaying memory from a companion report. Keep the original CSVs to verify file hashes.

- The default is six samples at two-second intervals after a primer. Choose 2–600 samples and 1–300 seconds. A slow query can extend an interval. Review actual timings in `TimingJson`, including both report hashes.
- Add `-IncludeProcesses` for names and totals by process family, with a limit of 100,000 family rows. Names can be sensitive and do not verify the identity of an executable.
- Add `-IncludeDesktop` for a separate file per observed desktop process lifetime. Blank columns cover counters the sampler did not measure, including window response and GPU activity. Add `-IncludePagefiles` for page file drive letters and capacities.
- The standalone JSON and HTML for each view are also available. Reopen `HistoryJson` and `JsonReport` together for the linked view. The optional workbook includes both reports, clock pairs and any requested process families. Keep the complete directory local. Workstation CSVs may contain personal data, untrusted text and identifiers. Use the workbook for spreadsheet analysis.

### Read existing workstation CSVs

```powershell
$inputs = @('.\memory.csv', '.\desktop.csv', '.\events.csv')
$review = Import-MsDefenderWorkstation -Path $inputs -LogicalProcessors 8 -OutputPath $out
Export-MsDefenderWorkbook -ReportPath $review.JsonReport -OutputPath (Join-Path $out 'workstation-review.xlsx')
```

Use the **recorded machine's** logical processor count. Omit it if unknown. The reader accepts seven [tested CSV layouts](peer-review.md#workstation-pressure-and-counter-alignment) in their original column order. Supply explicit filenames, up to 32 files in UTF-8 or BOM-marked UTF-16LE. Limits include 8 MiB per file, 16 MiB combined, 50,000 rows, 750,000 cells and 64 MiB per saved JSON report. Split larger exports at complete record boundaries and keep the header.

Source labels stay in their original clocks. A new boot, a build change, a decrease in uptime or a repeated clock can separate trends. Pool tags can share a timestamp. Empty fields and `na` remain unknown. Inspect **Sources** for hashes and column order, **Segments** for boundaries and **Readings** for measured and calculated values. An older preview that grouped mixed foreground observations differently may require reimporting the original CSVs.

## Compare build steps

Compare ordered work such as restore, build and test. Use a private local directory. Timing files can contain full command lines, project names, package names, source hashes and precise dates. Keep the CSV, JSON, HTML, workbook and any recordings together. These reports do not offer a redacted export.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\Builds'
$files = @('C:\BuildLogs\reference\timings.csv','C:\BuildLogs\repeat\timings.csv')
$review = Import-MsDefenderBuildTimings -Path $files -OutputPath $out
$review.HtmlReport
$xlsx = [IO.Path]::ChangeExtension($review.JsonReport,'xlsx')
Export-MsDefenderWorkbook -ReportPath $review.JsonReport -OutputPath $xlsx
```

The first run is the reference. Choose a **Build run** to inspect its steps. Use **Compare steps** for matching commands, changes, additions and omissions. A match requires the same position and exactly the same command or label, including case. The difference is selected time minus reference time. The ratio divides the selected duration by the reference duration. Totals for matching steps exclude all other positions. Select the step number to inspect both sets of clocks.

**Runs** separates the sum of step durations from the gaps between them. The span includes both. **Sources** keeps input order, basename, byte count and SHA-256. A digest identifies the original file at import time. Check it against the original before relying on a separately supplied report. Neither matching labels nor a clock format establishes the operating system, inputs, success, cache state or protection status.

### Timing file format

Use one headerless UTF-8 CSV per source. The [Linux](https://github.com/ayewo/meteor-windows-performance/blob/0eb69677dc2d29a720800ebb839f5608fe0d39a0/linux/timings.csv) and [Windows](https://github.com/ayewo/meteor-windows-performance/blob/0eb69677dc2d29a720800ebb839f5608fe0d39a0/windows/timings.csv) examples use different time formats. Each line contains a step number, a single-quoted command label, start, end and elapsed seconds. Double an apostrophe within a label. The importer treats each label as text. Use the HTML or workbook for review. Generic CSV readers can interpret the single quotes differently.

```text
1, 'Prepare', 1718620000.000000001, 1718620001.000000010, 1.000000009
2, 'Compile, project''s main target', 1718620001.125000010, 1718620004.125000010, 3.000000000
```

A separate file can use round-trip ISO timestamps with seven fractional digits and a UTC designator or offset.

```text
1, 'Prepare', 2024-10-05T13:00:00.0000000+02:00, 2024-10-05T11:00:02.0000000Z, 2
```

- Choose one clock format per file. Use decimal seconds with up to nine fractional digits. End minus start must exactly equal the stated positive duration. Nanoseconds are the storage unit. Actual precision depends on the source clock.
- Start at step 1 and increment by one. A new step 1 starts a separate pass. Steps in the same file must be chronological without overlap. Each pass spans at most seven days.
- Limits are 32 files, 4 MiB per file, 8 MiB combined, 64 runs, 512 steps per run and 4,096 steps overall. Duplicate file digests are rejected. Each line allows up to 4,096 UTF-16 code units and the label up to 512. Control and formatting characters are rejected.

### Record a local sequence

Supply a new ordered dictionary of reviewed script blocks. The command runs those blocks at your shell's privilege level. The example uses in-memory work and never builds a command from a label or imported file.

```powershell
$steps = [ordered]@{
    'Sort examples' = { 1..100 | Sort-Object -Descending }
    'Format examples' = { 1..100 | ConvertTo-Json -Compress }
}
$run = Measure-MsDefenderBuildTimings -Step $steps -Repeat 3 -OutputPath $out
$run.TimingCsv
$run.HtmlReport
```

Labels are recorded. Script text and output are omitted. Use a stable label for the same operation across runs. Check the result of each native command in a multi-command block and throw on failure. An unsuppressed PowerShell error, an interrupted step or a nonzero final native exit code stops the sequence. A native warning on standard error with a successful exit can still be timed. The timer checks that the directory is writable before starting. A successful return alone cannot verify the output of a build.

Windows PowerShell 5.1 buffers ordinary output from each script block in memory to handle native warnings. For verbose builds, discard unneeded output inside the block or send it to a private local log. This also applies to `Measure-MsDefenderWorkload`.

On Windows, `-TrialTarget` adds [timing boundaries and counter readings](#link-trials-to-scan-requests) for each step. Each distinct label has its own series. The same target and output folder are checked for all steps. Add `-TrialFolder` to select a separate output tree and `-RecordTrials` for one dedicated performance recording across the entire sequence. Use no more than 32 labels of up to 256 characters and 2,000 total trial intervals, each at most one hour. A longer step stops the trial log with a warning. The sequence continues, every timing is saved and the log keeps the earlier trials. Select a consistent recording mode for comparisons.

## Link trials to scan requests

A slow launch can coincide with unrelated work. Pair a log of repeated operations with a Windows performance recording to see which requests overlapped each operation, where the paths matched, and how much of each trial the recording covered.

### Use a saved pair

Keep the trial log, ETL, JSON, HTML, workbook and CSV in a private local folder. The files can include program paths, process names, machine identity, hashes and exact times. Use a log from the same host and time window. The trace alone cannot authenticate a separately supplied log.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\trial-review'
$review = Import-MsDefenderTrialTrace -Path $trace -TrialPath $trialLog -OutputPath $out
$review.HtmlReport
```

For an ETL, the reader requests a single `TopScans` list with `-Raw -Overview -MinDuration 0ms`. `-ScanLimit` accepts 1 through 50,000 and defaults to 50,000. You can also supply the saved raw JSON from this query. The importer hashes both inputs and reads the paths in the log only as text. It never runs the target. An ETL can be up to 2 GiB and a raw JSON file up to 32 MiB.

Check the request counts before drawing conclusions. A short list can miss even a scan that ran during a slow trial. Matching totals do not prove complete trace collection. A gap in recorded requests cannot rule out other work.

### Record a trusted local operation

The following example assumes a known, trusted test program that exits promptly with zero on success. Use a private local output folder and a 64-bit elevated Windows shell for the optional recording. The supplied workload runs at the shell's privilege level. Review it first.

```powershell
$exe = 'C:\LocalTest\hello.exe'
$params = @{
    WorkloadId = 'Local start'
    Workload = { & $exe }
    InputPath = $exe
    TrialTarget = $exe
    OutputPath = $out
    Iterations = 6
    Warmup = 0
}
$run = Measure-MsDefenderWorkload @params -RecordTrials
$run.TrialPath
$run.TrialRecording
$run.TrialHtml
```

`-TrialTarget` adds a separate `.trials.json` file with [UTC boundaries](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemtimepreciseasfiletime) and [performance-counter ticks](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps). By default the target's parent is the folder to match. For a build, pass `-TrialFolder` with the exact output tree. Both must be drive-qualified paths below the root. Use `-InputPath` for all relevant input files if comparing two runs. A target path is a matching rule and does not establish file identity.

`-RecordTrials` uses [Windows Performance Recorder](https://learn.microsoft.com/en-us/windows-hardware/test/wpt/wpr-command-line-options) in file mode with the installed Defender `Scans.Light` profile. It starts before the first warm-up, uses a dedicated session name and stops after sampling. A failed start cannot cancel another session. If the PowerShell process is killed, [stop the leftover session](#stop-a-leftover-trace-session). A failed workload can leave a private recording. Without `-RecordTrials`, recording and scan analysis are skipped.

Check **Capture** in a benchmark or the elapsed-time comparison. `Standard` uses the original timer, `Clock` adds wall-clock boundaries and `Scans.Light` also records. Use the same mode for both measurements. Changing it withholds timing and host verdicts. Two older reports without this field remain comparable on the other checks and display `Unspecified`.

### Read the result

- **Target** matches the requested file exactly. **Caller** matches the process path to the target. **Folder** matches files strictly below the declared folder. Comparisons are literal and case-sensitive. One request can satisfy several rules and is counted once in a trial.
- The report clips each request to the intersecting part of the trial. Busy time merges simultaneous intervals within each category. Keep measured, skipped and unknown requests separate. A match does not establish how long the application waited. Never subtract those times from elapsed time.
- The summary uses measured repetitions for first, repeat median, median and P95, with nearest-rank percentiles. First means first timed observation. Caches may already be warm. Only fully covered timed trials contribute to the summary of request overlap. A wall clock that differs from the counter by more than the greater of 2 ms and 1% prevents that trial from linking.

For an independent collector, supply UTF-8 JSON up to 1 MiB. The root has `SchemaVersion` 1, `ComputerName`, `Frequency` in ticks per second, `Series` and `Trials`. Each series has a consecutive `Id` starting at 1, unique `Label`, `Target`, `Folder` and `Sha256` with either a hex digest or JSON null. Each trial has `Ordinal`, `SeriesId`, `Cycle`, `Warmup`, `StartFileTime`, `EndFileTime`, `ElapsedQpc` and `ExitCode`. Ordinals and per-series cycles start at 1. Encode UTC FILETIME values as decimal strings in 100 ns units and the counter difference as an integer. Include only completed operations with zero exit code and put warm-ups before measurements for each series. Trials must be ordered, disjoint and no longer than one hour each. Limits include 32 series, 2,000 trials and 100,000 time intersections, including unrelated requests.

## Explore native rankings

Use `Import-MsDefenderScanBreakdown` to investigate one saved trace. It reads a local file and writes private JSON and standalone HTML outside the repository and OneDrive. It starts no trace or scan. The default ETL reader uses [Get-MpPerformanceReport](https://learn.microsoft.com/en-us/powershell/module/defenderperformance/get-mpperformancereport) on Windows.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\reports'
$trace = Join-Path $out 'before.etl'
$view = Import-MsDefenderScanBreakdown -Path $trace -OutputPath $out -TopN 25 -Nested 10 -ScansPerGroup 10
Export-MsDefenderWorkbook -ReportPath $view.JsonReport -OutputPath (Join-Path $out 'rankings.xlsx')

# Optional secondary activities, thread IDs and target process details on 64-bit Windows
$more = Import-MsDefenderScanBreakdown -Path $trace -OutputPath $out -ProviderDetails
```

**Explore** starts at the reported files, processes, extensions, folders or individual scans. Select a label, follow the child lists, and use the trail to return. A folder label can be a path segment or a full path. The displayed group count includes operations outside its list of top examples. The bars compare total time against the leader within one list. Select a duration to see UTC times, FILETIME ticks, reason, skip state and available comments.

**All groups** and **Scan appearances** search the full set of retained rows. Rank is local to the parent and grouping. A scan can occur in multiple lists. IDs link rows within one report and identify appearances, so adding their times can double count work. A skipped scan can still have a recorded duration. Overlapping scans also make the sum of durations different from elapsed time.

**Provider details** uses the performance report operation of the installed Windows Defender platform. The reader checks the active binary location, local Authenticode trust and signer, runs hidden with fixed report options, and accepts only known report fields. The trust check uses cached information without online revocation retrieval. The platform output is version dependent. If the check or parser rejects it, use the standard command without `-ProviderDetails`. The two readers expose different fields.

- **Scan threads** separates the caller from the scanned process. A raw caller token of `-1` or `0` is retained with a blank usable PID. A missing ID cannot establish that the target triggered its own scan.
- **Secondary activities** shows inner scans and operations with exact start, end and duration. They can overlap inside the selected scan. **Operation messages** retains ordered source text. An ID in either table opens its parent or its evidence.
- **Source** shows the input hash, query limits, overview and duplicate-start warnings. Four separate queries report the same top scans and overview. They must agree before one shared copy is retained. The same warning can occur in every query. A blank field means unavailable. A supplied empty list is different from an omitted list.

The ETL parameters are `-TopN` (1–100, default 10), `-Nested` (1–25, default 5), `-ScansPerGroup` (1–25, default 3), `-PathDepth` (1–8, default 3) and `-MinDurationMs` (0–900,000, default 0). The duration threshold applies to group totals and individual ranked examples. Short operations still contribute to a qualifying group. The overview can include work outside filtered results.

For offline import of one saved PowerShell result, use UTF-8 JSON with the original integer clocks. This also works without the native reader installed. Omit ETL query options on import. The saved source does not establish which filters were used.

```powershell
$raw = Join-Path $out 'top-processes.json'
Get-MpPerformanceReport -Path $trace -TopProcesses 10 -TopFilesPerProcess 5 -Overview -Raw |
    ConvertTo-Json -Depth 40 | Set-Content -LiteralPath $raw -Encoding UTF8
Import-MsDefenderScanBreakdown -Path $raw -OutputPath $out
```

Keep these reports private. Paths, process names and operation messages can identify people and files. Redacted export is unavailable for this report type. CSV exports the filtered rows and preserves durations to seven decimal places in seconds. Use the workbook or import FILETIME columns as text to preserve every digit.

ETLs are limited to 2 GiB. Raw JSON is limited to 32 MiB. The platform reader accepts up to 32 MiB across four query outputs with five minutes per query. A report can hold up to 50,000 groups, 75,000 scan entries, 50,000 notes, 100,000 secondary activities and 100,000 message lines within the 64 MiB saved JSON limit. Reduce the list sizes or depth if a recording exceeds a limit.

### Compare saved ETL recordings

Use `Export-MsDefenderScanBatch` with 64-bit PowerShell on Windows to compare stream requests from one to 128 local ETLs. Keep the output outside OneDrive and the repository. The command opens the recordings for reading and starts no trace or scan. It never follows paths found inside the recordings.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\reports'
$traces = @((Join-Path $out 'before.etl'), (Join-Path $out 'after.etl'))
$batch = Export-MsDefenderScanBatch -Path $traces -OutputPath $out -Top 30 -IncludeRoundedCsv
$batch.HtmlReport
$batch.SummaryCsv
Export-MsDefenderWorkbook -ReportPath $batch.JsonReport -OutputPath (Join-Path $out 'recordings.xlsx')
```

To select files visually, run `Export-MsDefenderScanBatch -Pick -OutputPath $out` from an interactive Windows STA session. Add recordings or drop local ETLs onto the picker. Move a recording up or down to change input order. Delete removes an item from the list only. Cancel returns without writing a report. The picker rejects a mixed selection if any file fails validation. If dragging from another application is unavailable, choose **Add recordings** or use `-Path`. No elevation is required to replay a file you can read.

- **Recordings** shows elapsed spans, summed request time, busy time, simultaneous time, peak concurrency and nearest-rank P50 and P95. Each clock belongs to one recording. Busy time measures the union of active intervals. Overlap counts time covered by at least two requests. Summed time includes every overlapping request. These are elapsed times. Use the CPU meter for processor time.
- **Rankings** groups by process basename, full executable path, original file, displayed file, parent folder or extension. Names are case-sensitive. Equal totals use first completion order. Select a recording for its SHA-256, event loss, unmatched requests and time bounds. Repeated files retain separate input numbers.
- **Compare** matches exact retained labels. A change equals the second duration minus the first. A blank change can indicate an unobserved label or a label outside retained detail. **Coverage** separates that omitted work from requests without a label. Look for workload changes before attributing an improvement.
- With `-UseLocalVolumes`, **Volumes** lists the unambiguous hard disk volumes translated during replay. Only select this option for traces from the same volume layout. The application preserves original file keys and checks the recorded substitutions on reopen. A volume match cannot prove where a different machine mounted a volume.

The main semicolon-delimited CSV includes coverage counters, the input hash and seconds to seven decimal places. `-IncludeRoundedCsv` adds a seven-column, two-decimal copy for tools that expect that layout. `-CsvOnly` skips HTML and JSON. Both CSV files include the recording order and protect spreadsheet-like text. All exports are private. These batch reports currently require local handling. Use the single-stream redaction option to share a bounded view.

Each input must be nonempty and at most 2 GiB. Three readers can run together by default. `-MaxReaders` accepts one to four. Files over 16 MiB run alone. Each reader accepts two million matched pairs, 500,000 named groups across six dimensions and 32 million UTF-16 code units for group labels. `-Top` retains one to 100 labels per dimension with a combined limit of 12 million code units. A limit failure or an unreadable trace has no duration. A readable trace with no paired events has zero matched work and no percentiles. Review unmatched and lost event counts in either case.

### Check file operation latency

In an elevated 64-bit Windows shell, choose an existing working directory. Start the recording and run the workload in another window. Keep the output in a private local folder outside the checkout and OneDrive. Use the directory's exact case.

```powershell
$io = Watch-MsDefenderFileIo -ScopeRoot $project -OutputPath $out -DurationSeconds 30 -Calibrate -IncludeFilters -IncludeScans
Export-MsDefenderDashboard -ReportPath $io.JsonReport -Redact -OutputPath (Join-Path $out 'latency.html')
```

- **Scope.** The [file event provider](https://learn.microsoft.com/windows/win32/etw/fileio) delivers system-wide events in memory. The reader keeps paired operations under the requested directory, including failed attempts. It recognises the x64 Windows 11 version 1 create, cleanup, close, read and write events and version 0 operation ends. A successful observed create is needed to link later operations. Files already open, renamed paths, redirected drives, different casing, unsupported layouts and missed completions can reduce coverage. The directory is a name filter, never proof of physical file identity. Add `-ProcessId` to match one initiating PID. An exited or inaccessible process can leave a blank name. Use `-NoProcessNames` to skip name lookups.
- **Timing.** Run for 1 to 300 seconds. `-Limit` retains up to 100,000 recent completions with a second ceiling of 24 Mi characters of paths. Counts and summed ticks cover all pairs. Tables and charts use retained events. Inspect **Capture details** for pending requests, discarded rows, lost events and unsupported records. **Overlapping operations** shows the requests active at the same time. Times use half-open intervals at 100 ns precision. The microsecond tables truncate individual durations for comparison with imported values.
- **Calibration.** Optional `-Calibrate` measures twenty 4 KiB files in the output folder before recording. Use the same drive as the workload. It times create, write, open-read-close and delete, verifies the bytes and removes its own samples. Each reference value discards one fifth from each tail, rounded down, and takes the integer mean. Inspect the raw samples in the private report, or call `Measure-MsDefenderFileBaseline -Path $out -Iterations 20` separately. Cache effects and all resident filters remain. This is a local reference for a different workload.
- **Filter inventory.** Optional `-IncludeFilters` reads [Filter Manager's installed list](https://learn.microsoft.com/windows-hardware/drivers/ifs/development-and-testing-tools) using `fltmc filters`. No filter configuration is changed. Missing or unrecognised output is marked unavailable. An installed filter may have had no involvement in a given request.

A [named data stream](https://learn.microsoft.com/windows/win32/fileio/file-streams) remains a distinct path, including the stream label. The reader never opens a path from an event. Capture details count requests with explicit stream syntax (including the unnamed default stream), skipped directory markers and malformed names separately. These counters are unavailable in original version 3 recordings. New file recordings use version 4. In a saved comparison, both reports show a warning if a window is incomplete.

With `-IncludeScans`, the file reader starts a second, temporary ETW session. It retains relative scan intervals only for exact file names in the operation window. **Scans on the same files** lists each scan with an offset from the first kept operation. A negative offset means the scan started earlier. Select a scan to see just the requests active at that time. The coverage panel counts all scan pairs across the host separately from same-file intervals.

The overlap calculation counts each instant once within an operation, even under several scans. Separate operations may run concurrently, so adding their covered times does not give elapsed time. The disk, application, cache, filters and scheduler can all contribute to latency. An overlap is evidence of timing only.

**Scan timing margin** tests how sensitive the result is to clock differences. Choose 1, 10, 100 or 1,000 microseconds. The view shortens positive scans by that amount at both ends, then checks the result of extending them instead. **Timing-sensitive operations** lists requests whose overlap status changes. The primary table keeps the recorded values. Different simultaneous ETW sessions can disagree near the edge of a scan.

To review an existing recording, use an [AvProfiler version 1 capture](https://github.com/trucule/ETDucky.AvProfiler/blob/b91b4af542bb73b48736eb5c49a52703d02bd9c6/Services/ResultExporter.cs) with raw events in a local directory. The private report contains the operation paths, process names, filter inventory and source digest. The filter text and description are optional. The reader ignores commands in the source.

```powershell
$fromFile = Import-MsDefenderFileIo -Path (Join-Path $out 'capture.json') -OutputPath $out -TopN 100
Export-MsDefenderDashboard -ReportPath $fromFile.JsonReport -Redact -OutputPath (Join-Path $out 'file-times.html')
Export-MsDefenderWorkbook -ReportPath $fromFile.JsonReport -OutputPath (Join-Path $out 'operations.xlsx')
```

- **File I/O latency** includes unsuccessful attempts. Select a latency band or operation type to inspect the events. The group table ranks directories, extensions, files, processes and operation types by summed microseconds. Grouping preserves case in paths and process names and folds extension case. A missing path contributes to the overall count and the no-extension category. The raw rows and CSV keep the unsigned NT status code.
- **Compare** by opening a second report JSON in the same page. Select a baseline, then change the grouping. Only keys present in both tables have a change. A different workload, filter, top-list limit or operation mix can move the totals and averages. An exported observation time cannot establish an exact request start time.
- **Reference ratios** require an independent baseline in integer microseconds for each of Create, Read, Write and Delete. Supply the four numbers with `-BaselineUs`. Cleanup and close use Delete. Other uses Read. The main ratio divides total measured microseconds by the expected total for that mix. Integer mean and integer ratio reproduce the source's truncated-mean convention. Excess time sums positive per-operation differences. This includes effects from the filesystem, storage, competing work and any filters. It cannot identify a responsible component.
- **Source checks** compare all supplied path, process and extension rankings to the raw data, even beyond `-TopN`. The source's ratios and overall estimate are retained separately because it omits its calibration. Add `-IncludeSourceContext` only when the process filter and description may be included. Read a single UTF-8 JSON file up to 256 MiB with at most 100,000 operations. Each event needs a UTC timestamp and an integer duration of up to one day. The group limit is 1 to 10,000 per dimension. Each source ranking can contain up to 10,000 groups and 131,072 JSON values. Metadata outside the event and ranking arrays allows 65,536 values. Before re-exporting saved data, the reader recalculates the summaries for every input, including a comparison baseline. Redacted projections omit the source digest, filter details, optional text, PID, absolute timestamps and raw status codes.

### Read only the engine CPU clock

```powershell
Watch-MsDefenderEngineTime -DurationSeconds 20 -IntervalMilliseconds 500 -Chart
$readings = Watch-MsDefenderEngineTime -DurationSeconds 20
```

This console command needs no ETW session. It reads the local Windows engine process times and falls back to local CIM when available. `HostPercent` divides the change in kernel plus user time by elapsed monotonic time and the logical processor count across all processor groups. A restart, unavailable counter, processor count change or source switch produces a status and empty measurements. CPU time can exceed elapsed time when several threads run concurrently.

### Monitor from the Windows notification area

Run `.\defender-monitor.ps1 -HistoryDirectory $out` from a desktop session.  Use the tray icon to open the live page or exit.  An elevated session also enables **Record now** and optional periodic recording with `-RecordEveryMinutes`.  The default is off.  The interval starts after the previous recording completes.  Exit waits for an active recording.  Each recording creates a new local directory.  Journal retention does not delete captures.  Monitor disk space and handle the reports as sensitive.  The tray test exercises state, menus and exit behaviour without running a capture.

## Verify the change against real work

Only supply a trusted, repeatable operation.  It runs once per warm-up and timed iteration with the caller's privileges.  Keep inputs, dependencies, storage, cache state, system load and build options consistent.  Use a workload ID that includes the input version.  The hash covers the PowerShell block, not files or captured variables.

```powershell
$work = { dotnet build .\Service.sln --no-restore --no-incremental }
$a = Measure-MsDefenderWorkload -WorkloadId 'service-rev42' -Workload $work -Iterations 5 -OutputPath $out
# Repeat after the separately reviewed change
$b = Measure-MsDefenderWorkload -WorkloadId 'service-rev42' -Workload $work -Iterations 5 -OutputPath $out -BaselineReport $a.JsonReport
$b.Verification
New-MsDefenderReview -ReportPath $b.JsonReport -BaselineReport $a.JsonReport -OutputPath $out `
    -Ticket 'CHG-42' -Owner 'Build team' -Decision Retest -Reason 'Confirm during peak load' `
    -ReviewBy ([datetimeoffset]::UtcNow.AddDays(7))
```

The result needs a matching host, workload ID and hash, OS, core count, capture options, warm-up and repetition count.  Both runs need enabled protection, three or more valid times, no overlap and at least a 5% median shift for a directional verdict.  This is a conservative comparison rule, not a significance test.  It cannot prove causality.  Missing counters are separate from elapsed-time evidence.  The review command records a decision in new JSON and HTML files.  Use its output as the next input for follow-up.  `Keep` additionally requires a matched faster comparison, a rollback plan and non-demo input.  Hashes help link evidence.  They are not signatures.  There is no automatic policy change, rollback or scheduled expiry.

### Compare the task and the host

Declare the task inputs with `-InputPath` on both measurements. Include the files the operation reads and leaves unchanged. Each run hashes their full names and bytes before warm-up and after measurement, outside the timer. The report stores a count and one combined SHA-256 digest. These two observations cannot detect a file that changed and reverted in between. The workload hash alone cannot identify captured variables, external dependencies or the cache state.

```powershell
$limits = @{MinCpuImprovementPoints=5; MinCpuImprovementPct=15; MaxRamIncreasePoints=5}
$task = @{
    WorkloadId = 'service-rev42'
    Workload   = $work
    InputPath  = @('.\Service.sln', '.\Service\Service.csproj')
    Iterations = 7
    Warmup     = 1
    OutputPath = $out
}
$a = Measure-MsDefenderWorkload @task
$b = Measure-MsDefenderWorkload @task -BaselineReport $a.JsonReport @limits
$b.Verification.HostAssessment
Compare-MsDefenderPerformanceReport -BaselineReport $a.JsonReport -CurrentReport $b.JsonReport -OutputPath $out -NoOpenReport @limits
Export-MsDefenderWorkbook -ReportPath $a.JsonReport,$b.JsonReport -OutputPath (Join-Path $out 'trial.xlsx') @limits
```

**Workload verification** reports elapsed time. **Host impact** compares time-weighted CPU and RAM using the raw counters. A task may finish sooner while host usage increases. A warning highlights opposing outcomes or an increase in the CPU or RAM 95th percentile at the selected point threshold. Neither result identifies the cause. The whole-host measurements include unrelated work.

- Both benchmarks need matching task, input and environment evidence, protection enabled at both boundaries, equal sampling periods and non-overlapping clocks. The sum of the timed repetitions must fit the measured window. The maximum allowance for unexplained time is 5% of the window, capped at one second, with two milliseconds for clock resolution.
- Each paired CPU and RAM reading represents at most one preceding sample period. Its weight is limited by the time since the previous pair or start, so adjacent readings cannot claim the same time. The comparison needs at least three pairs, at least 70% coverage, no gap over three periods and no pair closer than half a period. A zero-duration reading carries no weight. Optional counter changes also require three readings and 70% coverage per run. Remaining CPU subtracts Defender CPU only when the counters are present and the difference is nonnegative.
- With the defaults, **Better** needs a drop of five CPU percentage points, or a drop of 15% relative to the baseline and at least one point. A rise of five points in CPU or RAM takes priority and gives **Worse**. A valid pair within the limits gives **No clear change**. Missing or inconsistent evidence gives **Inconclusive**. Decisions use the measured values before rounding. Each threshold accepts 0.1 to 100.
- The HTML comparison lets you change thresholds for the current view and restore the saved values. `BenchmarkWindows` in Excel describes each input. `BenchmarkChanges` compares subsequent benchmarks to the first input using the supplied limits. Both sheets are omitted from redacted exports. The original resource summaries include unpaired observations and can differ from the weighted means.

## Check Defender versions

On Windows, new recordings and measured tasks take a reading before the run and another after it. **Defender version observations** separates the antivirus platform, scan engine and security intelligence. The older report key `DefenderEngine` stores the platform. A separate `DefenderCoreEngine` field holds the scan engine. A single status snapshot cannot show stability. Even matching readings can miss an intervening change.

Open **Compare runs** to see changes within either measurement and between the two runs. For a matched version check, both reports must cover their full measurement windows with compatible timestamps, stable versions and real-time protection enabled at both boundaries. A version change, conflicting values or incomplete readings make the timing and host comparisons inconclusive. Two older reports with no recorded component versions retain the earlier rules and a warning that stability is unknown. The workbook sheets `VersionChecks` and `VersionChanges` retain the readings.

### Compare with a published release

Save the original English [Microsoft security intelligence updates page](https://www.microsoft.com/en-us/wdsi/defenderupdates) as UTF-8 HTML in a local directory. Use the same reference for each report to avoid comparing different releases. The reader accepts a single release list in up to 2 MiB of HTML.

```powershell
$ref = Get-MsDefenderVersionReference -Path .\defenderupdates.html
Compare-MsDefenderVersion -ReportPath .\report.json -VersionReference $ref
Export-MsDefenderDashboard -ReportPath .\report.json -OutputPath (Join-Path $out 'versions.html') -VersionReference $ref
Export-MsDefenderWorkbook -ReportPath .\report.json -OutputPath (Join-Path $out 'versions.xlsx') -VersionReference $ref
$snapshot = Export-MsDefenderDiagnostics -OutputPath $out -VersionReference $ref
Compare-MsDefenderVersion -ReportPath $snapshot.JsonReport
```

As a separate option, `Get-MsDefenderVersionReference -FromMicrosoft` sends one anonymous HTTPS GET to that fixed page. It sends no report, device readings or credentials. The dashboard, workbook and comparison commands never retrieve the reference. An explicit reference takes precedence over an embedded one in that export. The original report stays unchanged.

**Published version comparison** and the `VersionReference` worksheet compare the last covered reading or the single snapshot with each published number. **Older** and **Newer** indicate numeric order only. A missing first reading still permits a covered end reading for this comparison. The observation remains incomplete. An absent end, an invalid time window or conflicting values give **Unknown**. Release channels and rollout dates can differ. The page supplies no time zone for its release time. The separate read time records when the command read the file or response. The SHA-256 digest identifies those bytes. It cannot authenticate a saved page or an edited report. Redaction omits the version details, and endpoint-only reports remain private.

## Response history

On Windows, compare individual service records with the Defender Operational channel. This read-only command queries the local service and channel separately. It leaves protection, quarantine and event retention alone.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\Responses'
$review = Get-MsDefenderResponseReview -OutputPath $out
$review.HtmlReport
$report = Get-Content -LiteralPath $review.JsonReport -Raw | ConvertFrom-Json
$report.ResponseHistory.Summary
$report.ResponseHistory.Activity | Where-Object ActiveFlags -gt 0
$report.ResponseHistory.Cases | Where-Object Assessment -ne 'Corroborated'
$book = [IO.Path]::ChangeExtension($review.JsonReport,'xlsx')
Export-MsDefenderWorkbook -ReportPath $review.JsonReport -OutputPath $book
```

When the snapshot includes an active flag, check [Protection history in Windows Security](https://support.microsoft.com/en-us/windows/security/windows-security/protection-history-in-the-windows-security-app) for current status. The report is a point-in-time view. **Review active flags** opens all summaries that reported one, including rows without identifiers. **Review missing actions** appears when a case under one of those threat IDs has exactly one service record marked Detected (status 1) and no matching action event. The button lists those cases. A missing event cannot establish whether an action occurred.

**Threat activity** groups complete cases and summaries by the exact decimal threat ID. Select an ID to see its cases. Missing and conflicting IDs remain in the source views. An ID with both true and false active flags is marked **Mixed**. Counts of Blocked and Detected require one service record for that case. Counts of events include repetitions. The earliest and latest detection times use event 1116 and exclude cases with conflicting clocks. The same totals are available in the **ThreatActivity** workbook sheet.

Open **Cases** and select **Inspect**. A case groups records by a nonempty detection GUID. The interval runs from the last 1116 to the last later 1117, 1118 or 1119 under that GUID. Ordering, clock and identity conflicts suppress unreliable intervals. Inspect the event sequence, including repeated detections and earlier failures. This interval measures log timing. It cannot establish when a file became inaccessible.

**Corroborated** requires one individual service record, compatible protective action and status codes, explicit success, no reported action error, no outstanding action flags and a blocked or non-executing state. The detection and event queries must both be available without truncation. This label describes agreement within retained evidence. Verify cleanup independently in Windows Security under Protection History. A nonzero status error deserves review even when the success flag is true. Microsoft lists error `0x80508023` as [threat not found](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

Use **Service records** for [individual detection state](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpthreatdetection). **Threat summaries** retains [threat-wide flags](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/defender/msft-mpthreat) separately. A threat-wide execution flag cannot show whether a particular file ran. The numeric service status is retained because failure labels can differ between WMI and the [Win32 status enumeration](https://learn.microsoft.com/en-us/windows/win32/lwef/mpthreat-status). Action codes are a [separate enumeration](https://learn.microsoft.com/en-us/windows/win32/lwef/mpthreat-action).

**Sources** distinguishes a successful empty read from unavailable, interrupted, partial and limited queries. The default limit is 1,000 per source. Set `-Limit` from 1 to 10,000. Events arrive newest first. Service records use provider order. Skipped rows count against the limit. Missing or malformed detection IDs remain in source tables without a case link. The queries cover retained history and take place at different instants.

The reports omit paths, accounts, raw descriptions, process names and original threat names. An EICAR label is only a filter. Use the [separate validation procedure](windows-validation.md) for proof of a new test. Identifiers and timestamps remain sensitive. Store JSON, HTML, CSV and workbook output locally outside synced folders. Import CSV identifiers as text or use the workbook to preserve long identifiers.

## Preference history

Use two local observations to see which Defender preferences appeared, disappeared or changed. The capture reads the local Windows providers and the file hashing values under two registry branches. It does not write settings, start scans or install a watcher.

```powershell
$local = Join-Path $env:LOCALAPPDATA 'Defender2\observations'
$before = Export-MsDefenderPreferenceSnapshot -OutputPath $local

# Take another observation after the period you want to examine.
$after = Export-MsDefenderPreferenceSnapshot -OutputPath $local

$pair = Compare-MsDefenderPreference -Path $before.JsonReport,$after.JsonReport -OutputPath $local -IncludeLocalEvents
Get-MsDefenderPreferenceChange -ReportPath $pair.JsonReport
Get-MsDefenderPreferenceChange -ReportPath $pair.JsonReport -Name EnableFileHashComputation -IncludeUnchanged
Get-MsDefenderPreferenceEvent -ReportPath $pair.JsonReport -Coverage
Get-MsDefenderPreferenceEvent -ReportPath $pair.JsonReport -Id 5007,5013,19
Export-MsDefenderWorkbook -ReportPath $pair.JsonReport -OutputPath (Join-Path $local 'observations.xlsx')
```

Open **Preference history**. Select a name for both observations. The default comparison highlights differences and unsupported fields when present. Reset the filters for the full list. **Observations** gives versions, individual protection flags and separate readings for [file hash computation](https://learn.microsoft.com/windows/client-management/mdm/defender-csp#configurationenablefilehashcomputation). Zero and one mean disabled and enabled respectively. A missing registry value cannot establish the effective setting. A policy branch cannot identify the managing service. The [prompt evidence flag](https://learn.microsoft.com/windows/client-management/mdm/defender-csp#configurationpromptevidencecollection) alone cannot establish entitlement or actual collection.

Give the comparison 2 to 32 individual snapshots from the same computer, oldest first. Each source is limited to 512 KiB and 512 preferences. Field names refer to settings the provider returned. A new platform may expose new names. Null means the provider returned no value. Unsupported values cannot establish equality. The ordered and sorted SHA-256 digests distinguish a list reorder from added or removed entries, including duplicates. A reordering still deserves review when separate lists correspond by position. Source hashes cover the original files including any byte order mark. The report checks internal consistency. It cannot authenticate an imported file or prove there were no intermediate changes.

**Keep every output private.** Boolean readings, the host, protection details, event IDs and fingerprints are sensitive. Small value sets can be guessed. Store files outside source control and synced folders. Redaction is unavailable for preference reports. Never share a workbook, CSV or review derived from this data as anonymous evidence.

### Event coverage

Omit `-IncludeLocalEvents` for a file-only comparison. With it, only the local computer is eligible. Each pair gets two separate readings.

- **Defender** checks the full sequence in the Operational channel, including both bookmarks. New snapshots check both the record number and its UTC timestamp. The timeline includes selected configuration, protection and update records after the earlier bookmark through the later one. Records outside the start-time window stay labelled. A missing record or mismatched bookmark invalidates that range.
- **Windows Update** checks System events 19, 20 and 43 from WindowsUpdateClient, from one start time up to, but excluding, the next. It keeps only KB2267602, KB4052623 and KB5007651. Ambiguous titles can leave a version blank. This time search has no Operational bookmark guarantee.
- **Configuration** shows only selected fields from [Defender events](https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus). For 5007, compare the code with the named setting. A one in a setting named Disable refers to that disabling switch. ASR rule codes 0, 1, 2 and 6 represent disabled, block, audit and warn. Raw paths, arbitrary setting text, update titles, threats and event messages are excluded. A pair matching both visible observations cannot establish the actor, cause or every intervening state.

The event reader accepts intervals up to 31 days. Each channel read is capped at 32,768 examined records and 512 retained events. The whole comparison is limited to 65,536 reads and 4,096 retained events. Failed, discontinuous or over-limit ranges have no partial rows. Review the coverage before interpreting an empty result.

For older private guard files containing `When`, `Defender`, `LastRecord` and `PreferenceHashes`, specify `-Format WindowsPowerShellGuard` or `-Format PowerShell7Guard` and `-SourceHost`. Use one host and the same original serializer throughout. The older data cannot prove either, and has no end timestamp, recorded platform version or event bookmark time. A matching record number alone cannot rule out log replacement. The typed snapshot format avoids the different null and time interval encodings in those older files.

## Windows Firewall rule inventory

Use the optional `-IncludeFirewallRules` switch for the local [active and persistent policy stores](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallrule?view=windowsserver2025-ps). The active store combines applicable policy. The persistent store contains locally persisted rules. Either may include disabled rules. The query reads the two stores separately. The report records each table's start time in UTC, elapsed milliseconds and read status.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\rule-review'
$review = Export-MsDefenderDiagnostics -OutputPath $out -IncludeFirewallRules
Get-MsDefenderFirewallRule -ReportPath $review.JsonReport -Store ActiveStore -Direction Inbound -Enabled True
Get-MsDefenderFirewallRule -ReportPath $review.JsonReport -Profile Private -IncludeAnyProfile -Search 'client'
Get-MsDefenderFirewallRule -ReportPath $review.JsonReport -Coverage Partial
Export-MsDefenderWorkbook -ReportPath $review.JsonReport -OutputPath (Join-Path $out 'rules.xlsx')
```

Open **Firewall rules** and select a display name to inspect its fields. A filter joins to a rule only when its identifier is unique in the same store. The view separates [port and protocol](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallportfilter?view=windowsserver2025-ps), [application](https://learn.microsoft.com/en-us/powershell/module/netsecurity/get-netfirewallapplicationfilter?view=windowsserver2025-ps), address, service, interface and interface type records. **Complete** means that all six links and the core controls were present. Blank values remain unknown. The reader never fills an absent filter with `Any`. Multi-value fields quote individual entries containing a comma or double quote. The PowerShell command warns if a failed rule read or missing search field can hide matches. **Policy reads** counts ambiguous and unused rows, including missing identifiers.

Name or program search uses literal text. Profile filters match explicit names in a list. Select **Private + Any** or use `-Profile Private -IncludeAnyProfile` to include entries marked `Any`. This is a label filter. It cannot determine which rule decided a packet.

**Store comparison** pairs unique IDs and shows fields whose recorded values differ. A field present on just one side appears under **Missing on one side** and keeps the comparison partial. Controls cover enabled state, direction, action, profile and edge traversal. Conditions cover comparable linked fields. Program, label and runtime differences are listed separately because raw and resolved paths, display strings and enforcement state can differ. The two stores are distinct sources. Differences alone cannot establish who changed a rule or when.

The saved report contains the original selected table fields. Reopening derives joins and comparisons again. Collection accepts up to 10,000 rows per table, 4,096 characters per field and 16,777,216 characters in total. The report marks unavailable, unsupported or oversized tables. Windows does not expose every AppContainer network isolation rule through these cmdlets. The report does not simulate packet processing. Store the files outside OneDrive and the repository. Diagnostics include private program, service, address and policy data and have no redacted export.

## Windows Firewall traffic

For **Firewall logs**, use saved local files or read existing logs configured in the active policy store. The reader opens files for reading only. It never requests a logging or protection change. Use a private folder outside the repository and OneDrive.

```powershell
$out = Join-Path $env:LOCALAPPDATA 'Defender2\firewall'
$report = Import-MsDefenderFirewallLog -Path .\pfirewall.log.old,.\pfirewall.log -OutputPath $out
Get-MsDefenderFirewallEvent -ReportPath $report.JsonReport -Direction RECEIVE -Protocol UDP -Port 53
Get-MsDefenderFirewallEvent -ReportPath $report.JsonReport -Address '2001:db8:' -Action DROP
Export-MsDefenderWorkbook -ReportPath $report.JsonReport -OutputPath (Join-Path $out 'traffic.xlsx')
Export-MsDefenderDashboard -ReportPath $report.JsonReport -Redact -OutputPath (Join-Path $out 'counts.html')

# Read only files that are already available on this PC
$local = Import-MsDefenderFirewallLog -FromActiveProfiles -OutputPath $out
$combined = Export-MsDefenderDiagnostics -OutputPath $out -Detailed -IncludeFirewallLog
```

Combine the filters. An address matches literal text in either IP field. A port matches either port exactly. `-SourceId` selects a file, and `-ProcessId` selects the recorded PID where available. In the browser, select the recorded time to see the physical line, source file digest and field layout. The clock comes from the source. A local timestamp has no recorded UTC offset. A PID on its own cannot identify the original executable.

The reader accepts 16 standard named fields with optional `path` and `pid`, in any order. It reads through rotations and repeated headers. A version declaration resets both layout and clock. Unsupported field lists block further records until a valid one appears. Lost-event counters and rejected rows are separate from recorded drops. An unterminated active line counts as incomplete. A saved file may end without a newline. **Gaps** and **Unavailable** can indicate missing evidence, even when a group has zero records.

[Windows Firewall logging](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging) can use a separate file for each profile. Multiple profiles can also name one shared file. The report lists them together without assigning individual lines to a profile. Exact copies count once by SHA-256. Two different files can overlap. A digest identifies the captured bytes and does not authenticate a report. A live read verifies the captured prefix independently of subsequent appends.

Full imports accept up to 32 files and 64 MiB total, 250,000 physical lines per source, 4,096 recognized headers and 100,000 traffic and issue records combined. A limit stops a saved-file import. Active reads mark affected profiles so other sources remain visible. Without `-IncludeFirewallLog`, detailed diagnostics retain a bounded preview of the last `-Limit` accepted traffic lines from the default log. With the full option, the preview shows the last accepted traffic rows in file order. Reopening checks both its fields and gap flags.

Treat the JSON, HTML, workbook and exported CSV as private. `-Redact` on the standalone dashboard or workbook keeps a host alias, group counts and aggregate coverage only. Unknown protocol names become **Other**. Combined endpoint diagnostics remain private.

## Fleets and additional data

```powershell
# Existing authorised Windows PowerShell sessions, with this revision on each server
Invoke-MsDefenderFleet -Session $sessions -RemoteRoot 'C:\Tools\ms-defender' -ThrottleLimit 4 `
    -RecordingSeconds 120 -IncludeDiagnostics -OutputPath $out
Export-MsDefenderDiagnostics -OutputPath $out -Detailed -Limit 100
```

The fleet collector uses existing authenticated sessions and leaves them open.  Remote captures need administrative access and local free space.  Budget for traces, reports and support files on the workers.  After reading the report, the collector deletes its own report folder, transcript and ETL from the worker's TEMP folder.  A failed capture also loses the folder, but its ETL can remain because no report names it.  A warning names any server where a new recording or other private file remains.  The dashboard uses the last loaded report for each named machine, displays collection failures and compares selected endpoint settings.  Investigate differences in workload, hardware and time period before attributing an outlier to Defender.  A host is flagged at ten percentage points above the median with three or more measured hosts.  The selected reference provides a comparison point. Establish compliance separately against an approved baseline.

Detailed snapshots include recent Defender Antivirus and Win32k event messages, firewall policy and proxy information.  For the SENSE and EDP audit channels they keep one row per event with its ID, level and time.  The message text is not collected because it can name devices, URLs, users and files.  Treat them as private: `Export-MsDefenderDiagnostics -Detailed` refuses an output folder in the checkout or a known sync folder (OneDrive, synced SharePoint and Teams libraries, Dropbox, Google Drive or iCloud), and later exports of a detailed report refuse sync folders.  Exclusion lists are private too: Defender hides them from standard users.  When a report lists any path, process, extension or IP exclusion, `Export-MsDefenderDiagnostics`, `Export-MsDefenderDashboard` and `Export-MsDefenderWorkbook` refuse known sync folders and network paths.  A `-Redact` export omits the lists and is not restricted.  Optional `-IncludePurview` reads metadata via an existing authorised Purview session.

### Compare recorded workers

Use one full JSON report per measurement. Put the files in the order you want to review. If a host appears several times, the last input represents it in the fleet statistics. Host names are trimmed and compared case-insensitively, including the domain. Unnamed inputs keep their own rows and stay out of cross-host statistics.

```powershell
$reports = @('.\week1\workerA.json', '.\week2\workerA.json', '.\week2\workerB.json')
$fleet = Invoke-MsDefenderFleet -ReportPath $reports -OutputPath $out -ShareWarningPct 15 -IncludeWorkbook -Compact
$fleet | Select-Object Received, Failed, Measured, Eligible, Review
Invoke-Item -LiteralPath $fleet.HtmlReport
```

Open **Worker capacity** for the measured window, gaps, conflict counts and host comparisons. Select **All inputs** to inspect earlier runs. **Worker matrix** shows the share of busy CPU for each workload group. **Fleet statistics** and **Defender families** each use one contribution per named host when the metric is available. The process view uses exact family labels. **Worker readings** shows the observations and their eligibility. Change the warning threshold in the dashboard to review a different decision without changing the saved evidence or any endpoint settings.

| Question | How the report answers it |
| --- | --- |
| How much of the machine did Defender use? | Defender CPU is a percentage of all logical processors. Equivalent cores multiply that percentage by the logical processor count and divide by 100. |
| How much of the busy CPU did Defender use? | The time-weighted Defender CPU divided by the paired busy CPU. A warning needs a positive denominator and a share at or above the selected limit. A host can be measured but idle. |
| How complete is the measurement? | At least three compatible observations must cover 70% of the declared window, with no gap over three periods. A reading represents at most one period and at most the time since the preceding reading. Windows raw intervals also use their measured duration. An interval crossing the start of a recording is excluded. So is a reading from before the recording or, for formatted counters, less than half a period after the last one used. **Before recording** and **Too close together** count them. Empty, inconsistent and compacted inputs cannot supply a missing clock. |
| Which process led? | Continuous rank requires every family across the usable series. Observed rank sums recorded CPU seconds on compatible frames, with a second coverage check on those frames. Missing work is unknown. A family seen only briefly can be undercounted. Ties share a rank. |
| Why are cells blank? | Incompatible host and process totals cannot support a share. A process that exits between snapshots can also leave CPU or I/O incomplete. Group and family shares use the same usable periods within each table. Observed shares use the paired host CPU over the recorded frames. |
| How is memory counted? | Working sets may count shared pages more than once. Windows private working sets are shown separately when available. Both shares use the sum of reported processes in the corresponding memory measure. |

The JSON manifest records the profile and failed inputs. `-IncludeWorkbook` adds worker, group, process, timeline, matrix, fleet statistics and failure sheets when evidence is available. Use `Export-MsDefenderWorkbook -IncludeFleet` to build the workbook separately. `-Compact` trims the repeated per-sample family lists from the HTML while keeping the aggregate tables and original files. Use `-Redact` to replace names and times and remove family detail, leaders and core counts. The original reports and unredacted exports remain private.

### Record process families

Use `-IncludeProcesses` on a Windows audit, a performance watcher or an authorised session capture to retain counters grouped by process name. This increases the report size and records application names. Name-based categories cannot establish the binary's identity or account for every file-system filter cost.

```powershell
.\defender.ps1 -RecordingSeconds 60 -SampleIntervalSeconds 2 -ReportPath $out -IncludeProcesses -NoOpenReport
Get-MsDefenderResourceSample -IncludeProcesses
```

On Windows the detailed reader matches instances by process ID, start counter and name across two snapshots of `Win32_PerfRawData_PerfProc_Process`. It keeps these identifiers in memory only. The process and idle counters share a clock. Read and write byte rates use the performance timer. The sampler's CPU is shown separately and remains part of the host total. Clock or identity conflicts withhold the affected evidence. The first reading needs a pair of snapshots. For an existing pair, use `ConvertFrom-MsDefenderWindowsSample` with `-Before`, `-After` and `-Cores`. Supply full instances including the reserved total and idle labels. See Microsoft's [counter calculations](https://learn.microsoft.com/en-us/windows/win32/wmisdk/timer-algorithm-counter-types) and [instance naming limitations](https://learn.microsoft.com/en-us/windows/win32/perfctrs/collecting-performance-data).

### Compare saved assessment periods

Use this review when the assessment rows include first and last observations. The importer only reads local files. Keep reports, exports, printed copies and workbooks private. On Windows choose an output directory outside the checkout and OneDrive.

```powershell
$review = @{
    Path = '.\current.json.gz', '.\prior-rows.jsonl.gz'
    Baseline = '2026-01-31'
    AsOf = '2026-03-31'
    MachinePath = '.\machines.json.gz'
    SoftwarePath = '.\software.csv.gz'
    KevPath = '.\known_exploited_vulnerabilities.json'
    EpssPath = '.\epss_scores.csv.gz'
    InactivityDays = 30
    DetailLimit = 10000
    FullCsv = $true
    OutputPath = $out
}
$saved = Import-MsDefenderRemediation @review
Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $out 'review.xlsx')
```

`Path`, `Baseline`, `AsOf` and `OutputPath` are required. Dates must be 1 to 3,660 days apart. Each [assessment](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities) row needs a device ID or name, CVE ID, software name, `FirstSeenTimestamp` and `LastSeenTimestamp`. Include vendor and version for accurate joins. Use full UTF-8 exports in CSV, JSON arrays, JSON objects, complete OData value collections, JSONL or NDJSON. The reader also accepts newline-separated objects with a .json extension. Gzip files must be single members with valid checksums. A delta, page with a continuation link, count mismatch or reversed date pair stops the review.

**Read the comparison**

- A finding groups the same device, CVE, vendor, product and version. Device ID takes precedence. A name-only row cannot match a device ID, even with the same spelling. Vendor, product and version labels must match exactly after trimming. The reader merges overlapping intervals before counting a finding on a given day. It retains distinct episodes for the reappearance check.
- Explicit offsets are normalized to UTC. Clocks without a zone retain their reported calendar day. The chart reconstructs intervals between observed dates. A day inside an interval need not have an independent reading. First and last date counts include overlapping source rows.
- If a [machine](https://learn.microsoft.com/en-us/defender-endpoint/api/machine) reported later than a finding, the interval closes on its last observed day. Otherwise the projection carries it forward through `InactivityDays` additional days (0–365). Machine readings after `AsOf` are ignored. Both endpoints use information available through the review day. A finding first seen before the cutoff can have a last date beyond it. These spanning rows are counted separately.
- **Continuing** means present at both endpoints. A gap in between is possible. **Reappeared** requires an earlier interval that ended before the baseline. **Later activity** requires a device reading after the latest observation of the finding. **No follow-up** means the window expired without that evidence. Neither absence class confirms a patch. An empty inventory does not establish a healthy device.
- **Compare scope** selects devices, groups, platforms, tags and severities. Several choices in a list are alternatives. A row must match each nonempty list. Age, signal and ended-support controls narrow the active queue separately. **Export counts** includes the selected scope. The chart and unfiltered scope counts always use the complete import. If finding rows are omitted, filtered counts use retained rows and device exclusivity is unknown.
- Priority uses high or critical severity, a supplied exploit signal, a dated known-exploitation record by the review day, or ended support. The [software inventory](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-inventory) can supply an end date or status without a finding. Review dates are distinct from the original collection time of undated metadata. An EPSS reference without a usable date or from a later day supplies no scores. Severity and recommended action conflicts on the same latest date suppress the disputed recommendation.
- Choose a CVE to inspect the selected source and row. The displayed first date can come from an earlier row. In Excel join `FindingQueue` to `ReviewInputs` on both `Input` (report number) and `SourceInput` (source number). Compare SHA-256 values with trusted originals. The consistency checks cannot establish authenticity.

**Add a saved hunting export**

Supply one or more local files with `-HuntingPath`, for example `Import-MsDefenderRemediation @review -HuntingPath '.\AdvancedHunting_Current.json.gz'`. Use JSON rows, arrays, JSONL, NDJSON, a complete OData `value` collection or a saved [Microsoft Graph result](https://learn.microsoft.com/en-us/graph/api/resources/security-huntingqueryresults?view=graph-rest-1.0) with a `results` array. The same gzip checks apply. The importer never signs in or runs a query.

Open **Evidence → Saved hunting coverage**. Select the input number to see why rows were skipped. The workbook has the same counts in `ReviewInputs`. Counts include duplicates.

- `Inventory` can add an end-of-support date or status. The device ID, vendor, product and version must all be present and identify exactly one assessed installation after trimming and ignoring case. The review skips incomplete or ambiguous matches. A CPE identifier alone supplies no support information.
- `Cve` and `DeviceUsers` contribute counts of rows and matches only. The report omits account lists and descriptions. These rows cannot supply scores, alter activity dates or close a finding.
- Only supply these record types. The reader can infer the type if the fields are unambiguous. If a column schema is present it must cover the returned columns. Rows dated after `AsOf` by `Timestamp`, `LastModifiedTime`, advisory publication or software first sighting are counted separately. Support can come from an undated inventory row. Check **Undated applied** before using that evidence for a historical review.

**Larger reviews**

The reader streams up to 256 assessment, software, machine and hunting files combined, 512 MiB decoded per file, 2 GiB and two million rows combined, with up to 100,000 distinct update groups. Normalized rows and groupings still use memory. The default detail allowance is 10,000 rows per table and a shared conservative text budget of 24 MiB. Adjust `-DetailLimit` (0–50,000) and `-DetailMiB` (1–48). Totals and daily counts include every accepted row even when detail is limited. The dashboard, its filters and the workbook use retained rows. Large printed tables show a marked preview. Use `-FullCsv` to save the complete ranked union of both endpoints alongside the report. `FindingsCsv` and `FindingsDigest` give the file and SHA-256. Values that could start formulas are prefixed with an apostrophe in CSV.

### Compare an inventory with saved advisory files

`Import-MsDefenderExposure` accepts CSV, JSON, JSONL or NDJSON with optional gzip. Supply a DeviceId or DeviceName plus CveId on each row of a [full assessment export](https://learn.microsoft.com/en-us/defender-endpoint/api/get-assessment-software-vulnerabilities). Combine shards from the same collection. The first row wins for repeated device, CVE, vendor, product and version. The report counts conflicting duplicates and keeps original severity, score and update information. A delta export cannot establish a full inventory.

```powershell
$assessment = @{
    Path = '.\devices.csv', '.\machines.jsonl.gz'
    AsOf = '2026-03-10T12:00:00Z'
    BaselineReport = '.\earlier-snapshot.json'
    KevPath = '.\known_exploited_vulnerabilities.json'
    EpssPath = '.\epss_scores.csv.gz'
    NvdPath = '.\nvdcve-2.0-2025.json.gz', '.\nvdcve-2.0-modified.json.gz'
    VerifyNvdMeta = $true
    OutputPath = $out
}
$report = Import-MsDefenderExposure @assessment
Export-MsDefenderWorkbook -ReportPath $report.JsonReport -OutputPath (Join-Path $out 'assessment.xlsx')
```

Only `Path` and `OutputPath` are required. On Windows choose ordinary local paths outside OneDrive. Linked folders, remote providers and mapped network drives are refused. No API credentials, downloads or device probes are used. Keep the assessment private. The HTML, CSV and workbook can include asset identities.

- Set `AsOf` to the inventory collection time with a UTC offset. Compare an earlier report with `BaselineReport`. A device missing from the new export does not prove that its software was fixed.
- Use a saved CISA KEV JSON catalog and FIRST EPSS CSV for separate membership and probability fields. A missing catalog is shown as unknown. `Import-MsDefenderRemediation` warns, and the report's **Evidence** view notes, when the catalog was released before the `-AsOf` day, because a CVE without a match may have been added later. An advisory's CISA dates never substitute for the supplied KEV file.
- `NvdPath` reads [NVD CVE 2.0](https://nvd.nist.gov/developers/vulnerabilities) JSON pages, [data feeds](https://nvd.nist.gov/vuln/data-feeds) and `nvd-cve-cache-v1` exports, with optional gzip. Only identifiers present in the device export can appear in the report. An incomplete page can leave gaps. Inspect the input table for page offsets, row counts, dates and SHA-256 digests.
- With `VerifyNvdMeta`, each NVD feed needs its matching file beside it. For `recent.json.gz` or `recent.json`, supply `recent.meta`. The importer checks uncompressed size and SHA-256, plus compressed length for gzip. A missing or mismatched file stops the import. Obtain both files from a trusted source. The check cannot authenticate their publisher. Omit this switch for API pages and compact caches.
- Results prefer a primary rating within the highest available CVSS version (4.0, 3.1, 3.0, 2.0). A score of zero is distinct from a missing score. The latest modification day wins. A date-only entry must agree with the latest timestamped revision that day. Unresolved conflicts and rejected advisories have no score. The report flags revisions from a later UTC day than the snapshot. Conflicting scores or vectors at the same priority are withheld. Disagreement in optional prose suppresses that text independently.
- Choose a CVE in **NVD advisories** to inspect its evidence and linked inventory. Use **Reference comparison** to find score differences. Add `-IncludeAdvisoryText` only if descriptions and recorded actions belong in this private report. No advisory links are opened.

Use one complete gzip member per compressed input. The reader checks the header, CRC and decoded size and rejects trailing data. Keep separate exports in separate files. Use valid UTF-8 JSON with a single root object and ratings in tenths from 0 to 10. Each NVD file is limited to 512 MiB decoded and 500,000 rows, with up to 128 files per import. The reader bounds the depth, values and length of a single record. Inventory data is held in memory. Split inventory shards above 67,108,864 characters and allow room for the combined HTML and JSON.

Use CSV on a filtered table, Excel for multiple sheets or print the current view to PDF.  A printed table holds up to 1,000 filtered rows, or fewer on some views, and the vulnerability worklists print their first eight columns. A note above the table says what was left out.  `-Redact` on performance workbook or dashboard export replaces identifiers, removes absolute times, drops policy and event data and discards decision history.  Distinctive numbers can still identify a workload.
