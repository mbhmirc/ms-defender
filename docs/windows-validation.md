# Verify Defender on Windows 11

Use this guide to check whether a real machine records scans of the files created by the workload generator and whether detection and response events survive an archive import.  These checks leave Defender settings, exclusions, quarantine and event history alone.  The optional EICAR test can raise real alerts.

## Run the checks together

Run from the repository root in an elevated Windows PowerShell session with active Defender Antivirus. The probe reads status, preferences and the Defender Operational channel. It makes no recording.

```powershell
.\tests\Invoke-WindowsValidation.ps1 -ProbeOnly
$run = $null
$run = .\tests\Invoke-WindowsValidation.ps1 -Mode Mixed,NativeExe,PowerShell -IncludeCustomScan
$run.Status
Invoke-Item -LiteralPath $run.Report
```

The default is one 30-second Mixed recording and a replay of ordinary events. The command above runs all three modes separately and adds a fourth Mixed recording of at least 45 seconds with an explicit project scan. Each background run must independently pass the top-100 attribution check. A custom scan cannot substitute for a missed background scan. The deeper replay requests up to 50,000 scan rows and verifies the recording hash and generated path inventory. The ranked scans can also appear in the deeper set. **Never add those two counts.**

A new directory under `%LOCALAPPDATA%\Defender2\runs` contains the summary page, JSON, traces, event files, reports, logs and an integrity manifest. Keep this directory private. Use `-OutputRoot` to choose another private local directory outside the repository and cloud sync. A live test can take several minutes per capture, including Defender's support collection and two trace replays.

Each capture runs `MpCmdRun.exe -GetFiles` and replaces the existing `MpSupportFiles.cab`.  [Copy a CAB you need to keep](../README.md#capture-a-real-workload) before you start.

- **Passed** requires successful requested tests, active protection at both checks, matching readouts of Defender status and visible preferences, a retained log marker and no selected configuration or protection events in the interval.
- **Review required** means the test ran but the protection checks disagree or the event window is incomplete. Automatic policy refreshes can occur during a run. Compare the endpoint and management records before assigning a cause.
- **Incomplete** identifies a failed step. The script keeps a local error log and stops additional recordings after a workload failure. Passed parts remain available for review. A failed prerequisite can stop the run before the directory exists.

Every completed run returns its object, so `$run.Report`, `$run.Directory` and `$run.ManifestSha256` also work for **Review required** and **Incomplete**. Those two outcomes write an error and set exit code 1 as well. A failed prerequisite throws before there is a result. Clear `$run` first, as above, so an earlier run is never rechecked by mistake.

The protection check compares field hashes in memory and saves counts, without preference values. The output root must be a private local path. A directory junction or other reparse point in the path is refused. The log check reads the original marker again to verify that the same record is still present. It checks events 5000, 5001, 5004, 5007, 5010, 5012 and 5013 between two channel records. The result describes what was observable in that window. It cannot rule out every transient change. The script never writes preferences or exclusions.

### Preserve the result

Keep the manifest digest from the console separately. Check a copied run with the original digest. On Windows the verifier checks for redirected ancestors and OneDrive roots before walking the selected directory. It rejects links, missing files, additions and changed bytes.

```powershell
.\tests\Test-ValidationDirectory.ps1 -Path $run.Directory -ExpectedSha256 $run.ManifestSha256
```

Omit `-ExpectedSha256` for a consistency check against the adjacent manifest only. Someone able to change both the manifest and the files could make them consistent. Hashes alone cannot establish authorship.

### Recheck the recorded observations

On Windows, recheck both the file list and the observations using only the archived run. This command works with a complete workload run or an events-only run. It reads no current Defender settings or live event channels. It starts no load, scan or detection test.

```powershell
$proof = .\tests\Test-ValidationDirectory.ps1 -Path $run.Directory -ExpectedSha256 $run.ManifestSha256 -RecheckEvidence
$proof.Evidence.Captures | Format-Table Run, Mode, Generated, Children, Ranked, Replayed, Distinct, HelperScans, ScanElapsedMs
$proof.Evidence | Select-Object SavedStatus, OrdinaryEvents, CustomScans, SavedResponseSource, EicarWithinRun, EicarActionId, EicarElapsedMs
```

The verifier checks the manifest at both ends of the run. It [rebuilds each investigation](field-guide.md#replay-and-verify-a-recording) with the original path inventory, compares the ETL digest and reconciles the capture summary. Each recording and event archive must belong to one run or control. Each event report must match its archive digest, size and recorded event headers. The workload intervals, requested recordings and actual traces must occur in sequence on the same host within the run window. The verifier requires generated bytes and checks the helper expected for each mode. The archived control must contain a completed 1000/1001 scan for the full generated project path, the same computer and the workload interval. Its elapsed time comes from the two event timestamps. The separate ordinary event sample must contain no threat detection. When an EICAR pair is present, the verifier checks its original Operational channel, identities, action and precise elapsed time.

A run marked `Fresh test` must contain both EICAR timestamps within its own interval. A `Saved replay` can describe an earlier event. `EicarWithinRun` reports that timing check independently of the recorded source label. Timestamps alone cannot prove who initiated a test.

`SavedStatus` reflects the original protection summary. The verifier checks the summary for consistency, including event counts. It cannot reconstruct earlier preferences or report current protection from the archive. Keep the run folder and its separate manifest digest.

### Replay an existing EICAR pair

Pass a nonempty local Defender Operational EVTX up to 64 MiB containing just the known 1116 and 1117 records. Keep it outside synced folders and links. The reader checks the event headers, ordered record IDs, shared detection ID, matching test name, source, UTC timestamps, successful action and elapsed time. `-EventsOnly` skips the workload but still checks ordinary events on this PC. Omit it to combine saved replay with the capture tests. The saved pair describes its original test. Replay does not create an EICAR file or prove the current machine would detect one.

```powershell
$replay = .\tests\Invoke-WindowsValidation.ps1 -EventsOnly -EicarEventLog C:\Evidence\pair.evtx
```

An explicit `-Eicar` requests a new test alert instead. See the [live test precautions](#3-optional-live-eicar-check) first. The live and saved switches cannot be combined. If a prior stage fails, the combined script skips a fresh EICAR test.

## Continue in local Codex

Open the `ms-defender` checkout on the Windows computer and choose **This computer** in Codex.  Check `git status -sb` and `git remote -v` locally.  If the checkout is clean on `main`, update with `git pull --ff-only origin main`.  If you need a new copy, use `git clone https://github.com/mbhmirc/ms-defender.git` in a suitable parent folder and open the new folder.

Use this prompt for the local session.

> Continue Defender 2.0.  Read AGENTS.md and docs/windows-validation.md.  Check this Windows machine, run offline checks and the ordinary event archive test, then validate the mixed workload with strict attribution.  Keep the custom scan separate.  Report blocked or inconclusive stages and the evidence for each pass.  Keep endpoint data local and leave Defender policy unchanged.

Include the EICAR check explicitly in the request only on a machine authorised for a test alert.  [The evidence matrix](peer-review.md#direct-tests) records which parts have already run on hosted Windows machines.

## 1. Check prerequisites and ordinary events

Run each command from the repo root.  The offline suite works without elevation.  For live checks use elevated Windows PowerShell 5.1 with the Defender performance cmdlets.  Check the service and real-time protection first.  If prerequisites are missing, record that limitation and skip the affected check.

```powershell
.\tests\Invoke-OfflineChecks.ps1
.\tests\Test-Capture.ps1 -ProbeOnly -RequireAttribution
.\tests\Test-EventArchive.ps1
```

The archive test reads up to two existing non-threat records from the Defender Operational channel.  It generates endpoint JSON and HTML, exports those records to EVTX, packages them in a ZIP and reimports it.  It compares provider, event ID and record ID and requires zero imported detections.  The test removes its private working directory.  An empty or inaccessible log cannot provide this evidence.

## 2. Measure the actual generator

```powershell
$local = Join-Path $env:LOCALAPPDATA 'Defender2\runs'
.\tests\Test-Capture.ps1 -OutputRoot $local -Mode Mixed -RecordingSeconds 30 -RequireAttribution
```

The mixed workload uses PowerShell and a compiled C# helper.  Use `-Mode PowerShell` or `-Mode NativeExe` for separate profiles.  Review the result even if the command exits with an error.  A failed attribution check can still prove that the generator ran, the trace replayed and the temporary files were removed.

| Evidence | What it proves |
| --- | --- |
| File and byte counts, successful child processes, overlap and cleanup | The generator ran while Defender was recording. |
| Ranked row with the exact inventoried path and start inside both windows, with no reported skip | Defender recorded a scan of a generated data file.  The helper executable itself is excluded from the inventory. |
| Same target, start and duration on independent ETL replay | The individual result is reproducible. The process column shows the process Defender reported. |
| No matching scan | Attribution is inconclusive.  The dashboard separates other targets, missing timestamps, times outside the overlap and skipped scans.  The attribution gate uses the top 100 scans. A deeper replay can add evidence. |

For the combined run, match the replay to the same recording and generated file inventory. Each ranked match for a generated file needs a separate replay row with the same target, process, scan type, start millisecond and duration. Older reports retain only two decimal places of duration. The comparison allows half their rounding unit. Current reports preserve 100 ns ticks. A **Count mismatch** or a changed recording digest requires investigation. If the Microsoft reader dropped duplicate starts, the imported report carries that warning. It describes only the rows the reader returned.

A second run can explicitly request an on-demand scan of the new project tree.  This changes the workload.  Report it separately from background scanning.

```powershell
.\tests\Test-Capture.ps1 -OutputRoot $local -Mode Mixed -RecordingSeconds 45 -RequireAttribution -ScanGeneratedFiles
```

This control also requires a Defender 1000 start event for the project and a 1001 completion with the same scan ID.  A completed folder scan alone cannot satisfy file attribution.

### Optional support CAB check

`Test-CabStructure.ps1` compares an imported support CAB with a separate `expand.exe` extraction. It checks the file count, every setting source, the scalar values and the digest. Run it after a Defender platform update or a change to the CAB reader. The combined run and the offline suite do not include it.

**It replaces the existing `MpSupportFiles.cab`**, so it refuses to start without `-ReplaceSupportCab`. [Copy a CAB you need to keep](../README.md#capture-a-real-workload) first. It needs an elevated session, changes no Defender settings and removes its extracted copy.

```powershell
.\tests\Test-CabStructure.ps1 -ReplaceSupportCab
```

The output holds counts and coverage only. A failure names the stage, not the values.

## 3. Optional live EICAR check

**This can trigger endpoint security alerts and automated incident handling.**  Use an authorised test endpoint.  The script requires active real-time protection and logging.  It retrieves the [official EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) over HTTPS, verifies its length and SHA-256 and writes it as text in a unique temporary directory.  It never executes the file.

```powershell
.\tests\Test-Detection.ps1 -Eicar
```

Add `-SaveEventLog C:\Evidence\pair.evtx` with a new filename in an existing private local directory to preserve just the verified pair. The checker never exports a full channel. The combined command above saves the filtered pair automatically when a live test succeeds.

A pass requires all of the following.

- A fresh [Defender 1116 detection](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) for EICAR and the exact path, after both the record and time markers.
- A later 1117 event for the same path and detection GUID, with a successful protective action.  An allow action, missing result code, failure event or missing file alone cannot pass.
- The file is absent before cleanup and an independent Windows event query finds both records.
- Both records appear in the live endpoint report and the reimported EVTX ZIP.  Both HTML reports contain the detection GUID.

The default wait is 75 seconds.  For a separate on-demand control, `.\tests\Test-Detection.ps1 -Eicar -ScanIfPresent` requests a custom scan of only the new directory if the file is still present after ten seconds.  A blocked download, an unavailable log or no matching pair is inconclusive for the full pipeline.  Do not disable controls or change exclusions to get a pass.

## Keep the evidence private

Capture results stay under `%LOCALAPPDATA%\Defender2\runs\capture_<GUID>` by default.  `-OutputRoot` can name another private local folder.  The checkout, known sync folders and network paths are refused.  Open the full HTML locally and check **Generated workload**.  Detailed endpoint and support reports show **Defender detections and responses** when records are available.  Full reports, transcripts, AI exports, recordings, CABs and EVTX files may contain sensitive host data.  Share only verdicts and aggregate counts.  Keep failures and inconclusive results visible in any comparison.

The older `defender-test.ps1` and `defender-validation-loop.ps1`, their module commands `Test-MsDefenderPerformanceAudit` and `Invoke-MsDefenderValidationLoop`, and any `-ValidateExclusions` run can change exclusions.  The module commands ask for confirmation first.  They are outside this procedure.

In a lab run with `-StrictCAB`, record which account owns the fresh `MpSupportFiles.cab`, for example with `(Get-Acl $cab).GetOwner([Security.Principal.SecurityIdentifier]).Value`.  The audit accepts only SYSTEM, Administrators, TrustedInstaller or the Defender service as owner.  When it refuses a CAB it reports the owner SID, so a run that says no fresh CAB was produced shows whether the owner check caused it.  Test this on a host with UAC enabled and on one with it disabled.
