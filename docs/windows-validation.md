# Verify Defender on Windows 11

Use this guide to check whether a real machine records scans of the files created by the workload generator and whether detection and response events survive an archive import.  These checks leave Defender settings, exclusions, quarantine and event history alone.  The optional EICAR test can raise real alerts.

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
.\tests\Test-Capture.ps1 -Mode Mixed -RecordingSeconds 30 -RequireAttribution
```

The mixed workload uses PowerShell and a compiled C# helper.  Use `-Mode PowerShell` or `-Mode NativeExe` for separate profiles.  Review the result even if the command exits with an error.  A failed attribution check can still prove that the generator ran, the trace replayed and the temporary files were removed.

| Evidence | What it proves |
| --- | --- |
| File and byte counts, successful child processes, overlap and cleanup | The generator ran while Defender was recording. |
| Ranked row with the exact inventoried path and start inside both windows, with no reported skip | Defender recorded a scan of a generated data file.  The helper executable itself is excluded from the inventory. |
| Same target, start and duration on independent ETL replay | The individual result is reproducible.  The process column shows the process Defender reported. |
| No matching scan | Attribution is inconclusive.  The dashboard separates other targets, missing timestamps, times outside the overlap and skipped scans.  Only the top 100 scans are examined. |

A second run can explicitly request an on-demand scan of the new project tree.  This changes the workload.  Report it separately from background scanning.

```powershell
.\tests\Test-Capture.ps1 -Mode Mixed -RecordingSeconds 30 -RequireAttribution -ScanGeneratedFiles
```

This control also requires a Defender 1000 start event for the project and a 1001 completion with the same scan ID.  A completed folder scan alone cannot satisfy file attribution.

## 3. Optional live EICAR check

**This can trigger endpoint security alerts and automated incident handling.**  Use an authorised test endpoint.  The script requires active real-time protection and logging.  It retrieves the [official EICAR test file](https://www.eicar.org/download-anti-malware-testfile/) over HTTPS, verifies its length and SHA-256 and writes it as text in a unique temporary directory.  It never executes the file.

```powershell
.\tests\Test-Detection.ps1 -Eicar
```

A pass requires all of the following.

- A fresh [Defender 1116 detection](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus) for EICAR and the exact path, after both the record and time markers.
- A later 1117 event for the same path and detection GUID, with a successful protective action.  An allow action, missing result code, failure event or missing file alone cannot pass.
- The file is absent before cleanup and an independent Windows event query finds both records.
- Both records appear in the live endpoint report and the reimported EVTX ZIP.  Both HTML reports contain the detection GUID.

The default wait is 75 seconds.  For a separate on-demand control, `.\tests\Test-Detection.ps1 -Eicar -ScanIfPresent` requests a custom scan of only the new directory if the file is still present after ten seconds.  A blocked download, an unavailable log or no matching pair is inconclusive for the full pipeline.  Do not disable controls or change exclusions to get a pass.

## Keep the evidence private

Capture results stay under `tests\results\capture_<GUID>` by default.  Open the full HTML locally and check **Generated workload**.  Detailed endpoint and support reports show **Defender detections and responses** when records are available.  Full reports, transcripts, AI exports, recordings, CABs and EVTX files may contain sensitive host data.  Share only verdicts and aggregate counts.  Keep failures and inconclusive results visible in any comparison.

The older `defender-test.ps1` and `defender-validation-loop.ps1` can change exclusions.  They are outside this procedure.
