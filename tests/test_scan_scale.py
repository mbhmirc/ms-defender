"""Opt-in boundary checks for portable JSON replay and the offline browser."""
import argparse
import csv
import hashlib
import json
import math
import os
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

SIZE = 100_000
ORIGIN = 133801632000000000
ROOT = Path(__file__).resolve().parents[1]


def scan(i):
    start = ORIGIN + 10_000 * i
    duration = 10_000 + (SIZE - i) // 5
    skip = i % 5 == 4
    return dict(StartTime=start, EndTime=start + duration, Duration=duration,
                Path=rf"D:\Synthetic\unit{i:06d}.obj", ProcessPath=rf"C:\Lab\compiler{i % 50}.exe",
                ScanType="FileScan" if skip else "RealTimeScan",
                SkipReason="Excluded" if skip else "Not skipped", ProcessId=4000 + i % 50)


def fixtures(folder):
    overview = dict(RealTimeScans=80_000, FileScans=20_000, OnDemandScans=0, ProcessScans=0,
                    StartTime=ORIGIN, EndTime=ORIGIN + (SIZE + 10) * 10_000, SkipScanCount=20_000)
    with (folder / "input.json").open("w", encoding="utf-8") as f:
        f.write('{"Overview":' + json.dumps(overview) + ',"TopScans":[')
        for i in range(SIZE):
            if i:
                f.write(",")
            f.write(json.dumps(scan(i), separators=(",", ":")))
        f.write("]}")
    # Repeating a null slot exercises the structural limit without making a second huge dataset.
    (folder / "rows.json").write_text('{"TopScans":[' + "null," * SIZE + '{"Duration":1}]}', encoding="utf-8")
    with (folder / "bytes.json").open("wb") as stream:
        stream.truncate(64 * 1024 * 1024 + 1)


def run_import(shell, folder):
    script = r"""
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PWD 'MSDefender/MSDefender.psd1') -Force
$localFolder=$env:DEFENDER_SCALE_FIXTURES
$options=@{Format='DefenderRaw';OutputPath=$localFolder;TopN=20;SourceHost='Synthetic'}
foreach ($case in @('rows','bytes')) {
    $expected=if ($case -eq 'rows') {'*100,000 scan rows*'} else {'*64 MiB*'}
    $blocked=$false
    try { Import-MsDefenderPerformanceReport -Path (Join-Path $localFolder "$case.json") @options | Out-Null }
    catch {if ($_.Exception.Message -like $expected) {$blocked=$true} else { throw }}
    if (-not $blocked -or (Get-ChildItem -LiteralPath $localFolder -Filter 'DefenderPerf*')) {
        throw 'Oversized input produced a report or did not fail as expected.'
    }
}
$watch=[Diagnostics.Stopwatch]::StartNew()
$null=Import-MsDefenderPerformanceReport -Path (Join-Path $localFolder 'input.json') @options
$watch.Stop()
"PowerShell $($PSVersionTable.PSVersion) completed the import in $([math]::Round($watch.Elapsed.TotalSeconds,2)) seconds."
"""
    subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script], check=True,
                   cwd=ROOT, timeout=600, env={**os.environ, "DEFENDER_SCALE_FIXTURES": str(folder)})
    report, = folder.glob("DefenderPerf_Imported_*.json")
    return report


def verify(report):
    result = json.loads(report.read_text(encoding="utf-8-sig"))
    assert result["SourceInfo"]["Sha256"].lower() == hashlib.sha256((report.parent / "input.json").read_bytes()).hexdigest()
    assert len(result["PerformanceImpactTable"]) == len(result["TopScanContexts"]) == 20
    profile = result["ScanProfile"]
    assert profile["SourceRows"] == profile["ReportedTotal"] == len(profile["Rows"]) == SIZE
    assert profile["Measured"] == profile["Timed"] == 80_000
    assert profile["Skipped"] == 20_000 and profile["Unknown"] == 0
    assert profile["Coverage"] == "All reported rows"
    edges, ticks = Counter(), []
    for i, row in enumerate(profile["Rows"]):
        source = scan(i)
        measured = source["SkipReason"] == "Not skipped"
        assert row["State"] == ("Measured" if measured else "Skipped")
        assert row["OffsetMs"] == (source["StartTime"] - ORIGIN) / 10_000
        assert row["DurationMs"] == source["Duration"] / 10_000
        assert row["Target"] == source["Path"] and row["Process"] == source["ProcessPath"]
        assert row["Pid"] == source["ProcessId"] and row["Type"] == source["ScanType"]
        assert row["Skip"] == source["SkipReason"]
        if measured:
            ticks.append(source["Duration"])
            edges[source["StartTime"]] += 1
            edges[source["EndTime"]] -= 1
    busy = overlap = active = peak = 0
    last = ORIGIN
    for time, change in sorted(edges.items()):
        if active:
            busy += time - last
        if active > 1:
            overlap += time - last
        active += change
        peak = max(active, peak)
        last = time
    assert active == 0 and peak == profile["PeakParallel"]
    assert profile["BusyMs"] == busy / 10_000 and profile["OverlapMs"] == overlap / 10_000
    assert profile["TotalMs"] == sum(ticks) / 10_000
    ticks.sort()
    for q in (50, 95, 99):
        assert profile[f"P{q}Ms"] == ticks[math.ceil(q * len(ticks) / 100) - 1] / 10_000


def browser_check(report, channel):
    with sync_playwright() as pw:
        target = {"executable_path": channel} if Path(channel).is_absolute() else {"channel": channel}
        browser = pw.chromium.launch(headless=True, **target)
        page = browser.new_page(offline=True, accept_downloads=True)
        errors, requests = [], []
        page.on("pageerror", errors.append)
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("request", lambda r: requests.append(r.url) if r.url.startswith(("http:", "https:")) else None)
        page.goto(report.with_suffix(".html").as_uri())
        page.locator("nav").get_by_text("Scan timing", exact=True).click()
        timing = page.get_by_role("region", name="Scan timing summary")
        expect(timing).to_contain_text("80,000 measured", timeout=60_000)
        expect(timing).to_contain_text("20,000 skipped")
        page.get_by_label("Group scans by", exact=True).select_option("Extension")
        table = page.get_by_role("table", name="Scan distribution")
        expect(table).to_contain_text(".obj")
        with page.expect_download() as info:
            page.locator(".panel").filter(has=table).get_by_text("CSV", exact=True).click()
        with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
            header, row = csv.reader(stream)
        assert len(row) == len(header) and "80000" in row and ".obj" in row
        page.get_by_label("Window start in ms").fill("0")
        page.get_by_label("Window end in ms").fill("10")
        page.get_by_role("button", name="Apply interval").click()
        expect(timing).to_contain_text("8 measured")
        page.get_by_role("button", name="Full recording", exact=True).click()
        expect(timing).to_contain_text("80,000 measured")
        browser.close()
        assert not errors, errors
        assert not requests, requests


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions for the test.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shell", default="pwsh", help="PowerShell executable for the import")
    parser.add_argument("--channel", default="chrome", help="Installed Playwright browser channel or absolute browser path")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="DefenderScale_") as name:
        work = Path(name)
        fixtures(work)
        saved = run_import(args.shell, work)
        verify(saved)
        browser_check(saved, args.channel)
    print("[PASS] 100,000 scan rows, independent timing, input limits, offline filtering and CSV.")
