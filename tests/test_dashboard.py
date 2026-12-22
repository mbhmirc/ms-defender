"""Optional browser regression test. Run after examples/New-SampleDashboard.ps1."""
import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


def exercise(page, demo, tmp):
    def open_section(name):
        page.locator("nav").get_by_text(name).first.click()

    page.goto(demo.as_uri())
    expect(page.locator("h1")).to_have_text("Scan performance")
    expect(page.locator(".metrics")).to_contain_text("44.8 s")
    expect(page.locator(".metrics")).to_contain_text("5,104")
    page.get_by_role("button", name="Scans", exact=True).first.click()
    expect(page.locator(".rank").first).to_contain_text("1,648")
    page.locator(".rank").first.click()
    expect(page.locator("dialog")).to_contain_text("MSBuild.exe")
    page.get_by_text("View matching scan contexts").click()
    expect(page.locator("tbody tr")).to_have_count(3)
    expect(page.locator(".timeline")).to_be_visible()
    page.locator("tbody button").first.click()
    expect(page.locator("dialog")).to_contain_text("RealTime")
    page.keyboard.press("Escape")
    open_section("Overview")
    page.locator(".legend-item").first.click()
    expect(page.locator("dialog")).to_contain_text("84%")
    page.keyboard.press("Escape")
    open_section("Impact explorer")
    impact = page.locator(".panel").first
    expect(impact.locator("tbody tr")).to_have_count(12)
    impact.get_by_text("Next", exact=True).click()
    expect(impact.locator(".pager")).to_contain_text("13")
    impact.get_by_label("Categories").select_option("Process")
    expect(impact.locator("tbody tr")).to_have_count(6)
    impact.get_by_text("Duration", exact=True).click()
    expect(impact.locator("tbody tr").first).to_contain_text("nuget.exe")
    impact.get_by_role("searchbox").fill("msbuild")
    expect(impact.locator("tbody tr")).to_have_count(1)
    impact.get_by_role("searchbox").fill("nothing matches")
    expect(impact.get_by_text("No matching rows", exact=False)).to_be_visible()
    impact.get_by_text("Reset", exact=True).click()
    with page.expect_download() as info:
        impact.get_by_text("CSV", exact=True).click()
    with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
        assert len(list(csv.reader(stream))) == 37, "Expected every page in CSV"
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    expect(impact.locator("tbody tr")).to_have_count(36)
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    expect(impact.locator("tbody tr")).to_have_count(12)
    open_section("Compare runs")
    expect(page.locator(".comparison")).to_contain_text("+31.58%")
    expect(page.locator("main")).to_contain_text("Workload verification · Slower")
    page.get_by_label("Baseline", exact=True).select_option("0")
    expect(page.locator("main")).to_contain_text("Workload verification · Inconclusive")
    expect(page.locator("main")).to_contain_text("Defender component versions changed within or between runs.")
    expect(page.locator("main")).to_contain_text("Different recording length")
    page.get_by_text("Inspect change", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Mean time per scan")
    page.keyboard.press("Escape")
    page.get_by_text("Process", exact=True).first.click()
    expect(page.locator(".comparison")).to_contain_text("MSBuild.exe")
    open_section("Treemap")
    expect(page.locator(".tile")).to_have_count(6)
    page.locator(".tile").first.click()
    expect(page.locator("dialog")).to_contain_text("MSBuild")
    page.keyboard.press("Escape")
    page.get_by_label("Group by").select_option("Folder")
    page.get_by_label("Folder depth").select_option("2")
    expect(page.locator(".tile")).to_have_count(2)
    page.get_by_label("Filter treemap").fill("Release")
    expect(page.locator(".tile")).to_have_count(1)
    page.get_by_role("button", name="Scans", exact=True).first.click()
    expect(page.locator(".tile")).to_contain_text("25 scans")
    open_section("Resources")
    expect(page.locator(".chart-zone svg")).to_be_visible()
    page.get_by_label("Inspect sample").focus()
    page.keyboard.press("Home")
    expect(page.locator(".readings")).to_contain_text("Defender CPU 7%")
    page.get_by_role("button", name="RAM", exact=True).click()
    expect(page.locator(".plot-tools")).to_contain_text("working set")
    page.get_by_role("button", name="I/O", exact=True).click()
    page.get_by_label("Time window").select_option("15")
    expect(page.get_by_role("table", name="Timed scans")).to_contain_text("Atlas")
    open_section("Fleet")
    expect(page.get_by_role("table", name="Host comparison").locator("tbody tr")).to_have_count(2)
    expect(page.get_by_role("table", name="Configuration differences")).to_contain_text("ASR.Example rule")
    open_section("Endpoint")
    expect(page.locator("main")).to_contain_text("Block")
    page.get_by_text("Illustrative audit event").click()
    expect(page.locator("dialog")).to_contain_text("ASR")
    page.keyboard.press("Escape")
    open_section("Exclusions")
    expect(page.locator("main")).to_contain_text("Legacy")
    open_section("Diagnostics")
    expect(page.locator("main")).to_contain_text("Network protection")
    page.click("#theme")
    expect(page.locator("html")).to_have_class("dark")
    page.set_viewport_size({"width": 390, "height": 844})
    for name in ("Overview", "Impact explorer", "Scan activity", "Compare runs", "Exclusions", "Diagnostics", "Treemap", "Endpoint", "Resources", "Fleet"):
        open_section(name)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), name
    page.set_viewport_size({"width": 1440, "height": 1000})
    invalid = tmp / "invalid.json"
    invalid.write_text("{}", encoding="utf-8")
    page.set_input_files("#files", invalid)
    expect(page.locator("#message")).to_be_visible()
    broken = tmp / "broken.json"
    broken.write_text('{"ReportMetadata":{},"PerformanceImpactTable":[],"ResourceSamples":[null]}', encoding="utf-8")
    page.set_input_files("#files", broken)
    expect(page.locator("#message")).to_contain_text("Invalid ResourceSamples")
    # A rejected batch must leave the report selector, page and baseline intact.
    previous = page.get_by_label("Active report").input_value()
    title = page.title()
    small = {"ReportMetadata": {"Kind": "Diagnostics"}, "PerformanceImpactTable": []}
    batch = tmp / "first.json"
    batch.write_text(json.dumps({**small, "Endpoint": {}}), encoding="utf-8")
    for content, label in [
        ({"SupportBundle": {"Files": [None]}}, "SupportBundle.Files"),
        ({"Endpoint": {"Activity": {"Events": [[]]}}}, "Activity.Events"),
        ({"CABIntelligence": {"Settings": ["unexpected"]}}, "CABIntelligence.Settings"),
        ({"ResourceSamples": [{"AtMs": 0, "Top": [5]}]}, "ResourceSamples.Top"),
        ({"ResourceActivity": {"PeakAtMs": 9e15}}, "ResourceActivity.PeakAtMs"),
        ({"SupportBundle": {"Connectivity": {"Attempts": [None]}}}, "Connectivity.Attempts"),
        ({"ReportMetadata": []}, "full DefenderPerf"),
        ({"SupportBundle": {"Files": [{"Bytes": {"toString": None}}]}}, "No files were added"),
    ]:
        broken.write_text(json.dumps({**small, **content}), encoding="utf-8")
        page.set_input_files("#files", [batch, broken])
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text(label)
        expect(page.get_by_label("Active report").locator("option")).to_have_count(3)
        expect(page.get_by_label("Active report")).to_have_value(previous)
        assert page.title() == title
    source = json.loads((demo.parent / "DefenderPerf_Demo_2.json").read_text(encoding="utf-8-sig"))
    value = '=1+2, "text" </script><img src=x onerror=alert(1)>'
    source["PerformanceImpactTable"][0]["Item"] = value
    source["Endpoint"]["Events"][0]["Message"] = value
    source["LiveRefreshSeconds"] = 5
    source["ReportMetadata"].update(ComputerName="NEW-HOST", RealTimeProtection=None, SyntheticWorkload=True)
    imported = tmp / "example.json"
    imported.write_text(json.dumps(source), encoding="utf-8")
    page.set_input_files("#files", imported)
    expect(page.locator("#message")).to_be_hidden()
    expect(page.locator("main")).to_contain_text("Different host")
    expect(page.locator("main")).to_contain_text("Workload verification · Inconclusive")
    page.get_by_label("Active report").select_option("3")
    open_section("Overview")
    expect(page.locator("main")).to_contain_text("Synthetic workload enabled")
    expect(page.locator(".metrics")).to_contain_text("Unknown")
    open_section("Impact explorer")
    impact.get_by_role("searchbox").fill("onerror")
    expect(impact.locator("tbody tr")).to_have_count(1)
    expect(page.locator("img")).to_have_count(0)
    with page.expect_download() as info:
        impact.get_by_text("CSV", exact=True).click()
    with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.reader(stream))
        assert len(rows) == 2 and rows[1][0] == "'" + value


def check_fixtures(page, root):
    for name in ("empty.html", "test [1].html", "redacted.html"):
        page.goto((root / "dashboard" / name).as_uri())
        expect(page.locator("h1")).to_have_text("Scan performance")
        if name == "empty.html":
            expect(page.locator("main")).to_contain_text("No performance rows")
        if name == "redacted.html":
            expect(page.locator("#load")).to_be_hidden()
            expect(page.locator("nav button")).to_have_count(5)
        expect(page.locator("img")).to_have_count(0)
    page.goto(next((root / "compare").glob("*.html")).as_uri())
    expect(page.locator("h1")).to_have_text("Compare runs")
    expect(page.locator(".comparison")).to_contain_text("Current only")
    expect(page.locator("main")).to_contain_text("NetworkProtection.Mode")


def change_once(source, target, value):
    """Return a JSON report source that differs from the original in exactly one place.

    A str target is source text that must occur once. It is replaced by value as text, which keeps
    duplicate keys, key casing and number formats that a JSON round trip would lose. A tuple target
    is the path of one value in the parsed report, for values whose text repeats in the source.
    """
    if isinstance(target, str):
        assert source.count(target) == 1, (target, source.count(target))
        return source.replace(target, value)
    report = json.loads(source)
    parent = report
    for step in target[:-1]:
        parent = parent[step]
    assert json.dumps(parent[target[-1]]) != json.dumps(value), target
    parent[target[-1]] = value
    return json.dumps(report, separators=(",", ":"))


def check_rejected(page, source, message, changes):
    """Import each single change on its own and expect the message of the validator that owns the rule."""
    for target, value in changes:
        changed = change_once(source, target, value)
        page.locator("#files").set_input_files({"name": "bad.json", "mimeType": "application/json", "buffer": changed.encode()})
        expect(page.locator("#message")).to_contain_text(message)
        page.reload()


def check_damaged_source(page, root):
    """A log that stops decoding after its indexed lines still shows them, with replacement characters marked.

    The importer keeps the records it read before a decode error and reports the source as Failed. This copy
    of the saved service log has U+FFFD in its damaged line and an unpaired surrogate far past the last line.
    """
    import hashlib

    source = (root / "service-example.log").read_bytes()
    report = (root / "service-log.json").read_text(encoding="utf-8-sig")
    text = source[2:].decode("utf-16-le")
    assert source[:2] == b"\xff\xfe" and text.count("broken\x00line") == 1 and text.endswith("\n")
    # The importer treats U+FFFD like NUL, and it drops the whole block it was reading when decoding fails.
    # One long unfinished line keeps that block clear of the indexed lines, so only the fields below change.
    damaged = (b"\xff\xfe" + (text.replace("broken\x00line", "broken\ufffdline") + "p" * 150000).encode("utf-16-le")
               + b"\x00\xdc" + " tail".encode("utf-16-le"))
    digest = hashlib.sha256(source).hexdigest().upper()
    assert report.count(digest) >= 2
    changed = json.loads(report.replace(digest, hashlib.sha256(damaged).hexdigest().upper()))
    index = changed["SupportBundle"]["ServiceLogs"]
    assert index["Sources"][0]["Status"] == "Parsed"
    index["Sources"][0]["Status"] = "Failed"
    for files in (changed["SupportBundle"]["Files"], changed["CABIntelligence"]["Manifest"]["Files"]):
        assert len(files) == 1 and files[0]["Bytes"] == len(source)
        files[0]["Bytes"] = len(damaged)
    line = next(x for x in index["Entries"] if "|Malformed|" in x).split("|")[1]
    chosen = {"name": "MPLog-Example.log", "mimeType": "text/plain", "buffer": damaged}
    page.goto((root / "service-log.html").as_uri())
    page.locator("#files").set_input_files({"name": "damaged.json", "mimeType": "application/json", "buffer": json.dumps(changed).encode()})
    expect(page.locator("#run option")).to_have_count(2)
    expect(page.get_by_role("table", name="Service log sources", exact=True)).to_contain_text("Failed")
    records = page.get_by_role("table", name="Service records", exact=True)
    page.get_by_label("Service record type", exact=True).select_option("Malformed")
    records.get_by_text("Malformed", exact=True).click()
    page.get_by_label("Choose matching service log", exact=True).set_input_files(chosen)
    expect(page.locator("dialog")).to_contain_text("Source digest matches. Lines marked [U+FFFD] contain text that could not be decoded.")
    expect(page.locator("dialog pre")).to_have_text(line + "    [U+FFFD] broken\ufffdline")
    page.keyboard.press("Escape")
    page.get_by_label("Service record type", exact=True).select_option("Process impact")
    records.get_by_text("Process impact", exact=True).click()
    page.get_by_label("Choose matching service log", exact=True).set_input_files(chosen)
    expect(page.locator("dialog")).to_contain_text("Source digest matches. The excerpt can contain")
    expect(page.locator("dialog pre")).to_contain_text("ProcessImageName:")
    expect(page.locator("dialog pre")).not_to_contain_text("U+FFFD")
    page.keyboard.press("Escape")


def insights(page, root):
    root = root.parent / "insights"
    page.goto((root / "operational-report.html").as_uri())
    page.locator("nav").get_by_text("Event review").first.click()
    expect(page.get_by_label("Event review summary")).to_have_count(0)
    coverage = page.get_by_label("CAB event coverage")
    expect(coverage).to_contain_text("14 headers")
    expect(coverage).to_contain_text("11 selected")
    expect(coverage).to_contain_text("1 conflicting field")
    captures = page.get_by_role("table", name="CAB scan IDs")
    expect(captures.locator("tbody tr")).to_have_count(2)
    expect(captures).to_contain_text("Both records")
    expect(captures).to_contain_text("Start only")
    page.get_by_label("Text event categories", exact=True).select_option("Detection")
    entries = page.get_by_role("table", name="CAB event details")
    expect(entries.locator("tbody tr")).to_have_count(3)
    page.get_by_label("Text event copies", exact=True).select_option("Backup")
    expect(entries.locator("tbody tr")).to_have_count(2)
    expect(entries.locator("tbody")).to_contain_text("EICAR")
    entries.get_by_text("1117", exact=True).click()
    dialog = page.locator("dialog")
    expect(dialog).to_contain_text("MPOperationalEvents.txt.bak")
    expect(dialog).to_contain_text("0x00000000")
    expect(dialog).to_contain_text("3/4/2026 10:11:12 AM")
    expect(dialog).not_to_contain_text("private-")
    expect(dialog).not_to_contain_text("Protective action recorded")
    page.keyboard.press("Escape")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto((root / "detection-logs.html").as_uri())
    page.locator("nav").get_by_text("Event review").first.click()
    digests = page.get_by_role("table", name="File hashes in Defender logs")
    expect(digests.locator("tbody tr")).to_have_count(2)
    digests.get_by_text("EICAR digest", exact=True).click()
    dialog = page.locator("dialog")
    expect(dialog).to_contain_text("MPDetection-Sample.log")
    expect(dialog).to_contain_text("MPLog-Example.log")
    expect(dialog).not_to_contain_text("Protective action recorded")
    page.keyboard.press("Escape")
    records = page.get_by_role("table", name="Detection log records")
    expect(records.locator("tbody tr")).to_have_count(10)
    page.get_by_label("Digest results", exact=True).select_option("Label mismatch")
    expect(records.locator("tbody tr")).to_have_count(1)
    records.get_by_text("DETECTIONEVENT", exact=True).click()
    expect(dialog).to_contain_text("No zone")
    expect(dialog).not_to_contain_text("unrelated")
    page.keyboard.press("Escape")
    page.goto((root / "scan-skips.html").as_uri())
    page.locator("nav").get_by_text("Diagnostics").first.click()
    grouped = page.get_by_role("table", name="Historical scan skips")
    expect(grouped.locator("tbody tr")).to_have_count(6)
    expect(grouped.locator("tbody tr").first).to_contain_text("800007FF")
    page.get_by_label("Skip reasons", exact=True).select_option("Scan Error")
    expect(grouped.locator("tbody tr")).to_have_count(4)
    grouped.get_by_text("Scan Error", exact=True).first.click()
    dialog = page.locator("dialog")
    expect(dialog).to_contain_text("MPScanSkip-Sample.log")
    expect(dialog).to_contain_text("2026-03-05T05:30:25.123")
    expect(dialog).to_contain_text("2026-03-05T07:31:25.123")
    expect(dialog).not_to_contain_text("pid:")
    page.keyboard.press("Escape")
    page.goto((root / "impact-log.html").as_uri())
    page.locator("nav").get_by_text("Diagnostics").first.click()
    stats = page.get_by_label("MPLog coverage", exact=True)
    expect(stats).to_contain_text("9 retained")
    expect(stats).to_contain_text("7 rejected")
    expect(stats).to_contain_text("1 unnamed")
    images = page.get_by_role("table", name="Process estimates by image")
    expect(images.locator("tbody tr").first).to_contain_text("compile.exe")
    expect(images.locator("tbody tr").first).to_contain_text("88%")
    images.get_by_text("compile.exe", exact=True).click()
    table = page.get_by_role("table", name="Estimated process impact")
    expect(table.locator("tbody tr")).to_have_count(4)
    table.get_by_text("compile.exe", exact=True).first.click()
    dialog = page.locator("dialog")
    expect(dialog).to_contain_text("MPLog-Example.log")
    expect(dialog).to_contain_text("notes, first.txt")
    expect(dialog).to_contain_text("199")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="All estimates", exact=True).click()
    expect(table.locator("tbody tr")).to_have_count(9)
    expect(table).to_contain_text("Unnamed process")
    expect(table).to_contain_text("legacy.exe")
    expect(table).to_contain_text("library, test.exe")
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1440, "height": 1000})
    for mode in ("saved", "pair"):
        page.goto((root / f"records-{mode}.html").as_uri())
        page.locator("nav").get_by_text("Compare runs").first.click()
        table = page.get_by_role("table", name="Recorded evidence overlap")
        expect(table.locator("tbody tr")).to_have_count(5)
        events = table.locator("tbody tr").filter(has_text="Configuration events")
        assert events.locator("td").all_inner_texts()[1:] == ["Both", "2", "2", "1", "1", "1"]
        cloud = table.locator("tbody tr").filter(has_text="Cloud intelligence")
        assert cloud.locator("td").all_inner_texts()[1:] == ["Current only", "—", "1", "—", "—", "—"]
        expect(page.locator("main")).not_to_contain_text("omitted-raw-sample")
    csv_by_mode = []
    for mode in ("saved", "pair"):
        page.goto((root / f"configuration-{mode}.html").as_uri())
        page.locator("nav").get_by_text("Compare runs").first.click()
        expect(page.locator("main")).to_contain_text("Baseline trace reader dropped duplicate start events")
        coverage = page.get_by_role("table", name="Configuration coverage")
        expect(coverage.locator("tbody tr")).to_have_count(9)
        expect(coverage).to_contain_text("CAB settings")
        expect(coverage.locator("tbody tr").filter(has_text="Rule exceptions")).to_contain_text("Baseline only")
        exclusion_coverage = page.get_by_role("table", name="Exclusion list coverage")
        expect(exclusion_coverage.locator("tbody tr").filter(has_text="Processes")).to_contain_text("Baseline only")
        expect(exclusion_coverage.locator("tbody tr").filter(has_text="Paths")).to_contain_text("Both")
        entries = page.get_by_role("table", name="Evidence changes")
        expect(entries.locator("tbody tr")).to_have_count(2)
        expect(entries).to_contain_text(".example")
        expect(entries).to_contain_text("Observed")
        expect(entries).not_to_contain_text("unreported.exe")
        expect(entries).not_to_contain_text("192.0.2.1")
        panel = page.locator(".panel").filter(has=page.get_by_role("table", name="Reported configuration changes"))
        with page.expect_download() as info:
            panel.get_by_text("CSV", exact=True).click()
        with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
            csv_by_mode.append(sorted(list(csv.reader(stream))[1:]))
        assert len(csv_by_mode[-1]) == 17
        expect(panel).not_to_contain_text("digest-")
        page.get_by_label("Change types", exact=True).select_option("Source label changed")
        expect(panel.locator("tbody tr")).to_have_count(2)
        panel.get_by_text("Move", exact=True).click()
        expect(page.locator("dialog")).to_contain_text("Local")
        expect(page.locator("dialog")).to_contain_text("Policy")
        expect(page.locator("dialog")).to_contain_text("test / Test")
        page.keyboard.press("Escape")
        page.get_by_label("Current", exact=True).select_option("0")
        expect(panel.locator("tbody")).to_contain_text("Conflicting observations")
        expect(exclusion_coverage.locator("tbody tr").filter(has_text="Processes")).to_contain_text("Current only")
        expect(entries.locator("tbody tr")).to_have_count(2)
        panel.get_by_role("searchbox").fill("Additional")
        expect(panel.locator("tbody")).to_contain_text("Baseline only")
        page.locator("nav").get_by_text("Fleet").first.click()
        table = page.get_by_role("table", name="Configuration differences")
        page.get_by_label("Search configuration differences").fill("Move")
        expect(table.locator("tbody tr")).to_have_count(1)
        expect(table).to_contain_text("Source label changed")
        expect(table).not_to_contain_text("digest-")
    assert csv_by_mode[0] == csv_by_mode[1], "Different PowerShell and browser configuration projections"
    for mode in ("1", "browser", "2"):
        page.goto((root / f"coverage-{mode}.html").as_uri())
        page.locator("nav").get_by_text("Compare runs").first.click()
        proc_row = page.get_by_role("table", name="Exclusion list coverage").locator("tbody tr").filter(has_text="Processes")
        membership = page.get_by_role("table", name="Report list coverage")
        changes = page.get_by_role("table", name="Evidence changes")
        if mode == "2":
            expect(proc_row).to_contain_text("Both")
            expect(changes.locator("tbody tr")).to_have_count(4)
            expect(membership.locator("tbody tr").filter(has_text="Both")).to_have_count(3)
        else:
            expect(proc_row).to_contain_text("Baseline only")
            expect(membership.locator("tbody tr").filter(has_text="Baseline only")).to_have_count(3)
            expect(changes).to_have_count(0)
            page.get_by_label("Current", exact=True).select_option("0")
            expect(proc_row).to_contain_text("Current only")
            expect(membership.locator("tbody tr").filter(has_text="Current only")).to_have_count(3)
            expect(changes).to_have_count(0)
    device_csv = []
    for mode in ("saved", "pair"):
        page.goto((root / f"device-compare-{mode}.html").as_uri())
        page.locator("nav").get_by_text("Compare runs").first.click()
        expect(page.locator("main")).not_to_contain_text("No differences in reported configuration")
        expect(page.locator("main")).not_to_contain_text("Recording length missing")
        expect(page.locator("main")).not_to_contain_text("Exclusion visibility is uncertain")
        view = page.locator(".panel").filter(has=page.get_by_role("table", name="Reported configuration changes"))
        expect(view.locator("tbody tr")).to_have_count(6)
        expect(view).to_contain_text("TEST-02")
        expect(view).to_contain_text("AccessMask")
        expect(view).not_to_contain_text("SourceHash")
        with page.expect_download() as info:
            view.get_by_text("CSV", exact=True).click()
        with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
            device_csv.append(sorted(list(csv.reader(stream))[1:]))
        page.get_by_label("Current", exact=True).select_option("0")
        page.get_by_label("Configuration areas", exact=True).select_option("Device entries")
        expect(view.locator("tbody tr")).to_have_count(2)
        view.get_by_text("AccessMask", exact=True).click()
        expect(page.locator("dialog")).to_contain_text("17")
        expect(page.locator("dialog")).to_contain_text("19")
        page.keyboard.press("Escape")
    assert device_csv[0] == device_csv[1], "Different PowerShell and browser device observations"
    # Allow entries with file evidence options are evaluated, not unsupported.
    page.goto((root / "device-evidence.html").as_uri())
    page.get_by_label("PrimaryId", exact=True).fill("RemovableMediaDevices")
    page.get_by_role("button", name="Check device scope").click()
    expect(page.get_by_role("table", name="Device entry evaluation")).to_be_visible()
    expect(page.locator("main")).not_to_contain_text("Unsupported entry")
    page.goto((root / "device-policy.html").as_uri())
    main = page.locator("main")
    expect(main).to_contain_text("1 unresolved group")
    expect(main).to_contain_text("4 groups")
    expect(main).to_contain_text("2 rules")
    expect(main).to_contain_text("3 entries")
    rules = page.get_by_role("table", name="Device control rules")
    first = rules.locator("tbody tr").first
    expect(first).to_contain_text("Needs evidence")
    check = page.get_by_role("button", name="Check device scope")
    page.get_by_label("PrimaryId", exact=True).fill("RemovableMediaDevices")
    page.get_by_label("VID_PID", exact=True).fill("VID_34AB&PID_12EF")
    page.get_by_label("SerialNumberId", exact=True).fill("test-01")
    check.click()
    expect(first).to_contain_text("Needs evidence")
    page.get_by_label("InstancePathId", exact=True).fill("USB\\TRAINING&ID=40")
    check.click()
    expect(first).to_contain_text("In scope")
    expect(rules.locator("tbody tr").last).to_contain_text("Needs evidence")
    first.get_by_text("Storage rule", exact=False).click()
    expect(page.locator("dialog")).to_contain_text("Example product")
    expect(page.locator("dialog")).to_contain_text("Review exception")
    page.keyboard.press("Escape")
    page.get_by_label("SerialNumberId", exact=True).fill("test-02")
    expect(rules).to_have_count(0)
    expect(main).to_contain_text("Properties changed")
    check.click()
    expect(first).to_contain_text("Out of scope")
    page.get_by_label("SerialNumberId", exact=True).fill("test-01")
    page.get_by_label("InstancePathId", exact=True).fill("USB\\TRAINING&ID=42")
    check.click()
    expect(first).to_contain_text("Excluded")
    page.get_by_role("button", name="Clear properties").click()
    expect(first).to_contain_text("Needs evidence")
    expect(page.get_by_label("SerialNumberId", exact=True)).to_have_value("")
    expect(page.get_by_label("PrimaryId", exact=True)).to_have_value("")
    entries = page.get_by_role("table", name="Device control entries")
    expect(entries).to_contain_text("Disk read")
    expect(entries).to_contain_text("File write")
    expect(entries).to_contain_text("Print")
    entries.get_by_text("Deny", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("S-1-5-21-1-2-3-123")
    expect(page.locator("dialog")).to_contain_text("rules.xml")
    page.keyboard.press("Escape")
    page.get_by_label("PrimaryId",exact=True).fill("RemovableMediaDevices")
    page.get_by_label("VID_PID",exact=True).fill("34AB_1267")
    page.get_by_label("SerialNumberId",exact=True).fill("test-01")
    page.get_by_label("InstancePathId",exact=True).fill("USB\\VID_1234&PID_5678\\Sample")
    check.click()
    expect(first).to_contain_text("Needs evidence")
    expect(main).to_contain_text("Check the USB identifiers")
    page.get_by_label("InstancePathId",exact=True).fill("USB\\VID_34AB&PID_1267\\Sample")
    check.click()
    expect(first).to_contain_text("In scope")
    page.goto((root / "device-bundle.html").as_uri())
    expect(main).to_contain_text("DefaultDeny")
    expect(rules.locator("tbody tr")).to_have_count(2)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width": 1440, "height": 1000})
    page.goto((root / "device-exclude.html").as_uri())
    page.get_by_label("PrimaryId", exact=True).fill("RemovableMediaDevices")
    page.get_by_label("InstancePathId", exact=True).fill("other")
    page.get_by_label("VID_PID", exact=True).fill("34AB_1267")
    page.get_by_label("SerialNumberId", exact=True).fill("test-01")
    check.click()
    expect(first).to_contain_text("Out of scope")
    page.get_by_label("SerialNumberId", exact=True).fill("test-02")
    check.click()
    expect(first).to_contain_text("In scope")
    page.get_by_label("VID_PID", exact=True).fill("not valid")
    page.get_by_label("SerialNumberId", exact=True).fill("test-01")
    check.click()
    expect(first).to_contain_text("Needs evidence")
    page.goto((root / "device-access.html").as_uri())
    preview=page.get_by_role("table",name="Access by operation",exact=True)
    trace=page.get_by_role("table",name="Device entry evaluation",exact=True)
    expect(preview.locator("tbody tr")).to_have_count(7)
    def operation(name):
        return preview.locator("tbody tr").filter(has=page.get_by_text(name,exact=True))
    def property_value(name,value):
        page.get_by_label(name,exact=True).fill(value)
    def check_result(name,decision):
        expect(operation(name).locator("td").nth(1)).to_have_text(decision)
    check_result("Disk read","Needs evidence")
    property_value("VID_PID","0751_55E0")
    check.click()
    check_result("Disk execute","Needs evidence")
    check_result("Print","Needs evidence")
    expect(preview).to_contain_text("Supply PrimaryId")
    property_value("PrimaryId","RemovableMediaDevices")
    property_value("VID_PID","usb\\vid_0751&pid_aaaa\\SAMPLE")
    check.click()
    check_result("Disk read","Allow")
    check_result("Disk write","Deny")
    check_result("Disk execute","Default deny")
    check_result("File read","Allow")
    check_result("File write","Needs evidence")
    check_result("File execute","Needs evidence")
    check_result("Print","Not applicable")
    expect(operation("Disk write")).to_contain_text("Suppressed")
    expect(operation("File read")).to_contain_text("Event")
    expect(trace).to_contain_text("Later entry")
    page.get_by_label("Evaluated operation",exact=True).select_option("Disk read")
    expect(trace.locator("tbody tr")).to_have_count(3)
    with page.expect_download() as downloaded:
        trace.locator("xpath=ancestor::section[1]").get_by_text("CSV",exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig",newline="") as stream:
        timeline=list(csv.reader(stream))
    assert len(timeline)==4 and "Later entry" in timeline[2] and all("SAMPLE" not in str(x) for x in timeline)
    operation("File write").get_by_text("File write",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Example storage")
    expect(page.locator("dialog")).to_contain_text("User or group")
    expect(page.locator("dialog")).to_contain_text("Computer or group")
    expect(page.locator("dialog")).to_contain_text("Training file")
    page.keyboard.press("Escape")
    page.get_by_text("Additional conditions",exact=True).click()
    property_value("File · PathId","D:\\Case\\Report.txt")
    expect(preview).to_have_count(0)
    check.click()
    check_result("File write","Allow")
    property_value("File · PathId","D:\\Case\\Report.example")
    property_value("Network · NameId","LAB 1")
    property_value("Network · NetworkCategoryId","PUBLIC")
    property_value("DeviceEncryptionStateId","BitlockerEncrypted")
    property_value("Known user or group IDs","S-1-5-21-1-2-3-444")
    check.click()
    check_result("File write","Needs evidence")
    check_result("File execute","Allow")
    property_value("Known computer or group IDs","{AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA}")
    check.click()
    check_result("File write","Deny")
    for raw_id in ["0751_55e0","075155E0","0751:55E0","0751-55E0","0751 55e0","VID_0751&PID_55E0"]:
        property_value("VID_PID",raw_id)
        check.click()
        check_result("Disk write","Conflicting rules")
        check_result("Disk execute","Allow")
        check_result("Disk read","Allow")
    property_value("VID","FFFF")
    check.click()
    check_result("Disk read","Needs evidence")
    expect(main).to_contain_text("Check the USB identifiers")
    property_value("VID","0751")
    property_value("VID_PID","0751_9999")
    check.click()
    check_result("Disk read","Default deny")
    expect(rules.locator("tbody tr").first).to_contain_text("Excluded")
    property_value("VID_PID","0751_ABCD")
    property_value("DeviceEncryptionStateId","mistyped")
    check.click()
    check_result("File execute","Needs evidence")
    page.get_by_role("button",name="Clear properties").click()
    check_result("Disk read","Needs evidence")
    property_value("PrimaryId","PrinterDevices")
    property_value("PrinterConnectionId","Network")
    property_value("PrintJob · PrintDocumentNameId","memo.doc")
    check.click()
    check_result("Print","Needs evidence")
    property_value("PrintJob · PrintDocumentNameId","memo.pdf")
    check.click()
    check_result("Print","Allow")
    check_result("File write","Not applicable")
    property_value("PrintJob · PrintDocumentNameId","memo.doc")
    property_value("VPNConnection · VPNConnectionStatusId","Disconnected")
    check.click()
    check_result("Print","Default deny")
    property_value("VPNConnection · NameId","mock VPN")
    property_value("VPNConnection · VPNConnectionStatusId","Connected")
    check.click()
    check_result("Print","Allow")
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":1000})
    page.locator("#files").set_input_files(str(root / "device-access.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    for case in ("order","mask","entry","identity","group","source","condition","role","declared","digest","counts","target","default","value","property","link","hidden","extra","downgrade","scope","member","sid","group type"):
        page.reload()
        saved=json.loads((root / "device-access.json").read_text(encoding="utf-8-sig"))
        dc=saved["Endpoint"]["DeviceControlPolicy"]
        if case=="downgrade": del dc["AccessModel"]
        if case=="scope": dc["GroupsCollected"]=False
        if case=="member": dc["Sources"][0]["RuleCount"]=2
        if case=="sid": dc["Entries"][4]["Sid"]="S-1-5-4294967296"
        if case=="group type": dc["Conditions"][0]["Type"]="File"
        if case=="order": dc["Entries"][1]["Order"]=1
        if case=="mask": dc["Entries"][3]["AccessMask"]=1
        if case=="entry": dc["Entries"][2]["EntryId"]=dc["Entries"][0]["EntryId"]
        if case=="identity": dc["Entries"][4]["Restricted"]=False
        if case=="group": dc["Groups"][0]["Properties"]=6
        if case=="source": dc["Rules"][0]["SourceFile"]="different"
        if case=="condition": dc["Conditions"].pop()
        if case=="role": dc["Conditions"][0]["Type"]="Bad"
        if case=="declared": dc["Entries"][4]["ConditionMode"]="Bad"
        if case=="digest": saved["ReportMetadata"]["SourceSha256"]="1"*64
        if case=="counts": dc["MissingGroups"]=2
        if case=="target": dc["Rules"][0]["Included"]=[]
        if case=="default": dc["DefaultEnforcement"]="DefaultAllow"
        if case=="value": dc["Descriptors"][-1]["Value"]="Unknown"
        if case=="property": dc["Descriptors"][1]["Value"]="123_"
        if case=="link": dc["Conditions"][0]["GroupIds"][0]=dc["Groups"][0]["GroupId"]
        if case=="hidden": dc["Entries"][4]["EntryKnown"]="false"
        if case=="extra": dc["Entries"].append(dc["Entries"][0])
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(saved).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid device policy")
    page.goto((root / "device-default.html").as_uri())
    property_value("PrimaryId","RemovableMediaDevices")
    property_value("VID_PID","0751_AAAA")
    check.click()
    check_result("Disk execute","Default deny")
    expect(operation("Disk execute").locator("td").nth(3)).to_have_text("Event")
    page.get_by_label("Evaluated operation",exact=True).select_option("Disk execute")
    expect(trace).to_contain_text("Other outcome")
    page.goto((root / "device-hardware.html").as_uri())
    property_value("PrimaryId","RemovableMediaDevices")
    property_value("VID_PID","34AB_1267")
    property_value("SerialNumberId","test-01")
    property_value("HardwareId","USB\\VID_1234&PID_5678")
    check.click()
    expect(first).to_contain_text("Needs evidence")
    expect(main).to_contain_text("Check the USB identifiers")
    property_value("HardwareId","USB\\VID_34AB&PID_1267&REV_0001")
    check.click()
    expect(first).to_contain_text("In scope")
    page.goto((root / "device-blank.html").as_uri())
    property_value("PrimaryId","PrinterDevices")
    check.click()
    check_result("Print","Default deny")
    check_result("Disk read","Not applicable")
    for demo in ("mitigation-activity.html", "mitigation-endpoint.html"):
        page.goto((root / demo).as_uri())
        main = page.locator("main")
        expect(main).to_contain_text("6 mitigation events")
        page.locator("nav").get_by_text("Event review", exact=True).click()
        overview = page.get_by_role("region", name="Mitigation outcomes")
        expect(overview).to_contain_text("2 blocks")
        expect(overview).to_contain_text("1 continued")
        expect(overview).to_contain_text("1 unmapped")
        events = page.get_by_role("table", name="Exploit protection events")
        expect(events.locator("tbody tr")).to_have_count(6)
        expect(events).not_to_contain_text("private-profile")
        page.get_by_label("Event outcomes", exact=True).select_option("Block")
        expect(events.locator("tbody tr")).to_have_count(2)
        page.get_by_label("Process images", exact=True).select_option("Editor.exe")
        expect(events.locator("tbody tr")).to_have_count(1)
        events.get_by_text("Code integrity guard", exact=True).click()
        dialog = page.locator("dialog")
        expect(dialog).to_contain_text("Events/Kernel.evtx")
        expect(dialog).to_contain_text("62")
        expect(dialog).not_to_contain_text("OverrideDEP")
        if demo == "mitigation-activity.html":
            expect(dialog).to_contain_text("DEP")
            expect(dialog).to_contain_text("Enable")
        else:
            expect(dialog).not_to_contain_text("DEP")
        page.keyboard.press("Escape")
        coverage = page.get_by_role("table", name="Mitigation collection")
        expect(coverage.locator("tbody tr")).to_have_count(2)
        expect(coverage).to_contain_text("Limited")
    page.goto((root / "mitigation-policy.html").as_uri())
    main = page.locator("main")
    expect(main).to_contain_text("3 applications")
    expect(main).to_contain_text("12 reported flags")
    expect(main).not_to_contain_text("Operating mode")
    flags = page.get_by_role("table", name="Exploit protection settings")
    expect(flags).to_contain_text("System")
    page.get_by_label("Mitigation types", exact=True).select_option("DEP")
    expect(flags.locator("tbody tr")).to_have_count(4)
    flags.get_by_text("OverrideDEP", exact=True).click()
    dialog = page.locator("dialog")
    expect(dialog).to_contain_text("TestApp.exe")
    expect(dialog).to_contain_text("MitigationPolicies-20260305-123446.xml")
    expect(dialog).to_contain_text("SHA-256")
    page.keyboard.press("Escape")
    page.goto((root / "mitigation-zip.html").as_uri())
    expect(flags).to_contain_text("TestApp.exe")
    page.goto((root / "mitigation-diff.html").as_uri())
    page.locator("nav").get_by_text("Compare runs").first.click()
    differences = page.get_by_role("table", name="Reported configuration changes")
    expect(differences).to_contain_text("Exploit protection")
    expect(differences).to_contain_text("TestApp.exe")
    expect(differences).to_contain_text("OverrideDEP")
    expect(differences.locator("tbody tr")).to_have_count(1)
    page.goto((root / "measured-workloads.html").as_uri())
    main = page.locator("main")
    page.locator("nav").get_by_text("Compare runs").first.click()
    page.get_by_label("Baseline", exact=True).select_option("0")
    page.get_by_label("Current", exact=True).select_option("2")
    expect(main).to_contain_text("Workload verification · Inconclusive")
    expect(main).to_contain_text("Different or incomplete workload inputs")
    page.get_by_label("Current", exact=True).select_option("3")
    expect(main).to_contain_text("Different or incomplete workload inputs")
    page.get_by_label("Current", exact=True).select_option("1")
    expect(main).to_contain_text("Workload verification · Faster")
    expect(main).to_contain_text("2 input files matched")
    dist = page.get_by_role("table", name="Elapsed time distribution")
    expect(dist).to_contain_text("Median absolute deviation")
    expect(dist.locator("tbody tr")).to_have_count(2)
    expect(dist).to_contain_text("115 ms")
    expect(dist).to_contain_text("79 ms")
    expect(page.get_by_role("table", name="Timed repetitions").locator("tbody tr")).to_have_count(5)
    page.locator("nav").get_by_text("Resources", exact=True).click()
    expect(main).to_contain_text("2 declared input files")
    expect(main).to_contain_text("P95")
    page.goto((root / "windows-sample.html").as_uri())
    expect(page.locator("main")).to_contain_text("Windows counter intervals")
    readings=page.get_by_role("table",name="Resource samples",exact=True)
    expect(readings).to_contain_text("Windows process deltas")
    expect(readings).to_contain_text("Private MiB")
    expect(page.get_by_role("table",name="Process families at selected time")).to_contain_text("Private MiB")
    with page.expect_download() as save:
        readings.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with save.value.path().open(encoding="utf-8-sig",newline="") as stream:
        measured=list(csv.DictReader(stream))
    assert len(measured)==6 and all(float(t["Private MiB"])==280 and float(t["Counter interval (ms)"])==1000 for t in measured)
    assert all(t["Process pairs"]=="7" and t["Process gaps"]=="0" and float(t["Unassigned CPU (%)"])==7.5 for t in measured)
    assert all(t["CPU conflict"]=="No" and t["I/O resets"]=="0" and t["Instances started"]=="0" for t in measured)
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":1000})
    page.goto((root / "fleet-capacity.html").as_uri())
    expect(page.locator("main")).to_contain_text("Defender share of busy CPU")
    expect(page.locator("main")).to_contain_text("1 of 4 eligible hosts at or above 20%")
    expect(page.get_by_role("table",name="Collection failures")).to_contain_text("missing-secret.json")
    t=page.get_by_role("table",name="Worker capacity",exact=True)
    expect(t.locator("tbody tr")).to_have_count(5)
    expect(t).to_contain_text("Review.office")
    expect(t).not_to_contain_text("West.unit")
    expect(page.get_by_role("table",name="Host comparison").locator("tbody tr").filter(has_text="WEST.unit")).to_contain_text("Unknown")
    page.get_by_label("Capacity decisions",exact=True).select_option("Review")
    expect(t.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as save:
        t.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with save.value.path().open(encoding="utf-8-sig",newline="") as stream:
        measured=list(csv.DictReader(stream))
    assert len(measured)==1 and measured[0]["Host"]=="Review.office" and float(measured[0]["Busy CPU share (%)"])==40
    assert float(measured[0]["CPU cores"])==1.92 and float(measured[0]["Memory share (%)"])==25
    page.get_by_label("Capacity decisions",exact=True).select_option("")
    expected=page.get_by_label("CPU share warning (%)",exact=True)
    expected.fill("15")
    expect(page.locator("main")).to_contain_text("2 of 4 eligible hosts at or above 15%")
    expected.fill("0")
    expect(page.locator("main")).to_contain_text("Enter a threshold from 0.1 to 100")
    expect(t).not_to_be_visible()
    page.get_by_role("button",name="Restore share threshold",exact=True).click()
    expect(t).to_be_visible()
    expect(expected).to_have_value("20")
    page.get_by_role("group",name="Fleet chart").get_by_role("button",name="Memory",exact=True).click()
    expect(page.locator("main")).to_contain_text("Share of reported working sets")
    page.get_by_role("group",name="Fleet chart").get_by_role("button",name="CPU",exact=True).click()
    expect(page.get_by_role("table",name="Workload shares across hosts")).to_contain_text("Browsers")
    page.get_by_role("button",name="All inputs",exact=True).click()
    expect(t.locator("tbody tr")).to_have_count(6)
    page.get_by_role("button",name="Last per host",exact=True).click()
    expect(t.locator("tbody tr")).to_have_count(5)
    page.get_by_role("button",name="Process families",exact=True).click()
    ptable=page.get_by_role("table",name="Process totals by host",exact=True)
    page.get_by_label("Process hosts",exact=True).select_option("Review.office")
    expect(ptable.locator("tbody tr")).to_have_count(4)
    expect(ptable).to_contain_text("office-demo")
    expect(ptable).to_contain_text("Observed rank")
    expect(ptable).to_contain_text("Recorded CPU seconds")
    expect(t).to_contain_text("Observed leader")
    page.get_by_role("button",name="Worker readings",exact=True).click()
    timeline=page.get_by_role("table",name="Worker readings",exact=True)
    page.get_by_label("Reading hosts",exact=True).select_option("Review.office")
    expect(timeline.locator("tbody tr")).to_have_count(10)
    page.get_by_role("button",name="Workload groups",exact=True).click()
    expect(page.get_by_role("table",name="Workload groups by host",exact=True)).to_contain_text("Office")
    page.get_by_role("button",name="Worker matrix",exact=True).click()
    matrix=page.get_by_role("table",name="Worker share matrix",exact=True)
    expect(matrix.locator("tbody tr")).to_have_count(5)
    expect(matrix).to_contain_text("Review.office")
    expect(matrix).to_contain_text("Office")
    page.get_by_role("button",name="Fleet statistics",exact=True).click()
    avstats=page.get_by_role("table",name="Fleet measurements",exact=True)
    expect(avstats).to_contain_text("Busy CPU share")
    expect(avstats).to_contain_text("Median")
    page.get_by_role("button",name="Defender families",exact=True).click()
    groups=page.get_by_role("table",name="Defender processes across hosts",exact=True)
    expect(groups).to_contain_text("MsMpEng")
    expect(groups).to_contain_text("MpCmdRun")
    page.get_by_role("button",name="Workload groups",exact=True).click()
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":1000})
    t.get_by_role("button",name="Review.office",exact=True).click()
    expect(page.get_by_role("table",name="Resource samples",exact=True)).to_be_visible()
    page.goto((root / "fleet-capacity-safe.html").as_uri())
    expect(page.locator("main")).to_contain_text("1 of 4 eligible hosts at or above 20%")
    expect(page.locator("main")).not_to_contain_text("Review.office")
    expect(page.get_by_role("table",name="Host comparison").locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("4 hosts measured")
    expect(page.get_by_role("button",name="Process families",exact=True)).to_have_count(0)
    expect(page.get_by_role("button",name="Defender families",exact=True)).to_have_count(0)
    page.get_by_role("button",name="Fleet statistics",exact=True).click()
    expect(page.get_by_role("table",name="Fleet measurements",exact=True)).not_to_contain_text("Equivalent cores")
    page.get_by_role("button",name="Worker readings",exact=True).click()
    expect(page.get_by_role("table",name="Worker readings",exact=True)).not_to_contain_text("171000000")
    page.goto((root / "fleet-missing.html").as_uri())
    page.get_by_role("button",name="Worker matrix",exact=True).click()
    matrix=page.get_by_role("table",name="Worker share matrix",exact=True)
    expect(matrix.locator("tbody tr")).to_have_count(1)
    expect(matrix).to_contain_text("Unavailable")
    expect(matrix).not_to_contain_text("66.7")
    page.get_by_role("button",name="All inputs",exact=True).click()
    expect(matrix.locator("tbody tr")).to_have_count(2)
    expect(matrix).to_contain_text("Measured")
    expect(matrix).to_contain_text("Latest")
    page.goto((root / "process-groups.html").as_uri())
    expect(page.locator("main")).to_contain_text("Sampler CPU")
    t=page.get_by_role("table",name="Process families at selected time",exact=True)
    expect(t).to_contain_text("msedge")
    expect(t).not_to_contain_text("msedge#1")
    with page.expect_download() as save:
        t.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with save.value.path().open(encoding="utf-8-sig",newline="") as stream:
        processrows={r["Name"].lower():r for r in csv.DictReader(stream)}
    assert len(processrows)==8 and processrows["msedge"]["Instances"]=="3"
    assert float(processrows["msedge"]["CPU (%)"])==6 and float(processrows["msedge"]["Working set MiB"])==956
    assert float(processrows["msteams"]["CPU (%)"])==0
    assert t.evaluate("""table=>{
        const grid=table.closest('section'),dispose=grid.dispose;
        let calls=0;
        grid.dispose=()=>{calls++;dispose();};
        const scrub=document.querySelector('input[aria-label="Inspect sample"]');
        scrub.value='0';
        scrub.dispatchEvent(new Event('input',{bubbles:true}));
        return calls===1&&!grid.isConnected;
    }""")
    page.goto((root / "process-redacted.html").as_uri())
    expect(page.get_by_role("table",name="Process families at selected time",exact=True)).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("msedge")
    page.goto((root / "mac-counters.html").as_uri())
    expect(page.locator("main")).to_contain_text("macOS counter sources")
    page.get_by_role("button",name="Host RAM",exact=True).click()
    expect(page.get_by_role("img",name="Host RAM measurements by time")).to_be_visible()
    expect(page.get_by_role("img",name="Host RAM measurements by time").locator("circle")).to_have_count(4)
    t=page.get_by_role("table",name="Resource samples",exact=True)
    with page.expect_download() as save:
        t.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with save.value.path().open(encoding="utf-8-sig",newline="") as stream:
        macrows=list(csv.DictReader(stream))
    assert len(macrows)==5
    assert [r["Process gaps"] for r in macrows]==["0","0","1","0","0"]
    assert macrows[1]["Host RAM used %"]=="" and macrows[2]["Defender CPU %"]==""
    assert float(macrows[0]["Host RAM used %"])==75 and float(macrows[0]["Defender working set MiB"])==3.5
    assert macrows[0]["Process pairs"]=="4" and float(macrows[0]["Counter interval (ms)"])==1000
    expect(page.get_by_role("table",name="Top active processes")).to_contain_text("Background Worker")
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":1000})
    page.goto((root / "mac-private.html").as_uri())
    expect(page.locator("main")).to_contain_text("macOS counter sources")
    expect(page.get_by_role("table",name="Top active processes")).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("Background Worker")
    page.goto((root / "capture-modes.html").as_uri())
    page.get_by_label("Active report", exact=True).select_option("6")
    page.locator("nav").get_by_text("Resources", exact=True).click()
    expect(page.locator("main")).to_contain_text("Capture · Scans.Light")
    page.locator("nav").get_by_text("Compare runs").first.click()
    for baseline, current in [(0, 1), (2, 3), (4, 5), (6, 7), (0, 3), (2, 5), (4, 3), (6, 3), (2, 7), (0, 8), (0, 9)]:
        page.get_by_label("Baseline", exact=True).select_option(str(baseline))
        page.get_by_label("Current", exact=True).select_option(str(current))
        valid = baseline + 1 == current
        expect(page.locator("main")).to_contain_text("Workload verification · " + ("Faster" if valid else "Inconclusive"))
        expect(page.locator("main")).to_contain_text("Host impact · " + ("Better" if valid else "Inconclusive"))
        if not valid:
            expect(page.locator("main")).to_contain_text("Different or invalid trial capture")
        if baseline == 6 and current == 3:
            table = page.get_by_role("table", name="Elapsed time distribution", exact=True)
            expect(table.locator("tbody tr").first).to_contain_text("Scans.Light")
            expect(table.locator("tbody tr").last).to_contain_text("Standard")
    saved_mode = json.loads(page.locator("#report-data").text_content())["Reports"][2]
    clean_mode = json.dumps(saved_mode, separators=(",",":"))
    before_modes = page.get_by_label("Active report", exact=True).locator("option").count()
    for part, substitution in [
        ('"TrialCapture":', '"TrialCapture":"Scans.Light","TrialCapture":'),
        ('"TrialCapture":', r'"Trial\u0043apture":"Scans.Light","TrialCapture":'),
        ('"ReportMetadata":', '"ReportMetadata":{"TrialCapture":"Clock"},"ReportMetadata":'),
        ('"Warmup":', '"Warmup":2,"Warmup":'),
        ('"HostCpu":', '"HostCpu":9,"HostCpu":')
    ]:
        broken = clean_mode.replace(part, substitution, 1)
        assert broken != clean_mode
        page.locator("#files").set_input_files({"name":"ambiguous.json","mimeType":"application/json","buffer":broken.encode()})
        expect(page.locator("#message")).to_contain_text("benchmark keys")
        expect(page.get_by_label("Active report", exact=True).locator("option")).to_have_count(before_modes)
    saved_mode["ReportMetadata"]["WorkloadId"] = 'Text "TrialCapture":"Scans.Light" with [brackets] and colon'
    page.locator("#files").set_input_files({"name":"literal.json","mimeType":"application/json","buffer":json.dumps(saved_mode).encode()})
    expect(page.get_by_label("Active report", exact=True).locator("option")).to_have_count(before_modes + 1)
    page.goto((root / "capture-hidden.html").as_uri())
    safe_modes = json.loads(page.locator("#report-data").text_content())["Reports"]
    assert safe_modes[6]["ReportMetadata"]["TrialCapture"] == "Scans.Light"
    assert all("TrialCapture" not in safe_modes[n]["ReportMetadata"] for n in (0, 1, 8, 9))
    page.goto((root / "version-changes.html").as_uri())
    page.get_by_label("Active report", exact=True).select_option("2")
    vrows = page.get_by_role("table", name="Defender version observations", exact=True)
    expect(vrows.locator("tbody tr")).to_have_count(3)
    expect(vrows).to_contain_text("4.18.25600.1")
    expect(vrows).to_contain_text("Changed")
    page.locator("nav").get_by_text("Compare runs").first.click()
    page.get_by_label("Baseline", exact=True).select_option("0")
    checks = page.get_by_role("table", name="Defender version comparison", exact=True)
    expect(checks.locator("tbody tr")).to_have_count(3)
    for i, status in [(1, "Matched"), (2, "Changed"), (3, "Changed"), (4, "Incomplete"), (5, "Incomplete"), (6, "Incomplete"), (7, "Incomplete")]:
        page.get_by_label("Current", exact=True).select_option(str(i))
        expect(page.locator("main")).to_contain_text("Version check · " + status)
        expect(page.locator("main")).to_contain_text("Workload verification · " + ("Faster" if i == 1 else "Inconclusive"))
        expect(page.locator("main")).to_contain_text("Host impact · " + ("Better" if i == 1 else "Inconclusive"))
        if i in (2, 3):
            expect(checks).to_contain_text("4.18.25600.1")
            expect(page.locator("main")).to_contain_text("versions changed")
        if i == 2:
            with page.expect_download() as downloaded_version:
                checks.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
            with open(downloaded_version.value.path(), encoding="utf-8-sig", newline="") as src:
                rows_version = list(csv.DictReader(src))
            assert rows_version[0]["Component"] == "Platform" and rows_version[0]["Current end"] == "4.18.25600.1"
            assert rows_version[0]["During current"] == "true" and rows_version[0]["Between runs"] == "false"
    for index in range(8, 14):
        page.get_by_label("Current", exact=True).select_option(str(index))
        expect(page.locator("main")).to_contain_text("Version check · Incomplete")
        expect(page.locator("main")).to_contain_text("Workload verification · Inconclusive")
        expect(page.locator("main")).to_contain_text("Host impact · Inconclusive")
    page.get_by_label("Active report", exact=True).select_option("10")
    page.locator("nav").get_by_text("Resources", exact=True).click()
    expect(page.get_by_role("table", name="Defender version observations")).to_contain_text("Timing mismatch")
    for field in ("workloadMeasurement", "endpoint", "versionReference", "reportMetadata"):
        mixed = {"ReportMetadata": {"Kind":"Audit"}, "PerformanceImpactTable": [], field: {}}
        page.locator("#files").set_input_files({"name":"alias.json","mimeType":"application/json","buffer":json.dumps(mixed).encode()})
        expect(page.locator("#message")).to_contain_text("field casing")
    page.goto((root / "version-hidden.html").as_uri())
    expect(page.get_by_role("table", name="Defender version observations", exact=True)).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("4.18.25600.1")
    page.goto((root / "published.html").as_uri())
    release_rows = page.get_by_role("table", name="Published version comparison", exact=True)
    expect(release_rows.locator("tbody tr")).to_have_count(3)
    expect(page.locator("main")).to_contain_text("no time zone")
    for pos, result in [(0, ["Newer", "Same", "Older"]), (1, ["Unknown"] * 3),
                        (2, ["Newer", "Unknown", "Unknown"]), (3, ["Unknown"] * 3),
                        (4, ["Unknown"] * 3), (5, ["Newer", "Unknown", "Unknown"]),
                        (6, ["Newer", "Same", "Older"])]:
        page.get_by_label("Active report", exact=True).select_option(str(pos))
        for idx, relation in enumerate(result):
            expect(release_rows.locator("tbody tr").nth(idx)).to_contain_text(relation)
        if pos == 5:
            expect(release_rows.locator("tbody tr").first).to_contain_text("Missing")
            expect(release_rows.locator("tbody tr").first).to_contain_text("End")
        if pos == 2:
            expect(release_rows).to_contain_text("Changed")
            expect(release_rows).to_contain_text("End")
    with page.expect_download() as downloaded_ref:
        release_rows.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with open(downloaded_ref.value.path(), encoding="utf-8-sig", newline="") as src:
        csv_ref = list(csv.DictReader(src))
    assert csv_ref[0]["Recorded"] == "4.18.23333.10" and csv_ref[0]["Published"] == "4.18.23333.9"
    assert csv_ref[2]["Relation"] == "Older" and csv_ref[2]["Source"] == "Saved HTML"
    assert len(csv_ref[1]["Page SHA-256"]) == 64 and csv_ref[1]["Released"] == "2/29/2024 7:58:23 PM"
    page.goto((root / "published-saved.html").as_uri())
    expect(release_rows).to_contain_text("Newer")
    expect(release_rows).to_contain_text("1.300.101.0")
    release = {"Schema":1, "Platform":"4.18.23333.10", "Engine":"1.1.21001.5", "Intelligence":"1.300.100.0",
               "ReadUnixMs":1720000000000, "Bytes":111, "Origin":"Saved HTML", "Sha256":"B"*64,
               "Released":"2/29/2024 7:58:23 PM"}
    def import_release(ref):
        obj = {"ReportMetadata": {"Kind":"Diagnostics","DefenderEngine":"4.18.23333.10","ComputerName":"Test drop"},
               "Endpoint": {"Status":{"AMProductVersion":"4.18.23333.10"}},
               "PerformanceImpactTable": [], "VersionReference":ref}
        page.locator("#files").set_input_files({"name":"release.json","mimeType":"application/json","buffer":json.dumps(obj).encode()})
    for key, bad in [("Schema", True), ("Schema", "1"), ("Platform", ["4.18.23333.10"]),
                     ("Engine", "1.1.1.01"), ("Intelligence", "1.2.3.4\n"), ("Bytes", 2097153), ("ReadUnixMs", -1),
                     ("Released", "2/29/2023 7:58:23 PM"), ("Released", "2/29/2024 7:58:23 pm"),
                     ("Sha256", "d" * 64), ("Origin", "microsoft HTTPS"), ("Unexpected", "untrusted")]:
        import_release({**release, key:bad})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid Defender version reference")
    for bad in [None, [release], {k:v for k,v in release.items() if k != "Engine"}]:
        import_release(bad)
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid Defender version reference")
    import_release(release)
    expect(release_rows).to_contain_text("Same")
    expect(release_rows).to_contain_text("1.300.100.0")
    page.goto((root / "published-hidden.html").as_uri())
    expect(release_rows).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("1.300.101.0")
    page.goto((root / "host-outcomes.html").as_uri())
    page.locator("nav").get_by_text("Compare runs").first.click()
    main=page.locator("main")
    page.get_by_label("Baseline",exact=True).select_option("0")
    page.get_by_label("Current",exact=True).select_option("1")
    expect(main).to_contain_text("Workload verification · Faster")
    expect(main).to_contain_text("Host impact · Better")
    observed=page.get_by_role("table",name="Benchmark counter windows",exact=True)
    expect(observed.locator("tbody tr")).to_have_count(2)
    expect(observed).to_contain_text("100%")
    host_metrics=page.get_by_role("table",name="Matched benchmark counters",exact=True)
    expect(host_metrics.locator("tbody tr")).to_have_count(7)
    expect(host_metrics).to_contain_text("Remaining CPU")
    expect(host_metrics).to_contain_text("Baseline P95")
    expect(main).to_contain_text("8 points lower")
    with page.expect_download() as downloaded:
        host_metrics.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig",newline="") as stream:
        metrics_csv={r["Metric"]:r for r in csv.DictReader(stream)}
    assert len(metrics_csv)==7 and float(metrics_csv["Host CPU"]["Mean change"])==-8
    assert float(metrics_csv["Remaining CPU"]["Current mean"])==24
    page.get_by_label("Current",exact=True).select_option("2")
    expect(main).to_contain_text("Host impact · Worse")
    expect(main).to_contain_text("Workload verification · Faster")
    expect(main).to_contain_text("The task and host moved in opposite directions.")
    page.get_by_label("Current",exact=True).select_option("3")
    expect(main).to_contain_text("Host impact · Better")
    expect(main).to_contain_text("Workload verification · Inconclusive")
    expect(main).to_contain_text("Check the P95 increase")
    page.get_by_label("Current",exact=True).select_option("4")
    expect(main).to_contain_text("Host impact · Inconclusive")
    expect(main).to_contain_text("Need three paired CPU and RAM readings")
    for index in ("5","6"):
        page.get_by_label("Current",exact=True).select_option(index)
        expect(main).to_contain_text("Host impact · Inconclusive")
        expect(main).to_contain_text("less than half the sampling period")
    page.get_by_label("Current",exact=True).select_option("7")
    expect(main).to_contain_text("Host impact · No clear change")
    expect(main).to_contain_text("Average CPU 4 points lower")
    page.get_by_label("Current",exact=True).select_option("8")
    expect(main).to_contain_text("Host impact · Better")
    expect(main).not_to_contain_text("Check the P95 increase")
    page.get_by_label("Current",exact=True).select_option("9")
    expect(main).to_contain_text("Host impact · Inconclusive")
    expect(main).to_contain_text("task times do not fit")
    page.get_by_label("Current",exact=True).select_option("10")
    expect(main).to_contain_text("Host impact · Inconclusive")
    expect(main).to_contain_text("Workload verification · Inconclusive")
    expect(main).to_contain_text("timing summary disagrees")
    page.get_by_label("Current",exact=True).select_option("11")
    expect(main).to_contain_text("Host impact · Better")
    page.get_by_label("Current",exact=True).select_option("12")
    expect(main).to_contain_text("Host impact · Inconclusive")
    expect(main).to_contain_text("Aggregated readings")
    page.get_by_label("Current",exact=True).select_option("13")
    expect(main).to_contain_text("Host impact · Better")
    for index in ("14","16"):
        page.get_by_label("Current",exact=True).select_option(index)
        expect(main).to_contain_text("Host impact · Inconclusive")
    page.get_by_label("Current",exact=True).select_option("15")
    expect(main).to_contain_text("Host impact · Better")
    page.goto((root / "host-criteria.html").as_uri())
    expect(main).to_contain_text("Host impact · No clear change")
    expect(main).to_contain_text("CPU drop of 9 points")
    page.get_by_text("Change comparison thresholds",exact=True).click()
    absolute=page.get_by_label("Minimum CPU drop in points",exact=True)
    expect(absolute).to_have_value("9")
    absolute.fill("0")
    expect(main).to_contain_text("Enter a number from 0.1 to 100")
    expect(main).not_to_contain_text("Host impact · No clear change")
    absolute.fill("5")
    expect(main).to_contain_text("Host impact · Better")
    page.get_by_role("button",name="Restore saved thresholds",exact=True).click()
    expect(main).to_contain_text("Host impact · No clear change")
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":1000})
    page.goto((root / "verified-workload.html").as_uri())
    main = page.locator("main")
    expect(main).to_contain_text("1 of 1 ranked scans matched")
    expect(main).to_contain_text("1 from this run")
    expect(main).to_contain_text("1 from other paths")
    expect(main).to_contain_text("3 of 8 replay rows matched")
    expect(main).to_contain_text("2 distinct files")
    expect(main).to_contain_text("2 scans by this helper")
    expect(page.get_by_role("table", name="Generated files in replay").locator("tbody tr")).to_have_count(3)
    page.get_by_role("button", name="Inspect generated scans").click()
    summary = page.get_by_role("region", name="Scan timing summary")
    expect(summary).to_contain_text("3 measured")
    expect(summary).to_contain_text("4.2 ms")
    expect(summary).to_contain_text("Generated files only")
    expect(page.get_by_role("table", name="Skipped and unknown records")).to_have_count(0)
    page.get_by_role("button", name="Workload interval").click()
    expect(page.get_by_label("Window start in ms")).to_have_value("199.25")
    expect(page.get_by_label("Window end in ms")).to_have_value("1199.25")
    expect(summary).to_contain_text("3 measured")
    page.get_by_role("button", name="All scans", exact=True).click()
    expect(summary).to_contain_text("7 measured")
    expect(summary).to_contain_text("1 skipped")
    page.get_by_role("button", name="Generated files", exact=True).click()
    expect(summary).to_contain_text("3 measured")
    workload_doc=(root / "verified-workload.json").read_text(encoding="utf-8-sig")
    for section, index, field, value in (
        ("ReportMetadata",None,"SyntheticWorkloadMode","Mixed"),("ReportMetadata",None,"CustomScanRequested",True),
        ("ReportMetadata",None,"AttributionStatus","Inconclusive"),("LoadEvidence",None,"CustomScan",True),
        ("LoadReplay",1,"Rank",1),("LoadReplay",2,"Rank",6),("LoadReplay",1,"Helper",True),
        ("LoadReplay",0,"File","other.obj"),("LoadReplay",2,"Process","different"),
        ("LoadReplay",1,"Type","unknown"),("LoadReplay",2,"OffsetMs",199.2601),
        ("LoadReplay",1,"DurationMs",1.4001),("LoadReplay",2,"Hidden","PRIVATE"),
        ("LoadEvidence",0,"File","wrong"),("LoadEvidence",0,"OffsetMs",10),
        ("LoadEvidence",None,"Files",1),("LoadEvidence",None,"OverlapMs",99),
        ("LoadEvidence",None,"CleanupVerified",False),("LoadReplay",None,"InventorySha256","B"*64),
        ("LoadReplay",None,"TotalMs",4.2001),("LoadReplay",None,"Coverage","Partial"),
        ("LoadReplay",None,"DistinctFiles",3),("TraceLink",None,"WorkloadStartMs",198),
        ("TraceLink",None,"RecordingSha256","B"*64)):
        changed=json.loads(workload_doc)
        obj=changed[section] if index is None else changed[section]["Matches"][index]
        obj[field]=value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json",
                                               "buffer":json.dumps(changed).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workload replay")
        expect(page.locator("#run option")).to_have_count(0)
    for scenario in ("hidden", "hiddenRank", "missing", "reasons", "helperRows", "helperMethod", "mode", "samples", "replayLimit"):
        changed=json.loads(workload_doc)
        deep=changed["LoadReplay"]
        ranked=changed["LoadEvidence"]
        if scenario=="hidden":
            deep["Matches"].pop()
            deep.update(MatchedCount=2,TotalMs=2.8,HelperScans=1)
            deep["Rejected"]["OtherTarget"]+=1
        elif scenario=="hiddenRank":
            ranked.update(MatchedCount=0,Matches=[],Verdict="Inconclusive")
            changed["ReportMetadata"]["AttributionStatus"]=ranked["Verdict"]
            ranked["Helper"]["MatchedScans"]=0
            ranked["Rejected"]["OtherTarget"]+=1
        elif scenario=="missing":
            deep["Rejected"]["OtherTarget"]-=1
            deep["Rejected"]["MissingTime"]+=1
        elif scenario=="reasons":
            deep["Rejected"]["OutsideWindow"]-=1
            deep["Rejected"]["Skipped"]+=1
        elif scenario=="helperRows":
            ranked["Helper"].update(ThisRun=2,Other=0)
        elif scenario=="helperMethod":
            ranked["Helper"]["Method"]="Unresolved"
        elif scenario=="mode":
            ranked["Mode"]="PowerShell"
        elif scenario=="samples":
            changed["TraceLink"]["SamplesOutside"]=1
        else:
            changed["TraceLink"]["ReplayScanLimit"]=1
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json",
                                               "buffer":json.dumps(changed).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workload replay")
        expect(page.locator("#run option")).to_have_count(0)
    for scenario in ("union", "custom", "coverage", "skip", "measured", "gap", "peak", "busy", "percentile", "missingKey", "duplicate"):
        changed=json.loads(workload_doc)
        ranked=changed["LoadEvidence"]
        profile=changed["ScanProfile"]
        if scenario=="union":
            ranked["Files"]=2
            ranked["Matches"][0]["File"]="third.obj"
            row=changed["TopScanContexts"][0]
            row["TargetPath"]=row["TargetPath"].rsplit("\\",1)[0]+"\\third.obj"
        elif scenario=="custom":
            ranked["CustomScan"]="false"
        elif scenario=="coverage":
            profile["ReportedTotal"]=20
        elif scenario=="skip":
            profile["ReportedSkipped"]=2
        elif scenario=="measured":
            profile.update(Skipped=2,Measured=6)
        elif scenario=="gap":
            profile.update(Timed=6,Untimed=1)
        elif scenario=="peak":
            profile["PeakParallel"]+=1
        elif scenario=="busy":
            profile["BusyMs"]+=0.0001
        elif scenario=="percentile":
            profile["P95Ms"]+=1
        elif scenario=="missingKey":
            del changed["TopScanContexts"][0]["ProcessImage"]
            hit=ranked["Matches"][0]
            del hit["Process"]
            hit["Debug"]="extra"
        content=json.dumps(changed)
        if scenario=="duplicate":
            content=content.replace('"MatchedCount": 3','"MatchedCount": 80, "MatchedCount": 3')
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":content.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workload replay")
        expect(page.locator("#run option")).to_have_count(0)
    missing=json.loads(workload_doc)
    missing["ScanProfile"]["Rows"][3]["Target"]=missing["ScanProfile"]["Rows"][2]["Target"]
    page.locator("#files").set_input_files({"name":"missing.json","mimeType":"application/json","buffer":json.dumps(missing).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid workload replay")
    expect(page.locator("#run option")).to_have_count(0)
    regular=(root / "linked.json").read_text(encoding="utf-8-sig")
    for edit in ("state", "duration", "coverage", "samples", "method", "legacy", "unknown", "duplicate"):
        changed=json.loads(regular)
        if edit=="state":changed["ScanProfile"].update(Measured=0,Skipped=4)
        if edit=="duration":changed["ScanProfile"]["P95Ms"]=1
        if edit=="coverage":changed["ScanProfile"]["ReportedTotal"]=21
        if edit=="samples":changed["TraceLink"]["SamplesOutside"]=5
        if edit=="method":changed["TraceLink"]["Method"]="recording sha-256"
        if edit=="legacy":changed["TraceLink"]["Method"]="Ranked scan match"
        if edit=="unknown":changed["TraceLink"]["Method"]="Some method"
        payload=json.dumps(changed)
        if edit=="duplicate":
            payload=payload.replace('"P95Ms":','"P95Ms": 1, "P95Ms":',1)
            assert payload!=json.dumps(changed)
        page.locator("#files").set_input_files({"name":"linked.json","mimeType":"application/json","buffer":payload.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid native profile")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(root / "verified-workload.json")
    expect(page.locator("#run option")).to_have_count(2)
    page.locator("#files").set_input_files(root / "linked.json")
    expect(page.locator("#run option")).to_have_count(3)
    page.goto((root / "station-combined.html").as_uri())
    expect(page.locator("h1")).to_have_text("Workstation")
    expect(page.locator("#run option")).to_have_count(2)
    page.get_by_label("Workstation source", exact=True).select_option("2")
    expect(page.get_by_role("table", name="Workstation readings").locator("tbody tr")).to_have_count(3)
    page.get_by_role("table", name="Workstation readings").get_by_role("button", name="#1", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("cpu_cores")
    expect(page.locator("dialog")).to_contain_text("0.2")
    page.keyboard.press("Escape")
    page.get_by_label("Active report", exact=True).select_option("0")
    expect(page.locator("h1")).to_have_text("Resources")
    expect(page.locator("main")).to_contain_text("15%")
    page.get_by_label("Active report", exact=True).select_option("1")
    expect(page.locator("h1")).to_have_text("Workstation")
    expect(page.locator("main")).to_contain_text("Low available memory")
    # Matched frames are linked by the memory digest, ordinal and recorded local clock.
    page.get_by_label("Active report", exact=True).select_option("0")
    aligned = page.get_by_role("table", name="Counter alignment", exact=True)
    expect(aligned.locator("tbody tr")).to_have_count(3)
    expect(aligned).to_contain_text("724")
    expect(aligned).to_contain_text("90")
    aligned.get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Memory lead")
    expect(page.locator("dialog")).to_contain_text("125")
    expect(page.locator("dialog")).to_contain_text("3,600,000")
    expect(page.locator("dialog")).to_contain_text("Low available memory")
    page.get_by_role("button", name="Inspect this sample", exact=True).click()
    expect(page.get_by_label("Inspect sample", exact=True)).to_have_value("1")
    expect(page.get_by_role("table", name="Process families at selected time")).to_contain_text("test-snapshot-name")
    page.goto((root / "station-history.html").as_uri())
    expect(aligned).not_to_contain_text("724")
    expect(page.locator("main")).to_contain_text("Open the matching workstation report")
    history_source = (root / "station-history.json").read_text(encoding="utf-8-sig")
    for route, replacement in (("ReportMetadata.PrivateOutput", False), ("ReportMetadata.Kind", "History"),
                               ("StationTiming.Version", 2), ("StationTiming.MemorySha256", "incorrect"),
                               ("StationTiming.Frames.0.Record", 2), ("StationTiming.Frames.0.MemoryLeadMs", 0),
                               ("StationTiming.Frames.0.ProcessClockDriftMs", -1), ("StationTiming.Frames.1.MemoryLeadBeforeMs", 0),
                               ("StationTiming.Frames.1.MemoryAtMs", 0), ("StationTiming.Frames.2.ProcessPerformanceMs", 0),
                               ("StationTiming.Frames.2.MemoryOffsetMinutes", 1440),
                               ("ResourceSummary.DefenderCpuMean", 99), ("ResourceActivity.AboveCount", 3),
                               ("ResourceActivity.Groups.0.MiBSamples", 4), ("ResourcePressure.CoverageMet", False),
                               ("ResourcePressure.Status", "Unknown"), ("ReportMetadata.RecordDuration", 0),
                               ("ResourceSamples.0.Top.0.Name", "unknown"), ("ResourceSamples.0.ProcessPairs", 5),
                               ("ResourceSamples.0.Top.0.Cpu", 99), ("ResourceSamples.0.Processes.0.Cpu", 99),
                               ("ResourceSamples.0.Processes.0.Count", 2), ("ResourceSamples.0.Processes.0.Cpu", 120),
                               ("StationTiming.ProcessDetails", False), ("ResourceSamples.2.AtMs", 1)):
        altered_history = json.loads(history_source)
        node = altered_history
        keys = route.split(".")
        for piece in keys[:-1]:
            node = node[int(piece) if piece.isdigit() else piece]
        node[keys[-1]] = replacement
        page.locator("#files").set_input_files({"name":"altered.json","mimeType":"application/json",
                                               "buffer":json.dumps(altered_history).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workstation history")
        expect(page.locator("#run option")).to_have_count(0)
    stripped_history = json.loads(history_source)
    stripped_history["StationTiming"]["ProcessDetails"] = False
    for sample in stripped_history["ResourceSamples"]:
        del sample["Processes"]
    bad_number = re.sub(r'"Record":1,', '"Record":1e0,', history_source, count=1)
    assert bad_number != history_source
    for variant in (json.dumps(stripped_history), bad_number):
        page.locator("#files").set_input_files({"name":"omitted.json","mimeType":"application/json","buffer":variant.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workstation history")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files([root / "station-live.json", root / "station-history.json"])
    expect(page.locator("#run option")).to_have_count(3)
    expect(aligned).to_contain_text("724")
    other_history = json.loads(history_source)
    other_history["StationTiming"]["MemorySha256"] = "D" * 64
    page.locator("#files").set_input_files({"name":"other.json","mimeType":"application/json",
                                           "buffer":json.dumps(other_history).encode()})
    expect(page.locator("#run option")).to_have_count(4)
    expect(aligned).not_to_contain_text("724")
    expect(page.locator("main")).to_contain_text("Open the matching workstation report")
    page.goto((root / "station-localized.html").as_uri())
    station_families = page.get_by_role("table", name="Process families at selected time")
    expect(station_families).to_contain_text("Straße")
    expect(station_families).to_contain_text("Strasse")
    page.goto((root / "station-siblings.html").as_uri())
    expect(page.get_by_role("table", name="Top active processes").locator("tbody tr")).to_have_count(4)
    page.goto((root / "station-busy.html").as_uri())
    expect(page.get_by_role("table", name="High CPU windows").locator("tbody tr")).to_have_count(1)
    page.goto((root / "station-gap.html").as_uri())
    expect(page.locator("main")).to_contain_text("66.7%")
    page.goto((root / "station-conflict.html").as_uri())
    expect(aligned).to_contain_text("Conflict")
    aligned.get_by_role("button", name="#1", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("CPU counters disagree")
    page.keyboard.press("Escape")
    page.goto((root / "workstation.html").as_uri())
    expect(page.get_by_role("heading", level=1)).to_have_text("Workstation")
    station_data = (root / "workstation.json").read_text(encoding="utf-8-sig")
    station_table = json.loads(station_data)["Workstation"]
    station_source = page.get_by_label("Workstation source", exact=True)
    station_window = page.get_by_label("Workstation segment", exact=True)
    station_views = page.get_by_role("group", name="Workstation views")
    station_readings = page.get_by_role("table", name="Workstation readings", exact=True)
    # Only the vulnerability worklists drop columns on paper. The ninth reading column stays.
    page.emulate_media(media="print")
    expect(station_readings.locator("thead th:visible")).to_have_count(9)
    expect(station_readings.locator("tbody tr").first.locator("td:visible")).to_have_count(9)
    page.emulate_media(media="screen")
    expect(station_readings.locator("tbody tr")).to_have_count(3)
    expect(station_readings).to_contain_text("High commit")
    expect(page.get_by_label("Workstation metric", exact=True)).to_have_value("avail_mb")
    expect(page.locator("main")).to_contain_text("1 missing")
    station_readings.get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("headroom_mb")
    expect(page.locator("dialog")).to_contain_text("Low available memory")
    page.keyboard.press("Escape")
    page.get_by_label("Screening result", exact=True).select_option("Flagged")
    expect(station_readings.locator("tbody tr")).to_have_count(2)
    station_window.select_option("2")
    expect(station_readings).to_contain_text("Page state mismatch")
    station_views.get_by_role("button", name="Segments", exact=True).click()
    station_segments = page.get_by_role("table", name="Clock segments")
    expect(station_segments.locator("tbody tr")).to_have_count(11)
    expect(station_segments).to_contain_text("Boot changed")
    station_segments.get_by_role("button", name="2.1", exact=True).click()
    expect(station_source).to_have_value("2")
    expect(station_readings).to_contain_text("No foreground probes")
    station_views.get_by_role("button", name="Trends", exact=True).click()
    page.get_by_label("Search counter trends", exact=True).fill("p99_ms")
    station_trends = page.get_by_role("table", name="Counter trends", exact=True)
    expect(station_trends.locator("tbody tr")).to_have_count(1)
    station_trends.get_by_role("button", name="p99_ms", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Maximum")
    expect(page.locator("dialog")).to_contain_text("28 ms")
    page.keyboard.press("Escape")
    station_views.get_by_role("button", name="Readings", exact=True).click()
    def station_csv():
        with page.expect_download() as downloaded:
            page.get_by_role("button", name="CSV", exact=True).click()
        with downloaded.value.path().open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.reader(stream))
    for station_item in station_table["Sources"]:
        index_station = station_item["Id"]
        station_source.select_option(str(index_station))
        if station_item["Segments"] > 1:
            station_window.select_option("0")
        station_export = station_csv()
        assert len(station_export) == station_item["Records"] + 1
        assert station_export[0][6:] == station_item["Columns"]
        saved_station = [row for row in station_table["Readings"] if row["SourceId"] == index_station]
        for station_raw, station_csv_row in zip(saved_station, station_export[1:]):
            expected_values = [("'" if re.match(r"^[=+@-]", x) else "") + x for x in station_raw["Values"]]
            assert station_csv_row[6:] == expected_values
        if index_station == 4:
            expect(page.locator("main")).to_contain_text("8 logical processors")
        if index_station == 6:
            station_views.get_by_role("button", name="Groups", exact=True).click()
            expect(page.get_by_role("table", name="Observation groups")).to_contain_text("1148")
            station_views.get_by_role("button", name="Readings", exact=True).click()
    station_readings.get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("</script><img src=x>")
    expect(page.locator("img")).to_have_count(0)
    page.keyboard.press("Escape")
    station_views.get_by_role("button", name="Sources", exact=True).click()
    expect(page.get_by_role("table", name="Workstation sources").locator("tbody tr")).to_have_count(7)
    for path_station, value in (("Readings.0.Values.26", "81"), ("Readings.1.Review", ""), ("Windows.0.LastRecord", 2),
                                ("Groups.0.Count", 20), ("Trends.0.Mean", "9"), ("Sources.0.Segments", 2),
                                ("Readings.16.Values.4", "00000000"), ("LogicalProcessors", 0), ("Version", 2)):
        changed_station = json.loads(station_data)
        member_station = changed_station["Workstation"]
        parts_station = path_station.split(".")
        for key in parts_station[:-1]:
            member_station = member_station[int(key) if key.isdigit() else key]
        key = parts_station[-1]
        member_station[int(key) if key.isdigit() else key] = value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json",
                                                "buffer":json.dumps(changed_station).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid workstation")
        expect(page.locator("#run option")).to_have_count(0)
    for replacement_station in ('"Version":1,"Version":1,', '"Version":1e0,'):
        broken_station = station_data.replace('"Version":1,', replacement_station)
        assert broken_station != station_data
        page.locator("#files").set_input_files({"name":"broken.json","mimeType":"application/json","buffer":broken_station.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid workstation")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(root / "workstation-edge.json")
    expect(page.locator("#run option")).to_have_count(2)
    station_source.select_option("2")
    expect(page.locator("main")).to_contain_text("Processor count unknown")
    page.locator("#files").set_input_files(root / "workstation-earlier.json")
    expect(page.locator("#run option")).to_have_count(3)
    expect(station_readings).to_contain_text("Unanswered probes")
    station_readings.get_by_role("button", name="#1", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("33.333333")
    page.keyboard.press("Escape")
    for altered_field, replacement in (('"PrivateOutput":true', '"privateOutput":true'),
                                        ('"Bytes":'+str(station_table["Sources"][0]["Bytes"]), '"Bytes":1')):
        station_changed = station_data.replace(altered_field, replacement, 1)
        assert station_changed != station_data
        page.locator("#files").set_input_files({"name":"broken.json","mimeType":"application/json","buffer":station_changed.encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid workstation")
        expect(page.locator("#run option")).to_have_count(3)
    page.locator("#files").set_input_files([root / "workstation-allocations.json", root / "workstation-split.json"])
    expect(page.locator("#run option")).to_have_count(5)
    station_views.get_by_role("button", name="Segments", exact=True).click()
    expect(station_segments.locator("tbody tr")).to_have_count(6)
    expect(station_segments).to_contain_text("Uptime decreased")
    page.get_by_label("Active report", exact=True).select_option("0")
    station_views.get_by_role("button", name="Readings", exact=True).click()
    station_source.select_option("1")
    station_window.select_option("0")
    station_readings.get_by_role("button", name="avail_mb", exact=True).click()
    sorted_rows = station_csv()
    field_pos = sorted_rows[0].index("avail_mb")
    assert [r[field_pos] for r in sorted_rows[1:]] == ["2801", "2300", "1780", "800", "na"]
    station_readings.get_by_role("button", name="avail_mb", exact=True).click()
    assert [r[field_pos] for r in station_csv()[1:]] == ["800", "1780", "2300", "2801", "na"]
    station_source.select_option("2")
    station_views.get_by_role("button", name="Groups", exact=True).click()
    expect(page.get_by_role("table", name="Observation groups")).to_contain_text("Multiple foreground names")
    wide_station = json.loads((root / "workstation-wide.json").read_text(encoding="utf-8-sig"))
    wide_station["Workstation"]["Sources"][0]["Bytes"] += 1
    page.locator("#files").set_input_files({"name":"odd-size.json","mimeType":"application/json","buffer":json.dumps(wide_station).encode()})
    expect(page.locator("#message")).to_be_visible()
    expect(page.locator("#message")).to_contain_text("Invalid workstation")
    expect(page.locator("#run option")).to_have_count(5)
    page.locator("#files").set_input_files(root / "workstation-wide.json")
    expect(page.locator("#run option")).to_have_count(6)
    expect(station_readings.locator("tbody tr")).to_have_count(1)
    page.goto((root / "platform-replay.html").as_uri())
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    summary_platform = page.get_by_role("region", name="Scan timing summary")
    expect(summary_platform).to_contain_text("2 measured")
    expect(summary_platform).to_contain_text("1 skipped")
    expect(summary_platform).to_contain_text("1 unknown")
    expect(summary_platform).to_contain_text("0.0002 ms")
    page.get_by_role("button", name="Replay source", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("4.18.10000.100")
    expect(page.locator("dialog")).to_contain_text("AAAAAAAAAAAAAAAA")
    expect(page.locator("dialog")).to_contain_text("Duplicate starts")
    expect(page.locator("dialog")).to_contain_text("example.etl")
    page.keyboard.press("Escape")
    page.get_by_label("Group scans by", exact=True).select_option("Process ID")
    platform_buckets = page.get_by_role("table", name="Scan distribution", exact=True)
    expect(platform_buckets).to_contain_text("Caller 100")
    platform_buckets.get_by_role("button", name="Caller 100", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("4,294,967,295")
    expect(page.locator("dialog")).to_contain_text("File open")
    page.keyboard.press("Escape")
    page.get_by_label("Group scans by", exact=True).select_option("Thread ID")
    expect(platform_buckets).to_contain_text("4294967295")
    page.get_by_label("Group scans by", exact=True).select_option("Scan reason")
    expect(platform_buckets).to_contain_text("File open")
    ids = page.get_by_role("table", name="Request identities", exact=True)
    expect(ids.locator("tbody tr")).to_have_count(4)
    expect(ids).to_contain_text("-1")
    expect(ids).to_contain_text("552")
    page.get_by_label("PID source", exact=True).select_option("Target")
    expect(ids.locator("tbody tr")).to_have_count(1)
    ids.get_by_role("button", name="#4", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Optimization")
    expect(page.locator("dialog")).to_contain_text("Target")
    expect(page.locator("dialog")).to_contain_text("Reported caller")
    page.keyboard.press("Escape")
    with page.expect_download() as grab:
        ids.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_replay:
        rows_replay = list(csv.DictReader(file_replay))
    assert len(rows_replay) == 1 and rows_replay[0]["PID source"] == "Target"
    assert rows_replay[0]["Target PID"] == "552" and rows_replay[0]["Reported caller"].lstrip("'") == "-1"
    page.locator("#files").set_input_files(root / "platform-replay.json")
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    expect(ids.locator("tbody tr")).to_have_count(4)
    page.set_viewport_size({"width":390,"height":812})
    expect(ids).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
    page.set_viewport_size({"width":1440,"height":920})
    page.locator("nav").get_by_text("Impact explorer", exact=True).click()
    ranked_scans = page.get_by_role("table", name="Recorded scans", exact=True)
    expect(ranked_scans).to_contain_text("PID source")
    expect(ranked_scans).to_contain_text("Reported caller")
    expect(ranked_scans).to_contain_text("Target PID")
    expect(ranked_scans).to_contain_text("Thread ID")
    ranked_scans.get_by_role("button", name=re.compile(r"file\.cs$")).first.click()
    expect(page.locator("dialog")).to_contain_text("Caller")
    expect(page.locator("dialog")).to_contain_text("Thread ID")
    page.keyboard.press("Escape")
    with page.expect_download() as grab:
        ranked_scans.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_replay:
        rank_replay = list(csv.DictReader(file_replay))
    assert len(rank_replay) == 4
    assert [(r["Target PID"], r["Reported caller"].lstrip("'")) for r in rank_replay if r["PID source"] == "Target"] == [("552", "-1")]
    page.goto((root / "platform-link.html").as_uri())
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    page.get_by_role("button", name="Replay source", exact=True).click()
    source_view = page.locator("dialog")
    expect(source_view).to_contain_text("example.etl")
    expect(source_view).to_contain_text("4.18.10000.100")
    expect(source_view).to_contain_text(re.compile(r"Duplicate starts\s*5"))
    expect(source_view).to_contain_text(re.compile(r"Rank limit\s*4"))
    page.keyboard.press("Escape")
    page.get_by_label("Group scans by", exact=True).select_option("Process ID")
    expect(platform_buckets).to_contain_text("Caller 552")
    expect(platform_buckets).to_contain_text("Target 552")
    expect(ids).to_contain_text("caller.exe")
    page.locator("#files").set_input_files(root / "platform-link.json")
    expect(page.locator("#run option")).to_have_count(2)
    page.goto((root / "platform-generated.html").as_uri())
    page.get_by_role("button", name="Inspect generated scans").click()
    originals = page.get_by_role("table", name="Request identities", exact=True)
    expect(originals.locator("tbody tr")).to_have_count(1)
    originals.get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Request 2")
    expect(page.locator("dialog")).to_contain_text("two.obj")
    page.keyboard.press("Escape")
    with page.expect_download() as downloaded:
        originals.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig", newline="") as stream:
        original_rows=list(csv.DictReader(stream))
    downloaded.value.delete()
    assert len(original_rows)==1 and original_rows[0]["Row"]=="2" and original_rows[0]["File"].endswith("two.obj")
    page.get_by_role("button", name="All scans",exact=True).click()
    expect(originals.locator("tbody tr")).to_have_count(4)
    expect(originals.get_by_role("button", name="#1",exact=True)).to_be_visible()
    page.goto((root / "platform-empty.html").as_uri())
    expect(summary_platform).to_contain_text("0 of 9")
    expect(summary_platform).to_contain_text("Partial")
    page.get_by_role("button", name="Replay source", exact=True).click()
    expect(source_view).to_contain_text("4.18.10000.100")
    expect(source_view).to_contain_text("AAAAAAAAAAAA")
    page.keyboard.press("Escape")
    for file_name, edits in (
        ("platform-replay.json", [
            ("ScanProfile.Rows.3.PidSource", "Caller"), ("ScanProfile.Rows.3.ScannedProcessId", 93),
            ("ScanProfile.Rows.0.CallerIdToken", "0100"), ("ScanProfile.Rows.0.CallerIdToken", 100),
            ("ScanProfile.Rows.1.ThreadId", -1), ("ScanProfile.Rows.1.ThreadId", 4294967296),
            ("ScanProfile.Rows.1.PidSource", "Target"), ("ScanProfile.Rows.3.OffsetMs", 10.0001),
            ("ScanProfile.Rows.0.OffsetMs", 9.7001), ("ScanProfile.Rows.0.DurationMs", 0.30001),
            ("ScanProfile.StartRemainderTicks", 2), ("ScanProfile.BusyMs", 0.49), ("ScanProfile.P95Ms", 0.2),
            ("ScanProfile.ReportedSkipped", 2), ("ScanProfile.Untimed", 1), ("SourceInfo.Overview.FileScansDuration", 0),
            ("SourceInfo.ReaderVersion", "v1"), ("SourceInfo.ReaderSha256", "G"*64), ("SourceInfo.Reader", "Legacy"),
            ("SourceInfo", None), ("ReportMetadata.MinDurationMs", 1), ("ReportMetadata.DuplicateStartWarnings", -1),
            ("TopScanContexts.0.ProcessName", "app.exe (552)"), ("ScanProfile.Coverage", "Partial")]),
        ("platform-link.json", [
            ("TraceLink.ReplaySource.Sha256", "B"*64), ("TraceLink.ReplaySource", None), ("TraceLink.ReplayTopN", 0),
            ("TraceLink.ReplayScanLimit", 1), ("TraceLink.TraceSpanMs", 100), ("ScanProfile.Rows.3.Pid", 15)])
    ):
        for path_replay, value in edits:
            replay_body = json.loads((root / file_name).read_text(encoding="utf-8-sig"))
            fields_replay = path_replay.split(".")
            item_replay = replay_body
            for key in fields_replay[:-1]:
                item_replay = item_replay[int(key) if key.isdigit() else key]
            assert item_replay[fields_replay[-1]] != value
            item_replay[fields_replay[-1]] = value
            page.locator("#files").set_input_files({"name":"replaced.json","mimeType":"application/json",
                                                    "buffer":json.dumps(replay_body).encode()})
            expect(page.locator("#message")).to_be_visible()
            expect(page.locator("#message")).to_contain_text("Invalid platform replay")
            expect(page.locator("#run option")).to_have_count(0)
    replay_key = (root / "platform-replay.json").read_text(encoding="utf-8-sig").replace(
        '"PidSource":"Caller"', '"Pid\\u0053ource":"Target","PidSource":"Caller"')
    assert "Pid\\u0053ource" in replay_key
    page.locator("#files").set_input_files({"name":"ambiguous.json","mimeType":"application/json","buffer":replay_key.encode()})
    expect(page.locator("#message")).to_contain_text("Invalid platform replay keys")
    expect(page.locator("#run option")).to_have_count(0)
    for file_name, edits in (
        ("platform-replay.json", [
            ("TopScanContexts.0.StartUnixMs", 0), ("TopScanContexts.0.ScanState", "Skipped"),
            ("TopScanContexts.0.Reason", "changed"), ("TopScanContexts.0.ProcessPath", None)]),
        ("platform-link.json", [
            ("TraceLink.Method", "Ranked scan match"), ("TraceLink.MatchedRanks", 3),
            ("TraceLink.AuditSha256", "Z"*64), ("TraceLink.ReplaySha256", "0"*63),
            ("TraceLink.RequestedStartMs", 25), ("TraceLink.RequestedEndMs", 2),
            ("TraceLink.SamplesInTrace", 3), ("TraceLink.WorkloadStartMs", 0)]),
        ("platform-legacy.json", [
            ("TraceLink.MatchedRanks", 2), ("ReportMetadata.RecordingFile", "x.etl"), ("ReportMetadata.MinDurationMs", 3),
            ("TopScanContexts.1.StartUnixMs", 0), ("TopScanContexts.1.DurationMs", 0.3),
            ("TopScanContexts.1.ProcessPath", "another.exe"), ("TopScanContexts.1.TargetPath", "other.cs"),
            ("TopScanContexts.1.SkipReason", "Excluded")])
    ):
        for path_replay, value in edits:
            replay_body = json.loads((root / file_name).read_text(encoding="utf-8-sig"))
            fields_replay = path_replay.split(".")
            item_replay = replay_body
            for key in fields_replay[:-1]:
                item_replay = item_replay[int(key) if key.isdigit() else key]
            assert item_replay[fields_replay[-1]] != value
            item_replay[fields_replay[-1]] = value
            page.locator("#files").set_input_files({"name":"changed-link.json","mimeType":"application/json",
                                                    "buffer":json.dumps(replay_body).encode()})
            expect(page.locator("#message")).to_be_visible()
            expect(page.locator("#message")).to_contain_text("Invalid platform replay")
            expect(page.locator("#run option")).to_have_count(0)
    for partial_key in ("PidSource", "CallerIdToken", "ThreadId", "ScannedProcessId"):
        replay_body = json.loads((root / "platform-replay.json").read_text(encoding="utf-8-sig"))
        del replay_body["SourceInfo"]
        for scan_replay in replay_body["ScanProfile"]["Rows"]:
            for key in ("PidSource", "CallerIdToken", "ThreadId", "ScannedProcessId"):
                del scan_replay[key]
        scan_replay[partial_key.lower()] = 42
        page.locator("#files").set_input_files({"name":"incomplete.json","mimeType":"application/json",
                                                "buffer":json.dumps(replay_body).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid platform replay")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files([root / f"platform-{kind}.json" for kind in ("legacy", "carry", "unspecified", "last-tick")])
    expect(page.locator("#run option")).to_have_count(5)
    page.goto((root / "scan-profile.html").as_uri())
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    timing = page.get_by_role("region", name="Scan timing summary")
    for metric in ("16 ms", "23 ms", "5 ms", "10 ms", "4 measured", "1 skipped"):
        expect(timing).to_contain_text(metric)
    buckets = page.get_by_role("table", name="Scan distribution")
    expect(buckets.locator("tbody tr")).to_have_count(2)
    expect(buckets).not_to_contain_text("skip.tmp")
    page.get_by_label("Group scans by", exact=True).select_option("Extension")
    expect(buckets).to_contain_text(".dll")
    buckets.get_by_text(".dll", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("unit.dll")
    expect(page.locator("dialog")).to_contain_text("20 ms")
    page.keyboard.press("Escape")
    page.get_by_label("Window start in ms").fill("5")
    page.get_by_label("Window end in ms").fill("10")
    page.get_by_role("button", name="Apply interval").click()
    expect(timing).to_contain_text("3 measured")
    expect(timing).to_contain_text("12 ms")
    expect(timing).to_contain_text("5 ms")
    page.get_by_role("button", name="Full recording", exact=True).click()
    expect(timing).to_contain_text("4 measured")
    page.get_by_label("Window start in ms").fill("20")
    page.get_by_label("Window end in ms").fill("10")
    page.get_by_role("button", name="Apply interval").click()
    expect(page.locator("main [role=alert]")).to_contain_text("end")
    expect(timing).to_contain_text("4 measured")
    expect(page.get_by_role("table", name="Skipped and unknown records")).to_contain_text("Optimization")
    page.goto((root / "build-cost.html").as_uri())
    page.locator("nav").get_by_text("Build costs", exact=True).click()
    folder_costs = page.get_by_role("table", name="Folder costs", exact=True)
    tool_costs = page.get_by_role("table", name="Process costs", exact=True)
    expect(folder_costs.locator("tbody tr")).to_have_count(8)
    expect(tool_costs.locator("tbody tr")).to_have_count(5)
    expect(page.get_by_role("table", name="Cost coverage")).to_contain_text("Saved process list")
    expect(page.get_by_role("table", name="Omitted ranking rows").locator("tbody tr")).to_have_count(2)
    expect(folder_costs.locator("tbody tr").nth(1)).to_contain_text("Unresolved")
    expect(folder_costs.locator("tbody tr").first).to_contain_text("35.3%")
    expect(page.locator("main")).not_to_contain_text("INJECTED PRECOMPUTED DATA")
    folder_costs.get_by_text(r"C:\scratch\node_modules", exact=True).first.click()
    expect(page.locator("dialog")).to_contain_text("one.js")
    expect(page.locator("dialog")).to_contain_text("two.js")
    expect(page.locator("dialog")).not_to_contain_text("other.bin")
    expect(page.get_by_role("table", name="Supporting rankings").locator("tbody tr")).to_have_count(2)
    page.keyboard.press("Escape")
    page.get_by_label("Folder list evidence", exact=True).select_option("Ancestor")
    expect(folder_costs.locator("tbody tr")).to_have_count(3)
    with page.expect_download() as dl_build:
        folder_costs.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with open(dl_build.value.path(), encoding="utf-8-sig", newline="") as fh_build:
        build_export = list(csv.DictReader(fh_build))
    assert len(build_export) == 3 and all(x["Match"] == "Ancestor" for x in build_export)
    assert {x["Marker"] for x in build_export} == {".cargo", ".git", "obj"}
    page.get_by_role("searchbox", name="Search process costs", exact=True).fill("python3")
    expect(tool_costs.locator("tbody tr")).to_have_count(1)
    expect(tool_costs).to_contain_text("Python")
    page.get_by_label("Active report", exact=True).select_option("0")
    opaque = page.get_by_role("table", name="Omitted ranking rows", exact=True)
    expect(opaque.locator("tbody tr")).to_have_count(7)
    expect(opaque).to_contain_text("PowerShell label")
    expect(opaque).to_contain_text("Process reference")
    page.get_by_label("Omission reason", exact=True).select_option("Process ID label")
    expect(opaque.locator("tbody tr")).to_have_count(2)
    expect(opaque.locator("tbody tr").first).to_contain_text("42.9%")
    page.get_by_label("Active report", exact=True).select_option("1")
    expect(folder_costs).to_contain_text("appdata/local/temp")
    expect(folder_costs).to_contain_text("bin/debug")
    expect(page.get_by_role("table", name="Cost coverage")).to_contain_text("21 ms")
    page.get_by_label("Active report", exact=True).select_option("2")
    folder_costs.get_by_text(r"C:\build", exact=True).click()
    support = page.get_by_role("table", name="Supporting rankings")
    expect(support.locator("tbody tr").first.locator("td").first).to_have_text("2")
    expect(support.locator("tbody tr").first.locator("td").last).to_have_text("No")
    page.keyboard.press("Escape")
    for bad_source in ("3", "4"):
        page.get_by_label("Active report", exact=True).select_option(bad_source)
        expect(folder_costs).to_contain_text("Unavailable")
        cost_values = folder_costs.locator("tbody tr").first.locator("td")
        expect(cost_values.nth(1)).to_have_text("101 ms")
        expect(cost_values.nth(5)).to_have_text("—")
        expect(cost_values.nth(6)).to_have_text("—")
    expect(tool_costs.locator("tbody tr").first.locator("td").nth(5)).to_have_text("0")
    page.goto((root / "build-private.html").as_uri())
    expect(page.locator("nav").get_by_text("Build costs", exact=True)).to_have_count(0)
    page.goto((root / "ranks.html").as_uri())
    page.locator("nav").get_by_text("Impact explorer", exact=True).click()
    rankings = page.get_by_role("table", name="Performance impact", exact=True)
    records = page.get_by_role("table", name="Recorded scans", exact=True)
    expect(page.locator("main")).to_contain_text("Sandbox Editor")
    expect(page.locator("main")).to_contain_text("Synthetic </script><img src=x> test")
    expect(page.locator("main img")).to_have_count(0)
    expect(rankings).to_contain_text("Category rank")
    expect(rankings).to_contain_text("Listed share")
    expect(rankings).to_contain_text("Median")
    page.get_by_label("Categories", exact=True).select_option("File")
    expect(rankings.locator("tbody tr")).to_have_count(5)
    page.get_by_label("Relative band", exact=True).select_option("MEDIUM")
    expect(rankings.locator("tbody tr")).to_have_count(2)
    expect(rankings.locator("tbody tr").first).to_contain_text("50%")
    page.get_by_role("button", name="Reset tables", exact=True).click()
    joint = page.get_by_role("searchbox", name="Search across tables", exact=True)
    joint.fill("write.obj")
    joint.press("Enter")
    expect(records.locator("tbody tr")).to_have_count(1)
    expect(rankings.locator("tbody tr")).to_have_count(1)
    expect(records).to_contain_text("Unique reason")
    expect(records).to_contain_text("01/02/2026 10:02:03")
    rankings.get_by_text("D:\\Demo\\write.obj", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Reported median")
    expect(page.locator("dialog")).to_contain_text("32 ms")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="Reset tables", exact=True).click()
    with page.expect_download() as info:
        page.locator(".panel").filter(has=records).get_by_text("CSV", exact=True).click()
    with info.value.path().open(encoding="utf-8-sig", newline="") as stream:
        exported_scans = list(csv.DictReader(stream))
    assert len(exported_scans) == 220
    assert sum(1 for row in exported_scans if row["Reason"] == "Unique reason") == 1
    assert exported_scans[0]["Relative cost"] == "HIGH" and exported_scans[1]["Relative cost"] == "LOW"
    page.get_by_role("searchbox", name="Search recorded scans").fill("item117.tmp")
    expect(records.locator("tbody tr")).to_have_count(1)
    expect(rankings.locator("tbody tr")).to_have_count(12)
    page.set_viewport_size({"width": 390, "height": 844})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 2")
    page.set_viewport_size({"width": 1440, "height": 920})
    for field, value in (("Rank", 5), ("PeakPercent", 97), ("RelativeBand", "LOW"), ("MedianMs", 61),
                         ("CumulativePercent", 99), ("ListedPercent", 38)):
        page.reload()
        invalid_rank = json.loads((root / "ranks.json").read_text(encoding="utf-8-sig"))
        invalid_rank["PerformanceImpactTable"][0][field] = value
        page.locator("#files").set_input_files({"name": "invalid-rank.json", "mimeType": "application/json",
                                               "buffer": json.dumps(invalid_rank).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid ranked")
    page.reload()
    page.locator("#files").set_input_files(str(root / "ranks.json"))
    expect(page.locator("#run option")).to_have_count(2)
    for mode in ("negative", "missing", "duration"):
        page.reload()
        invalid_rank = json.loads((root / "ranks.json").read_text(encoding="utf-8-sig"))
        entries = invalid_rank["PerformanceImpactTable"]
        if mode == "negative":
            entries[0]["MinMs"] = -5
            entries[0]["ReportedMeanMs"] = -4
        if mode == "missing":
            for entry in entries:
                del entry["RelativeBand"]
                del entry["PeakPercent"]
            entries[0]["Rank"] = -35
            entries[0]["ListedPercent"] = 804
        if mode == "duration":
            invalid_rank["ScanProfile"]["Rows"][0]["DurationMs"] = -5
        page.locator("#files").set_input_files({"name": "invalid-rank.json", "mimeType": "application/json",
                                               "buffer": json.dumps(invalid_rank).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid ranked")
    page.goto((root / "ranks-sparse.html").as_uri())
    page.locator("nav").get_by_text("Impact explorer", exact=True).click()
    rankings.get_by_text(".tmp", exact=True).first.click()
    expect(page.locator("dialog")).to_contain_text("40 ms")
    expect(page.locator("dialog")).to_contain_text("3 ms")
    expect(page.locator("dialog")).not_to_contain_text("12.004 ms")
    page.keyboard.press("Escape")
    rankings.get_by_text(".tmp", exact=True).nth(1).click()
    expect(page.locator("dialog")).to_contain_text("12.004 ms")
    expect(page.locator("dialog")).not_to_contain_text("40 ms")
    page.keyboard.press("Escape")
    hotspots = page.get_by_role("table", name="Extension hotspots", exact=True)
    hotspots.get_by_text(".tmp", exact=True).nth(1).click()
    expect(page.locator("dialog")).to_contain_text("12.004 ms")
    page.keyboard.press("Escape")
    expect(hotspots).to_contain_text("2,147,483,648")
    page.goto((root / "ranks-mixed.html").as_uri())
    expect(page.locator("main")).not_to_contain_text("10.00 s")
    page.locator("nav").get_by_text("Impact explorer", exact=True).click()
    expect(rankings.locator("tbody tr")).to_have_count(4)
    expect(rankings.locator("tbody tr").first).to_contain_text("Skipped")
    expect(rankings.locator("tbody tr").last).to_contain_text("100%")
    page.get_by_label("Relative band", exact=True).select_option("HIGH")
    expect(rankings.locator("tbody tr")).to_have_count(1)
    expect(rankings.locator("tbody tr")).to_contain_text("real.tmp")
    page.locator("#files").set_input_files(str(root / "ranks-mixed.json"))
    expect(page.locator("#run option")).to_have_count(2)
    for index, key, value in [(0, "State", "Measured"), (3, "Type", "SkippedScan"), (3, "Skip", "Excluded")]:
        inconsistent = json.loads((root / "ranks-mixed.json").read_text(encoding="utf-8-sig"))
        inconsistent["ScanProfile"]["Rows"][index][key] = value
        page.locator("#files").set_input_files({"name": "mixed.json", "mimeType": "application/json",
                                               "buffer": json.dumps(inconsistent).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid ranked")
        expect(page.locator("#run option")).to_have_count(2)
    for name in ("ranks-compare.html", "ranks-redacted.html"):
        page.goto((root / name).as_uri())
        page.locator("nav").get_by_text("Compare runs").first.click()
        comparison = page.get_by_role("table", name="Scan time comparison", exact=True)
        expect(comparison.locator("tbody tr")).to_have_count(1)
        expect(comparison.locator("tbody tr")).to_contain_text("52.004 ms")
        expect(comparison.locator("tbody tr")).to_contain_text("92.004 ms")
        expect(comparison.locator("tbody tr")).to_contain_text("+40")
        comparison.locator("tbody tr button").first.click()
        expect(page.locator("dialog")).to_contain_text("2 source rows")
        expect(page.locator("dialog")).not_to_contain_text("D:\\One")
        page.keyboard.press("Escape")
    page.goto((root / "scan-untimed.html").as_uri())
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    expect(timing).to_contain_text("2.35 ms")
    expect(page.locator("main")).to_contain_text("No timed scan intervals")
    expect(page.get_by_role("button", name="Apply interval")).to_have_count(0)
    page.goto((root / "linked.html").as_uri())
    expect(page.locator("main")).to_contain_text("Defender dropped duplicate start events")
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    expect(timing).to_contain_text("4 measured")
    linked = page.get_by_role("region", name="Aligned counters")
    expect(linked).to_contain_text("4 readings")
    expect(linked).to_contain_text("14.7%")
    expect(linked).to_contain_text("1 outside")
    page.get_by_role("button", name="Requested interval").click()
    expect(timing).to_contain_text("3 measured")
    expect(page.get_by_label("Window end in ms")).to_have_value("1900")
    page.get_by_role("button", name="Workload interval").click()
    expect(timing).to_contain_text("2 measured")
    expect(timing).to_contain_text("700 ms")
    expect(linked).to_contain_text("2 readings")
    expect(linked).to_contain_text("14%")
    expect(linked).to_contain_text("60%")
    page.get_by_role("button", name="Evidence link").click()
    expect(page.locator("dialog")).to_contain_text("Recording SHA-256")
    expect(page.locator("dialog")).to_contain_text("a" * 64)
    page.keyboard.press("Escape")
    page.get_by_label("Window start in ms").fill("300")
    page.get_by_label("Window end in ms").fill("400")
    page.get_by_role("button", name="Apply interval").click()
    expect(linked).to_contain_text("No counter readings")
    expect(timing).to_contain_text("100 ms")
    page.goto((root / "update-history.html").as_uri())
    page.locator("nav").get_by_text("Event review", exact=True).click()
    errors = page.get_by_role("table", name="Update failures")
    expect(errors.locator("tbody tr")).to_have_count(3)
    expect(errors).to_contain_text("No later success seen")
    errors.get_by_text("Later success seen", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("0x80240022")
    expect(page.locator("dialog")).to_contain_text("1.432.12.0")
    expect(page.locator("dialog")).to_contain_text("5 h")
    page.keyboard.press("Escape")
    expect(page.get_by_role("table", name="Update history").locator("tbody tr")).to_have_count(6)
    expect(page.get_by_role("table", name="Update history")).to_contain_text("1.432.20.0")
    coverage = page.get_by_role("table", name="Event collection")
    expect(coverage).to_contain_text("Intelligence updates")
    expect(coverage).to_contain_text("Limited")
    page.goto((root / "event-headers.html").as_uri())
    page.locator("nav").get_by_text("Support bundle",exact=True).click()
    headers = page.get_by_role("table", name="Event log index", exact=True)
    expect(headers.locator("tbody tr")).to_have_count(3)
    expect(headers).not_to_contain_text("PrivateChannel")
    channels=page.get_by_label("Defender channels",exact=True)
    channels.select_option("Microsoft-Windows-Windows Defender/WHC")
    expect(headers.locator("tbody tr")).to_have_count(1)
    expect(headers).to_contain_text("saved.evtx")
    with page.expect_download() as downloaded:
        headers.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig", newline="") as stream:
        channel_rows=list(csv.DictReader(stream))
    downloaded.value.delete()
    assert len(channel_rows)==1 and channel_rows[0]["Defender channel"]=="Microsoft-Windows-Windows Defender/WHC"
    channels.select_option("Microsoft-Windows-Windows Defender/Operational")
    expect(headers.locator("tbody tr")).to_have_count(1)
    expect(headers).to_contain_text("/Operational")
    saved_headers=(root / "event-headers.json").read_text(encoding="utf-8-sig")
    for value in ("PrivateChannel",["Microsoft-Windows-Windows Defender/Operational"],False,
                  "Microsoft-Windows-Windows Defender/Operational\n"):
        invalid=json.loads(saved_headers)
        invalid["SupportBundle"]["Events"][0]["Channel"]=value
        page.locator("#files").set_input_files({"name":"channels.json","mimeType":"application/json","buffer":json.dumps(invalid).encode()})
        expect(page.locator("#message")).to_contain_text("event channel")
        expect(page.locator("#run option")).to_have_count(0)
    if (root / "skipped-events.html").is_file():
        page.goto((root / "skipped-events.html").as_uri())
        page.locator("nav").get_by_text("Event review", exact=True).click()
        for table_name in ("Event collection", "Mitigation collection"):
            skipped = page.get_by_role("table", name=table_name, exact=True)
            expect(skipped).to_contain_text("large.evtx")
            expect(skipped).to_contain_text("Over limit")
            expect(skipped).to_contain_text("empty.evtx")
            expect(skipped).to_contain_text("Empty")
    page.goto((root / "ambiguous-settings.html").as_uri())
    conflicts = page.get_by_role("table", name="Support findings", exact=True)
    expect(conflicts).to_contain_text("Conflicting settings were withheld")
    expect(conflicts).not_to_contain_text("was false")
    page.locator("nav").get_by_text("Diagnostics", exact=True).click()
    disputed = page.get_by_role("table", name="Effective settings", exact=True)
    expect(disputed.get_by_text("Conflict", exact=True)).to_have_count(2)
    expect(disputed).not_to_contain_text("private-value")
    page.goto((root / "activity.html").as_uri())
    page.locator("nav").get_by_text("Event review", exact=True).click()
    summary = page.get_by_role("region", name="Event review summary")
    expect(summary).to_contain_text("250 ms")
    expect(summary).to_contain_text("1 unpaired")
    correlations = page.get_by_role("table", name="Linked events")
    expect(correlations.locator("tbody tr")).to_have_count(3)
    page.get_by_label("Event family", exact=True).select_option("Detection")
    expect(correlations.locator("tbody tr")).to_have_count(1)
    correlations.get_by_text("Protective action recorded", exact=True).click()
    dialog = page.locator("dialog")
    for token in ("1116", "1117", "250 ms", "Quarantaene", "EICAR_Test_File"):
        expect(dialog).to_contain_text(token)
    page.keyboard.press("Escape")
    page.get_by_label("Event family", exact=True).select_option("Scan")
    expect(correlations).to_contain_text("Completed")
    expect(correlations).to_contain_text("Missing scan start")
    ops = page.get_by_role("table", name="Operational history")
    page.get_by_label("Event area", exact=True).select_option("Intelligence")
    expect(ops.locator("tbody tr")).to_have_count(2)
    expect(ops).to_contain_text("0x80240022")
    expect(ops).to_contain_text("1.432.123.0")
    expect(page.locator("main")).not_to_contain_text("private-source")
    page.locator("nav").get_by_text("Support bundle", exact=True).click()
    expect(page.locator("main")).not_to_contain_text("Analyzer errors")
    expect(page.get_by_role("button", name="Review events", exact=True)).to_be_visible()
    page.goto((root / "linked.html").as_uri())
    page.locator("nav").get_by_text("Resources", exact=True).click()
    page.get_by_role("button", name="Scans around CPU peak", exact=True).click()
    expect(page.get_by_label("Window start in ms")).to_have_value("400")
    expect(page.get_by_label("Window end in ms")).to_have_value("1400")
    expect(page.get_by_role("region", name="Aligned counters")).to_contain_text("2 readings")
    page.goto((root / "scoped-evidence.html").as_uri())
    page.locator("nav").get_by_text("Exclusions", exact=True).click()
    expect(page.get_by_role("table", name="Review candidates")).to_have_count(0)
    held = page.get_by_role("table", name="Insufficient performance evidence")
    expect(held).to_contain_text("1.5 s")
    expect(held).to_contain_text("10 s")
    expect(held).to_contain_text("Observed")
    held.locator("tbody tr").first.get_by_role("button").click()
    expect(page.locator("dialog")).to_contain_text("extension, folder and process")
    page.keyboard.press("Escape")
    demo = page.get_by_role("table", name="Validation only")
    demo.locator("tbody tr").first.get_by_role("button").click()
    expect(page.locator("dialog")).to_contain_text("Synthetic")
    expect(page.locator("dialog")).to_contain_text("6.4 s")
    expect(page.locator("dialog")).not_to_contain_text("Add-MpPreference")
    page.keyboard.press("Escape")
    page.locator("nav").get_by_text("Scan activity", exact=True).click()
    expect(page.get_by_role("table", name="Scan contexts")).to_contain_text("Synthetic")
    page.get_by_label("Evidence origins", exact=True).select_option("Synthetic")
    expect(page.get_by_role("table", name="Scan contexts")).to_contain_text("Measured")
    page.goto((root / "timed-resources.html").as_uri())
    page.locator("nav").get_by_text("Resources", exact=True).click()
    timed_rows = page.get_by_role("table", name="Timed scans")
    expect(timed_rows.locator("tbody tr")).to_have_count(2)
    expect(timed_rows).to_contain_text("Measured.example")
    expect(timed_rows).to_contain_text("Legacy.example")
    expect(page.locator('.chart-zone path[stroke="var(--c4)"]')).to_have_count(2)
    page.get_by_role("button", name="2 nearby scans", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Legacy.example")
    expect(page.locator("dialog")).not_to_contain_text("Skipped.example")
    expect(page.locator("dialog")).not_to_contain_text("Invalid.example")
    page.keyboard.press("Escape")
    page.goto((root / "resource-activity.html").as_uri())
    expect(page.locator("main")).to_contain_text("8 valid CPU readings")
    expect(page.locator("main")).to_contain_text("33%")
    expect(page.locator("main")).not_to_contain_text("private-process")
    high = page.get_by_role("table", name="High CPU windows")
    expect(high.locator("tbody tr")).to_have_count(3)
    expect(high).to_contain_text("42.33%")
    expect(page.get_by_role("table", name="Workload group summary")).to_contain_text("Browsers")
    page.get_by_label("Window types", exact=True).select_option("Repeated readings")
    expect(high.locator("tbody tr")).to_have_count(2)
    high.locator("tbody tr").first.get_by_role("button").click()
    expect(page.locator("dialog")).to_contain_text("67%")
    expect(page.locator("dialog")).to_contain_text("Original readings")
    expect(page.locator("dialog")).to_contain_text("2 s")
    page.keyboard.press("Escape")
    expect(page.locator("main")).to_contain_text("2 chart points")
    expect(page.locator("main")).not_to_contain_text("weight each populated bucket equally")
    page.goto((root / "launch.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan breakdown")
    trial_tabs = page.get_by_role("group", name="Breakdown views")
    trial_table = page.get_by_role("table", name="Trial windows", exact=True)
    stats_table = page.get_by_role("table", name="Operation series", exact=True)
    expect(stats_table).to_contain_text("Warm launch")
    expect(stats_table).to_contain_text("6 ms")
    expect(stats_table).to_contain_text("3 ms")
    expect(trial_table.locator("tbody tr")).to_have_count(5)
    expect(trial_table).to_contain_text("Clock mismatch")
    expect(trial_table).to_contain_text("Outside")
    expect(trial_table).to_contain_text("Partial")
    expect(page.locator("main")).to_contain_text("Reported counts match")
    page.get_by_label("Window coverage", exact=True).select_option("Covered")
    expect(trial_table.locator("tbody tr")).to_have_count(2)
    with page.expect_download() as grab:
        trial_table.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_trial:
        downloaded = list(csv.DictReader(file_trial))
    assert downloaded[0]["Start FILETIME"] == "133820500000100001"
    assert downloaded[0]["Measured union (ticks)"] == "100000" and downloaded[0]["Measured sum (ticks)"] == "140000"
    assert downloaded[1]["Covered (ticks)"] == "60000"
    trial_table.get_by_role("button", name="#1", exact=True).click()
    links_table = page.get_by_role("table", name="Trial matches", exact=True)
    expect(links_table.locator("tbody tr")).to_have_count(4)
    expect(page.get_by_role("img", name="Request intersections for trial 1")).to_be_visible()
    expect(links_table).to_contain_text("Unknown")
    expect(links_table).to_contain_text("Skipped")
    expect(links_table).to_contain_text("Measured")
    with page.expect_download() as grab:
        links_table.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_trial:
        first_hit = next(csv.DictReader(file_trial))
        assert first_hit["Reason"] == "OnAccess" and first_hit["Skip reason"] == "Not skipped"
    links_table.get_by_role("button", name="Scan 1", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("133820500000070001")
    page.keyboard.press("Escape")
    page.get_by_label("Selected trial", exact=True).select_option("2")
    expect(links_table.locator("tbody tr")).to_have_count(2)
    expect(links_table).to_contain_text("2.5 ms")
    page.get_by_label("Selected trial", exact=True).select_option("5")
    expect(page.locator("main")).to_contain_text("No matching claims")
    page.get_by_label("Selected trial", exact=True).select_option("0")
    expect(links_table.locator("tbody tr")).to_have_count(6)
    page.get_by_label("Request state", exact=True).select_option("Measured")
    expect(links_table.locator("tbody tr")).to_have_count(3)
    trial_tabs.get_by_role("button", name="Source", exact=True).click()
    expect(page.locator("main")).to_contain_text("rounds.json")
    expect(page.get_by_role("table", name="Trial sources")).to_contain_text(r"C:\app\hello.exe")
    page.locator("#files").set_input_files(root / "launch-partial.json")
    expect(page.locator("main")).to_contain_text("lower bounds")
    page.set_viewport_size({"width":390,"height":800})
    for choice in ["Trial timings","Matched scans","Source"]:
        trial_tabs.get_by_role("button", name=choice, exact=True).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":920})
    raw_trial = (root / "launch.json").read_text(encoding="utf-8-sig")
    page.reload()
    check_rejected(page, raw_trial, "Invalid scan breakdown. Check grouping and durations.", [
        (("ScanBreakdown", "TrialLink", "Trials", 1, "Ordinal"), 6),
        (("ScanBreakdown", "TrialLink", "Windows", 1, "Ordinal"), 6),
        (("ScanBreakdown", "TrialLink", "Links", 4, "Ordinal"), 6),
        (("ScanBreakdown", "TrialLink", "Windows", 0, "Coverage"), "Unverified"),
        ("\"Clock mismatch\"", "\"Covered\""),
        ("\"Related\":4", "\"Related\":5"),
        ("\"AllRequests\":5", "\"AllRequests\":6"),
        ("\"CallerHits\":2", "\"CallerHits\":0"),
        ("\"Skipped\":1", "\"Skipped\":2"),
        ("\"MeasuredBusyTicks\":100000", "\"MeasuredBusyTicks\":140000"),
        ("\"UnknownBusyTicks\":20000", "\"UnknownBusyTicks\":21000"),
        ("\"MeasuredSumTicks\":140000", "\"MeasuredSumTicks\":100000"),
        ("\"CoveredTicks\":50000", "\"CoveredTicks\":90000"),
        ("\"Ordinal\":1,\"ScanId\":1", "\"Ordinal\":1,\"ScanId\":2"),
        (("ScanBreakdown", "TrialLink", "Links", 0, "Target"), False),
        (("ScanBreakdown", "TrialLink", "Links", 1, "Caller"), False),
        ("\"OverlapTicks\":90000", "\"OverlapTicks\":50000"),
        ("\"RepeatMedianTicks\":30000", "\"RepeatMedianTicks\":60000"),
        ("\"MeasuredWindows\":1", "\"MeasuredWindows\":0"),
        ("\"CountCheck\":\"Reported counts match\"", "\"CountCheck\":\"Partial\""),
        ("\"KnownFamilies\":1", "\"KnownFamilies\":4"),
        ("\"Path\":\"C:\\\\app2\\\\hello.exe\"", "\"Path\":\"C:\\\\app\\\\hello.exe\""),
        ("\"TrialLink\":", "\"triallink\":"),
        ("\"TrialRaw\"", "\"Raw\""),
        ("\"FileName\":\"rounds.json\"", "\"FileName\":\"..\\\\x.json\""),
    ])
    check_rejected(page, raw_trial, "Invalid scan breakdown keys or numbers.", [
        ("\"CounterTicks\":100000", "\"CounterTicks\":1.0e5"),
        ("\"FolderHits\":3", "\"FolderHits\":3,\"FolderHits\":3"),
    ])
    page.goto((root / "build-timings.html").as_uri())
    expect(page.locator("h1")).to_have_text("Build timings")
    build_view = page.get_by_role("group",name="Build views",exact=True)
    build_run = page.get_by_label("Build run",exact=True)
    step_table = page.get_by_role("table",name="Recorded steps",exact=True)
    compare_steps = page.get_by_role("table",name="Step comparison",exact=True)
    expect(build_run.locator("option")).to_have_count(3)
    expect(build_run).to_have_value("2")
    expect(step_table.locator("tbody tr")).to_have_count(2)
    expect(page.locator("main")).to_contain_text("protection state")
    expect(page.locator("main")).to_contain_text("compile, project's local code")
    build_view.get_by_role("button",name="Compare steps",exact=True).click()
    expect(compare_steps.locator("tbody tr")).to_have_count(3)
    expect(compare_steps).to_contain_text("Changed")
    expect(compare_steps).to_contain_text("Missing")
    page.get_by_label("Step match",exact=True).select_option("Matched")
    expect(compare_steps.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as downloaded_steps:
        compare_steps.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with open(downloaded_steps.value.path(),encoding="utf-8-sig",newline="") as src:
        pairs = list(csv.DictReader(src))
    assert len(pairs)==1 and pairs[0]["Difference (ns)"]=="-2000000000" and pairs[0]["Ratio"]=="0.333333333"
    build_run.select_option("3")
    expect(compare_steps.locator("tbody tr")).to_have_count(4)
    expect(compare_steps).to_contain_text("Added")
    expect(page.locator("main")).to_contain_text("59 s")
    build_view.get_by_role("button",name="Steps",exact=True).click()
    expect(step_table.locator("tbody tr")).to_have_count(4)
    expect(step_table).to_contain_text("<sample> & copy")
    expect(page.locator("sample")).to_have_count(0)
    step_table.get_by_role("button",name="=SUM(3,4)",exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("0.0000001")
    expect(page.get_by_role("dialog")).to_contain_text("-05:30")
    page.keyboard.press("Escape")
    with page.expect_download() as exported_steps:
        step_table.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with open(exported_steps.value.path(),encoding="utf-8-sig",newline="") as src:
        steps = list(csv.DictReader(src))
    item = next(x for x in steps if x["Command"].startswith("'="))
    assert item["Elapsed (ns)"] == "100" and item["Command"]=="'=SUM(3,4)"
    build_run.select_option("1")
    expect(step_table).to_contain_text("1 ns")
    build_view.get_by_role("button",name="Runs",exact=True).click()
    expect(page.get_by_role("table",name="Build runs",exact=True).locator("tbody tr")).to_have_count(3)
    build_view.get_by_role("button",name="Sources",exact=True).click()
    expect(page.get_by_role("table",name="Timing sources",exact=True).locator("tbody tr")).to_have_count(2)
    page.set_viewport_size({"width":370,"height":920})
    for tab in ["Sources","Runs","Compare steps","Steps"]:
        build_view.get_by_role("button",name=tab,exact=True).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    page.set_viewport_size({"width":1440,"height":1000})
    page.goto((root / "build-one.html").as_uri())
    expect(build_run.locator("option")).to_have_count(1)
    expect(page.locator("main")).to_contain_text("Reference run")
    expect(build_view.get_by_role("button",name="Compare steps",exact=True)).to_have_count(0)
    page.locator("#files").set_input_files(root/"build-timings.json")
    expect(build_run.locator("option")).to_have_count(3)
    body = (root/"build-timings.json").read_text(encoding="utf-8-sig")
    for section, index, field, value in [
        ("Sources",1,"Bytes",1),("Sources",1,"Bytes",4194304),("Sources",0,"FileName","hidden\uffff.csv"),
        ("Steps",0,"Command","a\U000e0061z"), ("Steps",0,"Command","a\ufffez"),
        ("Sources",0,"FileName","./parent.csv"), ("Sources",1,"Bytes","42"), ("Sources",0,"Sha256","A"),
        ("Steps",0,"Command","\u202eabc"), ("Steps",2,"EndUnixNs",123), ("Steps",0,"Line",None),
        ("Steps",0,"DurationNs",1000000008), ("Steps",0,"Start","1718620000.1"), ("Steps",1,"Step",1),
        ("Steps",0,"StartUnixNs","1718620000000000000"), ("Steps",0,"Seconds","1.000000008"),
        ("Steps",3,"Start","2024-10-05T13:00:00.0000000+15:00"),("Steps",3,"Start","2024-02-31T13:00:00.0000000+02:00"),
        ("Steps",3,"End","2024-10-05T11:00:02.0000001Z"),("Steps",3,"Command","pack"),
        ("Runs",1,"Matched",2), ("Runs",1,"GapNs",1), ("Runs",1,"MatchedReferenceNs",None),
        ("Runs",2,"Clock","Unix seconds"), ("Runs",0,"Id",3),("Runs",0,"LongestNs",1), ("Runs",1,"Fake","1"),
        ("Pairs",0,"State","Matched"), ("Pairs",1,"DeltaNs","-2000000001"), ("Pairs",1,"Ratio","0.333333332")
    ]:
        broken = json.loads(body)
        broken["BuildTimings"][section][index][field] = value
        page.locator("#files").set_input_files({"name":"broken.json","mimeType":"application/json","buffer":json.dumps(broken).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid build timing")
    for version in ("3e0","3.0"):
        broken = body.replace('"SchemaVersion":3','"SchemaVersion":'+version)
        assert broken != body
        page.locator("#files").set_input_files({"name":"schema.json","mimeType":"application/json","buffer":broken.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid build timing")
    for token in ('"Step":','"Command":','"SpanNs":'):
        assert token in body
        broken=body.replace(token,token+"null,"+token,1)
        page.locator("#files").set_input_files({"name":"duplicate.json","mimeType":"application/json","buffer":broken.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid build timing")
    expect(page.get_by_label("Active report",exact=True).locator("option")).to_have_count(2)
    page.goto((root / "developer.html").as_uri())
    expect(page.locator("h1")).to_have_text("Developer baseline")
    dev_views = page.get_by_role("group", name="Developer views")
    dev_results = page.get_by_role("table", name="Operation timings", exact=True)
    expect(dev_results.locator("tbody tr")).to_have_count(10)
    expect(dev_results).to_contain_text("300 µs")
    expect(dev_results).to_contain_text("92 µs")
    dev_results.get_by_role("button", name="System.Core", exact=True).click()
    expect(page.get_by_label("Measured operation", exact=True)).to_have_value("System.Core")
    expect(page.get_by_role("img", name="System.Core duration by cycle")).to_be_visible()
    dev_samples = page.get_by_role("table", name="Trial samples", exact=True)
    expect(dev_samples.locator("tbody tr")).to_have_count(6)
    expect(dev_samples).to_contain_text("Warm-up")
    page.get_by_label("Trial phase", exact=True).select_option("Measured")
    expect(dev_samples.locator("tbody tr")).to_have_count(5)
    with page.expect_download() as grab:
        dev_samples.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_dev:
        downloaded = list(csv.DictReader(file_dev))
    assert len(downloaded) == 5 and downloaded[0]["Operation"] == "System.Core"
    assert downloaded[0]["Elapsed (ns)"] == "300000" and downloaded[-1]["Elapsed (ns)"] == "0"
    dev_samples.get_by_role("button", name="300 µs", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("b77a5c561934e089")
    page.keyboard.press("Escape")
    page.get_by_label("Measured operation", exact=True).select_option("")
    expect(page.locator("main")).to_contain_text("of 54")
    dev_views.get_by_role("button", name="Environment", exact=True).click()
    expect(page.get_by_role("table", name="Processor inventory")).to_contain_text("Example B")
    statuses = page.get_by_role("table", name="Protection observations")
    expect(statuses).to_contain_text("4.18.10.0")
    expect(statuses).to_contain_text("Unknown")
    expect(statuses).to_contain_text("Off")
    expect(page.get_by_role("table", name="Assembly identities")).to_contain_text("b03f5f7f11d50a3a")
    dev_views.get_by_role("button", name="Compare runs", exact=True).click()
    expect(page.locator("main")).to_contain_text("Open another developer baseline")
    page.locator("#files").set_input_files(root / "developer-update.json")
    expect(page.locator("main")).to_contain_text("Platform changed")
    dev_views.get_by_role("button", name="Compare runs", exact=True).click()
    expect(page.locator("main")).to_contain_text("Cannot compare")
    page.locator("#files").set_input_files(root / "developer-missing.json")
    expect(page.locator("main")).to_contain_text("Protection details are incomplete")
    dev_views.get_by_role("button", name="Environment", exact=True).click()
    expect(page.locator("main")).to_contain_text("Processor inventory unavailable")
    raw_dev = (root / "developer.json").read_text(encoding="utf-8-sig")
    def load_dev(item):
        page.locator("#files").set_input_files({"name":"run.json", "mimeType":"application/json", "buffer":item.encode()})
    current_dev = json.loads(raw_dev)
    plan_dev = current_dev["DeveloperBaseline"]
    for state in plan_dev["Status"]:
        state.update(Tamper=True, Antispyware=True, Behavior=True)
    plan_dev["Processors"][1].update(Threads=12)
    full_dev = json.dumps(current_dev)
    load_dev(full_dev)
    expect(page.get_by_role("table", name="Operation timings")).to_be_visible()
    plan_dev["Status"][0]["AtUnixMs"] += 3000
    plan_dev["Status"][1]["AtUnixMs"] += 3000
    load_dev(json.dumps(current_dev))
    expect(page.locator("main")).to_contain_text("Checked operations")
    dev_views.get_by_role("button", name="Compare runs", exact=True).click()
    paired = page.get_by_role("table", name="Run differences", exact=True)
    expect(paired.locator("tbody tr")).to_have_count(10)
    expect(paired).to_contain_text("50%")
    plan_dev["Plan"]["Paced"] = True
    load_dev(json.dumps(current_dev))
    expect(page.get_by_role("table", name="Operation timings")).to_be_visible()
    dev_views.get_by_role("button", name="Compare runs", exact=True).click()
    expect(page.locator("main")).to_contain_text("Pacing differs")
    expect(paired).to_have_count(0)
    page.set_viewport_size({"width":390,"height":780})
    for tab in ["Timings","Samples","Environment","Compare runs"]:
        dev_views.get_by_role("button", name=tab, exact=True).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":920})
    page.reload()
    check_rejected(page, raw_dev, "Invalid developer baseline. Check the context, samples and timings.", [
        ("\"SchemaVersion\":3", "\"schemaVersion\":3"),
        ("\"ComputerName\":\"DEV-EXAMPLE\"", "\"ComputerName\":\"OTHER\""),
        ("\"Iterations\":5", "\"Iterations\":6"),
        ("\"Volume\":\"C:\\\\\"", "\"Volume\":\"bad\""),
        ("\"Socket\":2", "\"Socket\":1"),
        ("\"Threads\":8", "\"Threads\":0"),
        ("\"Frequency\":10000000", "\"Frequency\":9990000"),
        ("\"Runtime\":\"8.0.0\"", "\"Runtime\":\"\""),
        ("\"Ordinal\":1,", "\"Ordinal\":2,"),
        (("DeveloperBaseline", "Samples", 0, "Warmup"), False),
        (("DeveloperBaseline", "Samples", 3, "Cycle"), 3),
        (("DeveloperBaseline", "Samples", 48, "ExitCode"), 9),
        (("DeveloperBaseline", "Samples", 19, "AlreadyLoaded"), False),
        (("DeveloperBaseline", "Samples", 0, "ElapsedNs"), 11999999),
        ("\"OffsetQpc\":120000", "\"OffsetQpc\":1"),
        (("DeveloperBaseline", "Samples", 5, "ElapsedQpc"), 3001),
        ("\"Count\":25", "\"Count\":24"),
        (("DeveloperBaseline", "Summary", 0, "FirstNs"), 1),
        (("DeveloperBaseline", "Summary", 0, "MadNs"), 20001),
        ("\"Point\":\"After\"", "\"Point\":\"Before\""),
        (("DeveloperBaseline", "Status", 0, "Behavior"), "no"),
        (("DeveloperBaseline", "Status", 0, "Platform"), "error"),
        ("b03f5f7f11d50a3a", "b77a5c561934e089"),
        (("DeveloperBaseline", "Summary", 1, "Operation"), "Write"),
        (("DeveloperBaseline", "Samples", 1, "Operation"), "Write"),
        (("DeveloperBaseline", "Summary", 0, "MeanNs"), 92001),
        ("\"OffsetQpc\":120000,", "\"OffsetQpc\":120001,"),
        ("\"AtUnixMs\":1791000001000", "\"AtUnixMs\":1790999999999"),
        ("\"ClockCheck\":\"Consistent\"", "\"ClockCheck\":\"Reversed\""),
    ])
    check_rejected(page, raw_dev, "Invalid developer baseline keys or numbers.", [
        # A float keeps the value and is written as 0.0, which only the number format rule rejects.
        (("DeveloperBaseline", "Samples", 15, "ElapsedQpc"), 0.0),
        ("\"SizeBytes\":10240", "\"SizeBytes\":10240,\"SizeBytes\":10240"),
    ])
    check_rejected(page, raw_dev, "Invalid Defender evidence field casing.", [
        ("\"DeveloperBaseline\":", "\"developerBaseline\":"),
    ])
    page.goto((root / "provider.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan breakdown")
    details_tabs = page.get_by_role("group", name="Breakdown views")
    provider_chips = page.get_by_role("group", name="Breakdown rankings")
    provider_chips.get_by_role("button", name="Folders", exact=True).click()
    page.get_by_role("table", name="Ranked groups").get_by_role("button", name="c:", exact=True).click()
    expect(provider_chips).to_contain_text("Extensions")
    expect(page.get_by_role("table", name="Ranked groups")).to_contain_text(".cs")
    details_tabs.get_by_role("button", name="Provider details", exact=True).click()
    threads = page.get_by_role("table", name="Scan threads", exact=True)
    activities = page.get_by_role("table", name="Secondary activities", exact=True)
    messages = page.get_by_role("table", name="Operation messages", exact=True)
    expect(threads.locator("tbody tr")).to_have_count(7)
    expect(threads).to_contain_text("4,294,967,295")
    expect(threads).to_contain_text("556")
    expect(activities).to_contain_text("Read")
    expect(activities).to_contain_text("0.004 ms")
    expect(messages).to_contain_text("Keep this, even } here")
    threads.locator("tbody tr").nth(1).get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text(r"C:\tool.exe")
    expect(page.locator("dialog")).to_contain_text("Scanned PID")
    page.keyboard.press("Escape")
    page.get_by_label("Activity kind", exact=True).select_option("Operation")
    expect(activities.locator("tbody tr")).to_have_count(6)
    activities.locator("tbody tr").first.get_by_role("button", name="0.004 ms", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("133828416000000031")
    expect(page.locator("dialog").get_by_text("Keep this, even } here",exact=True)).to_have_count(2)
    page.keyboard.press("Escape")
    with page.expect_download() as grab:
        messages.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_provider:
        rows_provider = list(csv.DictReader(file_provider))
    assert len(rows_provider) == 18 and rows_provider[2]["Text"] == "'=sample"
    details_tabs.get_by_role("button", name="Source", exact=True).click()
    expect(page.locator("main")).to_contain_text("4.18.10000.100")
    expect(page.locator("main")).to_contain_text("AAAAAAAAAAAAAAAA")
    page.locator("#files").set_input_files(root / "provider.json")
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    provider_chips.get_by_role("button", name="Scans",exact=True).click()
    page.get_by_role("table",name="Ranked scans").get_by_role("button",name="0.3 ms",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Thread ID")
    expect(page.locator("dialog")).to_contain_text("0x00000000")
    page.get_by_role("dialog").get_by_role("button", name="View 2 activities",exact=True).click()
    expect(activities.locator("tbody tr")).to_have_count(2)
    expect(messages.locator("tbody tr")).to_have_count(3)
    page.locator("#files").set_input_files(root / "provider-unavailable.json")
    expect(page.get_by_label("Active report",exact=True).locator("option")).to_have_count(3)
    details_tabs.get_by_role("button", name="Provider details", exact=True).click()
    with page.expect_download() as grab:
        threads.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_provider:
        token_row = next(csv.DictReader(file_provider))
    assert token_row["Caller ID token"] == "-1" and token_row["Caller PID"] == ""
    raw_detail = (root / "provider.json").read_text(encoding="utf-8-sig")
    for previous, modified in [
        ('"CallerIdToken":"100"','"CallerIdToken":"101"'),
        ('"Format":"Platform"','"Format":"ETL"'), ('"ActivityId":2','"ActivityId":30'),
        ('"ThreadId":400','"ThreadId":-1'), ('"Kind":"Operation"','"Kind":"Scan"'),
        ('"Ticks":"40"','"Ticks":"39"'), ('"ReaderVersion":"4.18.10000.100"','"ReaderVersion":"4.x"'),
        ('"ReaderSha256":"','"ReaderSha256":"1'), ('"Provider":','"Provider":null,"Provider":')
    ]:
        assert previous in raw_detail
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":raw_detail.replace(previous, modified).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    page.goto((root / "breakdown.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan breakdown")
    breakdown_views = page.get_by_role("group", name="Breakdown views")
    ranking_views = page.get_by_role("group", name="Breakdown rankings")
    ranking = page.get_by_role("table", name="Ranked groups", exact=True)
    examples = page.get_by_role("table", name="Ranked scans", exact=True)
    trail = page.get_by_role("group", name="Ranking trail")
    expect(ranking).to_contain_text("10.0004 ms")
    ranking.get_by_role("button", name=r"C:\src\first.cs", exact=True).click()
    expect(trail).to_contain_text("first.cs")
    expect(ranking_views).to_contain_text("Processes")
    expect(ranking).to_contain_text("agent.exe")
    ranking.get_by_role("button", name=r"C:\build\agent.exe", exact=True).click()
    expect(trail).to_contain_text("agent.exe")
    expect(page.locator("main")).to_contain_text("1 of 2 scans shown")
    expect(examples.locator("tbody tr")).to_have_count(1)
    examples.get_by_role("button", name="7.0001 ms", exact=True).click()
    dialog_breakdown = page.get_by_role("dialog")
    expect(dialog_breakdown).to_contain_text("133828416000000001")
    expect(dialog_breakdown).to_contain_text("4294967295")
    expect(dialog_breakdown).to_contain_text("Preserve order.")
    expect(dialog_breakdown.get_by_text("Review the source.",exact=True)).to_have_count(2)
    page.keyboard.press("Escape")
    trail.get_by_role("button", name="Rankings", exact=True).click()
    ranking_views.get_by_role("button", name="Folders", exact=True).click()
    ranking.get_by_role("button", name="C:", exact=True).click()
    ranking_views.get_by_role("button", name="Folders", exact=True).click()
    ranking.get_by_role("button", name="src", exact=True).click()
    expect(trail).to_contain_text("src")
    expect(ranking).to_contain_text("first.cs")
    trail.get_by_role("button", name="Rankings", exact=True).click()
    ranking_views.get_by_role("button", name="Scans", exact=True).click()
    expect(examples.locator("tbody tr")).to_have_count(3)
    expect(examples).to_contain_text("Unknown")
    expect(examples).to_contain_text("Skipped")
    with page.expect_download() as grab:
        examples.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_breakdown:
        downloaded = list(csv.DictReader(file_breakdown))
    assert downloaded[0]["Start FILETIME"] == "133828416000000001"
    assert downloaded[0]["Duration (s)"] == "0.0070001"
    assert downloaded[1]["Reason"] == ""
    assert downloaded[2]["File"] == "'=note.cs"
    breakdown_views.get_by_role("button", name="All groups", exact=True).click()
    all_groups = page.get_by_role("table", name="All ranked groups", exact=True)
    expect(page.locator("main")).to_contain_text("of 14")
    page.get_by_label("Group dimension", exact=True).select_option("Folder")
    expect(all_groups.locator("tbody tr")).to_have_count(4)
    breakdown_views.get_by_role("button", name="Scan appearances", exact=True).click()
    page.get_by_label("Scan state", exact=True).select_option("Skipped")
    appearances = page.get_by_role("table", name="Scan appearances", exact=True)
    expect(appearances).not_to_contain_text("Unknown")
    expect(appearances).to_contain_text("Skipped")
    breakdown_views.get_by_role("button", name="Source", exact=True).click()
    expect(page.locator("main")).to_contain_text("Use comparable workloads.")
    expect(page.locator("main")).to_contain_text("Limits unavailable")
    expect(page.get_by_role("table",name="Query coverage")).to_contain_text("Raw")
    notes = page.get_by_role("table", name="Provider notes", exact=True)
    expect(notes).to_contain_text("Preserve order.")
    page.locator("#files").set_input_files(root / "breakdown-trace.json")
    expect(page.locator("main")).to_contain_text("Duplicate start warnings")
    breakdown_views.get_by_role("button", name="Source", exact=True).click()
    expect(page.get_by_role("table",name="Query coverage").locator("tbody tr")).to_have_count(4)
    page.locator("#files").set_input_files(root / "breakdown-one.json")
    expect(ranking).to_contain_text("Empty extension")
    with page.expect_download() as grab:
        ranking.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with grab.value.path().open(newline="", encoding="utf-8-sig") as file_breakdown:
        assert list(csv.DictReader(file_breakdown))[0]["Label"] == ""
    ranking.get_by_role("button", name="Empty extension", exact=True).click()
    expect(page.locator("main")).to_contain_text("No scans in this list")
    page.locator("#files").set_input_files(root / "breakdown-empty.json")
    expect(page.locator("main")).to_contain_text("No groups in this list")
    page.set_viewport_size({"width":390,"height":875})
    page.locator("#files").set_input_files(root / "breakdown.json")
    expect(ranking).to_contain_text("first.cs")
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size({"width":1440,"height":920})
    raw_breakdown = (root / "breakdown.json").read_text(encoding="utf-8-sig")
    def bad_groups(groups):
        artifact = json.loads(raw_breakdown)
        tree = artifact["ScanBreakdown"]
        tree.update(Overview=None, Groups=groups, Scans=[], Notes=[])
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(artifact).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    first_group = dict(Id=1,ParentId=0,Position=1,Dimension="File",Label="test.cs",Sections="Process",
                       Count=5,TotalTicks="15",MeanTicks="3",MinTicks="1",MaxTicks="5",MedianTicks="3")
    bad_groups([first_group,dict(first_group,Id=2,Dimension="Process",Label="agent",ParentId=1,MedianTicks="2",Sections="None")])
    wide_group = dict(first_group, Dimension="Folder", Sections="Folder", Label="x"*32740, Count=520,
                      MaxTicks="0",MinTicks="0",TotalTicks="0",MeanTicks="0",MedianTicks="0")
    bad_groups([wide_group]+[dict(wide_group, Id=i+1, ParentId=1, Label=str(i), Count=1, Position=i, Sections="None") for i in range(1,521)])
    for previous, modified in [
        ('"FileTicks":"30003"','"FileTicks":"40000"'),
        ('"Label":".cs"','"Label":".dll"'), ('"Label":"src"','"Label":"other"'),
        ('"FileScans":1','"FileScans":0'), ('"MaxScanTicks":"70001"','"MaxScanTicks":"700010"'),
        ('"MedianTicks":"50002"','"MedianTicks":"50001"'),
        ('"ParentId":0','"ParentId":1'),('"Position":1','"Position":3'),
        ('"TotalTicks":"100004"','"TotalTicks":"100005"'),
        ('"Ticks":"70001"','"Ticks":70001'), ('"Ticks":"70001"','"Ticks":"70002"'),
        ('"State":"Skipped"','"State":"Measured"'),
        ('"Sections":"Process|Scan"','"Sections":"Process"'),
        ('"GroupId":0','"GroupId":999'), ('"ScanId":0','"ScanId":999'),
        ('"RealTimeScans":2','"RealTimeScans":2,"RealTimeScans":2'),
        ('"RealTimeScans":2','"RealTimeScans":2.0'),
        ('"SchemaVersion":3','"schemaVersion":3'), ('"ScanBreakdown":','"scanBreakdown":')
    ]:
        assert previous in raw_breakdown
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":raw_breakdown.replace(previous, modified).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    page.goto((root / "scan-batch.html").as_uri())
    expect(page.locator("h1")).to_have_text("Recording comparison")
    batch_table = page.get_by_role("table", name="Recording summary", exact=True)
    expect(batch_table.locator("tbody tr")).to_have_count(4)
    expect(batch_table).to_contain_text("Unreadable")
    expect(batch_table).to_contain_text("No pairs")
    expect(page.locator("main")).to_contain_text("same SHA-256")
    batch_table.get_by_role("button", name="=demo;one.etl", exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("0.5")
    expect(page.get_by_role("dialog")).to_contain_text("SHA-256")
    page.keyboard.press("Escape")
    page.get_by_label("Recording state", exact=True).select_option("Read")
    expect(batch_table.locator("tbody tr")).to_have_count(2)
    batch_tabs = page.get_by_role("group", name="Recording views")
    batch_tabs.get_by_role("button", name="Rankings", exact=True).click()
    batch_ranks = page.get_by_role("table", name="Ranked scan work", exact=True)
    expect(batch_ranks.locator("tbody tr")).to_have_count(4)
    expect(batch_ranks).to_contain_text("worker.exe")
    page.get_by_label("Ranking dimension", exact=True).select_option("Executable")
    expect(batch_ranks).to_contain_text("D:\\other\\worker.exe")
    page.get_by_label("Ranking dimension", exact=True).select_option("File")
    expect(batch_ranks).to_contain_text("alpha.cs")
    page.get_by_label("Ranking dimension", exact=True).select_option("")
    expect(page.locator("main")).to_contain_text("of 24")
    batch_tabs.get_by_role("button", name="Compare", exact=True).click()
    differences = page.get_by_role("table", name="Rank comparison", exact=True)
    expect(differences).to_contain_text("worker.exe")
    expect(differences).to_contain_text("Seen in both")
    expect(page.locator("main")).to_contain_text("same recording")
    page.get_by_label("Comparison recording", exact=True).select_option("4")
    expect(page.locator("main")).to_contain_text("No paired requests")
    page.get_by_label("Comparison recording", exact=True).select_option("3")
    page.get_by_label("Compare dimension", exact=True).select_option("Extension")
    expect(differences).to_contain_text(".cs")
    batch_tabs.get_by_role("button", name="Coverage", exact=True).click()
    coverage = page.get_by_role("table", name="Ranking coverage", exact=True)
    expect(coverage).to_contain_text("Process")
    expect(coverage).to_contain_text("NativeFile")
    batch_tabs.get_by_role("button", name="Recordings", exact=True).click()
    page.get_by_label("Chart measure", exact=True).select_option("P95Ticks")
    expect(page.get_by_role("group", name="Recorded scan measures")).to_contain_text("4 s")
    page.locator("#files").set_input_files(root / "scan-batch.json")
    expect(page.get_by_label("Active report", exact=True)).to_be_visible()
    raw_batch = (root / "scan-batch.json").read_text(encoding="utf-8-sig")
    # Recordings 1 and 3 are the same file, so their values repeat and are addressed by path.
    check_rejected(page, raw_batch, "Invalid scan batch. Check recording totals and rankings.", [
        (("ScanBatch", "Rankings", 0, "Rank"), 2),
        (("ScanBatch", "Recordings", 0, "Peak"), 1),
        (("ScanBatch", "Recordings", 0, "Peak"), 3),
        (("ScanBatch", "Recordings", 0, "P95Ticks"), "39000000"),
        (("ScanBatch", "Recordings", 0, "Starts"), 8),
        (("ScanBatch", "Recordings", 0, "Stops"), 8),
        (("ScanBatch", "Rankings", 8, "Ordinal"), 0),
        ('"State":"No pairs"','"State":"Unreadable"'),
        ('"OrphanStops":1','"OrphanStops":2'),
        (("ScanBatch", "Groups", 16, "Dimension"), "File"),
        (("ScanBatch", "Rankings", 8, "Dimension"), "File"),
        # The unreadable recording has no groups or rankings that would also disagree with its index.
        (("ScanBatch", "Recordings", 1, "InputIndex"), 3),
        (("ScanBatch", "Groups", 0, "InputIndex"), 3),
        (("ScanBatch", "Rankings", 0, "InputIndex"), 3),
        (("ScanBatch", "Recordings", 0, "Ticks"), "91000001"),
        (("ScanBatch", "Recordings", 0, "Ticks"), 91000000),
        (("ScanBatch", "Recordings", 0, "Mapped"), 1),
        (("ScanBatch", "Recordings", 0, "SpanTicks"), "76000001"),
        (("ScanBatch", "Groups", 0, "OtherTicks"), "0"),
        (("ScanBatch", "Recordings", 0, "OverlapTicks"), "25000001"),
        ('"SchemaVersion":3','"schemaVersion":3'),
    ])
    check_rejected(page, raw_batch, "Invalid scan batch keys or numbers.", [('"Top":2','"Top":2,"Top":2')])
    check_rejected(page, raw_batch, "Invalid Defender evidence field casing.", [('"ScanBatch":','"scanBatch":')])
    complete_batch = (root / "scan-batch-all.json").read_text(encoding="utf-8-sig")
    for previous, modified in [
        ('"Key":"worker.exe"','"Key":"unrelated.exe"'),
        ('"Key":"D:\\\\src"','"Key":"D:\\\\other"'),
        ('"Key":".cs"','"Key":".html"'),
    ]:
        assert previous in complete_batch
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":complete_batch.replace(previous, modified).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    mapped_batch = (root / "scan-batch-mapped.json").read_text(encoding="utf-8-sig")
    for previous, modified in [
        ('"Key":"\\\\Device\\\\HarddiskVolume2\\\\src\\\\alpha.cs"','"Key":"C:\\\\other\\\\beta.dll"'),
        ('"Key":"\\\\Device\\\\HarddiskVolume2\\\\src\\\\alpha.cs"','"Key":"\\\\Device\\\\HarddiskVolume2\\\\src\\\\beta.cs"'),
        ('"Drive":"D:"','"Drive":"F:"'),
        ('"Device":"\\\\Device\\\\HarddiskVolume2"','"Device":"\\\\Device\\\\HarddiskVolume20"'),
        ('"Device":"\\\\Device\\\\HarddiskVolume2"','"Device":"\\\\Device\\\\FakeMup"'),
        ('"Mapped":3','"Mapped":2'),
        ('"LocalDrives":true','"LocalDrives":false'),
        ('"Volumes":','"volumes":'),
    ]:
        assert previous in mapped_batch
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":mapped_batch.replace(previous, modified).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    page.locator("#files").set_input_files(root / "scan-batch-mapped.json")
    expect(page.get_by_label("Active report", exact=True)).to_be_visible()
    batch_tabs.get_by_role("button", name="Volumes", exact=True).click()
    translations = page.get_by_role("table", name="Recorded drive mappings", exact=True)
    expect(translations.locator("tbody tr")).to_have_count(1)
    expect(translations).to_contain_text("\\Device\\HarddiskVolume2")
    expect(translations).to_contain_text("D:")
    expect(translations).to_contain_text("3")
    page.reload()
    tail_batch = (root / "scan-batch-tail.json").read_text(encoding="utf-8-sig")
    assert '"Drive":"D:"' in tail_batch
    page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":tail_batch.replace('"Drive":"D:"','"Drive":"E:"').encode()})
    expect(page.locator("#message")).to_contain_text("Invalid")
    page.reload()
    page.locator("#files").set_input_files(root / "scan-batch-tail.json")
    expect(page.get_by_label("Active report", exact=True)).to_be_visible()
    batch_tabs.get_by_role("button", name="Volumes", exact=True).click()
    expect(translations).to_contain_text("D:")
    page.reload()
    for name in ("folder", "root", "reserved"):
        evidence = (root / f"scan-batch-{name}.json").read_text(encoding="utf-8-sig")
        assert '"Drive":"D:"' in evidence
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":evidence.replace('"Drive":"D:"','"Drive":"E:"').encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
        page.locator("#files").set_input_files(root / f"scan-batch-{name}.json")
        expect(page.get_by_label("Active report", exact=True)).to_be_visible()
        page.reload()
    alternate = json.loads(raw_batch)
    alternate["ScanBatch"]["Recordings"][2]["Sha256"] = "F" * 64
    for row in alternate["ScanBatch"]["Rankings"]:
        if row["InputIndex"] == 3 and row["Dimension"] in ("Executable", "Process"):
            row["Key"] = row["Key"].replace("worker.exe", "new.exe")
    page.locator("#files").set_input_files({"name":"more.json","mimeType":"application/json","buffer":json.dumps(alternate).encode()})
    expect(page.get_by_label("Active report", exact=True)).to_be_visible()
    batch_tabs.get_by_role("button", name="Compare", exact=True).click()
    expect(differences).to_contain_text("new.exe")
    expect(differences).to_contain_text("Outside retained detail")
    with page.expect_download() as downloaded:
        page.get_by_role("button", name="CSV", exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig", newline="") as file:
        changed = list(csv.DictReader(file))
    assert {row["Label"] for row in changed if row["Match"] == "Outside retained detail"} == {"new.exe", "worker.exe"}
    assert all(row["Change (s)"] == ("0.0000000" if row["Match"] == "Seen in both" else "") for row in changed)
    page.get_by_label("Comparison recording", exact=True).select_option("2")
    expect(page.locator("main")).to_contain_text("A selected input is unavailable")
    page.reload()
    scaled = json.loads(raw_batch)
    smaller = scaled["ScanBatch"]["Recordings"][2]
    smaller["Sha256"] = "D" * 64
    smaller["LastFileTime"] = str(int(smaller["FirstFileTime"]) + int(smaller["SpanTicks"]) // 2)
    for section in ("Recordings", "Groups", "Rankings"):
        for row in scaled["ScanBatch"][section]:
            if row["InputIndex"] == 3:
                for key in row:
                    if key.endswith("Ticks"):
                        row[key] = str(int(row[key]) // 2)
            if row.get("Dimension") in ("Process", "Executable") and "Key" in row:
                row["Key"] = row["Key"].replace("worker.exe", "-1.0000000")
    page.locator("#files").set_input_files({"name":"scaled.json","mimeType":"application/json","buffer":json.dumps(scaled).encode()})
    expect(page.get_by_label("Active report", exact=True)).to_be_visible()
    batch_tabs.get_by_role("button", name="Compare", exact=True).click()
    for before, after, delta in [("1","3","-3.5000000"),("3","1","3.5000000")]:
        page.get_by_label("Baseline recording", exact=True).select_option(before)
        page.get_by_label("Comparison recording", exact=True).select_option(after)
        with page.expect_download() as downloaded:
            page.get_by_role("button", name="CSV", exact=True).click()
        with downloaded.value.path().open(encoding="utf-8-sig", newline="") as file:
            changed = list(csv.DictReader(file))
        assert changed[0]["Label"] == "'-1.0000000"
        assert changed[0]["Change (s)"] == delta
    page.reload()
    page.set_viewport_size({"width":390,"height":844})
    for section in ["Recordings","Rankings","Compare","Coverage"]:
        batch_tabs.get_by_role("button", name=section, exact=True).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    page.set_viewport_size({"width":1440,"height":920})
    page.goto((root / "response.html").as_uri())
    expect(page.locator("h1")).to_have_text("Response history")
    expect(page.locator("main")).not_to_contain_text("private-source")
    expect(page.locator("main")).to_contain_text("Success with error")
    case_table = page.get_by_role("table", name="Detection cases", exact=True)
    expect(case_table.locator("tbody tr")).to_have_count(10)
    filters = page.get_by_label("Assessment", exact=True)
    filters.select_option("Conflicting results")
    expect(case_table.locator("tbody tr")).to_have_count(1)
    case_table.get_by_role("button", name="Inspect", exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("0x80508023")
    expect(page.get_by_role("dialog")).to_contain_text("Threat not found")
    expect(page.get_by_role("dialog")).to_contain_text("Blocked")
    page.keyboard.press("Escape")
    filters.select_option("Corroborated")
    expect(case_table.locator("tbody tr")).to_have_count(1)
    case_table.get_by_role("button", name="Inspect", exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("9007199254740995")
    expect(page.get_by_role("dialog")).to_contain_text("9007199254740996")
    page.keyboard.press("Escape")
    response_tabs = page.get_by_role("group", name="Response views")
    response_tabs.get_by_role("button", name="Service records", exact=True).click()
    service = page.get_by_role("table", name="Individual detections", exact=True)
    expect(service).to_contain_text("0x80508023")
    page.get_by_label("Execution state", exact=True).select_option("Executing")
    expect(service.locator("tbody tr")).to_have_count(1)
    response_tabs.get_by_role("button", name="Events", exact=True).click()
    action_events = page.get_by_role("table", name="Response events", exact=True)
    page.get_by_label("Event type", exact=True).select_option("1119")
    expect(action_events.locator("tbody tr")).to_have_count(1)
    expect(action_events).to_contain_text("Action error")
    response_tabs.get_by_role("button", name="Threat summaries", exact=True).click()
    expect(page.get_by_role("table", name="Threat summaries", exact=True).locator("tbody tr")).to_have_count(2)
    expect(page.locator("main")).to_contain_text("threat as a whole")
    response_tabs.get_by_role("button", name="Sources", exact=True).click()
    expect(page.get_by_role("table", name="Source coverage", exact=True).locator("tbody tr")).to_have_count(3)
    expect(page.locator("main")).to_contain_text("Get-MpThreatDetection")
    page.goto((root / "response-activity.html").as_uri())
    expect(page.locator("main")).to_contain_text("Windows reported an active threat flag")
    expect(page.locator("main")).to_contain_text("Protection history")
    expect(page.locator("main")).to_contain_text("1 active flag has no threat ID")
    expect(page.locator("main")).to_contain_text("1 threat ID has conflicting flags")
    page.get_by_role("button", name="Review missing actions", exact=True).click()
    expect(case_table.locator("tbody tr")).to_have_count(1)
    expect(case_table).to_contain_text("Blocked")
    case_table.get_by_role("button", name="Inspect", exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("No matching action event")
    expect(page.get_by_role("dialog")).to_contain_text("Threat-wide active flag")
    expect(page.get_by_role("dialog")).to_contain_text("Detected · 1")
    page.keyboard.press("Escape")
    page.get_by_role("button",name="Show all cases",exact=True).click()
    expect(case_table.locator("tbody tr")).to_have_count(8)
    page.get_by_role("button", name="Review active flags", exact=True).click()
    flags_table = page.get_by_role("table",name="Threat summaries",exact=True)
    expect(flags_table.locator("tbody tr")).to_have_count(3)
    response_tabs.get_by_role("button", name="Threat activity", exact=True).click()
    activity_table = page.get_by_role("table", name="Activity by threat ID",exact=True)
    expect(activity_table.locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("2 cases omitted")
    page.get_by_label("Threat flag",exact=True).select_option("Mixed")
    expect(activity_table.locator("tbody tr")).to_have_count(1)
    expect(activity_table).to_contain_text("Mixed")
    page.get_by_label("Threat flag",exact=True).select_option("")
    page.get_by_label("Activity columns",exact=True).select_option(label="All columns")
    with page.expect_download() as by_threat:
        activity_table.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with open(by_threat.value.path(),encoding="utf-8-sig",newline="") as src:
        scope_rows = list(csv.DictReader(src))
    assert len(scope_rows) == 5
    main_row = next(x for x in scope_rows if x["Threat ID"].strip("'")=="9007199254740993")
    assert [main_row[x] for x in ("Flag","Cases","Blocked","Detection events","No action event","Detected without action")] == ["Active","4","3","5","2","1"]
    assert main_row["Most recent without action UTC"]=="2026-01-01T00:00:04.0000000Z"
    activity_table.get_by_role("button",name="9007199254740993",exact=True).click()
    expect(case_table.locator("tbody tr")).to_have_count(4)
    expect(page.locator("main")).to_contain_text("Threat ID 9007199254740993")
    original_activity = json.loads(page.locator("#report-data").text_content())["Reports"][0]
    for key, value in [("Flag","Inactive"),("DetectedWithoutAction",0),("LastUnansweredUtc",None),("ThreatId","9007199254740992"),("Blocked",4)]:
        corrupt = json.loads(json.dumps(original_activity))
        corrupt["ResponseHistory"]["Activity"][0][key] = value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(corrupt).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid response")
    del original_activity["ResponseHistory"]["Activity"]
    page.locator("#files").set_input_files({"name":"legacy.json","mimeType":"application/json","buffer":json.dumps(original_activity).encode()})
    expect(page.get_by_label("Active report",exact=True).locator("option")).to_have_count(2)
    response_tabs.get_by_role("button", name="Threat activity",exact=True).click()
    expect(activity_table.locator("tbody tr")).to_have_count(5)
    page.set_viewport_size({"width":365,"height":780})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    page.set_viewport_size({"width":1440,"height":1000})
    page.goto((root / "response-error.html").as_uri())
    expect(case_table).to_contain_text("Detection error")
    expect(page.locator("main")).to_contain_text("1 detection event with an error")
    page.get_by_label("Event label", exact=True).select_option("EICAR label")
    expect(case_table.locator("tbody tr")).to_have_count(1)
    page.get_by_role("button", name="Inspect", exact=True).click()
    expect(page.get_by_role("dialog")).to_contain_text("Detection errors")
    page.keyboard.press("Escape")
    page.goto((root / "response-partial.html").as_uri())
    expect(page.locator("main")).to_contain_text("Unavailable")
    expect(page.locator("main")).to_contain_text("Active flags")
    page.locator("#files").set_input_files(root / "response.json")
    expect(case_table.locator("tbody tr")).to_have_count(10)
    raw_response = (root / "response.json").read_text(encoding="utf-8-sig")
    # A record or event without a detection ID joins no case, so only its own value rule reads it.
    response_rows = json.loads(raw_response)["ResponseHistory"]
    loose_record = ("ResponseHistory", "Detections", next(i for i, x in enumerate(response_rows["Detections"]) if x["DetectionId"] is None))
    loose_event = ("ResponseHistory", "Events", next(i for i, x in enumerate(response_rows["Events"]) if x["DetectionId"] is None))
    check_rejected(page, raw_response, "Invalid response history. Check source counts and event links.", [
        (("ResponseHistory", "Summary", "Corroborated"), 2),
        (("ResponseHistory", "Activity", 0, "Corroborated"), 2),
        (("ResponseHistory", "Cases", 0, "DelayMs"), "1250.0001"),
        ('"Additional":"0x0000801C"', '"Extra":"private","Additional":"0x0000801C"'),
        ('"Events":"Available"', '"Events":"Unavailable"'),
        (loose_event + ("Label",), "private"),
        (("ResponseHistory", "Threats", 1, "Label"), "private"),
        ('"Record":"9007199254740996"', '"Record":"9007199254740995"'),
        (loose_record + ("ThreatId",), "18446744073709551616"),
        (loose_event + ("ThreatId",), "18446744073709551616"),
        (("ResponseHistory", "Threats", 0, "ThreatId"), "18446744073709551616"),
        ('"Assessment":"Conflicting results"', '"Assessment":"Corroborated"'),
        (loose_record + ("DetectedUtc",), "2026-02-31T00:00:01.0000000Z"),
        (("ResponseHistory", "Cases", 0, "DetectedUtc"), "2026-02-31T00:00:01.0000000Z"),
        ('"Active":false', '"Active":true'),
        ('"Kind":"Response"', '"kind":"Response"'),
        ('"SchemaVersion":3', '"schemaVersion":3'),
        ('"Success":null', '"success":null'),
        ('"Kind":"Response"', '"Kind":"Performance"'),
    ])
    check_rejected(page, raw_response, "Invalid response keys or numbers.", [
        ('"Additional":"0x0000801C"', '"Additional":null,"Additional":"0x0000801C"'),
        ('"ExecutionId":3', '"ExecutionId":3e0'),
    ])
    page.goto((root / "response.html").as_uri())
    page.set_viewport_size({"width":390,"height":844})
    for section in ["Cases","Service records","Events","Threat summaries","Sources"]:
        response_tabs.get_by_role("button", name=section, exact=True).click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1")
    page.set_viewport_size({"width":1440,"height":920})
    # A catalog older than the review day cannot rule out a later addition.
    for name, notes in [("remediation", 0), ("remediation-stale-catalog", 1)]:
        page.goto((root / f"{name}.html").as_uri())
        page.get_by_role("group", name="Remediation views").get_by_role("button", name="Evidence", exact=True).click()
        expect(page.get_by_text("Reference dates", exact=True)).to_have_count(1)
        expect(page.get_by_text("released before the review day")).to_have_count(notes)
    page.goto((root / "saved-hunting.html").as_uri())
    expect(page.locator("h1")).to_have_text("Remediation review")
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Evidence", exact=True).click()
    saved_rows = page.get_by_role("table", name="Saved hunting coverage", exact=True)
    expect(saved_rows.locator("tbody tr")).to_have_count(5)
    expect(saved_rows.locator("tbody tr").first).to_contain_text("Rows")
    expect(page.locator("main")).not_to_contain_text("PRIVATE-")
    expect(page.locator("main")).to_contain_text("Account names")
    saved_rows.get_by_role("button", name="#2", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Inventory rows")
    expect(page.locator("dialog")).to_contain_text("Later observations")
    expect(page.locator("dialog")).to_contain_text("No support fields")
    page.keyboard.press("Escape")
    with page.expect_download() as downloaded:
        saved_rows.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig",newline="") as stream:
        counts=list(csv.reader(stream))
    downloaded.value.delete()
    assert len(counts)==6 and counts[1][:5]==["#2","Rows","12","6","2"]
    assert "PRIVATE-" not in str(counts)
    hunting_source = (root / "saved-hunting.json").read_text(encoding="utf-8-sig")
    for key, value in (("Rows",13),("MatchedAdvisories",3),("MatchedDeviceRows",3),("AmbiguousInventory",2),
                       ("SoftwareRows",1),("UndatedInventory",4),("Layout","made up"),("LoggedOnUsers",["PRIVATE-TEXT"])):
        changed_saved=json.loads(hunting_source)
        changed_saved["Remediation"]["Inputs"][1][key]=value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json",
                                               "buffer":json.dumps(changed_saved).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#run option")).to_have_count(0)
    counts_only = (root / "saved-counts.json").read_text(encoding="utf-8-sig")
    for case in ("kind","assessments","reference","model","no_installation","future_software"):
        changed_saved=json.loads(counts_only if case=="no_installation" else hunting_source)
        review=changed_saved["Remediation"]
        source=review["Inputs"][1]
        if case=="kind":
            source.update(Kind="Software", Rows=source["SoftwareRows"], Layout="PRIVATE-TEXT", LoggedOnUsers=["PRIVATE-NAME"])
        elif case=="assessments":
            review["Inputs"][0]["Layout"]="PRIVATE-TEXT"
        elif case=="reference":
            review["Reference"]["LoggedOnUsers"]=["PRIVATE-NAME"]
        elif case=="model":
            review["Reference"]["EpssModel"]="fake"
        elif case=="no_installation":
            source.update(MatchedDeviceRows=0, DeviceUserRows=0, SoftwareRows=1, InventoryRows=1)
            review["Summary"]["SoftwareRows"]=1
        else:
            for field in ("Rows","InventoryRows","SoftwareRows"):
                source[field]+=1
            review["Summary"]["SoftwareRows"]+=1
            review["Summary"]["FutureSoftware"]+=1
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json",
                                               "buffer":json.dumps(changed_saved).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#run option")).to_have_count(0)
    page.goto((root / "remediation.html").as_uri())
    expect(page.locator("h1")).to_have_text("Remediation review")
    page.goto((root / "remediation-reopened.html").as_uri())
    expect(page.locator("h1")).to_have_text("Remediation review")
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Evidence", exact=True).click()
    expect(page.locator("main")).to_contain_text("2024-04-29T12:00:00.0000000Z")
    page.goto((root / "remediation.html").as_uri())
    queue = page.get_by_role("table", name="Finding worklist", exact=True)
    page.emulate_media(media="print")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    expect(queue.locator("thead th:visible")).to_have_count(8)
    expect(page.get_by_text("Print includes the first 8 of 9 displayed columns. Use CSV for all columns.")).to_be_visible()
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    page.emulate_media(media="screen")
    expect(queue.locator("thead th:visible")).to_have_count(9)
    expect(queue.locator("tbody tr")).to_have_count(5)
    expect(queue.locator("tbody tr").first).to_contain_text("Alpha")
    expect(page.get_by_label("Review day", exact=True)).to_have_value("60")
    page.get_by_label("Review day", exact=True).focus()
    page.keyboard.press("Home")
    expect(page.locator(".review-date")).to_contain_text("2024-02-29")
    expect(page.locator(".review-date")).to_contain_text("4 open")
    page.keyboard.press("End")
    expect(page.locator(".review-date")).to_contain_text("5 open")
    expect(page.locator(".review-date")).to_contain_text("2 carried")
    page.get_by_label("Worklist columns", exact=True).select_option("Observation dates")
    expect(queue.get_by_role("columnheader", name="Latest observation")).to_be_visible()
    page.get_by_label("Worklist columns", exact=True).select_option("Support and updates")
    expect(queue.get_by_role("columnheader", name="Update ID")).to_be_visible()
    expect(queue.get_by_role("columnheader", name="Latest observation")).to_have_count(0)
    page.get_by_label("Worklist columns", exact=True).select_option("Summary")
    expect(queue.get_by_role("columnheader", name="Device", exact=True)).to_be_visible()
    page.get_by_label("Review signals", exact=True).select_option("Known exploited")
    expect(queue.locator("tbody tr")).to_have_count(1)
    queue.get_by_text("CVE-2099-0011", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("2024-03-31")
    expect(page.locator("dialog")).to_contain_text("EOS Version")
    expect(page.locator("dialog")).to_contain_text("LAB-A")
    expect(page.locator("dialog")).to_contain_text("Input 2")
    page.keyboard.press("Escape")
    page.get_by_label("Review signals", exact=True).select_option("Exploit reported")
    expect(queue.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as downloaded:
        page.get_by_role("button", name="CSV", exact=True).click()
    with downloaded.value.path().open(encoding="utf-8-sig", newline="") as stream:
        worklist = list(csv.DictReader(stream))
    assert len(worklist) == 1 and worklist[0]["Update"] == "'=ignore" and worklist[0]["State"] == "Reappeared"
    page.get_by_label("Review signals", exact=True).select_option("")
    page.get_by_label("Minimum age in days", exact=True).fill("90")
    expect(queue.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Minimum age in days", exact=True).fill("")
    page.get_by_label("Device tags", exact=True).select_option("Canary")
    expect(queue.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Device tags", exact=True).select_option("")
    page.get_by_label("Operating systems", exact=True).select_option("Windows11")
    expect(queue.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Operating systems", exact=True).select_option("")
    page.get_by_label("Device groups", exact=True).select_option("Blue")
    expect(queue.locator("tbody tr")).to_have_count(2)
    page.get_by_role("button", name="Show later activity", exact=True).click()
    expect(queue.locator("tbody tr")).to_have_count(1)
    expect(queue).to_contain_text("Beta")
    page.get_by_label("Finding scope", exact=True).select_option("At baseline")
    expect(queue.locator("tbody tr")).to_have_count(4)
    page.get_by_label("Finding scope", exact=True).select_option("")
    expect(queue.locator("tbody tr")).to_have_count(7)
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Updates", exact=True).click()
    updates = page.get_by_role("table", name="Update coverage", exact=True)
    expect(updates.locator("tbody tr")).to_have_count(4)
    updates.get_by_role("button", name="Update Lab", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("CVE-2099-0011")
    page.keyboard.press("Escape")
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Devices", exact=True).click()
    devices = page.get_by_role("table", name="Device coverage", exact=True)
    expect(devices.locator("tbody tr")).to_have_count(8)
    devices.get_by_text("Quiet", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Reader")
    expect(page.locator("dialog")).to_contain_text("No assessment")
    page.keyboard.press("Escape")
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Software", exact=True).click()
    inventory = page.get_by_role("table", name="Installed software", exact=True)
    page.get_by_label("Support states", exact=True).select_option("Ended")
    expect(inventory.locator("tbody tr")).to_have_count(3)
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Daily counts", exact=True).click()
    days = page.get_by_role("table", name="Daily findings", exact=True)
    expect(days).to_contain_text("2024-02-29")
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Evidence", exact=True).click()
    expect(page.get_by_role("table", name="Saved inputs").locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("2024.04.29")
    for w in [390, 870, 1440]:
        page.set_viewport_size({"width": w, "height": 900})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+1")
    for field in ["order", "day", "total", "membership", "age", "source", "contradiction", "support", "alias", "duplicate"]:
        saved = json.loads((root / "remediation.json").read_text(encoding="utf-8-sig"))
        history = saved["Remediation"]
        if field == "order":
            history["Findings"][0], history["Findings"][1] = history["Findings"][1], history["Findings"][0]
        if field == "day":
            history["Days"][20]["Active"] += 1
        if field == "total":
            history["Summary"]["LaterActivity"] += 1
        if field == "membership":
            history["Findings"][1]["AtBaseline"] = True
        if field == "age":
            history["Findings"][0]["AgeDays"] += 1
        if field == "source":
            history["Findings"][0]["Row"] = 200
        if field == "contradiction":
            history["Devices"][0]["Comparison"] += 3
        if field == "support":
            history["Findings"][0]["Support"] = "Unknown"
        if field == "alias":
            saved["remediation"] = 0
        data = json.dumps(saved)
        if field == "duplicate":
            data = data.replace('"AgeDays": 90', '"AgeDays": 10, "AgeDays": 90', 1)
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":data.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    page.goto((root / "remediation-limited.html").as_uri())
    expect(page.locator("main")).to_contain_text("5 findings omitted")
    expect(queue.locator("tbody tr")).to_have_count(2)
    for issue in ["actions", "late", "early", "metadata", "score"]:
        review_case = json.loads((root / "remediation.json").read_text(encoding="utf-8-sig"))
        obj = review_case["Remediation"]
        if issue == "actions":
            obj["Actions"][0]["Known"] = 0
        elif issue == "late":
            next(f for f in obj["Findings"] if f["State"] == "No follow-up")["LatestObservation"] = "2024-04-28"
        elif issue == "early":
            obj["Findings"][1].update(First="2024-02-29", AgeDays=60)
        elif issue == "metadata":
            obj["Findings"][0]["Device"] = "Beta"
        elif issue == "score":
            obj = page.evaluate("JSON.parse(document.querySelector('#report-data').textContent).Reports[0]")
            obj["Remediation"]["Actions"][0]["MaxEpss"] = 0.99
            review_case = obj
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(review_case).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    for value, label in [(4, "overstated group"), (2, "overstated signal")]:
        review_case = page.evaluate("JSON.parse(document.querySelector('#report-data').textContent).Reports[0]")
        first_group = review_case["Remediation"]["Actions"][0]
        first_group["Findings"] = value
        if value == 2:
            first_group.update(Priorities=2, ExploitReported=2)
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(review_case).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    def scope_export():
        with page.expect_download() as downloaded_counts:
            page.get_by_role("button", name="Export counts", exact=True).click()
        with downloaded_counts.value.path().open(encoding="utf-8-sig", newline="") as stream:
            return list(csv.DictReader(stream))[0]
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Compare scope").click()
    summary = scope_export()
    assert summary["At baseline"] == "4" and summary["At review"] == "5" and summary["Coverage"] == "Complete counts"
    page.get_by_label("Scope by group", exact=True).select_option("Blue")
    limited = scope_export()
    assert limited["Coverage"] == "Retained findings only" and limited["Devices only at review"] == "Unknown"
    expect(page.locator(".review-cohort")).to_contain_text("Retained findings only")
    page.locator("#files").set_input_files(str(root / "remediation.json"))
    expect(queue.locator("tbody tr")).to_have_count(5)
    expect(page.locator("#message")).to_be_hidden()
    page.locator("#files").set_input_files(str(root / "remediation-overlap.json"))
    expect(page.locator("main")).to_contain_text("0 at review")
    expect(page.locator("#message")).to_be_hidden()
    page.goto((root / "remediation.html").as_uri())
    page.get_by_role("group", name="Remediation views").get_by_role("button", name="Compare scope").click()
    scope = page.get_by_role("table", name="Scoped findings", exact=True)
    expect(scope.locator("tbody tr")).to_have_count(5)
    scope_ids = page.get_by_label("Scope by device", exact=True)
    for identity, field in [("DeviceId", "No follow-up"), ("DeviceName", "Continuing")]:
        scope_ids.select_option(json.dumps([identity, "c"], separators=(",", ":")))
        chosen = scope_export()
        assert identity in chosen["Scope by device"] and chosen[field] == "1"
    page.get_by_role("button", name="Reset scope").click()
    page.get_by_label("Scope by group", exact=True).select_option(["Blue","Red"])
    expect(scope.locator("tbody tr")).to_have_count(2)
    expect(page.locator(".review-cohort")).to_contain_text("1 later activity")
    page.get_by_label("Scope by tag", exact=True).select_option("Canary")
    expect(scope.locator("tbody tr")).to_have_count(1)
    page.get_by_role("button", name="Reset scope").click()
    page.get_by_label("Only ended support", exact=True).check()
    expect(scope.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Queue signal", exact=True).select_option("Exploit reported")
    expect(scope.locator("tbody tr")).to_have_count(0)
    page.get_by_label("Only ended support", exact=True).uncheck()
    expect(scope.locator("tbody tr")).to_have_count(1)
    expect(scope).to_contain_text("Reads")
    for values in [{"Known": 1}, {"Critical": 1, "Priorities": 1}]:
        altered = json.loads((root / "remediation-shared.json").read_text(encoding="utf-8-sig"))
        altered["Remediation"]["Actions"][0].update(values)
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(altered).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid")
        page.reload()
    page.goto((root / "remediation-embedded.html").as_uri())
    expect(page.get_by_role("table", name="Finding worklist")).to_contain_text("CVE-2099-0011")
    page.goto((root / "remediation-inventory.html").as_uri())
    expect(page.locator("main")).to_contain_text("1 without assessment rows")
    page.goto((root / "nvd.html").as_uri())
    expect(page.locator("h1")).to_have_text("Exposure")
    advisories = page.get_by_role("table", name="NVD advisories", exact=True)
    expect(advisories.locator("tbody tr")).to_have_count(7)
    expect(advisories).to_contain_text("Rejected")
    expect(advisories).to_contain_text("No match")
    page.get_by_label("NVD record status", exact=True).select_option("Scored")
    expect(advisories.locator("tbody tr")).to_have_count(4)
    advisories.get_by_text("CVE-2099-0011", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("9.2")
    expect(page.locator("dialog")).to_contain_text("CWE-20")
    expect(page.locator("dialog")).to_contain_text("2.1")
    expect(page.locator("dialog")).not_to_contain_text("Synthetic")
    expect(page.get_by_role("table", name="Linked inventory", exact=True).locator("tbody tr")).to_have_count(3)
    page.keyboard.press("Escape")
    expect(page.get_by_role("table", name="NVD inputs")).to_contain_text("NVD cache v1")
    page.get_by_label("Reference comparison", exact=True).select_option("Different score")
    expect(page.get_by_role("table", name="Exposure records").locator("tbody tr")).to_have_count(4)
    page.goto((root / "nvd-verified.html").as_uri())
    expect(page.get_by_role("table", name="NVD inputs")).to_contain_text("META matched")
    expect(page.get_by_role("table", name="NVD inputs")).to_contain_text("Decoded SHA-256")
    invalid_digest = json.loads((root / "nvd-verified.json").read_text(encoding="utf-8-sig"))
    invalid_digest["Exposure"]["Nvd"]["Sources"][0]["VerifiedMetaInput"] = 1
    page.locator("#files").set_input_files({"name": "invalid-digest.json", "mimeType": "application/json",
                                           "buffer": json.dumps(invalid_digest).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid NVD")
    page.reload()
    invalid_totals = json.loads((root / "nvd-verified.json").read_text(encoding="utf-8-sig"))
    invalid_totals["Exposure"]["Nvd"]["Summary"]["ScoreDifferences"] += 1
    page.locator("#files").set_input_files({"name": "invalid-totals.json", "mimeType": "application/json",
                                           "buffer": json.dumps(invalid_totals).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid NVD")
    expect(page.get_by_label("Active report")).to_have_count(0)
    expect(page.get_by_role("table", name="NVD inputs")).to_contain_text("META matched")
    page.goto((root / "nvd-text.html").as_uri())
    advisories.get_by_text("CVE-2099-0011", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Synthetic </script><img src=x> advisory")
    expect(page.locator("dialog")).to_contain_text("Review supplied update")
    expect(page.locator("dialog img")).to_have_count(0)
    page.keyboard.press("Escape")
    page.goto((root / "nvd-prose.html").as_uri())
    expect(page.locator("main")).to_contain_text("conflicting descriptions")
    advisories.get_by_text("CVE-2099-0016", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Advisory text withheld")
    expect(page.locator("dialog")).not_to_contain_text("Cached advisory")
    expect(page.locator("dialog")).not_to_contain_text("Other text")
    page.keyboard.press("Escape")
    for section, row, field, value in [
        ("Sources", 0, "StartIndex", 99),
        ("Sources", 0, "TotalResults", 5),
        ("Sources", 0, "MatchedRows", 6),
        ("Sources", 1, "SelectedIds", 3),
        ("Rows", 0, "SourceInput", 3),
        ("Rows", 5, "SourceInput", 2),
    ]:
        page.reload()
        invalid_source = json.loads((root / "nvd.json").read_text(encoding="utf-8-sig"))
        invalid_source["Exposure"]["Nvd"][section][row][field] = value
        page.locator("#files").set_input_files({"name": "invalid-source.json", "mimeType": "application/json",
                                               "buffer": json.dumps(invalid_source).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid NVD")
        expect(page.get_by_label("Active report")).to_have_count(0)
    page.goto((root / "nvd-ratings.html").as_uri())
    expect(page.locator("main")).to_contain_text("equally ranked ratings")
    page.get_by_label("NVD record status", exact=True).select_option("Conflict")
    expect(advisories.locator("tbody tr")).to_have_count(1)
    advisories.get_by_text("CVE-2099-0011", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Ratings disagree")
    page.keyboard.press("Escape")
    page.goto((root / "nvd-conflict.html").as_uri())
    page.get_by_label("NVD record status", exact=True).select_option("Conflict")
    expect(advisories.locator("tbody tr")).to_have_count(1)
    expect(advisories).to_contain_text("CVE-2099-0016")
    page.locator("#files").set_input_files(str(root / "nvd.json"))
    expect(page.get_by_label("Active report")).to_be_visible()
    invalid_ref = json.loads((root / "nvd.json").read_text(encoding="utf-8-sig"))
    invalid_ref["Exposure"]["Nvd"]["Rows"][0]["Score"] = 22
    page.locator("#files").set_input_files({"name": "invalid-reference.json", "mimeType": "application/json",
                                           "buffer": json.dumps(invalid_ref).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid NVD")
    expect(page.locator("#run option")).to_have_count(2)
    page.goto((root / "exposure-history.html").as_uri())
    history = page.get_by_role("table", name="Exposure history")
    expect(history.locator("tbody tr")).to_have_count(2)
    expect(page.locator("nav")).not_to_contain_text("Compare runs")
    expect(page.locator("nav")).not_to_contain_text("Fleet")
    history.locator("tbody tr").first.get_by_role("button").click()
    expect(page.locator("main")).to_contain_text("1 device uses a name")
    expect(page.get_by_role("table", name="Exposure records").locator("tbody tr")).to_have_count(4)
    page.goto((root / "exposure-trend.html").as_uri())
    trend = page.get_by_role("table", name="Snapshot changes")
    expect(trend.locator("tbody tr")).to_have_count(8)
    expect(page.locator("main")).to_contain_text("1 conflicting duplicate row.")
    expect(page.locator("main")).not_to_contain_text("1 devices")
    expect(page.locator("main")).to_contain_text("2026.01.02")
    expect(page.locator("main")).to_contain_text("v2025.03.14")
    expect(page.locator("main")).not_to_contain_text("untrusted-comment")
    page.get_by_label("Change types", exact=True).select_option("Device missing")
    expect(trend.locator("tbody tr")).to_have_count(2)
    expect(trend).not_to_contain_text("Fixed")
    page.get_by_label("Change types", exact=True).select_option("Persistent")
    expect(trend).to_contain_text("2.0, 3.0")
    groups = page.get_by_role("table", name="Remediation coverage")
    expect(groups.locator("tbody tr")).to_have_count(3)
    groups.locator("tbody tr").filter(has_text="4201").get_by_text("Suite update", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("12%")
    expect(page.locator("dialog")).not_to_contain_text("By identifier")
    expect(page.get_by_role("table", name="Matching findings").locator("tbody tr")).to_have_count(4)
    page.keyboard.press("Escape")
    findings = page.get_by_role("table", name="Exposure records")
    page.get_by_label("KEV catalog", exact=True).select_option("Listed")
    expect(findings.locator("tbody tr")).to_have_count(3)
    page.get_by_label("KEV catalog", exact=True).select_option("No match")
    expect(findings).to_contain_text("0%")
    expect(page.get_by_role("table", name="Import sources").locator("tbody tr")).to_have_count(5)
    before = page.viewport_size
    page.set_viewport_size({"width": 375, "height": 700})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size(before)
    page.goto((root / "readiness.html").as_uri())
    readiness = page.get_by_role("table", name="Runtime checks")
    expect(readiness.locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("Windows 11 client")
    expect(page.locator("main")).to_contain_text("Policy owner unconfirmed")
    page.get_by_label("Check outcomes", exact=True).select_option("Review")
    expect(readiness.locator("tbody tr")).to_have_count(3)
    readiness.get_by_text("Sensor", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("authorised console")
    page.keyboard.press("Escape")
    rules = page.get_by_role("table", name="ASR rule coverage")
    page.get_by_label("Rule modes", exact=True).select_option("Audit")
    expect(rules.locator("tbody tr")).to_have_count(1)
    rules.get_by_text("Office child processes", exact=True).click()
    for token in ("d4f940ab", "D:\\Lab\\per-rule", "D:\\Lab\\backup", "Audit"):
        expect(page.locator("dialog")).to_contain_text(token)
    expect(page.locator("dialog")).not_to_contain_text("global")
    expect(page.locator("dialog")).not_to_contain_text("single")
    page.keyboard.press("Escape")
    page.get_by_label("Rule modes", exact=True).select_option("Not reported")
    expect(rules).not_to_contain_text("Disabled")
    expect(page.get_by_role("table", name="Global ASR exceptions")).to_contain_text("global")
    expect(page.get_by_role("table", name="Rule-specific exceptions")).to_contain_text("per-rule")
    expect(page.get_by_role("table", name="Controlled folder access")).to_contain_text("protected")
    expect(page.get_by_role("table", name="Services", exact=True)).to_contain_text("Stopped")
    before = page.viewport_size
    page.set_viewport_size({"width": 375, "height": 720})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    page.set_viewport_size(before)
    page.goto((root / "rule-conflicts.html").as_uri())
    expect(page.locator("main")).to_contain_text("Length mismatch")
    expect(page.locator("main")).to_contain_text("1 blank rule ID")
    expect(page.locator("main")).not_to_contain_text("per-rule")
    expect(rules).to_contain_text("Conflicting")
    page.goto((root / "server-passive.html").as_uri())
    expect(page.locator("nav")).to_contain_text("Security")
    expect(page.locator("main")).to_contain_text("Endpoint snapshot")
    expect(readiness).to_contain_text("Passive mode")
    expect(page.locator("main")).not_to_contain_text("Real-time protection was reported disabled")
    expect(page.locator("main")).not_to_contain_text("Unknown duration")
    page.goto((root / "cache-index.html").as_uri())
    links = page.get_by_role("table", name="Network protection cache references")
    expect(links.locator("tbody tr")).to_have_count(9)
    page.get_by_label("Reference status", exact=True).select_option("Structure read")
    expect(links.locator("tbody tr")).to_have_count(3)
    links.get_by_text("networkProtectionSettings", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("first/networkProtectionSettings_11.0-123")
    expect(page.locator("dialog")).to_contain_text("Geo mappings")
    expect(page.locator("dialog")).not_to_contain_text("private-country")
    page.keyboard.press("Escape")
    hints = page.get_by_role("table", name="File header hints")
    expect(hints).to_contain_text("SQLite")
    page.goto((root / "signature.html").as_uri())
    page.get_by_role("button", name="Intelligence updates", exact=True).click()
    stable = lambda name: page.get_by_role("table", name=name, exact=True)
    attempts = stable("Update attempts")
    expect(attempts.locator("tbody tr")).to_have_count(10)
    expect(page.locator("main")).not_to_contain_text("private.bin")
    expect(page.locator("main")).to_contain_text("Zero flags")
    page.get_by_label("Update outcome",exact=True).select_option("Failed")
    expect(attempts.locator("tbody tr")).to_have_count(1)
    attempts.get_by_text("Failed", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("0x80070005")
    expect(page.locator("dialog")).to_contain_text("MpSigStub.log.bak")
    expect(page.locator("dialog")).to_contain_text("Source SHA-256")
    page.get_by_role("button",name="Focus this attempt",exact=True).click()
    expect(stable("Signature components").locator("tbody tr")).to_have_count(3)
    expect(stable("Package files").locator("tbody tr")).to_have_count(4)
    page.get_by_label("Package stage",exact=True).select_option("PatchApplication")
    expect(stable("Package files").locator("tbody tr")).to_have_count(1)
    expect(stable("Package files")).to_contain_text("mpasdlta.vdm")
    page.get_by_role("button",name="Show all attempts",exact=True).click()
    page.get_by_label("Version change",exact=True).select_option("Downgrade")
    expect(stable("Signature components").locator("tbody tr")).to_have_count(1)
    expect(stable("Signature components")).to_contain_text("Mismatch")
    expect(stable("Private update context")).to_have_count(0)
    page.goto((root / "signature-details.html").as_uri())
    expect(page.locator("h1")).to_have_text("Intelligence updates")
    expect(stable("Private update context")).to_contain_text("Secret")
    expect(page.locator("main")).to_contain_text("sensitive")
    for part, key, wrong in (("Attempts","SuccessLine",None), ("Attempts","Id",12),
                             ("Attempts","SuccessLine",3), ("Attempts","SuccessLine",4),
                             ("Attempts","SuccessLine",11),
                             ("Attempts","Outcome","Failed"), ("Context","Line",1),
                             ("Components","AttemptId",0), ("Components","Updated","123"),
                             ("Sources","Lines",0), ("Sources","Sha256","A"*64), ("Files","Line",0), ("Files","Stage","None"),
                             ("Attempts","EndUtc","2025-01-01 00:00:00Z"), ("Attempts","Mismatches",10),
                             (None,"IncludesContext",False)):
        page.reload()
        old = json.loads((root / "signature-details.json").read_text(encoding="utf-8-sig"))
        log = old["CABIntelligence"]["SignatureHistory"]
        source = log[part][0] if part else log
        source[key] = wrong
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid signature history")
    page.goto((root / "operational-log.html").as_uri())
    op=page.get_by_role("table",name="Operational records",exact=True)
    expect(op).to_be_visible()
    expect(op.locator("tbody tr")).to_have_count(15)
    with page.expect_download() as save:
        op.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    with save.value.path().open("r",encoding="utf-8-sig",newline="") as src:
        cells=list(csv.DictReader(src))
    assert len(cells)==16 and all(not x["Measurements"] for x in cells if x["Event ID"]=="5007")
    changes=page.get_by_role("table",name="Configuration changes",exact=True)
    expect(changes.locator("tbody tr")).to_have_count(6)
    page.get_by_label("Change comparison",exact=True).select_option("Changed number")
    expect(changes.locator("tbody tr")).to_have_count(1)
    changes.get_by_text("Changed number",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("AvgCPULoadFactor")
    expect(page.locator("dialog")).to_contain_text("30")
    expect(page.locator("dialog")).to_contain_text("40")
    expect(page.locator("dialog")).to_contain_text("MPOperationalEvents.txt")
    page.keyboard.press("Escape")
    page.get_by_label("Operational clock",exact=True).select_option("Ambiguous")
    expect(op.locator("tbody tr")).to_have_count(1)
    op.get_by_text("1000",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("864361ab-ee44-42b3-8670-772dcb6e505c")
    expect(page.locator("dialog")).to_contain_text("Deaktiviert")
    page.keyboard.press("Escape")
    page.get_by_role("table",name="Operational summary",exact=True).get_by_text("1151",exact=True).click()
    expect(page.get_by_label("Operational clock",exact=True)).to_have_value("")
    expect(page.get_by_label("Operational ID",exact=True)).to_have_value("1151")
    expect(op.locator("tbody tr")).to_have_count(1)
    expect(op).to_contain_text("04:05:06.1122334Z")
    op.get_by_text("1151",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Aktiviert")
    expect(page.locator("dialog")).to_contain_text("FullEnd")
    page.keyboard.press("Escape")
    page.get_by_label("Operational ID",exact=True).select_option("")
    page.get_by_label("Event boundary",exact=True).select_option("File end")
    expect(op.locator("tbody tr")).to_have_count(1)
    expect(op).to_contain_text("1150")
    expect(page.locator("main")).not_to_contain_text("SensitiveMachine")
    expect(page.locator("main")).not_to_contain_text("private.exe")
    page.goto((root / "operational-logs.html").as_uri())
    page.get_by_role("button",name="Operational logs",exact=True).click()
    expect(changes.locator("tbody tr")).to_have_count(9)
    page.get_by_label("Change comparison",exact=True).select_option("Changed version")
    expect(changes.locator("tbody tr")).to_have_count(1)
    expect(changes).to_contain_text("1.2.3.5")
    page.locator("#files").set_input_files(str(root / "operational-log.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    for part,i,k,v in [("Events",0,"Line",0),("Events",6,"Pid",8),("Events",1,"Clock","ISO"),
                       ("Events",2,"Measurements","1:ScanId=SECRET"),("Events",2,"Measurements","2:Duration=04:62:42"),
                       ("Events",1,"Measurements","1:Priority=7 1:Idle=Enabled"),("Events",3,"Measurements","1:FullEnd=2026-02-29T04:05:06Z"),
                       ("Events",0,"Measurements","1:Error=0x1"),("Events",-1,"Boundary","Separator"),("Events",5,"Conflicts",7),
                       ("Changes",0,"OldLine",5),("Changes",1,"NewLine",2),("Changes",0,"OldValue","0040"),("Changes",1,"Result","Withheld"),
                       ("Changes",0,"OldPath",r"Defender\Exclusions\Processes\private.exe"),("Changes",0,"NewPath",r"Defender\Other"),
                       ("Sources",0,"Ignored",1),("Sources",0,"Sha256","F"*64),("Sources",0,"LongLines",83)]:
        page.reload()
        old=json.loads((root / "operational-log.json").read_text(encoding="utf-8-sig"))
        old["SupportBundle"]["OperationalLog"][part][i][k]=v
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid operational log")
    for issue in ("longtail","repetition","address"):
        page.reload()
        old=json.loads((root / "operational-log.json").read_text(encoding="utf-8-sig"))
        records=old["SupportBundle"]["OperationalLog"]
        if issue=="longtail":
            records["Events"][-1]["LastLine"]+=511
            records["Sources"][0]["Lines"]+=511
        if issue=="repetition":
            change=records["Changes"][4]
            change["OldLine"]=change["NewLine"]-1
        if issue=="address":
            records["Changes"][0].update(OldValue="192.0.2.1",NewValue="192.0.2.2",OldState="Version",NewState="Version",Result="Changed version")
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid operational log")
    page.goto((root / "analyzer-options.html").as_uri())
    commands=page.get_by_role("table",name="Recorded Analyzer options")
    expect(commands).to_be_visible()
    source=(root/"analyzer-options.json").read_text(encoding="utf-8-sig")
    request=page.get_by_label("Logged request",exact=True)
    for option in ("Disabled","Mixed"):
        request.select_option(option)
        expect(commands.locator("tbody tr")).to_have_count(1)
        expect(commands).to_contain_text(option)
    request.select_option("Listed")
    commands.get_by_text("-a",exact=True).click()
    dialog=page.locator("dialog:visible")
    for value in ("Command log","MDEClientAnalyzer.txt","5, 6","SHA-256","PerfReport.txt","merged.etl","Processed in full"):
        expect(dialog).to_contain_text(value)
    page.keyboard.press("Escape")
    page.get_by_label("Option coverage",exact=True).select_option("Supporting only")
    expect(commands.locator("tbody tr")).to_have_count(2)
    commands.get_by_text("-q",exact=True).click()
    expect(dialog).to_contain_text("Supporting files")
    expect(dialog).to_contain_text("NoDlp.txt")
    dialog.get_by_role("button",name="DLP/NoDlp.txt").click()
    expect(dialog).to_contain_text("DLP/NoDlp.txt")
    page.keyboard.press("Escape")
    page.locator("#files").set_input_files(root/"analyzer-options.json")
    expect(page.locator("#run option")).to_have_count(2)
    for issue in ("schema","delete","entries","name","purpose","hash","source","header","line","last","mentions",
                  "disabled","state","total","count","order","members","companions","evidence","coverage","full",
                  "limited","unavailable","extra","optioncount","log","trace","finding","digest","cab","alternate",
                  "lines","overlap","off","source-lines","fraction","duplicate"):
        clone=json.loads(source)
        bundle=clone["SupportBundle"]
        first=next(x for x in bundle["Options"] if x["Option"]=="-a")
        log=next(x for x in bundle["Files"] if x["File"]==first["SourceFile"])
        alt=clone["CABIntelligence"]["Manifest"]["Files"]
        if issue=="schema": bundle["OptionSchema"]="Other"
        if issue=="delete": del bundle["OptionSchema"]
        if issue=="entries": bundle["Options"].pop()
        if issue=="name": first["Option"]="-t"
        if issue=="purpose": first["Scenario"]="Other"
        if issue=="hash": first["SourceHash"]="D"*64
        if issue=="source": first["SourceFile"]="different.log"
        if issue=="header": first["HeaderLine"]=first["Line"]
        if issue=="line": first["Line"]=1
        if issue=="last": first["LastLine"]=123
        if issue=="mentions": first["Mentions"]=0
        if issue=="disabled": first["Disabled"]=3
        if issue=="state": first["Request"]="Disabled"
        if issue=="total": first["RelatedCount"]=400
        if issue=="count": first["CompanionCount"]=1
        if issue=="order": first["Members"].reverse()
        if issue=="members": first["Members"].pop()
        if issue=="companions": first["Companions"]=["private"]
        if issue=="evidence": first["Evidence"]="complete"
        if issue=="coverage": first["Coverage"]="Processed"
        if issue=="full": first["Full"]+=1
        if issue=="limited": first["Limited"]+=1
        if issue=="unavailable": first["Unavailable"]+=1
        if issue=="extra": first["Raw"]="private"
        if issue=="optioncount": log["OptionCount"]=3
        if issue=="log": log["Status"]="Empty"
        if issue=="trace": next(x for x in bundle["Files"] if x["File"]=="merged.etl")["Status"]="Replayed"
        if issue=="finding": bundle["Findings"][0]["SourceFile"]="bad.xml"
        if issue=="digest": bundle["Findings"][0]["SourceHash"]="F"*64
        if issue=="cab": next(x for x in alt if x["File"]==log["File"])["Bytes"]+=10
        if issue=="alternate": next(x for x in alt if x["File"]=="PerfReport.txt")["Sha256"]="F"*64
        if issue=="lines": first["Lines"]=[5,5]
        if issue=="overlap": first.update(Lines=[5,7],LastLine=7)
        if issue=="off": first["OffLines"]=[14]
        if issue=="source-lines": log["OptionLineCount"]=4
        raw=json.dumps(clone)
        if issue=="fraction": raw=raw.replace('"HeaderLine": 4','"HeaderLine": 4.00000000000000000001',1)
        if issue=="duplicate": raw=raw.replace('"HeaderLine": 4','"HeaderLine": 4,"HeaderLine": 4',1)
        page.locator("#files").set_input_files({"name":"choices.json","mimeType":"application/json","buffer":raw.encode()})
        expect(page.locator("#message:visible"),issue).to_contain_text("Invalid Analyzer options",timeout=2000)
        expect(page.locator("#run option")).to_have_count(2)
    for index,name in enumerate(("analyzer-options-old","analyzer-options-limit"),3):
        page.locator("#files").set_input_files(root/(name+".json"))
        expect(page.locator("#run option"),name).to_have_count(index)
    commands.get_by_text("-l",exact=True).click()
    expect(dialog).to_contain_text("100 of 105")
    page.keyboard.press("Escape")
    page.goto((root / "sensor-identity.html").as_uri())
    sensor=page.get_by_role("table",name="Sensor identity comparisons",exact=True)
    expect(sensor).to_be_visible()
    groups=page.get_by_role("table",name="Sensor identity readings",exact=True)
    expect(groups).to_be_visible()
    source=(root/"sensor-identity.json").read_text(encoding="utf-8-sig")
    evidence=json.loads(source)["SupportBundle"]["SensorIdentity"]
    page.get_by_label("Identity field",exact=True).select_option("Data region")
    expect(sensor.locator("tbody tr")).to_have_count(1)
    sensor.get_by_role("button",name="Mismatch",exact=True).click()
    dialog=page.locator("#detail")
    for item in evidence["Sources"]:
        if item["Role"] in ("Current","Onboarding policy"):
            expect(dialog).to_contain_text(item["Sha256"])
            expect(dialog).to_contain_text(item["File"])
    expect(dialog).to_contain_text("Group 1")
    expect(dialog).to_contain_text("Group 2")
    expect(dialog).not_to_contain_text("private-")
    page.keyboard.press("Escape")
    page.get_by_label("Identity field",exact=True).select_option("")
    page.get_by_label("Comparison result",exact=True).select_option("Mismatch")
    expect(sensor.locator("tbody tr")).to_have_count(7)
    page.get_by_label("Identity source",exact=True).select_option("SCP")
    expect(groups.locator("tbody tr")).to_have_count(1)
    groups.get_by_role("button",name="SCP",exact=True).click()
    expect(dialog).to_contain_text("MDEClientAnalyzerResult.xml")
    expect(dialog).not_to_contain_text("13456789")
    page.keyboard.press("Escape")
    page.locator("#files").set_input_files(root/"sensor-identity.json")
    expect(page.locator("#run option")).to_have_count(2)
    page.locator("#files").set_input_files(root/"sensor-mirror-edited.json")
    expect(page.locator("#message:visible")).to_contain_text("Invalid sensor identity")
    for mode in ("size","clock","date","reverse"):
        sample=json.loads(source)
        member=next(x for x in sample["SupportBundle"]["Files"] if x["File"].endswith("RegOnboardedInfoCurrent.Json"))
        index=sample["CABIntelligence"]["Manifest"]["Files"]
        second=next(x for x in index if x["File"]==member["File"])
        if mode=="size": member["Bytes"]=second["Bytes"]=4194305
        if mode=="clock": member["ModifiedUtc"]="2001-02-13T04:05:06.0000000Z"
        if mode=="date": member["ModifiedUtc"]=second["ModifiedUtc"]="2001-02-31T04:05:06.0000000Z"
        if mode=="reverse": index.append(dict(second,File="other/RegOnboardedInfoCurrent.Json"))
        page.locator("#files").set_input_files({"name":"inventory.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
        expect(page.locator("#message:visible"),mode).to_contain_text("Invalid")
        expect(page.locator("#run option")).to_have_count(2)
    for issue in ("format","extra","delete","stripped","orphan-limit","member","status","parser","hash","source-order","short","count",
                  "role","marker","group","unreported","observation","occurrences","field","side","new",
                  "outcome","remove","right","file-total","summary","mapping","registration","number","duplicate"):
        clone=json.loads(source)
        bundle=clone["SupportBundle"]
        data=bundle["SensorIdentity"]
        first=data["Sources"][0]
        value=data["Readings"][0]
        check=data["Checks"][0]
        if issue=="format": data["Format"]="Unknown"
        if issue=="extra": data["Raw"]="private"
        if issue=="delete": del bundle["SensorIdentity"]
        if issue in ("stripped","orphan-limit"):
            del bundle["SensorIdentity"]
            for f in bundle["Files"]: f.pop("SensorSourceId",None)
            bundle["OnboardingOrgMatches"]=False
            if issue=="orphan-limit":
                bundle["ComponentSchema"]="AnalyzerComponents/1"
                bundle["Files"][0]["ComponentLimited"]=False
        if issue=="member": first["File"]="other"
        if issue=="status": first["Status"]="Unknown schema"
        if issue=="parser": next(x for x in bundle["Files"] if x["Parser"]=="Onboarding")["Parser"]="Structured JSON"
        if issue=="hash": first["Sha256"]="F"*64
        if issue=="source-order": data["Sources"].reverse()
        if issue=="short": data["Readings"].pop()
        if issue=="count": data["Sources"].pop()
        if issue=="role": first["Role"]="Offsite"
        if issue=="marker": bundle["Files"][0]["SensorSourceId"]=99
        if issue=="group": value["Group"]=9
        if issue=="unreported": value["State"]="Invalid"
        if issue=="observation": value["Observation"]=88
        if issue=="occurrences": value["Occurrences"]=0
        if issue=="field": value["Field"]="Other"
        if issue=="side": value["Side"]="Offsite"
        if issue=="new": value["Raw"]="uncontrolled"
        if issue=="outcome": check["Outcome"]="Mismatch"
        if issue=="remove": data["Checks"].pop()
        if issue=="right": check["Right"]="Offsite"
        if issue=="file-total": check["LeftSources"]=0
        if issue=="summary": bundle["OnboardingOrgMatches"]=False
        if issue=="mapping": clone["CABIntelligence"]["MDEOnboarding"]["HasTenant"]=False
        if issue=="registration": clone["CABIntelligence"]["MDEOnboarding"]["Onboarded"]=True
        raw=json.dumps(clone)
        if issue=="number": raw=raw.replace('"Occurrences": 1','"Occurrences": 1.00000000000000000001',1)
        if issue=="duplicate": raw=raw.replace('"Occurrences": 1','"Occurrences": 1,"Occurrences": 1',1)
        page.locator("#files").set_input_files({"name":"sensor.json","mimeType":"application/json","buffer":raw.encode()})
        expect(page.locator("#message:visible"),issue).to_contain_text("Invalid sensor identity",timeout=2000)
        expect(page.locator("#run option")).to_have_count(2)
    for count,variant in enumerate(("duplicate","conflict","invalid","repeat"),3):
        page.locator("#files").set_input_files(root/("sensor-"+variant+".json"))
        expect(page.locator("#run option"),variant).to_have_count(count)
    expect(sensor).to_contain_text("Conflict")
    expect(sensor).to_contain_text("Incomplete")
    expect(groups).to_contain_text("Invalid")
    for count,variant in enumerate(("limited-findings","limited-components"),7):
        page.locator("#files").set_input_files(root/("sensor-"+variant+".json"))
        expect(page.locator("#run option"),variant).to_have_count(count)
        expect(sensor).to_contain_text("Match" if variant=="limited-findings" else "Incomplete")
    page.locator("#files").set_input_files(root/"sensor-legacy-events.json")
    expect(page.locator("#run option")).to_have_count(9)
    legacy=json.loads((root/"sensor-legacy-events.json").read_text(encoding="utf-8-sig"))
    legacy["SupportBundle"]["Findings"].pop()
    page.locator("#files").set_input_files({"name":"legacy.json","mimeType":"application/json","buffer":json.dumps(legacy).encode()})
    expect(page.locator("#message:visible")).to_contain_text("Invalid sensor identity")
    expect(page.locator("#run option")).to_have_count(9)
    page.goto((root / "analyzer-components.html").as_uri())
    components=page.get_by_role("table",name="Component health",exact=True)
    expect(components).to_be_visible()
    expect(components).not_to_contain_text("private-")
    page.get_by_label("Component visibility",exact=True).select_option("Visible")
    expect(components.locator("tbody tr")).to_have_count(5)
    expect(components).to_contain_text("1.2.3")
    expect(components).to_contain_text("4.18.25010.1")
    expect(components).to_contain_text("Mode")
    expect(components).to_contain_text("Tamper status")
    page.get_by_label("Component visibility",exact=True).select_option("Withheld")
    page.get_by_label("Alerts",exact=True).select_option("High")
    expect(components.locator("tbody tr")).to_have_count(1)
    components.get_by_role("button",name="DefenderAVProxy",exact=True).click()
    source=(root/"analyzer-components.json").read_text(encoding="utf-8-sig")
    for value in ("Withheld","High","MDEClientAnalyzer.xml",json.loads(source)["SupportBundle"]["Files"][0]["Sha256"]):
        expect(page.locator("#detail")).to_contain_text(value)
    page.keyboard.press("Escape")
    page.locator("#files").set_input_files(root/"analyzer-components.json")
    expect(page.get_by_label("Active report").locator("option")).to_have_count(2)
    expect(page.locator("#message")).not_to_contain_text("Invalid")
    for issue in ("value","heading","alert","toggle","section","member","hash","extra","unknown","format",
                  "case","observation","legacy","shape","null","delete","duplicate","value-array","number","silent",
                  "rounded","exponent","size","empty","manifest","kind","status","total","short","bom","nextline"):
        obj=json.loads(source)
        bundle=obj["SupportBundle"]
        item=bundle["Components"][1]
        if issue=="value": item["Value"]="private-value"
        if issue=="heading": item["Setting"]="private-label"
        if issue=="alert": item["Alert"]="private-alert"
        if issue=="toggle": item.update(Withheld=False,Value="private-data")
        if issue=="section": item["Section"]="general"
        if issue=="member": item["SourceFile"]="different.xml"
        if issue=="hash": item["SourceHash"]="A"*64
        if issue=="extra": item["Raw"]="hidden value"
        if issue=="unknown": item["Field"]="unknown"
        if issue=="format": bundle["ComponentSchema"]="Other"
        if issue=="case": bundle["componentschema"]=bundle.pop("ComponentSchema")
        if issue=="observation": item["Observation"]=1
        if issue=="legacy": del bundle["ComponentSchema"]
        if issue=="shape": bundle["Components"]=item
        if issue=="null": bundle["ComponentSchema"]=None
        if issue=="delete": bundle["Components"].pop(0)
        if issue=="value-array": bundle["Components"][0]["Value"]=[]
        if issue=="number": item["Withheld"]=1
        if issue=="silent": bundle["Files"][0]["Parser"]="Text signals"
        if issue=="size": bundle["Files"][0]["Bytes"]=0
        if issue=="empty": bundle["Files"][0]["Status"]="Empty"
        if issue=="manifest": obj["CABIntelligence"]["Manifest"]["Files"][0]["Bytes"]=1
        if issue=="kind": obj["CABIntelligence"]["Manifest"]["Files"][0]["Parser"]="Text signals"
        if issue=="status": obj["CABIntelligence"]["Manifest"]["Files"][0]["ParserStatus"]="Failed"
        if issue=="total": bundle["Files"][0]["ComponentCount"]+=1
        if issue=="short": bundle["Components"].pop()
        if issue=="bom": bundle["Components"][0]["Setting"]="\ufeff"
        if issue=="nextline": bundle["Components"][0]["Setting"]="\u0085"
        raw=json.dumps(obj)
        if issue=="duplicate": raw=raw.replace('"Observation": 1,','"Observation": 1,"Observation": 1,',1)
        if issue=="rounded": raw=raw.replace('"Observation": 1,','"Observation": 1.00000000000000000001,',1)
        if issue=="exponent": raw=raw.replace('"Observation": 1,','"Observation": 1e0,',1)
        page.locator("#files").set_input_files({"name":"components.json","mimeType":"application/json","buffer":raw.encode()})
        expect(page.locator("#message:visible"),issue).to_contain_text("Invalid Analyzer components",timeout=1700)
        expect(page.get_by_label("Active report").locator("option")).to_have_count(2)
    page.locator("#files").set_input_files(root/"analyzer-labels.json")
    expect(page.get_by_label("Active report").locator("option")).to_have_count(3)
    expect(components).to_contain_text("Active")
    expect(components).to_contain_text("High")
    expect(components).to_contain_text("Medium")
    expect(components).not_to_contain_text("private-")
    page.locator("#files").set_input_files(root/"analyzer-legacy.json")
    expect(page.get_by_label("Active report").locator("option")).to_have_count(4)
    expect(components).to_contain_text("1.2.3")
    page.goto((root / "change-history.html").as_uri())
    page.get_by_role("button",name="Diagnostics",exact=True).click()
    summary=page.get_by_role("table",name="Configuration change sources",exact=True)
    expect(summary.locator("tbody tr")).to_have_count(3)
    expect(summary).to_contain_text("Duplicate")
    changes=page.get_by_role("table",name="Configuration changes",exact=True)
    page.get_by_label("Change copy",exact=True).select_option("Backup")
    expect(changes.locator("tbody tr")).to_have_count(8)
    expect(changes).not_to_contain_text("private-")
    expect(changes).to_contain_text("Withheld")
    page.get_by_label("Recorded store",exact=True).select_option("Policy registry")
    expect(changes.locator("tbody tr")).to_have_count(1)
    changes.get_by_role("button",name=r"Exclusions\Paths",exact=True).click()
    d=page.locator("#detail")
    expect(d).to_contain_text("Policy registry")
    expect(d).to_contain_text("MPOperationalEvents.txt.bak")
    expect(d).to_contain_text("Offset")
    page.keyboard.press("Escape")
    page.get_by_label("Recorded store",exact=True).select_option("")
    page.get_by_label("Change copy",exact=True).select_option("Current")
    changes.get_by_role("button",name="DisableRealtimeMonitoring",exact=True).first.click()
    expect(d).to_contain_text("Changed number")
    expect(d).to_contain_text("Old field")
    expect(d).to_contain_text("New field")
    page.keyboard.press("Escape")
    initial=(root / "change-history.json").read_text(encoding="utf-8-sig")
    for group,key,bad in [
        ("Sources","Id",0),("Sources","Sha256","f"*64),("Sources","Lines",12),
        ("Sources","Attempts",506),("Sources","Copy","Backup"),("Sources","Ignored",0),
        ("Events","Fields",3),("Events","Line",2),("Events","Clock","UTC"),
        ("Events","Form","Legacy"),("Events","SourceId",2),("Events","extra",1),
        ("Fields","Line",0),("Fields","Setting","OtherSetting"),("Fields","Field","New"),("Fields","File","other.txt"),
        ("Fields","SourceId",2),("Fields","Source","Policy registry"),("Fields","extra","bad"),
        ("Fields","EventIndex",12),("Fields","Copy","Backup"),("Fields","EventLine",2),
        ("Summary","ChangeEvents",0),("Summary","ChangeLimited",True),("Summary","ChangeWithheld",0),
        ("Header","Format","unknown"),("Header","extra","bad"),("Numeric","EventIndex",0),
        ("Duplicate","EventIndex",1)
    ]:
        clone=json.loads(initial)
        cab=clone["CABIntelligence"]
        note=cab["ChangeSources"]
        if group=="Header":note[key]=bad
        elif group=="Summary":cab["PolicySummary"][key]=bad
        elif group=="Fields":cab["ChangeHistory"][0][key]=bad
        elif group not in ("Numeric","Duplicate"):note[group][0][key]=bad
        payload=json.dumps(clone)
        if group=="Numeric":payload=payload.replace('"EventIndex": 1,','"EventIndex": 1.0,',1)
        if group=="Duplicate":payload=payload.replace('"EventIndex": 1,','"EventIndex": 1,"EventIndex": 1,',1)
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":payload.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid change sources")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(root / "change-history.json")
    expect(page.locator("#run option")).to_have_count(2)
    for mode in ("field","event","bytes","remove"):
        sample=json.loads((root / "change-small.json").read_text(encoding="utf-8-sig"))
        cab=sample["CABIntelligence"]
        note=cab["ChangeSources"]
        s=note["Sources"][0]
        if mode=="field":
            cab["ChangeHistory"].pop()
            note["Events"][1]["Fields"]-=1
            s["Ignored"]+=1
            cab["PolicySummary"]["ChangeFieldsShown"]-=1
        if mode=="event":
            cab["ChangeHistory"]=cab["ChangeHistory"][:2]
            note["Events"].pop()
            s["Attempts"]-=1
            s["Ignored"]+=3
            cab["PolicySummary"]["ChangeEvents"]-=1
            cab["PolicySummary"]["ChangeFieldsShown"]-=2
        if mode=="bytes":
            s["Lines"]+=8000
            s["Ignored"]+=8000
        if mode=="remove":del cab["ChangeSources"]
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid change sources")
        expect(page.locator("#run option")).to_have_count(2)
    page.locator("#files").set_input_files(root / "change-small.json")
    expect(page.locator("#run option")).to_have_count(3)
    for mode in ("position","blank","separator","repeated","occupied","partial","trail","sampled","cap","prefix"):
        sample=json.loads((root / "change-edge.json").read_text(encoding="utf-8-sig"))
        cab=sample["CABIntelligence"]
        note=cab["ChangeSources"]
        s=note["Sources"][0]
        rows=cab["ChangeHistory"]
        reason="Invalid change sources"
        if mode=="position":
            cab["ExclusionTrail"]["Rows"][0]["Line"]=12
            reason="Invalid exclusion trail"
        if mode=="blank":
            rows.insert(0,dict(rows[0],Line=2,Field="Old"))
            note["Events"][0]["Fields"]+=1
        if mode=="separator":rows[2]["Line"]=9
        if mode=="repeated":
            rows.insert(3,dict(rows[2],Line=8))
            note["Events"][1]["Fields"]+=1
        if mode in ("blank","repeated"):
            s["Ignored"]-=1
            cab["ExclusionTrail"]["Rows"][0]["ChangeIndex"]+=1
            cab["PolicySummary"]["ChangeFieldsShown"]+=1
        if mode=="occupied":rows[1]["Line"]=7;rows[2]["Line"]=8
        if mode=="partial":
            del cab["ChangeSources"]
            for row in rows:del row["EventIndex"]
        if mode=="trail":del cab["ExclusionTrail"]
        if mode in ("sampled","cap"):
            s["Status"]="Sampled"
            s["Limit"]={} if mode=="sampled" else "Index size limit"
            cab["PolicySummary"]["ChangeLimited"]=True
        if mode=="prefix":
            s["Status"]="Failed"
            cab["PolicySummary"]["ChangeLimited"]=True
            cab["PolicySummary"]["ChangeFieldsShown"]-=1
            note["Events"][0]["Fields"]=0
            s["Ignored"]+=1
            rows.pop(0)
            cab["ExclusionTrail"]["Rows"][0]["ChangeIndex"]-=1
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
        expect(page.locator("#message")).to_contain_text(reason)
        expect(page.locator("#run option")).to_have_count(3)
    sample=json.loads(initial)
    cab=sample["CABIntelligence"]
    del cab["Manifest"]
    note=cab["ChangeSources"]
    note["Sources"]=[x for x in note["Sources"] if x["Status"]!="Duplicate"]
    src=note["Sources"][-1]
    for r in note["Events"]+cab["ChangeHistory"]:
        if r["SourceId"]==src["Id"]:r["SourceId"]=2
    src["Id"]=2
    page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid change sources")
    expect(page.locator("#run option")).to_have_count(3)
    for count,variant in enumerate(("change-edge","change-nested"),4):
        page.locator("#files").set_input_files(root / (variant+".json"))
        expect(page.locator("#run option")).to_have_count(count)
    for issue in ("no-summary-detail","no-coverage-flag","fictional-limit"):
        if issue=="fictional-limit":
            page.locator("#files").set_input_files(root/"change-small-edited.json")
        else:
            sample=json.loads((root/"change-nested.json").read_text(encoding="utf-8-sig"))
            cab=sample["CABIntelligence"]
            del cab["ChangeSources"],cab["ChangeHistory"]
            if issue=="no-coverage-flag": del cab["PolicySummary"]["ChangeLimited"]
            page.locator("#files").set_input_files({"name":"missing.json","mimeType":"application/json","buffer":json.dumps(sample).encode()})
        expect(page.locator("#message:visible"),issue).to_contain_text("Invalid change sources")
        expect(page.locator("#run option")).to_have_count(5)
    page.goto((root / "exclusion-trail.html").as_uri())
    page.get_by_role("button", name="Support bundle", exact=True).click()
    trail_grid=page.get_by_role("table",name="Exclusion sources",exact=True)
    links=page.get_by_role("table",name="Exclusion provenance",exact=True)
    expect(links.locator("tbody tr")).to_have_count(7)
    links.get_by_role("button",name=r"D:\Sample",exact=True).click()
    dialog=page.locator("#detail")
    expect(dialog).to_contain_text("11 observations")
    expect(dialog).to_contain_text("Origin_MDM")
    expect(dialog).to_contain_text("MPRegistry.txt")
    expect(dialog).to_contain_text("MPOperationalEvents.txt")
    expect(dialog).not_to_contain_text("private-")
    page.keyboard.press("Escape")
    page.get_by_label("Exclusion source kind",exact=True).select_option("Policy overlap")
    expect(trail_grid.locator("tbody tr")).to_have_count(6)
    expect(trail_grid).to_contain_text("Origin_Store")
    expect(trail_grid).not_to_contain_text("private-")
    trail_grid.get_by_role("button",name=r"D:\Second",exact=True).click()
    expect(dialog).to_contain_text("Origin_Entry")
    expect(dialog).to_contain_text("Origin_MDM")
    expect(dialog).to_contain_text("MPSupportEffectiveConfig.json")
    page.keyboard.press("Escape")
    page.get_by_label("Exclusion source kind",exact=True).select_option("5007 old")
    expect(trail_grid.locator("tbody tr")).to_have_count(2)
    expect(trail_grid).to_contain_text(r"D:\Gone")
    expect(page.locator("main")).not_to_contain_text("WrongId")
    expect(page.locator("main")).not_to_contain_text("WrongProvider")
    expect(page.locator("main")).not_to_contain_text("WrongText")
    initial=(root / "exclusion-trail.json").read_text(encoding="utf-8-sig")
    for section,key,bad in [
        ("Effective list","ItemIndex",4),("Effective list","Line",1),("Effective list","Type","Extensions"),
        ("Effective list","SettingIndex",5),("Effective list","EntryIndex",0),
        ("Policy overlap","PolicyIndex",3),("Policy overlap","PolicyIndex",None),
        ("Policy overlap","SourceHash","b"*64),("Policy overlap","EntryIndex",7),
        ("MPLog mention","Store","Policy registry"),("MPLog mention","SourceFile","MPLog-b.log"),
        ("Registry value","Line",0),("Registry value","Store","Other"),("Registry value","SettingIndex",1),
        ("5007 old","ChangeIndex",2),("5007 new","ChangeIndex",None),("5007 old","ChangeIndex",0),
        ("5007 old","SourceFile",None),("5007 old","extra","invalid"),("5007 old","Line",-1),
        ("root","Limited",True),("root","EntryCount",8),("root","PolicyItems",7),("root","PolicyUnreadable",-1),
        ("root","PolicyUnmatched",0),("root","Observations",23),("root","extra",None),
        ("fault","entry",None),("fault","manifest",None),("fault","remove",None),("fault","duplicate",None),
        ("fault","counter",None),("fault","position",None),("fault","link",None)
    ]:
        clone=json.loads(initial)
        cab=clone["CABIntelligence"]
        note=cab["ExclusionTrail"]
        rows=note["Rows"]
        if section=="root":note[key]=bad
        elif section=="fault":
            if key=="entry":cab["ExclusionEvidence"][rows[0]["EntryIndex"]-1]["Effective"]="Unknown"
            if key=="manifest":
                next(x for x in cab["Manifest"]["Files"] if x["File"]=="MPRegistry.txt")["Sha256"]="c"*64
            if key=="remove":
                rows.pop(0)
                note["Observations"]-=1
            if key=="position":rows[1]["ItemIndex"]=rows[0]["ItemIndex"]
            if key=="link":cab["ChangeHistory"][0]["Field"]="New"
        else:next(x for x in rows if x["Kind"]==section)[key]=bad
        payload=json.dumps(clone)
        if key=="duplicate":payload=payload.replace('"EntryIndex":','"EntryIndex": 3, "EntryIndex":',1)
        if key=="counter":payload=payload.replace('"EntryCount": 7,','"EntryCount": 7.0,',1)
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":payload.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid exclusion trail")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(root / "exclusion-trail.json")
    expect(page.locator("#run option")).to_have_count(2)
    for mode in ("list","owner","stores","history","extra","index","line","absent","incomplete","more","label","deleted","number"):
        clone=json.loads(initial)
        cab=clone["CABIntelligence"]
        note=cab["ExclusionTrail"]
        links=note["Rows"]
        item=cab["ExclusionEvidence"][links[0]["EntryIndex"]-1]
        if mode=="list":note["Lists"][0]["Items"]=10
        if mode=="owner":item["ListConfiguredBy"]="Origin_MDM"
        if mode=="stores":item["RegistryStores"]=""
        if mode=="history":item["HistoricalEvidence"]=""
        if mode=="extra":note["Lists"][0]["extra"]=1
        if mode=="index":next(r for r in links if r["Kind"]=="Policy overlap")["ItemIndex"]=10
        if mode=="line":next(r for r in links if r["Kind"]=="Registry value")["Line"]=2147483647
        if mode=="absent":note["Lists"].pop()
        if mode=="incomplete":note["Lists"][0]["Unreadable"]=1
        if mode=="more":note["Lists"][0]["PolicyIndex"]=3
        if mode=="label":links[0]["EntryLabel"]="Origin_MDM"
        if mode=="deleted":
            note["Rows"]=[r for r in links if r["Kind"]!="5007 new"]
            note["Observations"]-=1
        payload=json.dumps(clone)
        if mode=="number":payload=payload.replace('"Matched": 2,','"Matched": 2.0,',1)
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":payload.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid exclusion trail")
        expect(page.locator("#run option")).to_have_count(2)
    for count,variant in enumerate(("single","empty","limited"),3):
        page.locator("#files").set_input_files(root / ("exclusion-"+variant+".json"))
        expect(page.locator("#run option")).to_have_count(count)
    page.goto((root / "origins.html").as_uri())
    page.get_by_role("button",name="Setting origins",exact=True).click()
    expect(page.locator("h1")).to_have_text("Setting origins")
    origin_table=page.get_by_role("table",name="Reported setting sources",exact=True)
    policy_table=page.get_by_role("table",name="Recorded policy values",exact=True)
    trace_table=page.get_by_role("table",name="Configuration trace",exact=True)
    expect(origin_table.locator("tbody tr")).to_have_count(11)
    expect(policy_table.locator("tbody tr")).to_have_count(12)
    expect(trace_table.locator("tbody tr")).to_have_count(11)
    origin_dialog=page.locator("#detail")
    origin_table.get_by_role("button",name="ExampleMode",exact=True).click()
    expect(origin_dialog).to_contain_text("Self reference")
    expect(origin_dialog).to_contain_text("Origin_MDM")
    expect(origin_dialog).to_contain_text("Flag_FromConfig")
    expect(origin_dialog).not_to_contain_text("private-")
    page.keyboard.press("Escape")
    page.get_by_label("Reference state",exact=True).select_option("Linked")
    expect(origin_table.locator("tbody tr")).to_have_count(2)
    origin_table.get_by_role("button",name="LateSetting",exact=True).click()
    origin_dialog.get_by_role("button",name="Open referenced setting",exact=True).click()
    expect(origin_dialog.get_by_role("heading",level=2)).to_contain_text("ExampleMode")
    page.keyboard.press("Escape")
    page.get_by_label("Policy result",exact=True).select_option("Different")
    expect(policy_table.locator("tbody tr")).to_have_count(2)
    expect(policy_table).to_contain_text("TextNumeric")
    expect(policy_table).not_to_contain_text("LateSetting")
    page.get_by_label("Trace label type",exact=True).select_option("Withheld")
    expect(trace_table.locator("tbody tr")).to_have_count(3)
    expect(page.locator("main")).not_to_contain_text("private-")
    initial=(root / "origins.json").read_text(encoding="utf-8-sig")
    for section,index,key,bad in [
        ("Rows",0,"ImpactState","Linked"),("Rows",0,"OriginMatch","Different"),
        ("Rows",1,"ImpactIndex",2),("Rows",4,"Record",4),("Rows",0,"Different",2),("Rows",0,"Compared",3),
        ("Rows",0,"PolicyCount",0),("Rows",0,"MdmFlip",True),("Rows",0,"TraceState","Invalid"),
        ("Policies",1,"Comparison","Same"),("Policies",2,"Value","0"),("Policies",1,"ProcessField",0),
        ("Policies",1,"Value","1"),("Policies",1,"Position",1),("Policies",1,"Kind","Boolean"),
        ("Policies",3,"SettingIndex",1),("Policies",4,"Origin","untrusted"),("Policies",4,"Value","0"),
        ("Trace",1,"Token","invalid"),("Trace",1,"SettingIndex",2),("Trace",2,"Position",1),
        ("root",0,"File","other.json"),("root",0,"Sha256","a"*64),("root",0,"Limited",True),
        ("settings",0,"Value",0),("settings",0,"SourceHash","b"*64),("duplicate",0,"Different",9)
    ]:
        clone=json.loads(initial)
        origins=clone["CABIntelligence"]["SettingOrigins"]
        if section=="root":origins[key]=bad
        elif section=="settings":clone["CABIntelligence"]["Settings"][index][key]=bad
        elif section!="duplicate":origins[section][index][key]=bad
        content=json.dumps(clone)
        if section=="duplicate":content=content.replace('"Different":','"Different": 9, "Different":',1)
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":content.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid setting origins")
        expect(page.locator("#run option")).to_have_count(0)
    for mode in ("limited","scoped","numeric","count","null","extra","trace","row","root","range"):
        variant={"limited":"origins-limited","scoped":"origins-scoped","numeric":"origins-number"}.get(mode,"origins")
        sample=json.loads((root/(variant+".json")).read_text(encoding="utf-8-sig"))
        cab=sample["CABIntelligence"]
        note=cab["SettingOrigins"]
        if mode=="limited":cab["Settings"][0]["SourceHash"]="f"*64
        if mode=="scoped":cab["Settings"][0]["Projection"]="Scalar"
        if mode=="extra":note["Policies"][0]["proc"]="untrusted additional value"
        if mode=="row":note["Rows"][0]["more"]=1
        if mode=="trace":note["Trace"][0]["more"]=1
        if mode=="root":note["more"]=1
        if mode=="range":cab["Settings"][0]["Value"]=9007199254740992
        if mode=="null":
            cab["Manifest"]=None
            sample.pop("SupportBundle")
            sample["ReportMetadata"]["Kind"]="Audit"
        payload=json.dumps(sample)
        if mode=="count":payload=payload.replace('"SettingIndex": 1,','"SettingIndex": 1.0,',1)
        if mode=="numeric":
            payload=re.sub(r'("Value": )1(?:\.0)?,',r'\g<1>1.000000000000000001,',payload,count=1)
            assert "1.000000000000000001" in payload
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":payload.encode()})
        expect(page.locator("#message")).to_contain_text("Invalid setting origins")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(root / "origins.json")
    expect(page.locator("#run option")).to_have_count(2)
    for i,variant in enumerate(("origins-number","origins-limited","origins-scoped"),3):
        page.locator("#files").set_input_files(root / (variant+".json"))
        expect(page.locator("#run option")).to_have_count(i)
    page.goto((root / "registry-single.html").as_uri())
    registry=page.get_by_role("table",name="Registry values",exact=True)
    expect(registry).to_be_visible()
    expect(registry).to_contain_text("18446744073709551615")
    expect(page.locator("main")).not_to_contain_text("956705")
    page.goto((root / "registry.html").as_uri())
    page.get_by_role("button",name="Registry stores",exact=True).click()
    expect(registry.locator("tbody tr")).to_have_count(15)
    page.get_by_label("Value comparison",exact=True).select_option("Differs")
    expect(registry.locator("tbody tr")).to_have_count(1)
    registry.get_by_text("ScanAvgCPULoadFactor",exact=True).click()
    dialog=page.locator("dialog")
    expect(dialog).to_contain_text("Origin_Policy")
    expect(dialog).to_contain_text("MPSupportEffectiveConfig.json")
    expect(dialog).to_contain_text("30")
    expect(dialog).to_contain_text("40")
    picker=page.get_by_label("Choose matching registry export",exact=True)
    picker.set_input_files({"name":"wrong.txt","mimeType":"text/plain","buffer":b"wrong log"})
    expect(dialog).to_contain_text("Digest mismatch")
    picker.set_input_files(str(root / "registry-example.txt"))
    expect(dialog).to_contain_text("Source digest matches.")
    expect(dialog.locator("pre")).to_contain_text("30 (0X1e)")
    expect(dialog.locator("pre")).not_to_contain_text("Interval")
    page.keyboard.press("Escape")
    page.get_by_role("table",name="Registry summary",exact=True).get_by_text("MDM policy",exact=True).click()
    expect(page.get_by_label("Value comparison",exact=True)).to_have_value("")
    expect(page.get_by_label("Registry store",exact=True)).to_have_value("MDM policy")
    expect(registry.locator("tbody tr")).to_have_count(1)
    expect(registry).to_contain_text("Agrees")
    page.get_by_label("Registry store",exact=True).select_option("")
    page.get_by_label("Value state",exact=True).select_option("Withheld")
    registry.get_by_text("Network",exact=True).click()
    expect(dialog).not_to_contain_text("credential.pem")
    expect(dialog.locator("input[type=file]")).to_have_count(0)
    page.keyboard.press("Escape")
    page.locator("#files").set_input_files(str(root / "registry.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    for i,k,v in [(0,"SettingIndex",2),(0,"Effective","3"),(0,"Name","Password"),(0,"Comparison","Differs"),
                    (14,"Key","Another key"),(1,"Line",4),(6,"Value","18446744073709551616"),(14,"Value",30),
                    (2,"Value","secret"),(10,"Type","unknown"),(2,"SourceId",0),(19,"Name","Value")]:
        page.reload()
        old=json.loads((root / "registry.json").read_text(encoding="utf-8-sig"))
        old["SupportBundle"]["Registry"]["Values"][i][k]=v
        page.locator("#files").set_input_files({"name":"altered.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid registry index")
    for version in ("archive","current","backup"):
        page.reload()
        page.locator("#files").set_input_files(str(root / ("registry-"+version+".json")))
        expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    for item in ("source","issues","hash","path","removed","limit","broken","markers","hive","budget","long"):
        page.reload()
        old=json.loads((root / "registry.json").read_text(encoding="utf-8-sig"))
        new=old["SupportBundle"]["Registry"]
        if item=="source": new["Sources"][0]["Sha256"]="0"*64
        if item=="issues": new["Sources"][0]["WarningLines"]=1
        if item=="hash": old["CABIntelligence"]["Settings"][0]["SourceHash"]="1"*64
        if item=="path": old["CABIntelligence"]["Settings"][0]["File"]="other"
        if item=="removed": new["Values"].pop()
        if item=="limit": new["Sources"][0]["LongLines"]=0
        if item=="long": new["Sources"][0]["LongLines"]=new["Sources"][0]["Lines"]
        if item=="broken": new["Sources"][0]["Malformed"]=new["Sources"][0]["Lines"]-1
        if item=="markers": new["Sources"][0]["Ignored"]=new["Sources"][0]["Lines"]-new["Sources"][0]["Attempts"]
        if item=="hive": new["Values"][-2]["Key"]=r"Software\Demo"
        if item=="budget":
            new["Sources"][0].update(Status="Sampled",Limit="Combined line limit")
            for x in new["Values"]:
                if x["Comparison"] not in ("Hidden","Outside policy"): x.update(Comparison="Multiple logs",SettingIndex=None,Effective=None)
        page.locator("#files").set_input_files({"name":"altered.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid registry index")
    page.goto((root / "service-logs.html").as_uri())
    page.get_by_role("button", name="Service logs", exact=True).click()
    services=page.get_by_role("table", name="Service records", exact=True)
    expect(services.locator("tbody tr")).to_have_count(15)
    page.get_by_label("Service record type",exact=True).select_option("Process impact")
    expect(services.locator("tbody tr")).to_have_count(1)
    expect(services).to_contain_text("Impact=8")
    services.get_by_text("Process impact",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("04:05:06.123456789Z")
    picker=page.get_by_label("Choose matching service log",exact=True)
    picker.set_input_files({"name":"wrong.log","mimeType":"text/plain","buffer":b"not this source"})
    expect(page.locator("dialog")).to_contain_text("Digest mismatch")
    picker.set_input_files(str(root / "service-example.log"))
    expect(page.locator("dialog")).to_contain_text("Source digest matches.")
    expect(page.locator("dialog pre")).to_contain_text("ProcessImageName:")
    page.keyboard.press("Escape")
    expect(page.locator("main")).not_to_contain_text("private-value")
    page.get_by_label("Service record type",exact=True).select_option("Low fidelity command")
    services.get_by_text("Low fidelity command",exact=True).click()
    page.get_by_label("Choose matching service log",exact=True).set_input_files(str(root / "service-example.log"))
    expect(page.locator("dialog")).to_contain_text("Source digest matches.")
    expect(page.locator("dialog pre")).to_contain_text("[line withheld]")
    expect(page.locator("dialog pre")).not_to_contain_text("private-value")
    page.keyboard.press("Escape")
    page.get_by_label("Service record type",exact=True).select_option("")
    page.get_by_label("Service clock",exact=True).select_option("Offset")
    expect(services.locator("tbody tr")).to_have_count(2)
    expect(services).to_contain_text("2024-02-29 03:45:02Z")
    page.get_by_role("table",name="Service categories",exact=True).get_by_text("Dynamic signature",exact=True).click()
    expect(services.locator("tbody tr")).to_have_count(5)
    expect(page.get_by_label("Service clock",exact=True)).to_have_value("")
    expect(page.get_by_label("Service record type",exact=True)).to_have_value("Dynamic signature")
    expect(page.get_by_role("table",name="Service log sources",exact=True)).to_contain_text("Duplicate")
    page.goto((root / "service-log.html").as_uri())
    expect(page.locator("h1")).to_have_text("Service logs")
    page.locator("#files").set_input_files(str(root / "service-typed.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    expect(services).to_contain_text("NTFSInstanceCacheHits=34")
    page.reload()
    page.locator("#files").set_input_files(str(root / "service-clocks.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    expect(services).to_contain_text("2024-02-29 04:04:04+01:00")
    expect(services).to_contain_text("2024-02-29 03:04:04Z")
    expect(services.locator("tbody tr")).to_have_count(4)
    for group,key,value in (
        ("Entries",1,"2"),("Entries",2,"1025"),("Entries",3,"Altered"),
        ("Entries",4,"1900-02-29 00:00:00Z"),("Entries",4,"2026-03-08 10:11:12+15:01"),
        ("Entries",5,"Malformed"),("Entries",6,"Count=1"),("Entries",6,"BootMs=KEY"),
        ("Sources","Malformed",0),("Sources","Sha256","A"*64),("Groups","Records",0),
        ("Groups","FirstLine",4),("Groups","Zoned",0)):
        page.reload()
        old=json.loads((root / "service-log.json").read_text(encoding="utf-8-sig"))
        index=old["SupportBundle"]["ServiceLogs"]
        if group=="Entries":
            parts=index[group][0].split("|")
            parts[key]=value
            index[group][0]="|".join(parts)
        else:
            index[group][0][key]=value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid service logs")
    for remaining in (1,2):
        page.reload()
        old=json.loads((root / "service-members.json").read_text(encoding="utf-8-sig"))
        index=old["SupportBundle"]["ServiceLogs"]
        index["Sources"]=index["Sources"][:remaining]
        index["Entries"]=[r for r in index["Entries"] if r.startswith("1|")]
        index["Groups"]=[r for r in index["Groups"] if r["SourceId"]==1]
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid service logs")
    for mode in ("typed","incomplete","crowded","cache"):
        page.reload()
        old=json.loads((root / "service-log.json").read_text(encoding="utf-8-sig"))
        rows=old["SupportBundle"]["ServiceLogs"]["Entries"]
        i=next((j for j,x in enumerate(rows) if "|Behavior telemetry|" in x),0) if mode=="crowded" else -1
        parts=rows[i].split("|")
        if mode=="cache":
            i=next(j for j,x in enumerate(rows) if "|Real-time performance|" in x)
            parts=rows[i].split("|")
            parts[6]="NTFSInstanceCacheHits=34"
        elif mode=="incomplete":
            parts[4]="2025-01-01 01:00:00Z"
        else:
            parts[6]="Pid=7 Session=0 Level=3" if mode=="crowded" else "Pid=123"
        rows[i]="|".join(parts)
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid service logs")
    page.goto((root / "service-preview.html").as_uri())
    page.get_by_role("table",name="Service records",exact=True).get_by_text("Resource scan",exact=True).click()
    page.get_by_label("Choose matching service log",exact=True).set_input_files(str(root / "service-preview.log"))
    expect(page.locator("dialog")).to_contain_text("Showing a limited excerpt.")
    expect(page.locator("dialog pre")).not_to_contain_text("1001    End Scan")
    page.keyboard.press("Escape")
    check_damaged_source(page, root)
    page.goto((root / "cmd-attempts.html").as_uri())
    page.get_by_role("button", name="Command logs", exact=True).click()
    cmd = page.get_by_role("table", name="Recorded commands", exact=True)
    expect(cmd.locator("tbody tr")).to_have_count(12)
    page.get_by_label("Command severity",exact=True).select_option("Error")
    expect(cmd.locator("tbody tr")).to_have_count(3)
    expect(page.locator("main")).not_to_contain_text("DEADBEEF")
    cmd.get_by_text("SignatureUpdate", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("0x80070005")
    expect(page.locator("dialog")).to_contain_text("MpCmdRun-System.log")
    expect(page.locator("dialog")).to_contain_text("AccessKey")
    expect(page.locator("dialog")).not_to_contain_text("Secret Folder")
    reader = page.get_by_label("Choose matching command log",exact=True)
    reader.set_input_files({"name":"incorrect.log","mimeType":"text/plain","buffer":b"incorrect"})
    expect(page.locator("dialog")).to_contain_text("Digest mismatch")
    reader.set_input_files(str(root / "cmd-example.log"))
    expect(page.locator("dialog")).to_contain_text("Source digest matches")
    expect(page.locator("dialog")).to_contain_text("update failed with hr=")
    expect(page.locator("dialog")).not_to_contain_text("DEADBEEF")
    expect(page.locator("dialog")).not_to_contain_text("Secret Folder")
    page.keyboard.press("Escape")
    page.get_by_label("Command severity",exact=True).select_option("")
    page.get_by_label("Clock interpretation",exact=True).select_option("Reversed")
    expect(cmd.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Signal assignment",exact=True).select_option("Outside command")
    markers = page.get_by_role("table",name="Command signals",exact=True)
    expect(markers.locator("tbody tr")).to_have_count(1)
    expect(markers).to_contain_text("0x80000042")
    page.goto((root / "cmd-single.html").as_uri())
    expect(page.locator("h1")).to_have_text("Command logs")
    page.locator("#files").set_input_files(str(root / "cmd-deep.json"))
    expect(page.locator("main")).to_contain_text("b"*130+"/MpCmdRun.log")
    expect(page.locator("main")).not_to_contain_text("DEADBEEF")
    for group, key, wrong in (("Attempts","DetailLines",0), ("Attempts","DetailLines",5),
                             ("Warning","Code","0x00000000"), ("Signals","Code","0x00000000"),
                             ("Attempts","Options","AccessKey test"), ("Attempts","Id",12),
                             ("Attempts","Level","Information"), ("Signals","Line",3),
                             ("Signals","AttemptId",1), ("Attempts","EndLine",121),
                             ("Sources","Lines",0), ("Sources","Sha256","A"*64),
                             ("Attempts","Start","2025-01-01 01:01:00Z"), ("Attempts","ReturnCode",None),
                             ("Attempts","FirstCode","0xDEADBEEF"), ("Summary","WithMarkers",123)):
        page.reload()
        old = json.loads((root / "cmd-single.json").read_text(encoding="utf-8-sig"))
        cab = old["CABIntelligence"]
        source = (cab["MpCmdRunLogs"] if group=="Summary" else cab["CommandHistory"]["Signals"][3]
                  if group=="Warning" else cab["CommandHistory"][group][0])
        source[key] = wrong
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid command history")
    page.goto((root / "cmd-history.html").as_uri())
    commands = page.get_by_role("table", name="Defender command history")
    expect(commands.locator("tbody tr")).to_have_count(7)
    page.get_by_label("Command copies", exact=True).select_option("Backup")
    expect(commands.locator("tbody tr")).to_have_count(3)
    commands.get_by_text("Intelligence update", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("MpCmdRun-System.log.bak")
    expect(page.locator("dialog")).to_contain_text("First marker line")
    expect(page.locator("dialog")).not_to_contain_text("PrivateArgument")
    page.keyboard.press("Escape")
    page.goto((root / "validation.html").as_uri())
    expect(page.get_by_role("heading", name="Windows validation")).to_be_visible()
    expect(page.get_by_role("table", name="Generated workload").locator("tbody tr")).to_have_count(2)
    expect(page.get_by_role("table", name="Trace timing")).to_contain_text("<script>testInput=123</script>")
    expect(page.locator("script")).to_have_count(0)
    expect(page.locator("main")).to_contain_text("Saved replay")
    expect(page.locator("main")).to_contain_text("No new test file created")
    expect(page.get_by_role("link", name="Inspect the linked events")).to_have_attribute("href", "eicar/report.html")
    page.goto((root / "mdatp-stats.html").as_uri())
    expect(page.locator("h1")).to_have_text("Activity sources")
    expect(page.locator("nav")).not_to_contain_text("Exclusions")
    expect(page.locator("main")).not_to_contain_text("Unknown duration")
    groups = page.get_by_role("table", name="Ranked sources", exact=True)
    records = page.get_by_role("table", name="Source records", exact=True)
    expect(groups.locator("tbody tr")).to_have_count(2)
    expect(groups).to_contain_text("78.5%")
    expect(records.locator("tbody tr")).to_have_count(5)
    groups.get_by_text("/devteam/Bin/builder", exact=True).click()
    expect(records.locator("tbody tr")).to_have_count(2)
    expect(records).to_contain_text("87,012")
    page.get_by_role("button", name="All sources", exact=True).click()
    expect(records.locator("tbody tr")).to_have_count(5)
    records.get_by_text("87,012", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("/devteam/Bin/builder")
    page.keyboard.press("Escape")
    page.goto((root / "mdatp-text.html").as_uri())
    expect(records).to_contain_text("2.500123 ms")
    page.goto((root / "mdatp-hotFiles.html").as_uri())
    expect(page.locator("main")).to_contain_text("File events")
    expect(page.locator("main")).to_contain_text("895")
    expect(records).to_contain_text("Notify")
    page.goto((root / "mdatp-hotExecutables.html").as_uri())
    expect(page.locator("main")).to_contain_text("Executable events")
    page.goto((root / "mdatp-redacted.html").as_uri())
    expect(groups).to_contain_text("Origin 01")
    expect(groups).to_contain_text("Origin 02")
    expect(page.locator("main")).not_to_contain_text("builder")
    expect(records).to_have_count(0)
    page.goto((root / "linux-ebpf.html").as_uri())
    expect(page.locator("main")).to_contain_text("eBPF initiators")
    expect(page.locator("main")).to_contain_text("independent")
    expect(page.locator("main")).not_to_contain_text("authorization and notification")
    linux_groups = page.get_by_role("table", name="Ranked sources", exact=True)
    linux_rows = page.get_by_role("table", name="Source records", exact=True)
    sys_groups = page.get_by_role("table", name="Ranked syscall IDs", exact=True)
    sys_rows = page.get_by_role("table", name="Syscall records", exact=True)
    expect(linux_groups.locator("tbody tr")).to_have_count(2)
    expect(linux_groups).to_contain_text("85%")
    expect(sys_groups.locator("tbody tr")).to_have_count(2)
    expect(sys_groups).to_contain_text("80%")
    expect(sys_rows.locator("tbody tr")).to_have_count(5)
    expect(linux_rows).to_contain_text("/private-work/tools : 52")
    expect(linux_rows).not_to_contain_text("Notify")
    linux_groups.get_by_text("/private-work/data sync (deleted)", exact=True).click()
    expect(linux_rows.locator("tbody tr")).to_have_count(2)
    expect(sys_rows.locator("tbody tr")).to_have_count(5)
    sys_groups.get_by_role("button", name="80", exact=True).click()
    expect(sys_rows.locator("tbody tr")).to_have_count(2)
    expect(linux_rows.locator("tbody tr")).to_have_count(2)
    with page.expect_download() as downloaded_syscalls:
        sys_rows.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with open(downloaded_syscalls.value.path(), encoding="utf-8-sig", newline="") as src:
        syscall_csv = list(csv.DictReader(src))
    assert [(r["Syscall ID"], r["Count"], r["Line"]) for r in syscall_csv] == [("80", "6000", "8"), ("80", "2000", "12")]
    page.get_by_role("button", name="All syscall IDs", exact=True).click()
    expect(sys_rows.locator("tbody tr")).to_have_count(5)
    sys_groups.get_by_role("button", name="0", exact=True).click()
    expect(sys_rows.locator("tbody tr")).to_have_count(1)
    page.goto((root / "linux-files.html").as_uri())
    listed = page.get_by_role("table", name="Event coverage", exact=True)
    expect(listed).to_contain_text("77.3333")
    expect(listed).to_contain_text("200")
    expect(listed).to_contain_text("72")
    expect(linux_rows).not_to_contain_text("Auth")
    expect(linux_rows).to_contain_text("Line")
    page.goto((root / "linux-structured.html").as_uri())
    expect(linux_rows).to_contain_text("Auth")
    expect(listed).to_contain_text("1,192")
    for original, fields in [
        ("linux-ebpf", [("SyscallCount", 1000), ("SourceCount", 2), ("Metric", "File events"), ("InputKind", "unknown"),
                        ("Rows.1.Source", "/other/renamed"), ("Groups.0.Rows", 1), ("Groups.1.SharePct", 100),
                        ("SyscallRows.0.Id", "80"), ("SyscallRows.0.Line", 6), ("SyscallGroups.1.Id", 80),
                        ("SyscallGroups.1.Count", 9), ("Groups.0.Count", [850]), ("SyscallRows.0.Count", -2),
                        ("SyscallIdCount", True), ("SyscallGroups.0.SharePct", 85), ("DurationMs", 900), ("Rows.0.Auth", 50)]),
        ("linux-files", [("ReportedEvents", 1111), ("ListedPct", 99), ("RemainingEvents", 2), ("ReportedSeconds", -1),
                         ("Rows.0.Notify", 5), ("DeclaredSources", 1), ("ReportedRate", "77.3333")]),
        ("linux-structured", [("Rows.0.Auth", 9), ("Rows.0.PidCount", -1), ("InputKind", "Hot text")])
    ]:
        for field, value in fields:
            item = json.loads((root / (original + ".json")).read_text(encoding="utf-8-sig"))
            keys = field.split(".")
            target = item["Mdatp"]
            for key in keys[:-1]:
                target = target[int(key) if key.isdigit() else key]
            target[keys[-1]] = value
            page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(item).encode()})
            expect(page.locator("#message")).to_be_visible()
            expect(page.locator("#message")).to_contain_text("Invalid mdatp")
    def linux_input(basename="linux-ebpf"):
        return json.loads((root / (basename + ".json")).read_text(encoding="utf-8-sig"))
    def drop_linux(data, good=False):
        page.locator("#files").set_input_files({"name":"reader.json","mimeType":"application/json","buffer":json.dumps(data).encode()})
        if not good:
            expect(page.locator("#message")).to_be_visible()
            expect(page.locator("#message")).to_contain_text("Invalid mdatp")
    changed = linux_input()
    changed["Mdatp"]["syscallRows"] = changed["Mdatp"].pop("SyscallRows")
    drop_linux(changed)
    changed = linux_input("linux-files")
    changed["Mdatp"]["Metric"] = "Executable events"
    drop_linux(changed)
    changed = linux_input("linux-structured")
    changed["Mdatp"]["Rows"][0]["Source"] = "/a|/b"
    changed["Mdatp"]["Groups"][0].update(Source="/b", Identity="Path|/a")
    drop_linux(changed)
    changed = linux_input("mdatp-stats")
    del changed["Mdatp"]["InputKind"]
    for row in changed["Mdatp"]["Rows"]:
        del row["Line"]
    changed["Mdatp"]["Count"] = 999999
    drop_linux(changed)
    changed["Mdatp"]["Count"] = 200
    drop_linux(changed, True)
    expect(linux_groups).to_contain_text("78.5%")
    precise = linux_input("mdatp-text")
    precise_data = precise["Mdatp"]
    record = dict(precise_data["Rows"][0], Count=1, Source="/many/timed", Identity="Path", DurationMs=0.1)
    precise_data.update(Count=20001, RowCount=20001, TimedRows=20001, SourceCount=1, DurationMs=1050576,
             Groups=[dict(Source=record["Source"], Identity="Path", Rows=20001, Count=20001, DurationMs=1050576, SharePct=100)],
             Rows=[dict(record, Row=i+1) for i in range(20001)])
    precise_data["Rows"][0]["DurationMs"] = 1048576
    drop_linux(precise, True)
    expect(linux_groups).to_contain_text("/many/timed", timeout=15000)
    precise_data["DurationMs"] += 0.1
    drop_linux(precise)
    page.locator("#files").set_input_files(str(root / "linux-ebpf.json"))
    expect(sys_groups).to_contain_text("80%")
    expect(page.locator("#message")).not_to_be_visible()
    page.goto((root / "linux-hidden.html").as_uri())
    page.get_by_label("Active report", exact=True).select_option("0")
    expect(sys_groups).to_contain_text("80%")
    expect(linux_groups).to_contain_text("Origin 01")
    expect(sys_rows).to_have_count(0)
    expect(linux_rows).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("/private-work")
    page.goto((root / "linux-session.html").as_uri())
    session_table = page.get_by_role("table", name="Session checks", exact=True)
    expect(session_table.locator("tbody tr")).to_have_count(12)
    for result in ["Imported", "Invalid", "Failed", "Unsupported", "Empty", "debug"]:
        expect(session_table).to_contain_text(result)
    expect(page.locator("main")).to_contain_text("7 of 12 checks imported")
    session_choice = page.get_by_label("Session measurement", exact=True)
    expect(session_choice.locator("option")).to_have_count(6)
    expect(session_choice).to_have_value("1")
    session_groups = page.get_by_role("table", name="Ranked sources", exact=True)
    session_calls = page.get_by_role("table", name="Ranked syscall IDs", exact=True)
    expect(session_groups).to_contain_text("/private/path & space")
    session_choice.select_option("2")
    expect(session_groups).to_contain_text("2.500123 ms")
    session_table.get_by_role("button", name="eBPF", exact=True).click()
    expect(session_choice).to_have_value("6")
    expect(session_groups).to_contain_text("/private/check</pre><script>")
    expect(session_calls).to_contain_text("14")
    assert page.evaluate("window.injected") is None
    with page.expect_download() as downloaded_check:
        session_calls.locator("xpath=ancestor::section[1]").get_by_role("button", name="CSV", exact=True).click()
    with open(downloaded_check.value.path(), encoding="utf-8-sig", newline="") as src:
        check_csv = list(csv.DictReader(src))
    assert [(r["Step"], r["Syscall ID"], r["Count"]) for r in check_csv] == [("6", "40", "14"), ("6", "0", "7")]
    session_choice.select_option("12")
    expect(page.get_by_role("table", name="Event coverage")).to_contain_text("8")
    expect(session_calls).to_have_count(0)
    for field, new in [("Step", 14), ("Check", "RTP text"), ("Captured", "2026-02-29 12:00:00"),
                       ("Level", "debug"), ("Status", "Invalid"), ("Data", None)]:
        session = json.loads((root / "linux-session.json").read_text(encoding="utf-8-sig"))
        session["Mdatp"]["Steps"][5][field] = new
        page.locator("#files").set_input_files({"name":"session.json","mimeType":"application/json","buffer":json.dumps(session).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid mdatp")
    page.goto((root / "linux-session-errors.html").as_uri())
    expect(page.locator("main")).to_contain_text("private-session.html")
    expect(page.locator("main")).to_contain_text("SHA-256")
    expect(session_table).to_contain_text("Other")
    expect(session_table).to_contain_text("Failed")
    expect(session_table).to_contain_text("Empty")
    page.goto((root / "linux-session-empty.html").as_uri())
    expect(page.locator("main")).to_contain_text("no usable activity tables")
    expect(session_groups).to_have_count(0)
    page.locator("#files").set_input_files(str(root / "linux-session.json"))
    expect(session_table.locator("tbody tr")).to_have_count(12)
    expect(session_choice).to_have_value("1")
    page.goto((root / "linux-session-hidden.html").as_uri())
    expect(session_table).not_to_contain_text("debug")
    expect(session_table).not_to_contain_text("2025-01-13")
    expect(session_groups).to_contain_text("Origin 01")
    session_choice.select_option("6")
    expect(session_groups).to_contain_text("Origin 01")
    expect(session_calls).to_contain_text("14")
    expect(page.get_by_role("table", name="Syscall records", exact=True)).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("/private")
    page.goto((root / "firewall.html").as_uri())
    expect(page.locator("h1")).to_have_text("Firewall logs")
    expect(page.locator(".metrics")).to_contain_text("12 rejected")
    expect(page.locator("main")).to_contain_text("35 reported lost")
    flow=page.get_by_role("table", name="Traffic records", exact=True)
    fields=flow.locator("xpath=ancestor::section[1]")
    expect(flow.locator("tbody tr")).to_have_count(7)
    expect(flow).to_contain_text("fe80::1%12")
    expect(page.get_by_role("table", name="Log sources", exact=True)).to_contain_text("Duplicate")
    expect(page.get_by_role("table", name="Coverage issues", exact=True)).to_contain_text("INFO-EVENTS-LOST")
    expect(page.get_by_role("table", name="Field history", exact=True)).to_contain_text("GMT")
    flow.get_by_role("button", name="2025-03-16 20:05:20", exact=True).first.click()
    expect(page.locator("dialog")).to_contain_text("sample-private.log")
    expect(page.locator("dialog")).to_contain_text("51012")
    page.keyboard.press("Escape")
    fields.get_by_label("Action",exact=True).select_option("DROP")
    fields.get_by_label("Protocol",exact=True).select_option("UDP")
    fields.get_by_label("Direction",exact=True).select_option("RECEIVE")
    fields.get_by_label("Either address").fill("198.51.100")
    expect(flow.locator("tbody tr")).to_have_count(2)
    fields.get_by_label("Either port").fill("5")
    expect(flow.locator("tbody tr")).to_have_count(0)
    fields.get_by_label("Either port").fill("53")
    fields.get_by_label("Process ID",exact=True).fill("521")
    expect(flow.locator("tbody tr")).to_have_count(2)
    with page.expect_download() as downloaded_flow:
        fields.get_by_role("button", name="CSV", exact=True).click()
    with open(downloaded_flow.value.path(), encoding="utf-8-sig", newline="") as src:
        flow_csv = list(csv.DictReader(src))
    assert [(r["Line"], r["Pid"], r["DestinationPort"]) for r in flow_csv] == [("6", "521", "53"),("10","521","53")]
    fields.get_by_role("button", name="Reset").click()
    fields.get_by_label("Process ID",exact=True).fill("0")
    expect(flow.locator("tbody tr")).to_have_count(2)
    fields.get_by_role("button", name="Reset").click()
    fields.get_by_label("Either address").fill("*")
    expect(flow.locator("tbody tr")).to_have_count(0)
    fields.get_by_role("button", name="Reset").click()
    fields.get_by_label("Either address").fill("FE80::1%12")
    expect(flow.locator("tbody tr")).to_have_count(1)
    fields.get_by_role("button", name="Reset").click()
    for key in ["Coverage","coverage"]:
        firewall=json.loads((root / "firewall.json").read_text(encoding="utf-8-sig"))
        firewall["FirewallLog"][key]={"Files":4,"Records":0,"Gaps":0,"LossMarkers":0,"Reported":0,"Unavailable":0,"Duplicates":0,"Rejected":0}
        page.locator("#files").set_input_files({"name":"fw.json","mimeType":"application/json","buffer":json.dumps(firewall).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid firewall")
    for table, field, value in [("Rows","Timestamp","2026-02-29 12:00:00"),("Rows","Pid",False),("Rows","SourceIp","300.1.1.2"),
        ("Rows","DestinationIp","2001:::1"),("Rows","DestinationPort",65536),("Rows","Line",9),("Rows","LayoutLine",3),
        ("Rows","Direction",None),("Rows","SourceId",2),("Issues","Reported",None),("Issues","Line",6),
        ("Headers","Kind","Bad header"),("Headers","Value","bad"),("Groups","Records",4),("Sources","Status","Parsed"),
        ("Sources","LossMarkers",2),("Sources","File","../source.log"),("Sources","Profiles","Private"),("Sources","Lines",99)]:
        firewall=json.loads((root / "firewall.json").read_text(encoding="utf-8-sig"))
        firewall["FirewallLog"][table][0][field]=value
        page.locator("#files").set_input_files({"name":"fw.json","mimeType":"application/json","buffer":json.dumps(firewall).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid firewall")
    expect(flow.locator("tbody tr")).to_have_count(7)
    page.locator("#files").set_input_files(str(root / "firewall.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    expect(page.locator("#message")).to_be_hidden()
    page.goto((root / "firewall-hidden.html").as_uri())
    expect(page.locator("h1")).to_have_text("Firewall logs")
    expect(page.get_by_role("table", name="Traffic groups")).to_contain_text("ICMPV6")
    expect(page.locator("main")).to_contain_text("35 reported lost")
    expect(flow).to_have_count(0)
    expect(page.locator("main")).not_to_contain_text("sample-private")
    if (root / "firewall-combined.html").is_file():
        page.goto((root / "firewall-combined.html").as_uri())
        expect(page.locator("h1")).to_have_text("Endpoint")
        page.get_by_role("button", name="Firewall logs",exact=True).click()
        expect(flow.locator("tbody tr")).to_have_count(6)
        expect(page.get_by_role("table", name="Log sources",exact=True)).to_contain_text("Domain,Private")
        expect(page.get_by_role("table", name="Log sources",exact=True)).to_contain_text("Unavailable")
        for field in ["FirewallLogGaps","FirewallLogTruncated","Source","Line","Clipped"]:
            firewall=json.loads((root / "firewall-combined.json").read_text(encoding="utf-8-sig"))
            ep=firewall["Endpoint"]
            if field in ["FirewallLogGaps","FirewallLogTruncated"]:
                ep[field]=False
            elif field=="Clipped":
                ep["FirewallLog"].pop()
            else:
                ep["FirewallLog"][0][field]="192.0.2.188" if field=="Source" else 2
            page.locator("#files").set_input_files({"name":"fw.json","mimeType":"application/json","buffer":json.dumps(firewall).encode()})
            expect(page.locator("#message")).to_be_visible()
            expect(page.locator("#message")).to_contain_text("Invalid firewall")
        page.locator("#files").set_input_files(str(root / "firewall-combined.json"))
        expect(page.get_by_label("Active report")).to_have_value("1")
    page.goto((root / "firewall-rules.html").as_uri())
    expect(page.locator("h1")).to_have_text("Endpoint")
    page.get_by_role("button", name="Firewall rules",exact=True).click()
    expect(page.locator("h1")).to_have_text("Firewall rules")
    expect(page.locator("main")).to_contain_text("Incomplete")
    listing=page.get_by_role("table", name="Rule inventory", exact=True)
    rule_panel=listing.locator("xpath=ancestor::section[1]")
    expect(listing).to_contain_text("Client entry")
    expect(listing).to_contain_text("80, 443")
    expect(listing).to_contain_text("Ambiguous")
    expect(page.get_by_role("table", name="Policy reads", exact=True)).to_contain_text("Unavailable")
    pairs=page.get_by_role("table", name="Store comparison", exact=True)
    expect(pairs.locator("tbody tr")).to_have_count(8)
    expect(pairs).to_contain_text("Active only")
    expect(pairs).to_contain_text("RemotePort")
    expect(pairs).to_contain_text("InterfaceAlias")
    g_pair=pairs.locator("tbody tr").filter(has_text="idG")
    expect(g_pair).to_contain_text("RemoteAddress")
    expect(g_pair).to_contain_text("Partial")
    expect(g_pair.locator("td").nth(4)).to_have_text("—")
    pairs.get_by_role("button", name="idA", exact=True).first.click()
    expect(page.locator("dialog")).to_contain_text("Block")
    expect(page.locator("dialog")).to_contain_text("Allow")
    page.keyboard.press("Escape")
    assert page.evaluate("window.injected") is None
    rule_panel.get_by_label("Store",exact=True).select_option("ActiveStore")
    expect(listing.locator("tbody tr")).to_have_count(8)
    rule_panel.get_by_label("Listed profile",exact=True).select_option("Public")
    expect(listing.locator("tbody tr")).to_have_count(0)
    rule_panel.get_by_label("Listed profile",exact=True).select_option("Public + Any")
    expect(listing.locator("tbody tr")).to_have_count(7)
    rule_panel.get_by_label("Listed profile",exact=True).select_option("Private")
    rule_panel.get_by_label("Name or program",exact=True).fill("SAMPLE.EXE")
    rule_panel.get_by_label("Enabled",exact=True).select_option("True")
    rule_panel.get_by_label("Direction",exact=True).select_option("Inbound")
    rule_panel.get_by_label("Action",exact=True).select_option("Block")
    expect(listing.locator("tbody tr")).to_have_count(1)
    listing.get_by_role("button", name="Client entry", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("192.0.2.0/24")
    expect(page.locator("dialog")).to_contain_text("Unavailable")
    page.keyboard.press("Escape")
    with page.expect_download() as downloaded_rules:
        rule_panel.get_by_role("button", name="CSV",exact=True).click()
    with open(downloaded_rules.value.path(),encoding="utf-8-sig",newline="")as src:
        saved_rules=list(csv.DictReader(src))
    assert len(saved_rules)==1 and saved_rules[0]["InstanceId"]=="idA" and saved_rules[0]["ServiceStatus"]=="Unavailable"
    rule_panel.get_by_role("button", name="Reset").click()
    rule_panel.get_by_label("Name or program",exact=True).fill("*")
    expect(listing.locator("tbody tr")).to_have_count(0)
    for fault in ["store","order","extra","unknown","kind","count","label","shape","null","time","copy","manual","marker"]:
        policy=json.loads((root / "firewall-rules.json").read_text(encoding="utf-8-sig"))
        table=policy["FirewallPolicy"]["Tables"][0]
        if fault=="store":table["Store"]="Bad"
        if fault=="order":policy["FirewallPolicy"]["Tables"].reverse()
        if fault=="extra":table["Rows"][0]["Coverage"]="Good"
        if fault=="unknown":table["State"]="Unavailable"
        if fault=="kind":table["Kind"]="Other"
        if fault=="count":table["Count"]=False
        if fault=="label":table["Rows"][0]["DisplayName"]="line\nbreak"
        if fault=="shape":table["Rows"][0]["DisplayName"]=[1]
        if fault=="null":table["Rows"]=None
        if fault=="time":table["ReadUtc"]="2025-02-29 12:00:00"
        if fault=="copy":policy["Endpoint"]["FirewallRules"]=[]
        if fault=="manual":policy["FirewallPolicy"]["Rows"]=[]
        if fault=="marker":del policy["ReportMetadata"]["FirewallRules"]
        page.locator("#files").set_input_files({"name":"fw.json","mimeType":"application/json","buffer":json.dumps(policy).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid firewall policy")
    page.locator("#files").set_input_files(str(root / "firewall-rules.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    expect(page.locator("h1")).to_have_text("Endpoint")
    expect(page.locator("#message")).to_be_hidden()
    page.goto((root / "preferences.html").as_uri())
    expect(page.locator("h1")).to_have_text("Preference history")
    expect(page.locator("main")).to_contain_text("Registry conflict")
    expect(page.locator("main")).to_contain_text("Private")
    preference_changes=page.get_by_role("table",name="Preference comparison",exact=True)
    expect(preference_changes.locator("tbody tr")).to_have_count(6)
    expect(preference_changes).to_contain_text("Order changed")
    expect(preference_changes).to_contain_text("Type changed")
    expect(preference_changes).to_contain_text("Unobserved")
    expect(page.get_by_role("table",name="Observations",exact=True)).to_contain_text("Matches preference")
    preference_changes.get_by_role("button",name="PromptEvidenceCollection",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Enabled")
    expect(page.locator("dialog")).to_contain_text("Disabled")
    page.keyboard.press("Escape")
    section=preference_changes.locator("xpath=ancestor::section[1]")
    section.get_by_label("Change type",exact=True).select_option("Changed")
    expect(preference_changes.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as downloaded_preferences:
        section.get_by_role("button",name="CSV",exact=True).click()
    with open(downloaded_preferences.value.path(),encoding="utf-8-sig",newline="") as src:
        changes=list(csv.DictReader(src))
    assert len(changes)==1 and changes[0]["Name"]=="PromptEvidenceCollection"
    assert changes[0]["BeforeValue"]=="false" and changes[0]["AfterValue"]=="true"
    section.get_by_role("button",name="Reset",exact=True).click()
    expect(section).to_contain_text("of 15")
    section.get_by_label("Search preference comparison").fill("bytes")
    expect(preference_changes.locator("tbody tr")).to_have_count(1)
    expect(preference_changes).to_contain_text("Unchanged")
    field_table=page.get_by_role("table",name="Preference fields",exact=True)
    expect(field_table.locator("xpath=ancestor::section[1]")).to_contain_text("of 28")
    for fault in ["alias","blank","digest","sha","scalar","content","shape","null","name","machine","source","count","version","time","marker","policy","legacy","copy","duplicate"]:
        pref=json.loads((root / "preferences.json").read_text(encoding="utf-8-sig"))
        sample=pref["PreferenceHistory"]["Samples"][1]
        fields={f["Name"]:f for f in sample["Fields"]}
        if fault=="alias":fields["FileList"]["Total"]=3
        if fault=="blank":sample["Fields"]=[]
        if fault=="digest":fields["PromptEvidenceCollection"]["Value"]=False
        if fault=="sha":fields["Zero"]["Digest"]="z"*64
        if fault=="scalar":fields["Bytes"]["Digest"]=fields["Bytes"]["ContentDigest"]=fields["Hidden"]["Digest"]
        if fault=="content":fields["FileList"]["ContentDigest"]=fields["Hidden"]["Digest"]
        if fault=="shape":fields["Hidden"]["Shape"]="Array"
        if fault=="null":fields["Hidden"]["Digest"]=fields["Zero"]["Digest"]
        if fault=="name":fields["Empty"]["Name"]="ZEro"
        if fault=="machine":sample["ComputerName"]="SomethingElse"
        if fault=="source":sample["SourceSha256"]=None
        if fault=="count":fields["Bytes"]["Count"]=0
        if fault=="version":pref["PreferenceHistory"]["Version"]=True
        if fault=="time":sample["StartedMs"]=-1
        if fault=="marker":sample["MarkerTicks"]="01"
        if fault=="policy":sample["HashPolicy"]="True"
        if fault=="legacy":pref["PreferenceHistory"]["Format"]="PowerShell7Guard"
        if fault=="copy":pref["PreferenceHistory"]["Changes"]=[1]
        source=json.dumps(pref)
        if fault=="duplicate":source=source.replace('"HashPolicy":','"hashpolicy":"Absent","HashPolicy":')
        page.locator("#files").set_input_files({"name":"fault.json","mimeType":"application/json","buffer":source.encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid preference history")
    page.locator("#files").set_input_files(str(root / "preferences-legacy.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    expect(page.locator("main")).to_contain_text("Supplied")
    expect(preference_changes.locator("tbody tr")).to_have_count(1)
    page.locator("#files").set_input_files(str(root / "preferences-single.json"))
    expect(page.get_by_label("Active report")).to_have_value("2")
    expect(preference_changes).to_have_count(0)
    expect(page.locator("main")).to_contain_text("second observation")
    expect(page.locator("#message")).to_be_hidden()
    assert page.evaluate("window.injected===undefined")
    page.goto((root / "preference-events.html").as_uri())
    expect(page.locator("h1")).to_have_text("Preference history")
    event_ranges=page.get_by_role("table",name="Event coverage",exact=True)
    expect(event_ranges.locator("tbody tr")).to_have_count(2)
    expect(event_ranges).to_contain_text("IDs only")
    event_view=page.get_by_role("table",name="Preference events",exact=True)
    event_section=event_view.locator("xpath=ancestor::section[1]")
    expect(event_view.locator("tbody tr")).to_have_count(11)
    expect(event_view.locator("tbody tr").first).to_contain_text("Installation started")
    expect(event_view.locator("tbody tr").last).to_contain_text("Installation failed")
    expect(event_view).to_contain_text("KB2267602")
    expect(event_view).to_contain_text("Matches observations")
    event_section.get_by_label("Event ID",exact=True).select_option("5007")
    expect(event_view.locator("tbody tr")).to_have_count(4)
    event_view.locator("tbody tr").first.get_by_role("button").first.click()
    expect(page.locator("dialog")).to_contain_text("PromptEvidenceCollection")
    expect(page.locator("dialog")).to_contain_text("Matches observations")
    page.keyboard.press("Escape")
    with page.expect_download() as downloaded_changes:
        event_section.get_by_role("button",name="CSV",exact=True).click()
    with open(downloaded_changes.value.path(),encoding="utf-8-sig",newline="") as src:
        changes=list(csv.DictReader(src))
    assert len(changes)==4 and changes[0]["BeforeCode"]=="0" and changes[0]["AfterCode"]=="1"
    assert changes[1]["Relation"]=="Differs from observations"
    assert changes[2]["BeforeArea"]=="ASR rule" and changes[2]["BeforeCode"]=="2" and changes[2]["AfterCode"]=="1"
    assert changes[3]["BeforeArea"]=="Exclusions" and not changes[3]["BeforeName"]
    for fault in ["start","bounds","alias","count","state","timestamp","scope","name","value","negative","update","provider","record","side","version","gap","network","family"]:
        pref=json.loads((root / "preference-events.json").read_text(encoding="utf-8-sig"))
        w,u=pref["PreferenceHistory"]["LocalEvents"]
        flag=w["Events"][2]
        if fault=="start":w["From"]=2
        if fault=="bounds":w["Examined"]=8
        if fault=="alias":w["items"]=[]
        if fault=="count":u["Examined"]=3
        if fault=="state":w["State"]="Bookmarks matched"
        if fault=="timestamp":u["Events"][0]["Ticks"]="1"
        if fault=="scope":w["Events"][4]["BeforeSource"]="Server"
        if fault=="name":flag["BeforeName"]="promptevidencecollection"
        if fault=="value":flag["AfterCode"]=2
        if fault=="negative":flag["BeforeCode"]=-1
        if fault=="update":u["Events"][0]["Update"]="KB0000000"
        if fault=="network":u["Events"][0]["Version"]="10.23.45.67"
        if fault=="family":u["Events"][0]["Version"]="4.18.26012.0"
        if fault=="provider":u["Events"][0]["Id"]=2014
        if fault=="record":flag["RecordId"]="109"
        if fault=="side":w["Events"][0]["AfterArea"]="Other"
        if fault=="version":w["Events"][0]["Version"]="v2"
        if fault=="gap":u["State"]="Unavailable"
        page.locator("#files").set_input_files({"name":"fault.json","mimeType":"application/json","buffer":json.dumps(pref).encode()})
        expect(page.locator("#message")).to_be_visible()
        expect(page.locator("#message")).to_contain_text("Invalid preference history")
    page.locator("#files").set_input_files(str(root / "preference-events-gap.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    expect(page.locator("main")).to_contain_text("Incomplete event ranges")
    expect(event_ranges).to_contain_text("Discontinuous")
    expect(event_view.locator("tbody tr")).to_have_count(4)
    expect(page.locator("#message")).to_be_hidden()
    page.goto((root / "stream.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan stream")
    expect(page.locator(".metrics")).to_contain_text("43.75 ms")
    expect(page.locator(".metrics")).to_contain_text("832.5 ms")
    expect(page.locator("main")).to_contain_text("1 lost buffer")
    expect(page.locator(".engine-time")).to_contain_text("37.5%")
    expect(page.locator(".engine-time")).to_contain_text("Kernel 1 s")
    expect(page.locator(".engine-time")).to_contain_text("User 2 s")
    expect(page.locator("main")).to_contain_text("1 unmatched stop")
    expect(page.locator("main")).to_contain_text("1 pending start")
    stream_groups = page.get_by_role("table", name="Request totals")
    expect(stream_groups).to_contain_text("builder.exe")
    expect(page.locator(".stream-key button").first).to_contain_text("builder.exe")
    page.locator(".stream-key button").first.click()
    expect(page.locator("main")).to_contain_text("36 selected")
    page.get_by_role("button", name="Clear selection").click()
    expect(page.locator(".stream-bars button span")).to_have_count(36)
    page.get_by_label("Group requests by").select_option("File")
    expect(stream_groups.locator("tbody tr")).to_have_count(5)
    stream_groups.get_by_text("C:\\Source\\class1.cs", exact=True).click()
    pairs = page.get_by_role("table", name="Completed requests")
    expect(pairs.locator("tbody tr")).to_have_count(8)
    page.get_by_role("button", name="Clear selection").click()
    expect(pairs.locator("tbody tr")).to_have_count(12)
    page.get_by_label("Search completed requests").fill("alert")
    expect(pairs.locator("tbody tr")).to_have_count(1)
    pairs.locator("tbody button").first.click()
    expect(page.locator("dialog")).to_contain_text("2026-03-02T03:04:05.2022501Z")
    expect(page.locator("dialog")).to_contain_text("12,500")
    expect(page.locator("main img,dialog img")).to_have_count(0)
    page.keyboard.press("Escape")
    page.get_by_label("Search completed requests").fill("")
    page.get_by_role("group", name="Timeline metric").get_by_role("button", name="Requests").click()
    page.locator(".stream-bars button").first.click()
    expect(pairs.locator("tbody tr")).to_have_count(1)
    expect(pairs).to_contain_text("alert")
    page.get_by_role("button", name="Clear selection").click()
    page.get_by_role("button", name="Trace details").click()
    expect(page.locator("dialog")).to_contain_text("A" * 64)
    page.keyboard.press("Escape")
    # A share folder keeps its server and share in the treemap and in the requests it opens.
    # A redacted page refuses added files and hides the depth, so this runs on the full page.
    shares = json.loads((root / "stream.json").read_text(encoding="utf-8-sig"))
    for request in shares["TraceStream"]["Rows"]:
        request["Path"] = "\\\\fs01\\builds\\out\\obj\\a.obj"
    page.locator("#files").set_input_files({"name": "shares.json", "mimeType": "application/json",
                                           "buffer": json.dumps(shares).encode()})
    expect(page.get_by_label("Active report")).to_have_value("1")
    page.locator("nav").get_by_text("Treemap", exact=True).click()
    page.get_by_label("Group by").select_option("Folder")
    page.get_by_label("Folder depth").select_option("2")
    expect(page.locator(".tile")).to_have_count(1)
    expect(page.locator(".tile").first).to_have_attribute("title", re.compile(r"^\\\\fs01\\builds\\out\\obj "))
    page.locator(".tile").first.click()
    page.get_by_role("button", name="View in scan stream").click()
    expect(page.locator("main")).to_contain_text("36 selected")
    expect(stream_groups.locator("tbody tr").first).to_contain_text("\\\\fs01\\builds\\out\\obj")
    expect(pairs.locator("tbody tr").first).to_be_visible()
    page.goto((root / "stream-redacted.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan stream")
    expect(page.locator("main")).not_to_contain_text("builder.exe")
    expect(page.locator("main")).not_to_contain_text("2026-03-02")
    expect(page.locator(".meta")).to_contain_text("retained span")
    expect(page.locator(".meta")).not_to_contain_text("recording")
    expect(page.locator("#load")).to_be_hidden()
    expect(stream_groups).to_contain_text("Process 01")
    page.get_by_label("Search completed requests").fill("File 01")
    expect(pairs).to_contain_text("File 01")
    expect(pairs).not_to_contain_text("UTC")
    page.get_by_label("Group requests by").select_option("Extension")
    expect(stream_groups).to_contain_text("Extension 01")
    page.locator("nav").get_by_text("Treemap", exact=True).click()
    expect(page.locator(".tile").first).to_contain_text("Process 01")
    page.locator(".tile").first.click()
    expect(page.locator("dialog")).to_contain_text("Request time")
    page.get_by_role("button", name="View in scan stream").click()
    expect(page.locator("main")).to_contain_text("36 selected")
    expect(page.locator("main")).not_to_contain_text("builder.exe")
    # The fixture ages while the suite runs, so each path gets a copy with its own snapshot time.
    live_stream = (root / "stream-live.html").read_text(encoding="utf-8-sig")
    assert len(re.findall(r'"SnapshotMs":\d+', live_stream)) == 1
    stream_status = page.locator(".stream-status .run-times")
    pause_stream = page.get_by_role("button", name="Pause live updates", exact=True)
    resume_stream = page.get_by_role("button", name="Resume live updates", exact=True)
    reload_stream = page.get_by_role("button", name="Reload", exact=True)
    snapshot_now = page.evaluate("Date.now()")
    for live_copy, live_snapshot in (("stream-live-current.html", snapshot_now), ("stream-live-expired.html", snapshot_now - 3600000)):
        (root / live_copy).write_text(re.sub(r'"SnapshotMs":\d+', f'"SnapshotMs":{live_snapshot}', live_stream), encoding="utf-8")
    page.goto((root / "stream-live-current.html").as_uri())
    expect(stream_status).to_contain_text("every 5 s")
    expect(pause_stream).to_be_visible()
    expect(reload_stream).to_have_count(0)
    page.get_by_label("Search completed requests").fill("alert")
    expect(stream_status).to_contain_text("Live updates paused")
    expect(resume_stream).to_be_visible()
    expect(pause_stream).to_have_count(0)
    page.goto((root / "stream-live-expired.html").as_uri())
    expect(stream_status).to_contain_text("Live snapshot expired")
    expect(reload_stream).to_be_visible()
    expect(pause_stream).to_have_count(0)
    expect(resume_stream).to_have_count(0)
    page.locator("#files").set_input_files(str(root / "stream.json"))
    expect(page.locator("h1")).to_have_text("Scan stream")
    expect(page.get_by_label("Active report")).to_be_visible()
    invalid_stream = json.loads((root / "stream.json").read_text(encoding="utf-8-sig"))
    invalid_stream["TraceStream"]["Rows"][0]["DurationTicks"] = -1
    page.locator("#files").set_input_files({"name": "invalid.json", "mimeType": "application/json",
                                           "buffer": json.dumps(invalid_stream).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid TraceStream")
    expect(page.locator("#run option")).to_have_count(2)
    for field in ("BusyMs", "OverlapMs", "P95Ms", "Peak", "RetainedMs", "SpanMs", "EndUtc", "StartUtc"):
        impossible = json.loads((root / "stream.json").read_text(encoding="utf-8-sig"))
        item = impossible["TraceStream"]
        if field in ("StartUtc", "EndUtc"):
            item["Rows"][0][field] = item["Rows"][0][field][:-2] + "9Z"
        else:
            item[field] += 1
        page.locator("#files").set_input_files({"name": "invalid.json", "mimeType": "application/json",
                                               "buffer": json.dumps(impossible).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid TraceStream")
        expect(page.locator("#run option")).to_have_count(2)
    page.goto((root / "stream-live.html").as_uri())
    page.evaluate("""() => {
        const sample = JSON.parse(document.querySelector('#report-data').textContent).Reports[0]
        Date.now = () => sample.TraceStream.SnapshotMs
    }""")
    page.locator("nav").get_by_text("Scan stream", exact=True).click()
    toggle = page.get_by_role("button", name="Pause live updates")
    if toggle.count():
        toggle.click()
    expect(page.get_by_role("button", name="Resume live updates")).to_be_visible()
    page.locator("nav").get_by_text("Resources", exact=True).click()
    expect(page.get_by_role("button", name="Resume live updates")).to_be_visible()
    page.locator("nav").get_by_text("Scan stream", exact=True).click()
    expect(page.get_by_role("button", name="Resume live updates")).to_be_visible()
    page.goto((root / "stream-whole.html").as_uri())
    expect(pairs).to_contain_text("test.dat")
    short_utc = json.loads((root / "stream-whole.json").read_text(encoding="utf-8-sig"))
    at = short_utc["TraceStream"]["Rows"][0]
    at["StartUtc"] = "2026-03-02T03:04:05Z"
    at["EndUtc"] = "2026-03-02T03:04:05.001Z"
    page.locator("#files").set_input_files({"name": "utc.json", "mimeType": "application/json",
                                           "buffer": json.dumps(short_utc).encode()})
    expect(page.locator("#run option")).to_have_count(2)
    impossible = json.loads((root / "stream-empty.json").read_text(encoding="utf-8-sig"))
    impossible["TraceStream"]["TotalMs"] = 1000
    page.locator("#files").set_input_files({"name": "empty.json", "mimeType": "application/json",
                                           "buffer": json.dumps(impossible).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid TraceStream")
    expect(page.locator("#run option")).to_have_count(2)
    page.goto((root / "io.html").as_uri())
    expect(page.locator("h1")).to_have_text("File I/O latency")
    expect(page.locator("main")).to_contain_text("559 µs")
    expect(page.locator("main")).to_contain_text("388 µs above reference")
    io_groups = page.get_by_role("table", name="Latency by group", exact=True)
    ops = page.get_by_role("table", name="File operations", exact=True)
    expect(ops.locator("tbody tr")).to_have_count(7)
    expect(io_groups.locator("tbody tr")).to_have_count(3)
    expect(ops).to_contain_text("0xC0000001")
    page.get_by_role("button", name="Capture details").click()
    expect(page.locator("dialog")).to_contain_text("private-description")
    expect(page.locator("dialog")).to_contain_text("25%")
    expect(page.locator("dialog")).not_to_contain_text("never-export")
    page.keyboard.press("Escape")
    page.get_by_label("Group operations by").select_option("Extension")
    expect(io_groups.locator("tbody tr")).to_have_count(2)
    io_groups.get_by_text(".obj", exact=True).click()
    expect(ops.locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("433 µs")
    page.get_by_label("Outcome class").select_option("Error")
    expect(ops.locator("tbody tr")).to_have_count(1)
    with page.expect_download() as save:
        page.locator(".panel").filter(has=ops).get_by_text("CSV", exact=True).click()
    exported = list(csv.DictReader(io.StringIO(save.value.path().read_text(encoding="utf-8-sig"))))
    assert len(exported)==1 and exported[0]["Latency (µs)"]=="300" and exported[0]["Operation"]=="Write"
    page.get_by_role("button", name="All operations").click()
    expect(ops.locator("tbody tr")).to_have_count(7)
    page.get_by_role("button", name="100–999 µs", exact=False).first.click()
    expect(ops.locator("tbody tr")).to_have_count(1)
    page.get_by_role("button", name="All operations").click()
    page.get_by_role("button", name="Create 0", exact=True).click()
    expect(ops.locator("tbody tr")).to_have_count(1)
    expect(ops).to_contain_text("Create")
    page.get_by_role("button", name="All operations").click()
    for field in ("total", "duration", "status", "group", "ratio","time","clock","verified","ratioCount","level","filters","path"):
        bad = json.loads((root / "io.json").read_text(encoding="utf-8-sig"))
        t = bad["IoTrace"]
        if field == "total":
            t["Summary"]["TotalUs"] = 1
        elif field == "duration":
            t["Rows"][1]["DurationUs"] = -1
        elif field == "status":
            t["Rows"][2]["Status"] = "Success"
        elif field == "group":
            t["Groups"][0]["P95Us"] = 0
        elif field=="time":
            t["Rows"][0]["Utc"]="2026-02-29T10:11:12Z"
        elif field=="clock":
            t["Summary"]["Clock"]="Exact request start"
        elif field=="verified":
            t["Summary"]["ImportedGroups"]=999999
        elif field=="ratioCount":
            t["Groups"][0]["SourceRatio"]=None
        elif field=="level":
            t["Rows"][0]["StatusCode"]=["0x00000000"]
        elif field=="filters":
            t["Filters"][0]["DriverName"]=False
        elif field=="path":
            t["Rows"][0]["Directory"]="wrong"
        else:
            t["Groups"][0]["Ratio"] = 100
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid file operation")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(str(root / "io-after.json"))
    change = page.get_by_role("table", name="Latency comparison", exact=True)
    expect(change).to_contain_text("701")
    expect(change).to_contain_text("263.25")
    page.set_viewport_size({"width":390,"height":844})
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+2")
    page.set_viewport_size({"width":1440,"height":960})
    page.goto((root / "io-redacted.html").as_uri())
    expect(page.locator("main")).not_to_contain_text("Build.exe")
    expect(ops).not_to_contain_text("0xC0000001")
    expect(ops).to_contain_text("Process 01")
    io_groups.locator("tbody tr button").first.click()
    expect(ops.locator("tbody tr")).to_have_count(4)
    page.goto((root / "io-pair.html").as_uri())
    expect(change).to_contain_text("701")
    expect(change).not_to_contain_text("sample")
    page.goto((root / "io-empty.html").as_uri())
    expect(page.locator("main")).to_contain_text("No completed file operations")
    page.locator("#files").set_input_files([str(root/"io.json"),str(root/"io-after.json")])
    page.get_by_label("Active report").select_option("0")
    page.get_by_label("File operation baseline").select_option("1")
    expect(change).to_contain_text("Baseline only")
    for mode in ("io-names.html","io-names-private.html"):
        page.goto((root/mode).as_uri())
        expect(io_groups.locator("tbody tr")).to_have_count(2)
        io_groups.locator("tbody tr button").nth(1).click()
        expect(ops.locator("tbody tr")).to_have_count(2)
        page.get_by_label("Group operations by").select_option("Process")
        expect(io_groups.locator("tbody tr")).to_have_count(3)
    for mode in ("io-variant.html", "io-variant-private.html"):
        page.goto((root/mode).as_uri())
        page.get_by_label("Group operations by").select_option("Process")
        expect(io_groups.locator("tbody tr")).to_have_count(3)
        io_groups.locator("tbody tr button").first.click()
        expect(ops.locator("tbody tr")).to_have_count(1)
        expect(ops).to_contain_text("15 µs")
    page.goto((root/"io-variant.html").as_uri())
    bad=json.loads((root/"io-variant.json").read_text(encoding="utf-8-sig"))
    changed=bad["IoTrace"]
    changed["Rows"][3]["Extension"]=".\u00c4"
    next(g for g in changed["Groups"] if g["Key"]==".\u00e4")["Key"]=".\u00c4"
    page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid file operation")
    for mode in ("io-native.html","io-native-private.html"):
        page.goto((root/mode).as_uri())
        expect(ops.locator("tbody tr")).to_have_count(5)
        expect(page.locator("main")).to_contain_text("12.2 µs active")
        expect(page.locator("main")).to_contain_text("1 µs overlap")
        expect(page.locator("main")).to_contain_text("Peak 2")
        expect(page.locator("main")).to_contain_text("5 of 5")
        page.get_by_role("button", name="Capture details").click()
        expect(page.locator("dialog")).to_contain_text("Session closed")
        if "private" in mode:
            expect(page.locator("dialog")).not_to_contain_text("Project")
            expect(page.locator("dialog")).not_to_contain_text("4900")
        else:
            expect(page.locator("dialog")).to_contain_text("Project")
            expect(page.locator("dialog")).to_contain_text("4900")
        page.keyboard.press("Escape")
        page.get_by_role("button", name="Overlapping operations", exact=True).click()
        expect(ops.locator("tbody tr")).to_have_count(2)
        expect(ops).to_contain_text("Write")
        expect(ops).to_contain_text("Read")
        page.get_by_role("button", name="All operations").click()
        expect(ops.locator("tbody tr")).to_have_count(5)
        page.set_viewport_size({"width":390,"height":844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+2")
        page.set_viewport_size({"width":1440,"height":960})
    page.goto((root / "io-probe.html").as_uri())
    samples=page.get_by_role("table", name="Reference samples", exact=True)
    expect(samples.locator("tbody tr")).to_have_count(11)
    expect(page.get_by_role("table",name="File system filters")).to_contain_text("Driver Name")
    for field in ("closure","pairs","ticks","duration","offset","time","scope","pid","count","start","probe","mean","filter","hidden","summary","digest","cal","swap","vendor","blank","duplicate"):
        bad=json.loads((root / "io-probe.json").read_text(encoding="utf-8-sig"))
        t=bad["IoTrace"]
        c=t["Capture"]
        if field=="closure":
            c["SessionClosed"]=False
        elif field=="pairs":
            c["Pairs"]+=1
        elif field=="ticks":
            c["RetainedTicks"]+=1
        elif field=="duration":
            t["Rows"][1]["DurationTicks"]+=1
        elif field=="offset":
            t["Rows"][2]["OffsetTicks"]-=1
        elif field=="time":
            t["Rows"][1]["Utc"]=t["Rows"][2]["Utc"]
        elif field=="scope":
            c["ScopeRoot"]="D:\\Proj"
        elif field=="pid":
            c["ProcessId"]=100
        elif field=="count":
            c["CapacityDrops"]=-1
        elif field=="start":
            t["Summary"]["CapturedUtc"]="2027-01-01T00:00:00Z"
        elif field=="probe":
            t["Calibration"][0]["CreateUs"]=-1
        elif field=="mean":
            t["Summary"]["CreateUs"]+=1
        elif field=="filter":
            c["FilterStatus"]="Unavailable"
        elif field=="vendor":
            t["Filters"][1]["VendorProduct"]="invented"
        elif field=="blank":
            t["Filters"][0]["DriverName"]=" "
        elif field=="duplicate":
            t["Filters"][1]["DriverName"]=t["Filters"][0]["DriverName"].upper()
        elif field=="hidden":
            t["Summary"]["BaselineSource"]="Supplied"
        elif field=="summary":
            t["Summary"]["Description"]="unexpected"
        elif field=="digest":
            t["Summary"]["SourceHash"]="1"*64
        elif field=="cal":
            del t["Calibration"]
        elif field=="swap":
            t["Calibration"].reverse()
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid file operation")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(str(root / "io-native.json"))
    expect(page.get_by_role("table",name="Latency comparison")).to_contain_text("Both")
    for mode in ("io-joint.html","io-joint-private.html"):
        page.goto((root/mode).as_uri())
        expect(page.locator("main")).to_contain_text("3 operations during scans")
        expect(page.locator("main")).to_contain_text("4.7 µs covered")
        expect(page.locator("main")).to_contain_text("5 intersections")
        scan_table=page.get_by_role("table", name="Scans on the same files", exact=True)
        expect(scan_table.locator("tbody tr")).to_have_count(5)
        page.get_by_label("Scan timing margin").select_option("10")
        expect(page.locator("main")).to_contain_text("0 remain after trimming")
        expect(page.locator("main")).to_contain_text("1 additional with extension")
        page.get_by_role("button", name="Timing-sensitive operations",exact=True).click()
        expect(ops.locator("tbody tr")).to_have_count(4)
        page.get_by_label("Scan timing margin").select_option("0")
        expect(ops.locator("tbody tr")).to_have_count(5)
        page.get_by_role("button", name="Operations during scans", exact=True).click()
        expect(ops.locator("tbody tr")).to_have_count(3)
        page.get_by_role("button", name="All operations").click()
        scan_table.locator("tbody tr button").first.click()
        expect(ops.locator("tbody tr")).to_have_count(2)
        expect(ops).to_contain_text("Write")
        expect(ops).to_contain_text("Read")
        page.get_by_role("button", name="All operations").click()
        page.get_by_role("button", name="Capture details").click()
        expect(page.locator("dialog")).to_contain_text("Scan stream coverage")
        if "private" in mode:
            expect(page.locator("dialog")).not_to_contain_text("Project")
            expect(scan_table).not_to_contain_text("test.obj")
        page.keyboard.press("Escape")
        page.set_viewport_size({"width":390,"height":844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth+2")
        page.set_viewport_size({"width":1440,"height":960})
    page.goto((root / "io-joint.html").as_uri())
    for key in ("link","row","ordinal","clock","length","negative","links","counts","lost","partial","parent","shape","wide","outside","pending","short","missing"):
        bad=json.loads((root / "io-joint.json").read_text(encoding="utf-8-sig"))
        t=bad["IoTrace"]
        if key=="link":
            t["Scans"][0]["FileOrdinal"]=2
        elif key=="row":
            t["Scans"][2]["Operations"]+=1
        elif key=="ordinal":
            t["Overlap"][1]["Ordinal"]+=1
        elif key=="clock":
            t["Scans"][0]["OffsetTicks"]=-9
        elif key=="length":
            t["Scans"][2]["DurationTicks"]=0
        elif key=="negative":
            t["Scans"][0]["DurationTicks"]=-10
        elif key=="links":
            t["Overlap"][0]["OverlapTicks"]+=1
        elif key=="counts":
            t["ScanCoverage"]["Intersections"]-=1
        elif key=="lost":
            t["ScanCoverage"]["LostEvents"]=-1
        elif key=="partial":
            t["ScanCoverage"]["Omitted"]=6
        elif key=="wide":
            t["Scans"][1]["OffsetTicks"]=-390000000
            t["Scans"][4]["OffsetTicks"]=390000000
        elif key=="outside":
            t["Scans"][1]["OffsetTicks"]=-400000000
        elif key=="pending":
            t["ScanCoverage"]["Pending"]=32769
        elif key=="short":
            t["ScanCoverage"]["Omitted"]=1
        elif key=="missing":
            t["ScanCoverage"]["Pairs"]=768
            t["ScanCoverage"]["Omitted"]=1
        elif key=="shape":
            t["Scans"][0]=None
        elif key=="parent":
            del t["ScanCoverage"]
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid file operation")
        expect(page.locator("#run option")).to_have_count(0)
    page.locator("#files").set_input_files(str(root/"io-link-tail.json"))
    expect(page.locator("#run option")).to_have_count(2)
    expect(page.locator("main")).to_contain_text("Some scan events were incomplete")
    page.goto((root/"io-window.html").as_uri())
    expect(page.locator("main")).to_contain_text("Baseline coverage")
    expect(page.locator("main")).to_contain_text("1,000 omitted")
    page.get_by_label("Active report").select_option("0")
    expect(page.locator("main")).to_contain_text("Retained operations")
    expect(page.locator("main")).to_contain_text("Current coverage")
    for mode in ("limit","total","badName"):
        bad=json.loads((root / "io-tail.json").read_text(encoding="utf-8-sig"))
        c=bad["IoTrace"]["Capture"]
        if mode=="limit":
            c["Limit"]=6
        elif mode=="total":
            c["TotalTicks"]=9007199254740991
        else:
            c["InvalidNames"]=-1
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid file operation")
        expect(page.locator("#run option")).to_have_count(2)
    page.goto((root/"io-named-streams.html").as_uri())
    expect(ops.locator("tbody tr")).to_have_count(4)
    expect(ops).to_contain_text("item.dat:details:$DATA")
    page.get_by_role("button", name="Capture details").click()
    expect(page.locator("dialog")).to_contain_text("Explicit stream requests")
    page.keyboard.press("Escape")
    bad=json.loads((root / "io-named-streams.json").read_text(encoding="utf-8-sig"))
    bad["IoTrace"]["Capture"]["StreamRequests"]=3
    page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
    expect(page.locator("#message")).to_contain_text("Invalid file operation")
    page.goto((root/"io-v3.html").as_uri())
    expect(ops.locator("tbody tr")).to_have_count(5)
    expect(page.locator("main")).to_contain_text("Earlier file report")
    for number in [2,3,4,5]:
        bad=json.loads((root / "io-v3.json").read_text(encoding="utf-8-sig"))
        bad["ReportMetadata"]["SchemaVersion"]=number
        if number==3:
            bad["IoTrace"]["Capture"]["InvalidNames"]=0
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid file operation")
    page.goto((root / "watch.html").as_uri())
    expect(page.locator("h1")).to_have_text("Scan history")
    expect(page.locator("main")).to_contain_text("2 windows")
    expect(page.locator("main")).to_contain_text("1 episode")
    chart=page.locator("svg.watch-chart")
    expect(chart).to_be_visible()
    expect(page.locator(".watch-plot .chart-scale span")).to_have_count(3)
    sample_control=page.get_by_role("slider",name="Inspect history sample")
    sample_control.focus()
    page.keyboard.press("Home")
    expect(page.locator(".watch-sample")).to_contain_text("Insufficient")
    page.keyboard.press("End")
    expect(page.locator(".watch-sample")).to_contain_text("High")
    expect(page.locator("main")).to_contain_text("1 measurement has no")
    windows=page.get_by_role("table", name="Recording windows", exact=True)
    ranks=page.get_by_role("table", name="Ranked activity", exact=True)
    cpu_rows=page.get_by_role("table", name="CPU samples", exact=True)
    expect(windows.locator("tbody tr")).to_have_count(2)
    expect(ranks.locator("tbody tr")).to_have_count(2)
    expect(ranks).to_contain_text("AMSI memory scans")
    expect(ranks).to_contain_text("D:\\sample")
    expect(ranks).to_contain_text("9 s")
    page.get_by_label("Folder depth", exact=True).select_option("4")
    expect(ranks.locator("tbody tr")).to_have_count(3)
    ranks.get_by_role("button", name="D:\\sample\\app\\lib", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Window contributions")
    expect(page.locator("dialog")).to_contain_text("4.5 s")
    page.keyboard.press("Escape")
    page.get_by_label("Rank by source").select_option("Process")
    expect(ranks).to_contain_text("Builder.exe")
    expect(ranks).to_contain_text("Unlabelled")
    page.get_by_label("History range").select_option("last")
    expect(ranks.locator("tbody tr")).to_have_count(1)
    expect(ranks).not_to_contain_text("Builder.exe")
    expect(cpu_rows.locator("tbody tr")).to_have_count(8)
    page.get_by_label("Rank by source").select_option("Extension")
    expect(ranks).to_contain_text("(none)")
    page.get_by_label("Range start in seconds").fill("0")
    page.get_by_label("Range end in seconds").fill("35")
    page.get_by_role("button",name="Apply range").click()
    expect(ranks).to_contain_text(".obj")
    expect(windows.locator("tbody tr")).to_have_count(1)
    page.get_by_label("Range end in seconds").fill("-1")
    page.get_by_role("button",name="Apply range").click()
    expect(page.locator("main")).to_contain_text("Choose an ordered range")
    page.get_by_label("History range").select_option("all")
    page.get_by_label("Sample state").select_option("High")
    expect(cpu_rows.locator("tbody tr")).to_have_count(7)
    page.locator("input[aria-label='Search ranked activity']").fill(".obj")
    with page.expect_download() as save:
        ranks.locator("xpath=ancestor::section[1]").get_by_role("button",name="CSV",exact=True).click()
    rows=list(csv.DictReader(io.StringIO(save.value.path().read_text(encoding="utf-8-sig"))))
    assert len(rows)==1 and rows[0]["Item"]==".obj" and float(rows[0]["Scan time (s)"])==4
    page.get_by_role("button",name="History details").click()
    expect(page.locator("dialog")).to_contain_text("Requested recording")
    expect(page.locator("dialog")).to_contain_text("88 s")
    page.keyboard.press("Escape")
    for case in ("chart","mean","peak","ids","label","ticks","samples","sha","overlap","timing","kind","copies","source","series","clock"):
        bad=json.loads((root / "watch.json").read_text(encoding="utf-8-sig"))
        history=bad["WatchHistory"]
        if case=="chart": history["Samples"][5]["State"]="High"
        if case=="mean": history["Windows"][0]["MeanCpu"]=99
        if case=="peak": history["Summary"]["PeakCpu"]=99
        if case=="ids": history["Series"][0]["WindowIds"][0]=9
        if case=="label": history["Series"][0]["Item"]=42
        if case=="ticks": history["Series"][0]["Totals"][0]+=1
        if case=="samples": history["Samples"].pop()
        if case=="sha": history["Sources"][0]["Sha256"]="fake"
        if case=="overlap": history["Summary"]["GapTicks"]-=2
        if case=="timing": history["Windows"][1]["EndUtc"]=history["Windows"][0]["EndUtc"]
        if case=="kind": bad["ReportMetadata"]["Kind"]="History"
        if case=="copies": history["Sources"][0]["Copies"]=100000
        if case=="source": history["Sources"][1]["Rows"]+=2
        if case=="series": history["Series"][0]["Peaks"][0]=999999999
        if case=="clock": history["Samples"][1]["OffsetTicks"]=-30
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid scan history")
    page.locator("#files").set_input_files(str(root / "watch.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    expect(ranks.locator("tbody tr")).to_have_count(2)
    page.goto((root / "watch-redacted.html").as_uri())
    expect(ranks).to_contain_text("Segment")
    expect(page.locator("main")).not_to_contain_text("2026-03")
    expect(page.locator("main")).not_to_contain_text("Builder.exe")
    expect(page.locator("main")).not_to_contain_text("D:\\")
    page.goto((root / "watch-quiet.html").as_uri())
    expect(page.locator("main")).to_contain_text("No CPU journal")
    expect(windows.locator("tbody tr")).to_have_count(1)
    page.goto((root / "watch-overlap.html").as_uri())
    expect(page.locator("main")).to_contain_text("Overlapping windows")
    page.set_viewport_size({"width":390,"height":840})
    expect(chart).to_be_visible()
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth + 1")
    page.set_viewport_size({"width":1440,"height":920})
    for mode in ["watch-mixed.html","watch-mixed-private.html"]:
        page.goto((root / mode).as_uri())
        expect(ranks.locator("tbody tr")).to_have_count(2)
        expect(page.locator("main")).to_contain_text("Overlapping windows in this history account for 30 s")
        page.get_by_label("Folder depth",exact=True).select_option("1")
        expect(ranks.locator("tbody tr")).to_have_count(1)
        expect(ranks).to_contain_text("18 s")
        page.get_by_label("Folder depth",exact=True).select_option("3")
        for dim,folded,exact in [("Path",2,3),("File",1,2),("Extension",1,2),("Process",2,3)]:
            page.get_by_label("Rank by source").select_option(dim)
            page.get_by_label("Name matching").select_option("fold")
            expect(ranks.locator("tbody tr")).to_have_count(folded)
            if dim=="Process":
                expect(ranks).to_contain_text("Unlabelled")
                expect(ranks).to_contain_text("21 s")
            if dim=="Path":
                expect(ranks).to_contain_text("15 s")
            else:
                expect(ranks).to_contain_text("9 s")
            page.get_by_label("Name matching").select_option("exact")
            expect(ranks.locator("tbody tr")).to_have_count(exact)
    page.goto((root / "watch-mixed.html").as_uri())
    page.locator("#files").set_input_files(str(root / "watch-mixed.json"))
    expect(page.get_by_label("Active report")).to_have_value("1")
    page.goto((root / "watch-recovery.html").as_uri())
    page.get_by_label("Sample state").select_option("High")
    expect(cpu_rows.locator("tbody tr")).to_have_count(1)
    preview=(root / "watch-preview.html").read_text(encoding="utf-8-sig")
    # Keep the synthetic preview recent even during a long offline suite.
    import time as clock
    now=int(clock.time()*1000)
    preview=re.sub(r'"SnapshotMs":\d+',f'"SnapshotMs":{now}',preview)
    local_preview=root / "watch-preview-current.html"
    local_preview.write_text(preview,encoding="utf-8")
    page.goto(local_preview.as_uri())
    expect(page.get_by_role("button",name="Pause live updates")).to_be_visible()
    page.get_by_label("Search ranked activity").fill("source")
    expect(page.get_by_role("button",name="Resume live updates")).to_be_visible()
    page.get_by_role("button",name="History details").click()
    expect(page.locator("dialog")).to_contain_text("Duplicate start warnings")
    page.keyboard.press("Escape")
    page.goto((root / "watch-recorded.html").as_uri())
    expect(page.get_by_role("button",name="Pause live updates")).to_have_count(0)
    expect(page.locator("main")).to_contain_text("2 duplicate start warnings")
    expect(page.locator("main")).to_contain_text("Windows recording")
    expect(page.get_by_role("table",name="Recording windows",exact=True)).to_contain_text("BBBBBBBBBB")
    timings = page.get_by_role("table",name="Recording windows",exact=True)
    expect(timings).to_contain_text("Projection")
    expect(timings).not_to_contain_text("Collector")
    mixed = json.loads((root / "watch-recorded.json").read_text(encoding="utf-8-sig"))
    for source_count in (1, 0):
        old = mixed["WatchHistory"]["Windows"][source_count]
        for key in ("TraceHash","TraceBytes","DuplicateStartWarnings","CpuStatus","CpuDrops","CpuTailTicks"):
            old.pop(key, None)
        page.locator("#files").set_input_files({"name":"mixed.json","mimeType":"application/json","buffer":json.dumps(mixed).encode()})
        expect(timings).to_contain_text("Collector")
        if source_count:
            expect(timings).to_contain_text("Projection")
        else:
            expect(timings).not_to_contain_text("Projection")
    for mode in ("hash","trace","warnings","repeat","status","tail"):
        bad=json.loads((root / "watch-recorded.json").read_text(encoding="utf-8-sig"))
        item=bad["WatchHistory"]["Windows"][0]
        if mode=="hash": item["TraceHash"]="not a digest"
        if mode=="trace": item["TraceBytes"]=0
        if mode=="warnings": item["DuplicateStartWarnings"]=-1
        if mode=="repeat": item["TraceHash"]=bad["WatchHistory"]["Windows"][1]["TraceHash"]
        if mode=="status": item["CpuStatus"]="Forged"
        if mode=="tail": item["CpuTailTicks"]=3
        page.locator("#files").set_input_files({"name":"bad.json","mimeType":"application/json","buffer":json.dumps(bad).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid scan history")
    page.goto((root / "watch-budget.html").as_uri())
    expect(page.locator("main")).to_contain_text("CPU sample limit reached")
    expect(page.get_by_role("table",name="Recording windows",exact=True)).to_contain_text("Budget exhausted")
    page.goto((root / "journals.html").as_uri())
    wal=page.get_by_role("table",name="SQLite journals",exact=True)
    expect(wal).to_be_visible()
    page.get_by_label("Journal result",exact=True).select_option("Frame checksum")
    expect(wal.locator("tbody tr")).to_have_count(1)
    wal.get_by_text("frame.db-wal",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Beyond prefix")
    expect(page.locator("dialog")).to_contain_text("frame.db-shm")
    expect(page.locator("dialog")).not_to_contain_text("private-text")
    page.keyboard.press("Escape")
    page.get_by_label("Journal result",exact=True).select_option("")
    page.get_by_label("Index comparison",exact=True).select_option("Earlier commit")
    expect(wal.locator("tbody tr")).to_have_count(1)
    wal.get_by_text("older.db-wal",exact=True).click()
    expect(page.locator("dialog")).to_contain_text("Mapped pages")
    page.keyboard.press("Escape")
    page.locator("#files").set_input_files(str(root / "journals.json"))
    expect(page.get_by_label("Active report",exact=True)).to_be_visible()
    for key,value in (("Commits",9),("UniquePages",5),("PageSize",513),("IndexState","Earlier commit"),
                      ("SourceHash","A"*64),("IndexFile","changed.db-shm"),("IndexHash","F"*64),("Mapped",4),
                      ("TrailingBytes",1),("Bytes",0),("VerifiedFrames",3),("IndexFrame",4),("IndexPages",7),
                      ("Backfill",9),("Frames",50),("State","Unknown format"),("IndexBytes",3),("Lost",0),("UniquePages",4),("Commits",1),
                      ("Drop digest",0),("Manifest",0),("IndexState","Commit mismatch"),
                      ("Shared index",0),("Uncommitted",1),("False limit",0),("Empty",0),("Limit status",0),
                      ("Copied header",0),("Copied length",0),("Boundary",2),("Extra commit",0),("Index pages",1)):
        page.reload()
        old=json.loads((root / "journals.json").read_text(encoding="utf-8-sig"))
        rows=old["SupportBundle"]["Inspection"]["Journals"]
        staged={x["File"]:x for x in old["SupportBundle"]["Files"]}
        manifest={x["File"]:x for x in old["CABIntelligence"]["Manifest"]["Files"]}
        journal={x["SourceFile"]:x for x in rows}
        if key=="Lost": rows.pop()
        elif key=="Shared index": journal["partial.db-wal"]["Backfill"]=value
        elif key=="Index pages": journal["frame.db-wal"]["IndexPages"]=value
        elif key=="Uncommitted": journal["fresh.db-wal"]["Backfill"]=value
        elif key=="Boundary": journal["between.db-wal"]["Backfill"]=value
        elif key=="Extra commit": journal["between.db-wal"]["IndexState"]="Commit mismatch"
        elif key=="Empty": staged["little.db-wal"]["Status"]="Empty"
        elif key=="False limit":
            staged["little.db-wal"].update(Status="Over limit",Sha256=None)
            manifest["little.db-wal"].update(ParserStatus="Over limit",Sha256=None)
            rows[:]=[x for x in rows if x["SourceFile"]!="little.db-wal"]
        elif key=="Limit status": manifest["large.db-wal"]["ParserStatus"]="Metadata only"
        elif key=="Copied length":
            staged["partial.db-shm"]["Bytes"]=manifest["partial.db-shm"]["Bytes"]=65536
            journal["partial.db-wal"]["IndexBytes"]=65536
        elif key=="Copied header":
            journal["partial.db-wal"].update(IndexState="Index checksum",IndexFrame=None,IndexPages=None,Backfill=None,Mapped=None)
        elif key=="Drop digest":
            next(x for x in old["SupportBundle"]["Files"] if x["File"]=="little.db-wal")["Sha256"]=None
            rows[:]=[x for x in rows if x["SourceFile"]!="little.db-wal"]
        elif key=="Manifest":
            next(x for x in old["CABIntelligence"]["Manifest"]["Files"] if x["File"]=="little.db-shm")["Sha256"]=None
        else: next(x for x in rows if x["SourceFile"]=="little.db-wal")[key]=value
        page.locator("#files").set_input_files({"name":"changed.json","mimeType":"application/json","buffer":json.dumps(old).encode()})
        expect(page.locator("#message")).to_contain_text("Invalid journal index")
    page.goto((root / "archive-inspection.html").as_uri())
    index = page.get_by_role("table", name="Deep event index", exact=True)
    expect(index).to_contain_text("Record limit")
    index.get_by_text("trace.etl", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("2025-01-02T03:04:05.0010001Z")
    expect(page.locator("dialog")).to_contain_text("1111111111111111")
    page.keyboard.press("Escape")
    groups = page.get_by_role("table", name="Archive event groups", exact=True)
    expect(groups.locator("tbody tr")).to_have_count(3)
    page.get_by_label("Indexed event level", exact=True).select_option("2")
    expect(groups.locator("tbody tr")).to_have_count(1)
    structure = page.get_by_role("table", name="Archive structures", exact=True)
    page.get_by_label("Structure format", exact=True).select_option("WFP state")
    expect(structure).to_contain_text("Block 1, permit 1")
    expect(page.locator("main")).not_to_contain_text("private-token")
    page.goto((root / "etl-index.html").as_uri())
    trace_table = page.get_by_role("table", name="Trace index", exact=True)
    expect(trace_table.locator("tbody tr")).to_have_count(2)
    page.get_by_label("Trace families", exact=True).select_option("Windows Update")
    expect(trace_table.locator("tbody tr")).to_have_count(1)
    trace_table.get_by_text("Windows Update", exact=True).click()
    expect(page.locator("dialog")).to_contain_text("WindowsUpdate.20250102.123456.123.1.etl")
    expect(page.locator("dialog")).to_contain_text("2025-01-02T03:04:05.0010001Z")
    expect(page.locator("dialog")).to_contain_text("00000000-0000-0000-0000-000000000001 (2)")
    expect(page.locator("dialog")).not_to_contain_text("private-token")
    page.keyboard.press("Escape")
    page.goto((root / "analyzer-connectivity.html").as_uri())
    targets = page.get_by_role("table", name="Recorded connectivity tests")
    expect(targets.locator("tbody tr")).to_have_count(5)
    expect(targets).to_contain_text("No methods")
    expect(targets).to_contain_text("Failures only")
    expect(page.locator("main")).to_contain_text("2 of 5 tests")
    expect(page.locator("main")).not_to_contain_text("secret-test")
    page.get_by_label("Test contexts", exact=True).select_option("System")
    expect(targets.locator("tbody tr")).to_have_count(3)
    targets.locator("tbody tr").filter(has_text="200 recorded").get_by_role("button").click()
    for evidence in ("WPAD", "407", "0x80072ee2", "MDEClientAnalyzer.txt", "Root reported"):
        expect(page.locator("dialog")).to_contain_text(evidence)
    expect(page.locator("dialog")).not_to_contain_text("Failed · 403")
    page.keyboard.press("Escape")
    responses = page.get_by_role("table", name="Proxy method results")
    page.get_by_label("Method outcomes", exact=True).select_option("Failed")
    expect(responses.locator("tbody tr")).to_have_count(6)
    with page.expect_download() as info:
        page.locator(".panel").filter(has=responses).get_by_text("CSV", exact=True).click()
    csv_text = info.value.path().read_text(encoding="utf-8-sig")
    assert len(list(csv.reader(csv_text.splitlines()))) == 7
    assert "0x80072ee2" in csv_text and not re.search(r"https?://|secret-test|private-|user:pass", csv_text)
    certificates = page.get_by_role("table", name="Certificate observations")
    expect(certificates.locator("tbody tr")).to_have_count(6)
    expect(certificates).to_contain_text("Unexpected issuer")
    health = page.get_by_role("table", name="Windows Security Center")
    expect(health.locator("tbody tr")).to_have_count(5)
    expect(health).to_contain_text("Not monitored")
    before = page.viewport_size
    page.set_viewport_size({"width": 375, "height": 720})
    assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
    page.set_viewport_size(before)
    page.goto((root / "analyzer-trace.html").as_uri())
    expect(page.locator("main")).to_contain_text("Defender dropped duplicate start events")
    options = page.get_by_role("table", name="Recorded Analyzer options")
    expect(options).to_contain_text("Processed")
    page.get_by_label("Option coverage", exact=True).select_option("Missing")
    expect(options.locator("tbody tr")).to_have_count(1)
    expect(options).to_contain_text("Network trace")
    page.get_by_label("Option coverage", exact=True).select_option("Processed")
    options.get_by_text("-a", exact=True).click()
    for token in ("merged.etl", "PerfReport.txt", "Replayed", "MDEClientAnalyzer.txt"):
        expect(page.locator("dialog")).to_contain_text(token)
    page.keyboard.press("Escape")
    expect(page.get_by_role("table", name="App packages")).to_contain_text("NeedsRemediation")
    archived = page.get_by_role("table", name="Recorded performance rows")
    expect(archived.locator("tbody tr")).to_have_count(4)
    expect(archived).to_contain_text("32.6501 ms")
    expect(page.get_by_role("table", name="Update references")).to_contain_text("KB5061234")
    expect(page.get_by_role("table", name="Component health")).to_contain_text("Withheld")
    expect(page.locator("main")).not_to_contain_text("do-not-copy")
    page.get_by_role("button", name="Open scan timing", exact=True).click()
    expect(timing).to_contain_text("22 ms")
    for filename, title, evidence in [
        ("exposure", "Exposure", "Update editor"),
        ("review", "Resources", "Case 125"),
        ("support", "Support bundle", "Exclusion provenance"),
        ("cab-findings", "Support bundle", "Support findings"),
        ("generated", "Scan performance", "Generated workload"),
        ("unmatched", "Scan performance", "Generated workload"),
        ("detection", "Endpoint", "Defender detections and responses"),
        ("event-zip", "Support bundle", "Defender detections and responses"),
        ("history", "Resources", "72%"),
        ("fleet", "Fleet", "Invalid or missing report"),
        ("benchmark", "Compare runs", "Workload verification"),
        ("endpoint", "Endpoint", "Example DLP")
    ]:
        page.goto((root / (filename + ".html")).as_uri())
        expect(page.locator("h1")).to_have_text(title)
        expect(page.locator("main")).to_contain_text(evidence)
        if filename == "cab-findings":
            findings = page.get_by_role("table", name="Support findings", exact=True)
            page.get_by_label("Finding priority", exact=True).select_option("Warning")
            expect(findings).not_to_contain_text("BehaviorMonitoringEnabled")
            findings.get_by_text("Defender command logs contain failure markers.", exact=True).click()
            dialog = page.locator("dialog")
            for value in ("0x80070643", "MpCmdRun.log", "Source line", "SHA-256", "later success"):
                expect(dialog).to_contain_text(value)
            expect(dialog).not_to_contain_text("customer.zip")
            page.keyboard.press("Escape")
            page.get_by_label("Search file inventory").fill("MpCmdRun.log")
            inventory = page.get_by_role("table", name="File inventory")
            expect(inventory.locator("tbody tr")).to_have_count(1)
            inventory.get_by_text("MpCmdRun.log", exact=True).click()
            expect(dialog).to_contain_text("SHA-256")
            expect(dialog).to_contain_text("MpCmdRun.FailuresPresent")
            page.keyboard.press("Escape")
            expect(page.get_by_role("table", name="Reader coverage")).to_contain_text("MpCmdRun")
            expect(page.locator("img")).to_have_count(0)
        if filename in ("detection", "event-zip"):
            events = page.get_by_role("table", name="Defender detections and responses")
            expect(events).to_contain_text("EICAR_Test_File")
            expect(events).to_contain_text("1116")
            expect(events).to_contain_text("1117")
            if filename == "detection":
                page.get_by_label("Outcomes", exact=True).select_option("No remediation")
                expect(events.locator("tbody tr")).to_have_count(1)
                expect(events).not_to_contain_text("Protective action recorded")
        if filename == "unmatched":
            expect(page.locator("main")).to_contain_text("Custom scan requested")
            expect(page.locator("main")).to_contain_text("0 of 1 ranked scans matched")
            expect(page.locator("main")).to_contain_text("outside window 1")
        if filename == "generated":
            expect(page.get_by_role("table", name="Generated workload")).to_contain_text("builder.exe")
            expect(page.locator("main")).to_contain_text("1 of 9 ranked scans matched")
        if filename == "exposure":
            page.get_by_label("Severity", exact=True).select_option("Critical")
            expect(page.get_by_role("table", name="Exposure records").locator("tbody tr")).to_have_count(1)
        if filename == "fleet":
            expect(page.locator("#load")).to_be_hidden()
            expect(page.locator("main")).not_to_contain_text("hidden-machine")
        if filename == "support":
            page.get_by_text("Connectivity check", exact=True).click()
            expect(page.locator("dialog")).to_contain_text("Review proxy.")
            expect(page.locator("img")).to_have_count(0)
            page.keyboard.press("Escape")
            page.get_by_label("Evidence states").select_option("Historical only")
            expect(page.get_by_role("table", name="Exclusion provenance")).to_contain_text("build.exe")
            expect(page.locator("main")).to_contain_text("Support snapshot")
            expect(page.get_by_role("table", name="Scenario coverage")).to_contain_text("Networking")
            page.get_by_label("Search recorded analyzer options").fill("-cfa")
            expect(page.get_by_role("table", name="Recorded Analyzer options")).to_contain_text("Controlled folder access")
            page.get_by_label("Signal family", exact=True).select_option("Networking")
            expect(page.get_by_role("table", name="File signals")).to_contain_text("packets 1, captured bytes 4")
            page.get_by_label("Results", exact=True).select_option("Header only")
            expect(page.get_by_role("table", name="File inventory").locator("tbody tr")).to_have_count(2)
            before = page.viewport_size
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            page.set_viewport_size(before)
            page.get_by_text("Open diagnostics", exact=True).click()
            expect(page.locator("main")).to_contain_text("DisableRealtimeMonitoring")
            expect(page.locator("main")).to_contain_text("Configuration changes")
        if filename == "history":
            expect(page.get_by_label("Inspect sample")).to_be_disabled()


def check_host_clock(page, demo):
    """Reports from fi-FI or da-DK hosts before the invariant culture fix used '14.32.18'."""
    page.goto(demo.as_uri())
    colon = json.loads(page.locator("#report-data").text_content())["Reports"][-1]
    clock = re.compile(r"^(\d{4}-\d\d-\d\d) (\d\d):(\d\d):(\d\d)$")
    assert clock.match(colon["ReportMetadata"]["GeneratedAt"])
    assert sum(1 for r in colon["TopScanContexts"] if clock.match(r["StartTimeLocal"])) > 1
    dotted = json.loads(json.dumps(colon))
    dotted["ReportMetadata"]["GeneratedAt"] = clock.sub(r"\1 \2.\3.\4", colon["ReportMetadata"]["GeneratedAt"])
    for row in dotted["TopScanContexts"]:
        row["StartTimeLocal"] = clock.sub(r"\1 \2.\3.\4", row["StartTimeLocal"])
    assert "." in dotted["TopScanContexts"][0]["StartTimeLocal"][11:]
    label = "8 Apr 2026 " + chr(0xB7) + " 14:32:18"

    def load(name, report):
        # Uploads join the open reports, so choose the new one explicitly.
        options = page.get_by_label("Active report", exact=True).locator("option")
        last = options.count()
        page.locator("#files").set_input_files({"name": name, "mimeType": "application/json", "buffer": json.dumps(report).encode()})
        expect(options).to_have_count(last + 1)
        page.get_by_label("Active report", exact=True).select_option(index=last)
        expect(options.nth(last)).to_contain_text(label)
        page.locator("nav").get_by_text("Scan activity", exact=True).click()
        expect(page.locator(".timeline")).to_be_visible()
        bounds = page.locator(".timeline").locator("xpath=following-sibling::div[contains(@class,'line')]")
        return page.locator(".meta").first.inner_text(), bounds.inner_text()

    meta, bounds = load("colon.json", colon)
    expect(page.locator(".meta").first).to_contain_text(label)
    assert re.search(r"\d\d:\d\d:\d\d", bounds), bounds
    assert load("dotted.json", dotted) == (meta, bounds)


def check_view(page, demo, tmp):
    """Search, print, treemap roots and live resources, using edited copies of the demo page."""
    source = demo.read_text(encoding="utf-8-sig")
    start = source.index(">", source.index('id="report-data"')) + 1
    end = source.index("</script>", start)

    def show(name, change):
        model = json.loads(source[start:end])
        model["Reports"], model["Comparison"] = model["Reports"][-1:], None
        change(model, model["Reports"][0])
        data = json.dumps(model).replace("<", "\\u003c")
        path = tmp / name
        path.write_text(source[:start] + data + source[end:], encoding="utf-8")
        page.goto(path.as_uri())

    def section(name):
        page.locator("nav button").filter(has_text=name).click()

    def printing(on):
        page.evaluate("name => window.dispatchEvent(new Event(name))", "beforeprint" if on else "afterprint")

    # Values match, including nested ones without a column. Property names and literals do not.
    def many(model, report):
        row = {**report["PerformanceImpactTable"][0], "Category": "File"}
        report["PerformanceImpactTable"] = [{**row, "Item": "C:\\Sample\\unit%d.obj" % i} for i in range(1200)]
        report["PerformanceImpactTable"][7]["Extra"] = {"Hidden": [None, True, "Nested\\Marker"]}
    show("search.html", many)
    section("Impact explorer")
    impact = page.locator(".panel").first
    search = impact.get_by_role("searchbox")
    for word, count in (("durationms", 0), ("hidden", 0), ("null", 0), ("true", 0), ("nested\\marker", 1), ("unit11.obj", 1)):
        search.fill(word)
        expect(impact.locator("tbody tr")).to_have_count(count)
    search.fill("")

    # An ordinary table prints at most 1,000 rows and says so.
    notice = impact.get_by_text("Use CSV for all filtered rows", exact=False)
    printing(True)
    expect(impact.locator("tbody tr")).to_have_count(1000)
    expect(notice).to_have_text("Print includes the first 1,000 of 1,200 filtered rows. Use CSV for all filtered rows.")
    printing(False)
    expect(impact.locator("tbody tr")).to_have_count(12)
    expect(notice).to_be_hidden()

    # Shares and extended-length prefixes stay in front of the folder segments.
    folders = {
        "\\\\fs01\\builds\\out\\obj\\a.obj": "\\\\fs01\\builds\\out\\obj",
        "\\\\?\\UNC\\fs02\\builds\\out\\obj\\b.obj": "\\\\?\\UNC\\fs02\\builds\\out\\obj",
        "\\\\?\\D:\\work\\obj\\c.obj": "\\\\?\\D:\\work\\obj",
        "E:\\work\\obj\\d.obj": "E:\\work\\obj",
        "\\\\fs03\\share\\e.obj": "\\\\fs03\\share",
    }
    def shares(model, report):
        row = {**report["PerformanceImpactTable"][0], "Category": "File"}
        report["PerformanceImpactTable"] = [{**row, "Item": name} for name in folders]
        report["ExclusionDiscovery"] = {"Source": "Get-MpPreference", "Paths": list(folders.values()),
                                        "Processes": [], "Extensions": []}
    show("shares.html", shares)
    section("Treemap")
    page.get_by_label("Group by").select_option("Folder")
    page.get_by_label("Folder depth").select_option("2")
    groups = page.get_by_role("table", name="Ranked groups").locator("tbody tr")
    expect(groups).to_have_count(len(folders))
    assert set(groups.locator("td:first-child").all_inner_texts()) == set(folders.values())
    assert groups.locator("td:last-child").all_inner_texts() == ["Exact entry"] * len(folders)

    # Filtering or inspecting live readings keeps the page still.
    def live(model, report):
        import time as clock
        model["LiveRefreshSeconds"] = 60
        for key in set(report) - {"ReportMetadata", "ResourceSamples", "ResourceSummary"}:
            del report[key]
        report["PerformanceImpactTable"] = []
        shift = int(clock.time() * 1000) - max(p["AtMs"] for p in report["ResourceSamples"])
        for point in report["ResourceSamples"]:
            point["AtMs"] += shift
    show("live.html", live)
    pause = page.get_by_role("button", name="Pause live updates")
    resume = page.get_by_role("button", name="Resume live updates")
    expect(pause).to_be_visible()
    pause.click()
    expect(resume).to_be_visible()
    page.reload()
    expect(pause).to_be_visible()
    page.get_by_label("Inspect sample").focus()
    expect(resume).to_be_visible()
    expect(page.locator("main")).to_contain_text("Live updates paused")


def check_public_preview(page):
    path = Path(__file__).resolve().parents[1] / "docs" / "demo.html"
    page.goto(path.as_uri())
    expect(page.locator("nav button")).to_have_count(6)
    expect(page.locator("#load")).to_be_hidden()
    model = json.loads(page.locator("#report-data").text_content())
    assert len(model["Reports"]) == 3 and model["Comparison"] is None
    for report in model["Reports"]:
        assert set(report) == {"ReportMetadata", "PerformanceImpactTable", "ExtensionHotspots", "ResourceSamples", "ResourceSummary", "WorkloadMeasurement"}
        meta = report["ReportMetadata"]
        assert meta["Demo"] and meta["Redacted"]
        # The public example should contain no human-readable free text.
        def check_values(value):
            if isinstance(value, dict):
                for v in value.values():
                    check_values(v)
            elif isinstance(value, list):
                for v in value:
                    check_values(v)
            elif isinstance(value, str):
                assert re.fullmatch(r"(Host|Folder|Run|Workload) \d+|(Process|Extension|Scan|File)( \d+)?|HIGH|MEDIUM|LOW", value)
        check_values(report)
    page.locator("nav").get_by_text("Compare runs").first.click()
    expect(page.locator(".comparison")).to_contain_text("+31.58%")


# Windows test runs always write these. Their checks may be skipped elsewhere.
WINDOWS_FIXTURES = ("skipped-events.html", "firewall-combined.html", "firewall-combined.json")
FAILURE_FILES = ("errors.txt", "page.html", "page.png")


def require_fixtures(root, platform=sys.platform):
    if platform != "win32":
        return
    folder = root.parent / "insights"
    missing = [name for name in WINDOWS_FIXTURES if not (folder / name).is_file()]
    if missing:
        raise RuntimeError(f"Missing Windows fixtures in {folder}: {', '.join(missing)}. Run tests/Invoke-OfflineChecks.ps1 first.")


def report_failure(page, errors, requests, folder):
    """Show recorded browser errors even when an earlier check stopped the run."""
    lines = [f"Browser error: {item}" for item in errors] + [f"HTTP request: {item}" for item in requests]
    lines = lines or ["No browser errors or HTTP requests were recorded before the failure."]
    print("\n".join(lines).encode("ascii", "backslashreplace").decode(), file=sys.stderr, flush=True)
    # A broken page must not hide the original failure.
    for step in (lambda: folder.mkdir(parents=True, exist_ok=True),
                 lambda: (folder / "errors.txt").write_text("\n".join(lines) + "\n", encoding="utf-8"),
                 lambda: (folder / "page.html").write_text(page.content(), encoding="utf-8"),
                 lambda: page.screenshot(path=folder / "page.png")):
        try:
            step()
        except Exception as err:
            print(f"Could not save failure evidence ({type(err).__name__}).", file=sys.stderr)


def main():
    if not __debug__:
        raise RuntimeError("Enable Python assertions for the test. Do not use -O or PYTHONOPTIMIZE.")
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", default="chrome")
    parser.add_argument("--demo", type=Path, default=Path("tests/results/demo/DefenderDashboard-Demo.html"))
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--screenshot", type=Path)
    parser.add_argument("--failure-output", type=Path, default=Path("tests/results/browser"),
                        help="Folder for browser errors, page HTML and a screenshot when a check fails")
    args = parser.parse_args()
    if args.fixtures:
        require_fixtures(args.fixtures.resolve())
    for name in FAILURE_FILES:
        (args.failure_output / name).unlink(missing_ok=True)
    errors, requests = [], []
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True, **({"executable_path": args.channel} if Path(args.channel).is_absolute() else {"channel": args.channel}))
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        page.set_default_timeout(5000)
        page.on("pageerror", lambda err: errors.append(str(err)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on("request", lambda r: requests.append(r.url) if r.url.startswith(("http:", "https:")) else None)
        page.context.set_offline(True)
        demo = args.demo.resolve()
        try:
            exercise(page, demo, Path(tmp))
            check_host_clock(page, demo)
            check_view(page, demo, Path(tmp))
            if args.fixtures:
                check_fixtures(page, args.fixtures.resolve())
                insights(page, args.fixtures.resolve())
            check_public_preview(page)
            if args.screenshot:
                page.goto(demo.as_uri())
                expect(page.locator("h1")).to_have_text("Scan performance")
                page.set_viewport_size({"width": 1440, "height": 1200})
                page.screenshot(path=args.screenshot)
            assert not errors, errors
            assert not requests, requests
        except Exception:
            report_failure(page, errors, requests, args.failure_output)
            raise
        browser.close()
    print("Dashboard browser checks passed offline with no HTTP requests or page errors.")


if __name__ == "__main__":
    main()
