"""Optional browser regression test. Run after examples/New-SampleDashboard.ps1."""
import argparse
import csv
import json
import re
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


def insights(page, root):
    root = root.parent / "insights"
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
    page.goto((root / "scan-untimed.html").as_uri())
    page.locator("nav").get_by_text("Scan timing", exact=True).click()
    expect(timing).to_contain_text("2.35 ms")
    expect(page.locator("main")).to_contain_text("No timed scan intervals")
    expect(page.get_by_role("button", name="Apply interval")).to_have_count(0)
    page.goto((root / "linked.html").as_uri())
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
    page.goto((root / "analyzer-trace.html").as_uri())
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--channel", default="chrome")
    parser.add_argument("--demo", type=Path, default=Path("tests/results/demo/DefenderDashboard-Demo.html"))
    parser.add_argument("--fixtures", type=Path)
    parser.add_argument("--screenshot", type=Path)
    args = parser.parse_args()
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
        exercise(page, demo, Path(tmp))
        if args.fixtures:
            check_fixtures(page, args.fixtures.resolve())
            insights(page, args.fixtures.resolve())
        check_public_preview(page)
        if args.screenshot:
            page.goto(demo.as_uri())
            expect(page.locator("h1")).to_have_text("Scan performance")
            page.set_viewport_size({"width": 1440, "height": 1200})
            page.screenshot(path=args.screenshot)
        browser.close()
    assert not errors, errors
    assert not requests, requests
    print("Dashboard browser checks passed offline with no HTTP requests or page errors.")


if __name__ == "__main__":
    main()
