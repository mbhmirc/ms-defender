#Requires -Version 5.1
# Verify projected columns and the OOXML package using only PowerShell and .NET.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('book-'+[guid]::NewGuid().ToString('N'))))
$checks=0
function Confirm-Book([bool]$Pass,[string]$Behavior) {
    if (-not $Pass) {throw "Workbook failed for $Behavior"}
    $script:checks++
}
function Read-WorkbookXml([string]$Part) {
    $reader=[IO.StreamReader]::new($archive.GetEntry($Part).Open())
    try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
}
function Read-Sheet([string]$Name) {
    $index=[array]::IndexOf($names,$Name)+1
    if (-not $index) {throw "Missing worksheet $Name"}
    (Read-WorkbookXml "xl/worksheets/sheet$index.xml").worksheet
}
# Preserve record text even when the JSON reader recognizes an ISO date.
$times=@('2026-03-05T12:00:00.1','2026-03-05T12:00:00.300Z','2026-03-05T12:00:00+05:30','2026-03-05T12:00:00.0000000-03:30')
$textProbe=[ordered]@{
    ReportMetadata=@{ComputerName='test';GeneratedAt=$times[2];Kind='Diagnostics';Demo=$true}
    PerformanceImpactTable=@()
    CABIntelligence=@{ScanSkips=@{Groups=@(@{FirstRecorded=$times[0];LastRecorded=$times[1]})}}
    Probe=@{Name=$times[3];Input=@($null,$times,100,'not a date');Enabled=$true}
}
$probe=Join-Path $dir.FullName 'clock.json'
[IO.File]::WriteAllText($probe,($textProbe|ConvertTo-Json -Depth 10))
$reopened=& (Get-Module MSDefender) {param($Path) Read-DefenderReport $Path} $probe
Confirm-Book ($reopened.ReportMetadata.GeneratedAt -is [string] -and $reopened.ReportMetadata.GeneratedAt -ceq $times[2] -and
    $reopened.Probe.Name -is [string] -and $reopened.Probe.Name -ceq $times[3]) 'preserve offsets and original strings'
Confirm-Book ($null -eq $reopened.Probe.Input[0] -and ($reopened.Probe.Input[1] -join ',') -ceq ($times -join ',') -and
    $reopened.Probe.Input[2] -eq 100 -and $reopened.Probe.Input[3] -ceq 'not a date' -and $reopened.Probe.Enabled -is [bool]) 'preserve nested values'
$clockBook=Export-MsDefenderWorkbook -ReportPath $probe -OutputPath (Join-Path $dir.FullName 'clocks.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($clockBook.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $names=@((Read-WorkbookXml 'xl/workbook.xml').workbook.sheets.sheet.name)
    $clockRow=(Read-Sheet SkipGroups).sheetData.row[1]
    $cells=@($clockRow.c|ForEach-Object {$_.InnerText})
    foreach ($literal in $times[0,1,2]) {
        Confirm-Book ($cells -ccontains $literal) 'timestamp stays literal in the workbook'
    }
} finally { $archive.Dispose() }
$stamp='2026-03-05T12:00:00.1234567Z'
$report=[ordered]@{
    ReportMetadata=@{ComputerName='private-host';GeneratedAt=$stamp;Kind='Diagnostics';Demo=$true;RealTimeProtection=$false}
    PerformanceImpactTable=@()
    Endpoint=@{
        Readiness=@{Platform='Windows 11 client';PolicyOwner='Unconfirmed';Checks=@(@{Area='Sensor';State='Reported';NextStep='Review status'})}
        Services=@(@{Name='Sense';State='Running'})
        ASRReview=@{Rules=@(@{Rule='Rule name';RuleId='id';Action='Not reported';Blocked=$null;Audited=0})
            RuleExceptions=@(@{RuleId='id';Value='=SUM(D4)';Index=0})}
        ASRExceptions=@('private-global')
        ControlledFolders=@(@{Kind='ProtectedFolders';Value='private-folder'})
    }
    LoadEvidence=@{Mode='Mixed';MatchedCount=1;CleanupVerified=$true;Matches=@(@{Rank=1;DurationMs=1.2345;OffsetMs=0;File='sample.obj'})
        Helper=@{ThisRun=1;MatchedScans=1}}
    # Test-WorkloadReplay.ps1 covers both replay sheets with a complete joined audit.
    CABIntelligence=@{
        Manifest=@{Files=@(@{File='settings.json';Bytes=13;Sha256=('1'*64);ParserStatus='Analysed'})}
        Findings=@(@{FindingId='Synthetic';NextStep='Review this finding';SourceHash=('1'*64)})
        Settings=@(@{Setting='Example';Source='List provider';Value=$false;SourceHash=('1'*64)})
        ExclusionEvidence=@(@{Type='Paths';Value='private-path';ListConfiguredBy='List provider';EntryConfiguredBy='Other provider'})
    }
    SupportBundle=@{
        Events=@(@{Log='saved.evtx';Channel='Microsoft-Windows-Windows Defender/WHC';Id=1116;Record=200;Timestamp='2026-01-02 04:05:06Z'})
        Files=@(@{File='settings.json';Parser='Settings';Scenario='Settings';Sha256=('1'*64)})
        Options=@(@{Option='-a';Coverage='Processed';Members=@('first.etl','second.txt')})
        Findings=@(@{Check='=4+4';Category='private-check';CheckResult='Displayed only'})
        PerformanceRows=@(@{Category='File';Count=0;DurationMs=0;SourceHash=('2'*64)})
        Packages=@(@{Name='Example';Version='1.20';Status='OK'})
    }
    ResourceSamples=@()
    Reviews=@(@{Owner='private-owner';Ticket='private-ticket';Decision='Review';ReportSha256=('3'*64)})
}
$path=Join-Path $dir.FullName 'book.json'
[IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 15))
$out=Export-MsDefenderWorkbook -ReportPath $path -OutputPath (Join-Path $dir.FullName 'full.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($out.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $names=@((Read-WorkbookXml 'xl/workbook.xml').workbook.sheets.sheet.name)
    Confirm-Book ($names[0] -eq 'Runs' -and @($names | Where-Object { $_ -in 'Exposure','ResourceSummary','PerformanceImpactTable','ResourceSamples','ScanRecords','LinkedEvents' }).Count -eq 0) 'only populated tables'
    $expected='RuntimeChecks','Services','RuleCoverage','RuleExceptions','GlobalASRExceptions','ControlledFolders','LoadEvidence','LoadMatches','SupportFindings','SupportMembers','Settings','ExclusionOrigins','EventHeaders','AnalyzerFiles','AnalyzerOptions','AnalyzerFindings','RecordedPerformance','Packages','Reviews'
    Confirm-Book (@($expected | Where-Object { $_ -notin $names }).Count -eq 0) 'endpoint, acquisition, support, review and Analyzer evidence'
    Confirm-Book ((Read-Sheet EventHeaders).InnerText -match 'saved.evtx.*Microsoft-Windows-Windows Defender/WHC') 'channel and archive are separate'
    $style=Read-WorkbookXml 'xl/styles.xml'
    Confirm-Book ($style.styleSheet.cellXfs.xf.Count -ge 2) 'styles for the header and data'
    foreach ($n in $names) {
        $sheet=Read-Sheet $n
        Confirm-Book ($sheet.sheetData.row[0].c[-1].InnerText -eq 'Input' -and $sheet.sheetData.row[1].c[-1].v -eq '1') "input ordinal on $n"
        Confirm-Book ($sheet.sheetData.row.Count -eq 2 -and $sheet.sheetViews.sheetView.pane.state -eq 'frozen' -and
            $sheet.autoFilter.ref -match '^A1:[A-Z]+2$' -and $sheet.sheetData.row[0].c[0].s -eq '1' -and
            $sheet.GetElementsByTagName('f').Count -eq 0) "frozen, filtered, styled headers and inert data on $n"
    }
    Confirm-Book ((Read-Sheet Runs).InnerText.Contains($stamp)) 'ISO timestamps retain the original precision and zone'
    Confirm-Book ((Read-Sheet RuleExceptions).InnerText.Contains('=SUM(D4)') -and (Read-Sheet AnalyzerFindings).InnerText.Contains('=4+4')) 'literal formula-like strings'
    Confirm-Book ((Read-Sheet AnalyzerOptions).InnerText -match 'first.etl.*second.txt') 'multi-valued cells'
    Confirm-Book ((Read-Sheet ExclusionOrigins).InnerText -match 'List provider.*Other provider') 'separate sources'
    Confirm-Book (@((Read-Sheet Settings).sheetData.row[1].c | Where-Object { $_.t -eq 'b' -and $_.v -eq '0' }).Count -eq 1) 'native boolean false'
    Confirm-Book ((Read-Sheet LoadMatches).sheetData.row[1].c.v -contains '1.2345') 'submillisecond precision'
    Confirm-Book ((Read-Sheet HelperEvidence).sheetData.row[1].c.v -contains '1') 'helper identity'

} finally { $archive.Dispose() }
$paths=@(foreach ($n in 1,2) {
    $source=Join-Path $dir.FullName "same-second-$n.json"
    $inputReport=[ordered]@{
        ReportMetadata=@{ComputerName='Exposure snapshot';GeneratedAt=$stamp;Kind='Exposure'}
        PerformanceImpactTable=@()
        Exposure=@{AsOf="2026-03-0$($n)T11:23:00.1234567Z";Summary=@{Devices=1;Records=1}
            Records=@(@{CVE='CVE-2025-0001';Device='SameHost';Version="$n.0"})}
    }
    [IO.File]::WriteAllText($source,($inputReport|ConvertTo-Json -Depth 10))
    $source
})
$twice=Export-MsDefenderWorkbook -ReportPath $paths -OutputPath (Join-Path $dir.FullName 'identities.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($twice.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $names=@((Read-WorkbookXml 'xl/workbook.xml').workbook.sheets.sheet.name)
    foreach ($tab in 'Runs','ExposureSummary','Exposure') {
        $x=Read-Sheet $tab
        Confirm-Book ($x.sheetData.row[0].c[-1].InnerText -eq 'Input' -and
            $x.sheetData.row[1].c[-1].v -eq '1' -and $x.sheetData.row[2].c[-1].v -eq '2') "unique same-second identities in $tab"
        if ($tab -ne 'Exposure') {
            Confirm-Book ($x.sheetData.row[1].InnerText.Contains('2026-03-01T11:23:00.1234567Z') -and
                $x.sheetData.row[2].InnerText.Contains('2026-03-02T11:23:00.1234567Z')) "preserve exposure collection dates in $tab"
        }
    }
} finally { $archive.Dispose() }
# A bundle outranks the endpoint for activity, even when the requested table
# is missing there. Policy rows can coexist. Include dictionaries and objects.
$sparse=@(
    @{ReportMetadata=@{ComputerName='first'};Endpoint=@{Detections=@(@{Threat='live-one'},@{Threat='live-two'})}},
    @{ReportMetadata=@{ComputerName='middle'};Endpoint=@{Detections=@(@{Threat='ignored'})};SupportBundle=@{Files=@()}},
    [pscustomobject]@{
        ReportMetadata=[pscustomobject]@{ComputerName='last'}
        Endpoint=@{Detections=@(@{Threat='ignored'});MitigationPolicy=@{Settings=@(@{Application='endpoint-a'})}}
        CABIntelligence=@{MitigationPolicy=@{Settings=@(@{Application='bundle-b'})}}
        SupportBundle=[pscustomobject]@{Detections=@(@{Threat='saved'})}
    }
)
$mix=Join-Path $dir.FullName 'sparse.xlsx'
& (Get-Module MSDefender) {
    param($records,$book)
    $null=Write-DefenderWorkbookData -Reports $records -Dest $book
} $sparse $mix
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($mix),[IO.Compression.ZipArchiveMode]::Read)
try {
    $names=@((Read-WorkbookXml 'xl/workbook.xml').workbook.sheets.sheet.name)
    $x=Read-Sheet Detections
    Confirm-Book ($x.sheetData.row.Count -eq 4 -and $x.InnerText -match 'firstlive-one.*firstlive-two.*lastsaved' -and
        $x.InnerText -notmatch 'ignored' -and $x.sheetData.row[3].c[-1].v -eq '3') 'sparse source precedence and identity across input gaps'
    Confirm-Book ((Read-Sheet MitigationSettings).InnerText -match 'lastendpoint-a.*lastbundle-b') 'both policy sources survive sparse projection'
    Confirm-Book ($names -notcontains 'AnalyzerFiles') 'empty collection leaves no placeholder sheet'
} finally { $archive.Dispose() }
$rejected=$false
try { Export-MsDefenderWorkbook -ReportPath $path -OutputPath (Join-Path $dir.FullName 'refused.xlsx') -Redact | Out-Null }
catch { $rejected=$_.Exception.Message -like '*no redacted performance view*' }
Confirm-Book $rejected 'refuse redaction of support and endpoint-only data'
$report.Remove('SupportBundle')
$report.ReportMetadata.Kind='Audit'
[IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 15))
$safe=Export-MsDefenderWorkbook -ReportPath $path -OutputPath (Join-Path $dir.FullName 'safe.xlsx') -Redact
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($safe.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $names=@((Read-WorkbookXml 'xl/workbook.xml').workbook.sheets.sheet.name)
    Confirm-Book ($names.Count -eq 1 -and $names[0] -eq 'Runs') 'redaction cannot revive unapproved tables'
    Confirm-Book ((Read-Sheet Runs).sheetData.row[1].c[-1].v -eq '1') 'redacted input ordinal'
    Confirm-Book ((Read-Sheet Runs).InnerText -notmatch 'private-|2026-03-05|provider|\.etl') 'redacted run identity'
} finally { $archive.Dispose() }
$report.Endpoint.ASRExceptions=@(('z'*32768))
[IO.File]::WriteAllText($path,($report | ConvertTo-Json -Depth 15))
$dest=Join-Path $dir.FullName 'oversize.xlsx'
$count=@(Get-ChildItem -LiteralPath $dir.FullName).Count
$failed=$false
try { Export-MsDefenderWorkbook -ReportPath $path -OutputPath $dest | Out-Null }
catch { $failed=$_.Exception.Message -like '*cell limit*' }
Confirm-Book ($failed -and -not (Test-Path -LiteralPath $dest) -and @(Get-ChildItem -LiteralPath $dir.FullName).Count -eq $count) 'no partial workbook or transient data after rejection'
Write-Host "[PASS] $checks workbook data selection, output safety and compatibility checks."
