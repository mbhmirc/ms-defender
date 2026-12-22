#Requires -Version 5.1
# Ranking and distribution checks use only synthetic exports.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('ranks-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Check-Ranking([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Ranking check failed for $Name"}
    $script:checks++
}
$sample=[ordered]@{
    meta=@{
        tool='DefenderLens';version='1.0';hostname='Fixture';username='private-user';sessionId='private-session'
        appName='Sandbox Editor';description='Synthetic </script><img src=x> test';recordedAt='2026-03-10 12:00:00'
        osVersion='Windows';mdeVersion='Example';etlSizeMB=0.25;topN=100
    }
    topFiles=@(
        @{Path='D:\Demo\write.obj';Count='3';TotalDuration=100.0;AverageDuration=33.33;MinDuration=8.0;MedianDuration=32.0;MaxDuration=60.0}
        @{Path='D:\Demo\small.obj';Count='1';TotalDuration=20.0}
        @{Path='D:\Demo\other.tmp';Count='2';TotalDuration=50.0}
        @{Path='D:\Demo\tied.dll';Count='2';TotalDuration=50.0}
        @{Path='D:\Demo\unknown.dll';Count='0';TotalDuration=0.0}
    )
    topExtensions=@{Extension='obj';Count='4';TotalDuration=120.0}
    topProcesses=@(@{ProcessPath='C:\Tools\editor.exe';Count='1';TotalDuration=1.5},
        @{ProcessPath='C:\Tools\build.exe';Count='2';TotalDuration=0.76})
    topScans=@(foreach ($i in 1..220) {
        @{Duration=if ($i -eq 1){100.0}else{0.25};StartTime='01/02/2026 10:02:03';EndTime='01/02/2026 10:02:04'
            ProcessPath='C:\Tools\editor.exe';ProcessId='21';Path=if($i -eq 220){'D:\Demo\write.obj'}else{"D:\Demo\item$i.tmp"}
            Reason=if($i -eq 220){'Unique reason'}else{'Example'};ScanType='RealTimeScan';SkipReason='Not skipped'}
    })
}
function New-RankFixture($Data,[string]$Name='example.json') {
    $location=Join-Path $dir $Name
    $Data | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $location -Encoding utf8
    $location
}
$sample.topProcesses[1].ProcessPath='C:\Tools\run-worker'
$sample.topScans[214].Remove('ProcessId')
$sample.topScans[214].Remove('Path')
$source=New-RankFixture $sample
$argsCommon=@{Path=$source;Format='DefenderLens';OutputPath=$dir;TopN=6}
$default=Import-MsDefenderPerformanceReport @argsCommon
$body=[IO.File]::ReadAllText($default.JsonReport)
$r=$body|ConvertFrom-Json
$files=@($r.PerformanceImpactTable|Where-Object Category -eq 'File')
Check-Ranking ((($files|ForEach-Object {$_.Rank}) -join ',') -eq '1,4,2,2,5') 'ranks are by duration, ties share a rank, output order is retained'
Check-Ranking (($files.RelativeBand -join ',') -eq 'HIGH,LOW,MEDIUM,MEDIUM,LOW') 'relative thresholds are strictly above 20 and 50 percent'
Check-Ranking ($files[0].Impact -eq 'LOW' -and $files[0].PeakPercent -eq 100 -and $files[1].PeakPercent -eq 20) 'absolute impact remains independent'
Check-Ranking ([math]::Abs($files[0].ListedPercent-10000/220) -lt 0.000001 -and
    [math]::Abs($files[2].CumulativePercent-20000/220) -lt 0.000001 -and
    $files[2].CumulativePercent -eq $files[3].CumulativePercent) 'shares and cumulative percentages include tied totals'
Check-Ranking ($files[0].MinMs -eq 8 -and $files[0].MedianMs -eq 32 -and $files[0].MaxMs -eq 60 -and
    $files[0].ReportedMeanMs -eq 33.33 -and $null -eq $files[1].MinMs) 'retain supplied distribution, no inferred minimum'
$processes=@($r.PerformanceImpactTable|Where-Object Category -eq 'Process')
Check-Ranking ($processes[1].RelativeBand -eq 'HIGH' -and $processes[0].Rank -eq 1) 'independent category peak'
Check-Ranking ($r.ScanProfile.Rows.Count -eq 220 -and $r.ScanProfile.Rows[-1].Reason -eq 'Unique reason' -and
    $null -eq $r.ScanProfile.Rows[-1].OffsetMs) 'retain unranked scan reasons without inferring an exact clock'
Check-Ranking ($processes[1].Item -eq 'C:\Tools\run-worker' -and $null -eq $r.ScanProfile.Rows[214].Target -and
    $null -eq $r.ScanProfile.Rows[214].Pid -and $r.ScanProfile.Rows[214].DurationMs -eq 0.25) 'extensionless process path and sparse scan identity'
Check-Ranking ($body -notmatch 'Sandbox Editor|Synthetic|private-session|private-user|01/02/2026') 'default scope omits labels, accounts and unzoned time text'
$expanded=Import-MsDefenderPerformanceReport @argsCommon -IncludeSourceContext
$details=[IO.File]::ReadAllText($expanded.JsonReport)
$data=$details|ConvertFrom-Json
Check-Ranking ($details -notmatch 'private-session|private-user' -and $data.SourceInfo.Context.Application -eq 'Sandbox Editor' -and
    $data.SourceInfo.Context.Description -like 'Synthetic *test' -and $data.SourceInfo.Context.ReportedAt -eq '2026-03-10 12:00:00') 'opt in to collection labels only'
Check-Ranking ($data.ScanProfile.Rows[-1].ReportedStart -eq '01/02/2026 10:02:03' -and $data.ScanProfile.Rows[-1].ReportedEnd -eq '01/02/2026 10:02:04' -and
    $null -eq $data.ScanProfile.BusyMs) 'source clock labels stay separate from timed evidence'
$unmeasured=@{
    meta=$sample.meta
    topScans=@(
        @{Duration=10000.0;Path='D:\Demo\skip.tmp';SkipReason='Optimization'}
        @{Duration=6000.0;Path='D:\Demo\unknown.tmp';SkipReason='unrecognised'}
        @{Duration=900.0;Path='D:\Demo\not-marked.tmp'}
        @{Duration=10.0;Path='D:\Demo\real.tmp';SkipReason='Not skipped'}
    )
}
$excluded=Import-MsDefenderPerformanceReport -Path (New-RankFixture $unmeasured 'skip.json') -Format DefenderLens -OutputPath $dir
$mixed=[IO.File]::ReadAllText($excluded.JsonReport)|ConvertFrom-Json
$measures=$mixed.PerformanceImpactTable
Check-Ranking ($null -eq $mixed.TopScanContexts[0].EstimatedImpact -and
    $null -eq $mixed.TopScanContexts[1].EstimatedImpact -and $null -eq $mixed.TopScanContexts[2].EstimatedImpact -and
    $mixed.TopScanContexts[3].EstimatedImpact -eq 'LOW') 'measured-only absolute impact in context table'
$context=& (Get-Module MSDefender) {
    Get-DefenderTopScanContexts -TopScans @(@{Process='C:\Tools\program.exe';Duration=12345;SkipReason='None'}) -RawTicks
}
Check-Ranking ($context.TargetPath -eq '<unresolved scan target>' -and $context.ProcessPath -eq 'C:\Tools\program.exe') 'a process is not a fallback file target'
Check-Ranking (($measures.ScanState -join ',') -eq 'Skipped,Unknown,Unknown,Measured') 'measurement state propagated to impact rows'
foreach ($row in $measures[0..2]) {
    Check-Ranking ($null -eq $row.Rank -and $null -eq $row.PeakPercent -and $null -eq $row.RelativeBand -and
        $null -eq $row.ListedPercent -and $null -eq $row.Impact) 'unmeasured rows retain evidence without impact'
}
Check-Ranking ($measures[3].Rank -eq 1 -and $measures[3].PeakPercent -eq 100 -and $measures[3].ListedPercent -eq 100 -and
    $measures[3].RelativeBand -eq 'HIGH') 'rank within the measured population'
[IO.File]::Copy($excluded.HtmlReport,(Join-Path $OutputRoot 'ranks-mixed.html'),$true)
[IO.File]::Copy($excluded.JsonReport,(Join-Path $OutputRoot 'ranks-mixed.json'),$true)
$raw=[pscustomobject]@{
    TopPaths=@{Folder='D:\Review';TotalDuration=0;Count=0}
    TopFiles=@{Path='D:\Demo\file.obj';TotalDuration=10005;Count=3;MaxDuration=5000;AverageDuration=3335;MinDuration=1005;MedianDuration=4000}
}
$rawFile=New-RankFixture $raw 'raw.json'
$import=Import-MsDefenderPerformanceReport -Path $rawFile -Format DefenderRaw -OutputPath $dir
$rows=([IO.File]::ReadAllText($import.JsonReport)|ConvertFrom-Json).PerformanceImpactTable
Check-Ranking ($rows[0].MaxMs -eq 0.5 -and $rows[0].MinMs -eq 0.1005 -and $rows[0].ReportedMeanMs -eq 0.3335 -and $rows[0].MedianMs -eq 0.4) 'raw duration statistics in ticks'
Check-Ranking ($rows[1].Rank -eq 1 -and $null -eq $rows[1].PeakPercent -and $null -eq $rows[1].ListedPercent -and $null -eq $rows[1].RelativeBand) 'no relative rating for a zero denominator'
Check-Ranking ($rows[1].Item -eq 'D:\Review') 'folder fallback survives saved path import'
$module=Get-Module MSDefender
$private=& $module { param($report) ConvertTo-RedactedReport $report @{} 1 } $data
$stripped=$private|ConvertTo-Json -Depth 20
Check-Ranking ($stripped -notmatch 'Sandbox Editor|01/02/2026|Unique reason|editor.exe|write.obj' -and
    $private.PerformanceImpactTable[0].Rank -eq 1 -and $private.PerformanceImpactTable[0].MedianMs -eq 32) 'redaction keeps rank numbers only'
foreach ($invalid in @(
    @{MinDuration=110.0},@{MaxDuration=-1},@{AverageDuration='5'},@{MinDuration=19;MedianDuration=8},
    @{MedianDuration=@(1,2)},@{MaxDuration=57;MedianDuration=58},@{MaxDuration=105}
)) {
    $bad=@{meta=$sample.meta;topFiles=(@{Path='D:\folder';Count=3;TotalDuration=100.0}+$invalid)}
    $failed=$false
    try { Import-MsDefenderPerformanceReport -Path (New-RankFixture $bad 'bad.json') -Format DefenderLens -OutputPath $dir|Out-Null }
    catch { $failed=$true }
    Check-Ranking $failed 'malformed distribution rejected'
}
$invalidMeta=@{meta=($sample.meta.Clone());topFiles=$sample.topFiles}
$invalidMeta.meta.appName=@('invalid')
$failed=$false
try { Import-MsDefenderPerformanceReport -Path (New-RankFixture $invalidMeta 'bad.json') -Format DefenderLens -IncludeSourceContext -OutputPath $dir|Out-Null }
catch { $failed=$true }
Check-Ranking $failed 'invalid opt-in label rejected'
[IO.File]::Copy($expanded.HtmlReport,(Join-Path $OutputRoot 'ranks.html'),$true)
[IO.File]::Copy($expanded.JsonReport,(Join-Path $OutputRoot 'ranks.json'),$true)
$book=Export-MsDefenderWorkbook -ReportPath $expanded.JsonReport -OutputPath (Join-Path $dir 'ranks.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    function Read-RankTab([string]$Part) {
        $reader=[IO.StreamReader]::new($zip.GetEntry($Part).Open())
        try { ([xml]$reader.ReadToEnd()) } finally { $reader.Dispose() }
    }
    $tabs=@((Read-RankTab 'xl/workbook.xml').workbook.sheets.sheet.name)
    foreach ($test in @(@('PerformanceImpactTable','ReportedMeanMs'),@('ImportContext','Sandbox Editor'),@('ScanRecords','Unique reason'))) {
        $id=[array]::IndexOf($tabs,$test[0])+1
        Check-Ranking ($id -gt 0 -and (Read-RankTab "xl/worksheets/sheet$id.xml").worksheet.InnerText.Contains($test[1])) "worksheet $($test[0])"
    }
} finally { $zip.Dispose() }
# Run the actual audit ranking loop, including unresolved processes. No capture.
$code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../defender.ps1'))
$start=$code.IndexOf('$script:impactTableRows=@(Get-DefenderImpactTable')
$stop=$code.IndexOf('if ($script:extensionHotspots -and',$start)
$liveRows=& $module {
    param($builder)
    function Get-ImpactColour { param($value) 'Gray' }
    function Truncate { param($value,$limit) $value }
    $perfReport=@{
        TopFiles=@(@{Path='a';TotalDuration=10000;Count=1;MinDuration=10000},@{Path='b';TotalDuration=40000;Count=0;MinDuration=40000})
        TopProcesses=@(@{TotalDuration=1000000;Count=2147483648L},@{ProcessPath='known';TotalDuration=100000})
        TopScans=@(@{Path='skip';Duration=110000000;SkipReason='Optimization'})
    }
    try {
        . ([scriptblock]::Create($builder)) 6>$null
        $script:impactTableRows
    } finally { Remove-Variable -Name impactTableRows -Scope Script }
} $code.Substring($start,$stop-$start)
Check-Ranking ($liveRows[0].Rank -eq 2 -and $liveRows[1].MinMs -eq 4 -and $liveRows[1].Duration -like '4*ms') 'same statistical model for live audit and replay'
Check-Ranking ($liveRows[4].ScanState -eq 'Skipped' -and $null -eq $liveRows[4].RelativeBand -and $null -eq $liveRows[4].Impact) 'audit excludes skipped costs'
Check-Ranking ($liveRows[2].Item -eq 'Unknown' -and $liveRows[2].PeakPercent -eq 100 -and $liveRows[3].PeakPercent -eq 10) 'live unknown process retained in peak'
Check-Ranking ($liveRows[1].Count -eq 0 -and $null -eq $liveRows[3].Count -and $liveRows[2].Count -eq 2147483648L) 'live zero, missing and large counts'
$sparse=@{
    meta=$sample.meta
    topFiles=@{ProcessPath='C:\Tools\not-a-file-target.exe';TotalDuration=1}
    topProcesses=@(@{Image='from-image.cmd';TotalDuration=20},@{ProcessName='from-name';TotalDuration=11})
    topExtensions=@(@{Extension='TMP';TotalDuration=12.004;MinDuration=12.004},
        @{Extension='.tmp';TotalDuration=40;MinDuration=3;Count=0},@{Extension='pdf';TotalDuration=11;Count='2147483648'})
    topScans=@(@{File='target.tmp';ProcessPath='app.exe';Duration=50;SkipReason='Not skipped'},
        @{File='only.tmp';Duration=40;SkipReason='Not skipped'},@{ProcessPath='possible.exe';Duration=3;SkipReason='Not skipped'})
}
$unusual=Import-MsDefenderPerformanceReport -Path (New-RankFixture $sparse 'sparse.json') -Format DefenderLens -OutputPath $dir
$fixture=([IO.File]::ReadAllText($unusual.JsonReport)|ConvertFrom-Json)
Check-Ranking ((($fixture.PerformanceImpactTable|ForEach-Object {$_.Item}) -join '|') -eq 'Unknown|from-image.cmd|from-name|.tmp|.tmp|.pdf|target.tmp|only.tmp|Unknown') 'file targets, processes and extension labels have independent fallbacks'
$hot=$fixture.ExtensionHotspots
Check-Ranking ($hot[0].Count -eq 0 -and $null -eq $hot[1].Count -and $hot[2].Count -eq 2147483648L) 'zero, missing and large extension counts'
Check-Ranking ($hot[0].SourceOrdinal -eq 2 -and $hot[1].SourceOrdinal -eq 1 -and $hot[2].SourceOrdinal -eq 3) 'preserve source order after sorting duplicate normalized extensions'
[IO.File]::Copy($unusual.HtmlReport,(Join-Path $OutputRoot 'ranks-sparse.html'),$true)
[IO.File]::Copy($unusual.JsonReport,(Join-Path $OutputRoot 'ranks-sparse.json'),$true)
$original=@{ReportMetadata=@{RecordDuration=60;ComputerName='Sample';GeneratedAt='2026-03-10 12:00:00'}
    ExtensionHotspots=@(
        @{Extension='TMP';TotalDurationMs=40;Count=2;DominantFolderPath='D:\Two'}
        @{Extension='.tmp';TotalDurationMs=12.004;DominantFolderPath='D:\One'}
    )
    PerformanceImpactTable=@()
}
$before=New-RankFixture $original 'duplicate-before.json'
$original.ExtensionHotspots[0].Extension='.TMP'
$original.ExtensionHotspots[0].TotalDurationMs=80
$after=New-RankFixture $original 'duplicate-after.json'
$compare=Join-Path $dir 'compare'
& (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $before -CurrentReport $after -OutputPath $compare -NoOpenReport 6>$null
$comparison=[IO.File]::ReadAllText((Get-ChildItem -LiteralPath $compare -Filter '*.json').FullName)|ConvertFrom-Json
$delta=$comparison.ExtensionHotspotChanges
Check-Ranking ($delta.Count -eq 1 -and $delta[0].BaselineDurationMs -eq 52.004 -and $delta[0].CurrentDurationMs -eq 92.004 -and
    $delta[0].DurationDeltaMs -eq 40 -and $delta[0].DeltaMsPerMinute -eq 40) 'duplicate costs compared as totals'
Check-Ranking ($null -eq $delta[0].CurrentCount -and $null -eq $delta[0].BaselineDominantFolder -and
    $delta[0].BaselineRows -eq 2 -and $delta[0].CurrentRows -eq 2) 'partial counts and conflicting folder attribution withheld'
[IO.File]::Copy((Get-ChildItem -LiteralPath $compare -Filter '*.html').FullName,(Join-Path $OutputRoot 'ranks-compare.html'),$true)
Export-MsDefenderDashboard -ReportPath $before,$after -OutputPath (Join-Path $OutputRoot 'ranks-redacted.html') -Redact -Force|Out-Null
Write-Host "[PASS] $checks relative rankings, source distributions and scan context checks."
