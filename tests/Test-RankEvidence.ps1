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
$raw=[pscustomobject]@{
    TopPaths=@{Path='D:\Demo';TotalDuration=0;Count=0}
    TopFiles=@{Path='D:\Demo\file.obj';TotalDuration=10005;Count=3;MaxDuration=5000;AverageDuration=3335;MinDuration=1005;MedianDuration=4000}
}
$rawFile=New-RankFixture $raw 'raw.json'
$import=Import-MsDefenderPerformanceReport -Path $rawFile -Format DefenderRaw -OutputPath $dir
$rows=([IO.File]::ReadAllText($import.JsonReport)|ConvertFrom-Json).PerformanceImpactTable
Check-Ranking ($rows[0].MaxMs -eq 0.5 -and $rows[0].MinMs -eq 0.1005 -and $rows[0].ReportedMeanMs -eq 0.3335 -and $rows[0].MedianMs -eq 0.4) 'raw duration statistics in ticks'
Check-Ranking ($rows[1].Rank -eq 1 -and $null -eq $rows[1].PeakPercent -and $null -eq $rows[1].ListedPercent -and $null -eq $rows[1].RelativeBand) 'no relative rating for a zero denominator'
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
# Load only the row builder used by the live audit. No endpoint cmdlets.
$code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../defender.ps1'))
$ast=[Management.Automation.Language.Parser]::ParseInput($code,[ref]$null,[ref]$null)
$function=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Add-ImpactRow'},$true)
$liveRows=& $module {
    param($builder)
    . ([scriptblock]::Create($builder))
    $script:impactTableRows=[Collections.Generic.List[PSObject]]::new()
    try {
        Add-ImpactRow -Category File -Item 'a' -Duration '1ms' -DurationMs 1 -Count 1 -Impact LOW -Entry @{MinDuration=10000}
        Add-ImpactRow -Category File -Item 'b' -Duration '4ms' -DurationMs 4 -Count 1 -Impact LOW -Entry @{MinDuration=40000}
        Complete-DefenderRanks $script:impactTableRows
        $script:impactTableRows.ToArray()
    } finally { Remove-Variable -Name impactTableRows -Scope Script }
} $function.Extent.Text
Check-Ranking ($liveRows[0].Rank -eq 2 -and $liveRows[1].MinMs -eq 4 -and $liveRows[1].Duration -eq '4ms') 'same statistical model for live audit and replay'
Write-Host "[PASS] $checks relative rankings, source distributions and scan context checks."
