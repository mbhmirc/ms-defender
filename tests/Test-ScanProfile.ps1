#Requires -Version 5.1
# Exact interval arithmetic, controlled input formats and bounded coverage.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('trace-'+[guid]::NewGuid().ToString('N'))))
$checks=0
function Confirm-Trace([bool]$Pass,[string]$Behavior) {
    if (-not $Pass) {throw "Scan timing failed for $Behavior"}
    $script:checks++
}
$epoch=[datetimeoffset]::Parse('2026-01-01T00:00:00Z').ToFileTime()
function New-TestScan([long]$Start,[long]$Length,[string]$Name,[string]$Owner='fixture-private-compiler',[string]$Skip='Not skipped') {
    [pscustomobject]@{
        Path="D:\Demo\$Name";ProcessPath="C:\Tools\$Owner.exe";ScanType='RealTimeScan'
        StartTime=$epoch+$Start;EndTime=$epoch+$Start+$Length;Duration=$Length
        SkipReason=$Skip;ProcessId=17
    }
}
$raw=[pscustomobject]@{
    Overview=@{StartTime=$epoch;EndTime=$epoch+200000;RealTimeScans=5;FileScans=0;OnDemandScans=0;ProcessScans=0;SkipScanCount=1}
    TopProcesses=@(@{ProcessPath='C:\Tools\fixture-private-compiler.exe';TotalDuration=210000;Count=3})
    TopScans=@(
        New-TestScan 50000 100000 'unit.dll'
        New-TestScan 0 100000 'unit.dll'
        New-TestScan 90000 80000 'skip.tmp' 'writer' 'Optimization'
        New-TestScan 50000 20000 'file.obj' 'writer'
        New-TestScan 150000 10000 'file.obj'
    )
}
function Convert-Fixture($InputData) {
    & $module { param($r) ConvertFrom-DefenderTrace $r 'Example' 1 5 0 'test.etl' } $InputData
}
$report=Convert-Fixture $raw
# A saved export may have many extensions with no nested scan list.
# Parse each context comment at most once regardless of extension count.
$indexed=& $module {
    $counter=[pscustomobject]@{Reads=0}
    $original=(Get-Command Parse-ScanComment -CommandType Function).ScriptBlock
    function Parse-ScanComment([string]$Comment) {
        $counter.Reads++
        & $original $Comment
    }
    $entries=@(foreach($i in 1..40) {
        [pscustomobject]@{Extension="v$i";Count=2;TotalDuration=100000}
    })
    $contexts=@(foreach($i in 1..40) {
        [pscustomobject]@{
            ScanState=if ($i -eq 5) { 'Skipped' } else { 'Measured' }
            TargetPath="C:\Demo\example\item$i.v$i";ProcessPath='C:\Tools\app.exe'
            ProcessImage='app.exe';ScanType='RealTimeScan';DurationMs=1.5
            CommentSamples=if ($i -eq 8) { @("File C:\Demo\docs\item$i.v$($i+1) lasted 5100") }
                else { @("File C:\Demo\lib\item$i.v$i lasted 3000","File C:\Demo\docs\item$i.v$($i+1) lasted 5100") }
        }
    })
    $rows=@(Get-DefenderExtensionHotspots $entries $contexts -RawTicks)
    [pscustomobject]@{Reads=$counter.Reads;Rows=$rows}
}
Confirm-Trace ($indexed.Reads -eq 77 -and $indexed.Rows.Count -eq 40) 'single pass over extension fallback comments'
$byKey=@{}
foreach ($hotspot in $indexed.Rows) { $byKey[$hotspot.RawExtension]=$hotspot }
Confirm-Trace ($byKey.v3.CommentMatchCount -eq 2 -and $byKey.v3.ObservedDurationMs -eq 0.81 -and
    $byKey.v3.HotspotFolders[0].FolderPath -eq 'C:\Demo\docs') 'preserve both comments and avoid repeated target attribution'
Confirm-Trace ($byKey.v5.CommentMatchCount -eq 1 -and $byKey.v5.ObservedDurationMs -eq 0.51 -and
    $byKey.v6.ObservedDurationMs -eq 0.3) 'a skipped context adds no indexed comments'
Confirm-Trace ($byKey.v8.CommentMatchCount -eq 1 -and $byKey.v8.ObservedDurationMs -eq 2.01) 'fallback target and a separate matching comment'
# Replays produce descriptive rankings. They should never need to derive
# proposed changes or look up a recommendation catalog to render them.
$rich=[pscustomobject]@{
    Overview=$raw.Overview;TopProcesses=$raw.TopProcesses;TopScans=$raw.TopScans
    TopExtensions=@(
        @{Extension='dll';TotalDuration=200000;Count=2;Scans=@($raw.TopScans[0],$raw.TopScans[1])}
        @{Extension='obj';TotalDuration=30000;Count=2}
    )
}
$proof=& $module {
    param($source)
    $reference=Get-DefenderRecommendationResult -PerfReport $source -DiscoveredExclusions @{} -RawTicks -ValidateLoad $true
    function Get-DefenderRecommendationResult { throw 'Replay unexpectedly called the recommendation engine.' }
    $result=ConvertFrom-DefenderTrace $source 'Example' 1 5 0 'test.etl'
    foreach ($k in 'TopScanContexts','ExtensionHotspots') {
        if (-not $result.$k.Count -or
            (ConvertTo-Json $result.$k -Depth 20 -Compress) -cne (ConvertTo-Json $reference.$k -Depth 20 -Compress)) {
            throw "Replay changed $k"
        }
    }
    $result
} $rich
Confirm-Trace ($proof.ExclusionSuggestions.Count -eq 0 -and $proof.ExtensionHotspots.Count -eq 2) 'descriptive replay without policy evaluation'
$p=$report.ScanProfile
Confirm-Trace ($p.SourceRows -eq 5 -and $p.Measured -eq 4 -and $p.Skipped -eq 1) 'skips never count as scan cost'
Confirm-Trace ($p.ReportedTotal -eq 5 -and $p.Coverage -eq 'All reported rows') 'independent overview denominator'
Confirm-Trace ($p.TotalMs -eq 23 -and $p.BusyMs -eq 16 -and $p.OverlapMs -eq 5) 'overlap counted once for three simultaneous scans'
Confirm-Trace ($p.PeakParallel -eq 3 -and $p.Timed -eq 4) 'simultaneous events and touching endpoints'
Confirm-Trace ($p.P50Ms -eq 2 -and $p.P95Ms -eq 10 -and $p.P99Ms -eq 10) 'nearest-rank quantiles'
Confirm-Trace ($p.Rows[0].OffsetMs -eq 5 -and $p.Rows[0].Pid -eq 17 -and $p.Rows[0].Target -eq 'D:\Demo\unit.dll') 'original ordering and identity'
Confirm-Trace ($p.SpanMs -eq 20 -and $p.Rows[2].State -eq 'Skipped') 'window based on recorded clock'
Confirm-Trace ($p.ReportedSkipped -eq 1 -and $p.StartUnixMs -eq 1767225600000L) 'independent skip count and trace time origin'
$raw.Overview.SkipScanCount=0
Confirm-Trace ((Convert-Fixture $raw).ScanProfile.Coverage -eq 'Count mismatch') 'inconsistent reported skip count'
$raw.Overview.SkipScanCount=1
$raw.Overview.RealTimeScans=8
$small=(Convert-Fixture $raw).ScanProfile
Confirm-Trace ($small.ReportedTotal -eq 8 -and $small.Coverage -eq 'Partial') 'truncated report is explicit'
$raw.Overview.SkipScanCount=5
Confirm-Trace ((Convert-Fixture $raw).ScanProfile.Coverage -eq 'Count mismatch') 'four measured rows leave space for at most four skips in eight'
$raw.Overview.SkipScanCount=4
Confirm-Trace ((Convert-Fixture $raw).ScanProfile.Coverage -eq 'Partial') 'three unreturned skips can fit the total'
$raw.Overview.Remove('FileScans')
$raw.Overview.SkipScanCount=0
Confirm-Trace ((Convert-Fixture $raw).ScanProfile.Coverage -eq 'Count mismatch') 'observed skips exceed the independent counter even without an overview total'
$raw.Overview.FileScans=0
$raw.Overview.SkipScanCount=1
$raw.Overview.RealTimeScans=5
$partial=@(
    New-TestScan 1 111 'quick.bin'
    New-TestScan 112 100 'quick.bin'
    New-TestScan 1 1000 'skipped.txt' 'writer' 'Excluded'
    [pscustomobject]@{Path='D:\sample';Duration=20000;ScanType='FileScan';SkipReason='Not skipped'}
    [pscustomobject]@{Path='D:\ambiguous';Duration=30000;ScanType='FileScan';SkipReason=$null}
)
$precise=(Convert-Fixture ([pscustomobject]@{TopScans=$partial})).ScanProfile
Confirm-Trace ($precise.Coverage -eq 'Ranked sample' -and $null -eq $precise.ReportedTotal) 'no invented coverage'
Confirm-Trace ($precise.Rows[0].DurationMs -eq 0.0111 -and $precise.BusyMs -eq 0.0211) 'preserve 100 ns precision after removing FILETIME epoch'
Confirm-Trace ($precise.PeakParallel -eq 1 -and $precise.OverlapMs -eq 0) 'half-open adjacent intervals'
Confirm-Trace ($precise.Timed -eq 2 -and $precise.Untimed -eq 1 -and $precise.Unknown -eq 1 -and $precise.TotalMs -eq 2.0211) 'missing skip state or clock is explicit'
$clockOnly=& $module { param($stamp) Get-DefenderScanProfile -Scans @(@{StartTime=$stamp;SkipReason='0'}) } $epoch
Confirm-Trace ($clockOnly.Clock -eq 'Unavailable' -and $clockOnly.Unknown -eq 1 -and $null -eq $clockOnly.Rows[0].OffsetMs) 'no epoch-sized offset when a clock has no origin'
$odd=(Convert-Fixture ([pscustomobject]@{TopScans=@(
    New-TestScan 100 200 'mystery.txt' 'writer' 'Unsure'
    New-TestScan 100 200 'excluded.txt' 'writer' 'Excluded'
    [pscustomobject]@{Path='D:\sample';Duration=20000;ScanType='FileScan';SkipReason='0';Process='Tool'}
)})).ScanProfile
Confirm-Trace ($odd.Unknown -eq 1 -and $odd.Skipped -eq 1 -and $odd.Measured -eq 1 -and $odd.Rows[2].Process -eq 'Tool') 'unrecognised skip reason stays unknown'
# Input records can come from the provider, older reports or a partial import.
$batch=@(
    [pscustomobject]@{Duration=10;StartTime=$epoch;ScanType='FileScan';SkipReason='0';ProcessId=0;ProcessPath='reader';Path='alpha'}
    @{Duration=0;StartTime=$epoch;ScanType='FileScan';SkipReason='0';Image='beta';File='bravo'}
    [pscustomobject]@{Duration=30;StartTime=($epoch+10);ScanType='SkippedScan';SkipReason='0'}
    [ordered]@{Duration=50;StartTime=($epoch+40);ScanType='FileScan';SkipReason='Excluded'}
    [pscustomobject]@{Duration=10;ScanType='FileScan';SkipReason='None';ProcessName='worker'}
    @{Duration=100;ScanType='FileScan';SkipReason='Unexpected'}
    [pscustomobject]@{}
    @{}
)
$batchView=& $module { param($records) Get-DefenderScanProfile -Scans $records } ($batch*64)
Confirm-Trace ($batchView.SourceRows -eq 512 -and $batchView.Measured -eq 192 -and $batchView.Timed -eq 128 -and
    $batchView.Unknown -eq 192 -and $batchView.Skipped -eq 128) 'mixed sparse records with changing type and skip reason'
Confirm-Trace ($batchView.Rows[0].Pid -eq 0 -and $batchView.Rows[1].Process -ceq 'beta' -and $batchView.Rows[1].Target -ceq 'bravo' -and
    $batchView.Rows[4].Process -ceq 'worker' -and $batchView.TotalMs -eq 0.128 -and $batchView.BusyMs -eq 0.001) 'zero, alternative names and identical intervals'
$last=@($batchView.Rows | Select-Object -Last 2) | ConvertTo-Json -Depth 4 | ConvertFrom-Json
Confirm-Trace (@($last | Where-Object { $null -ne $_.OffsetMs -or $null -ne $_.DurationMs -or $null -ne $_.Target -or
    $null -ne $_.Process -or $null -ne $_.Pid -or $_.State -ne 'Unknown' }).Count -eq 0) 'absent fields stay empty after populated records'
$rawPath=Join-Path $dir.FullName 'raw.json'
$raw | ConvertTo-Json -Depth 9 | Set-Content -LiteralPath $rawPath -Encoding utf8
$saved=Import-MsDefenderPerformanceReport -Path $rawPath -Format DefenderRaw -OutputPath $dir.FullName
$import=Get-Content -LiteralPath $saved.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Confirm-Trace ($import.ScanProfile.BusyMs -eq 16 -and $import.PerformanceImpactTable[0].DurationMs -eq 21) 'raw JSON tick conversion'
Confirm-Trace ($import.SourceInfo.Sha256 -eq (Get-FileHash -LiteralPath $rawPath).Hash -and $import.SourceInfo.Format -eq 'DefenderRaw') 'reproducible source identity'
Confirm-Trace ($import.ExclusionSuggestions.Count -eq 0 -and $import.ReportMetadata.Kind -eq 'Replay') 'foreign data never produces live advice'
Copy-Item -LiteralPath $saved.HtmlReport -Destination (Join-Path $OutputRoot 'scan-profile.html') -Force
$workbook=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $dir.FullName 'trace.xlsx')
$archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($workbook.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    function Read-Part([string]$Name) {
        $reader=[IO.StreamReader]::new($archive.GetEntry($Name).Open())
        try { [xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    $sheetNames=@((Read-Part 'xl/workbook.xml').workbook.sheets.sheet.name)
    Confirm-Trace ('SupportFindings' -notin $sheetNames -and 'SupportMembers' -notin $sheetNames) 'skip unrelated support sheets when there is no support evidence'
    foreach ($name in 'ScanProfile','ScanRecords') {
        Confirm-Trace ($sheetNames -contains $name) "include $name in workbook"
    }
    $sheetNo=[array]::IndexOf($sheetNames,'ScanRecords')+1
    $sheet=Read-Part "xl/worksheets/sheet$sheetNo.xml"
    Confirm-Trace ($sheet.worksheet.sheetData.row.Count -eq 6 -and $sheet.worksheet.InnerText -match 'unit.dll' -and $sheet.worksheet.InnerText -match 'Optimization') 'scan worksheet includes all five rows'
} finally { $archive.Dispose() }
$lensPath=Join-Path $dir.FullName 'lens.json'
$lens=@{meta=@{tool='DefenderLens';version='1.0';hostname='Lab';username='do-not-copy';sessionId='secret-session';recordedAt='2026-01-01 10:00:00';topN=10}
    topProcesses=@{ProcessPath='C:\Tools\editor.exe';Count='3';TotalDuration=12.34}
    topFiles=@(@{Path='D:\Demo\file.obj';Count='2';TotalDuration=8.5})
    topExtensions=@{Extension='obj';Count='2';TotalDuration=8.5}
    topScans=@{Path='D:\Demo\file.obj';Duration=2.35;StartTime='01/02/2026 10:02:03';SkipReason='Not skipped'}}
$lens | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $lensPath -Encoding utf8
$lensOut=Import-MsDefenderPerformanceReport -Path $lensPath -Format DefenderLens -OutputPath $dir.FullName
$converted=Get-Content -LiteralPath $lensOut.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Confirm-Trace ($converted.ReportMetadata.ComputerName -eq 'Lab' -and $converted.PerformanceImpactTable.Count -eq 4) 'singletons and arrays in Lens 1.0'
Confirm-Trace (($converted.PerformanceImpactTable | Where-Object Category -eq 'Process').DurationMs -eq 12.34 -and $converted.ScanProfile.TotalMs -eq 2.35) 'milliseconds remain milliseconds'
Confirm-Trace ($converted.TopScanContexts.Count -eq 1 -and $null -eq $converted.TopScanContexts[0].StartUnixMs) 'no timestamp object when the source has no reliable scan clock'
Confirm-Trace ($null -eq $converted.ScanProfile.BusyMs -and $null -eq $converted.ReportMetadata.RecordDuration) 'ambiguous local dates are never guessed'
Confirm-Trace ([IO.File]::ReadAllText($lensOut.JsonReport) -notmatch 'do-not-copy|secret-session') 'identity metadata omitted'
Copy-Item -LiteralPath $lensOut.HtmlReport -Destination (Join-Path $OutputRoot 'scan-untimed.html') -Force
foreach ($invalid in @(
    @{Format='DefenderRaw';Path=$lensPath},@{Format='DefenderLens';Path=$rawPath}
)) {
    $rejected=$false
    try {Import-MsDefenderPerformanceReport @invalid -OutputPath $dir.FullName | Out-Null} catch {$rejected=$true}
    Confirm-Trace $rejected 'refuse unit mixups'
}
foreach ($change in 'Duration','StartTime','Overview','Clock','Span') {
    $invalidRaw=Get-Content -LiteralPath $rawPath -Raw -Encoding utf8 | ConvertFrom-Json
    switch ($change) {
        Duration { $invalidRaw.TopScans[0].Duration=500 }
        StartTime { $invalidRaw.TopScans[0].StartTime=([long]::MaxValue) }
        Overview { $invalidRaw.Overview.EndTime='2026-03-20' }
        Clock { $invalidRaw.Overview.EndTime=$epoch-1 }
        Span { $invalidRaw.Overview.EndTime=$epoch+99999999999999L }
    }
    $badPath=Join-Path $dir.FullName 'bad.json'
    $invalidRaw | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $badPath -Encoding utf8
    $rejected=$false
    try { Import-MsDefenderPerformanceReport -Path $badPath -Format DefenderRaw -OutputPath $dir.FullName | Out-Null } catch { $rejected=$true }
    Confirm-Trace $rejected "reject inconsistent $change"
}
# A pipeline may silently unwrap [value]. An array is not a scalar observation.
foreach ($field in 'Duration','Path','StartTime','ProcessId','SkipReason','ProcessScans','Overview','RawMetadata') {
    $record=Get-Content -LiteralPath $rawPath -Raw -Encoding utf8 | ConvertFrom-Json
    switch ($field) {
        ProcessScans { $record.Overview.ProcessScans=@(0) }
        Overview { $record.Overview=@($record.Overview) }
        RawMetadata { $record | Add-Member NoteProperty meta @() }
        default { $record.TopScans[0].$field=@($record.TopScans[0].$field) }
    }
    $nestedPath=Join-Path $dir.FullName 'nested.json'
    ConvertTo-Json -InputObject $record -Depth 10 | Set-Content -LiteralPath $nestedPath -Encoding utf8
    $rejected=$false
    try { Import-MsDefenderPerformanceReport -Path $nestedPath -Format DefenderRaw -OutputPath $dir.FullName | Out-Null }
    catch { $rejected=$true }
    Confirm-Trace $rejected "reject a nested $field instead of a scalar"
}
$noClock=Get-Content -LiteralPath $rawPath -Raw -Encoding utf8 | ConvertFrom-Json
$noClock.Overview.PSObject.Properties.Remove('StartTime')
$noClock.Overview.PSObject.Properties.Remove('EndTime')
$noClockPath=Join-Path $dir.FullName 'missing-clock.json'
ConvertTo-Json -InputObject $noClock -Depth 10 | Set-Content -LiteralPath $noClockPath -Encoding utf8
$missing=Import-MsDefenderPerformanceReport -Path $noClockPath -Format DefenderRaw -OutputPath $dir.FullName
$limitedClock=(Get-Content -LiteralPath $missing.JsonReport -Raw -Encoding utf8|ConvertFrom-Json).ScanProfile
Confirm-Trace ($limitedClock.Clock -eq 'First observed scan' -and $limitedClock.ReportedTotal -eq 5) 'retain count-only overview without a trace clock'
$invalidLens=Get-Content -LiteralPath $lensPath -Raw -Encoding utf8 | ConvertFrom-Json
$invalidLens.meta.version=@('1.0')
$invalidLens | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $nestedPath -Encoding utf8
$rejected=$false
try { Import-MsDefenderPerformanceReport -Path $nestedPath -Format DefenderLens -OutputPath $dir.FullName | Out-Null }
catch { $rejected=$true }
Confirm-Trace $rejected 'reject nested collector version'
foreach ($shape in 'ShortOverview','BeforeTrace','Unbounded','UnboundedTail','InvalidCount','InvalidPid','FractionalCount','LateOverview') {
    $case=Get-Content -LiteralPath $rawPath -Raw -Encoding utf8 | ConvertFrom-Json
    switch ($shape) {
        ShortOverview { $case.Overview.EndTime=$epoch+10000 }
        BeforeTrace { $case.Overview.StartTime=$epoch+1 }
        Unbounded {
            $case.PSObject.Properties.Remove('Overview')
            $case.TopScans[0].StartTime+=8640000000000L
            $case.TopScans[0].EndTime+=8640000000000L
        }
        UnboundedTail {
            $case.PSObject.Properties.Remove('Overview')
            $case.TopScans[0].StartTime=$epoch+8640000000000L
            $case.TopScans[0].PSObject.Properties.Remove('EndTime')
        }
        InvalidCount { $case.Overview.FileScans='0'+[char]10 }
        InvalidPid { $case.TopScans[0].ProcessId='3'+[char]10 }
        FractionalCount { $case.TopProcesses[0].Count=2.5 }
        LateOverview { $case.Overview.PSObject.Properties.Remove('EndTime'); $case.Overview.StartTime=$epoch+80000 }
    }
    $t=Join-Path $dir.FullName 'incompatible.json'
    ConvertTo-Json -InputObject $case -Depth 10 | Set-Content -LiteralPath $t -Encoding utf8
    $blocked=$false
    try { Import-MsDefenderPerformanceReport -Path $t -Format DefenderRaw -OutputPath $dir.FullName | Out-Null }
    catch { $blocked=$_.Exception.Message -match 'Invalid|Expected|outside|exceeds' }
    Confirm-Trace $blocked "reject $shape"
}
$untimed=Join-Path $dir.FullName 'untimed.json'
foreach ($length in 10001,10000) {
    $export=@{
        Overview=@{StartTime=$epoch;EndTime=$epoch+10000}
        TopScans=@(@{Duration=$length;SkipReason='0'},@{Duration=10000;SkipReason='0'})
        TopFiles=@(@{TotalDuration=20000;Path='example.obj';Count=2})
    }
    $export | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $untimed -Encoding utf8
    $blocked=$false
    try { $test=Import-MsDefenderPerformanceReport -Path $untimed -Format DefenderRaw -OutputPath $dir.FullName }
    catch { if ($_.Exception.Message -like '*recording window*') { $blocked=$true } else {throw} }
    if ($length -gt 10000) { Confirm-Trace $blocked 'a single untimed scan cannot exceed the declared span' }
    else {
        $ok=Get-Content -LiteralPath $test.JsonReport -Raw -Encoding utf8|ConvertFrom-Json
        Confirm-Trace (-not $blocked -and $ok.ScanProfile.Untimed -eq 2 -and $ok.ScanProfile.TotalMs -eq 2 -and
            $null -eq $ok.ScanProfile.BusyMs) 'legitimate summed and aggregated durations can exceed the window'
    }
}
$whole=Join-Path $dir.FullName 'whole.json'
[IO.File]::WriteAllText($whole,'{"Overview":{"RealTimeScans":1.0,"OnDemandScans":0,"ProcessScans":0,"FileScans":"0"},"TopScans":[{"Duration":1,"SkipReason":"0","ProcessId":3.0}],"TopFiles":[{"Path":"a","TotalDuration":1,"Count":1.0}]}')
$wholeOut=Import-MsDefenderPerformanceReport -Path $whole -Format DefenderRaw -OutputPath $dir.FullName
$integers=Get-Content -LiteralPath $wholeOut.JsonReport -Raw -Encoding utf8|ConvertFrom-Json
Confirm-Trace ($integers.ScanProfile.ReportedTotal -eq 1 -and $integers.ScanProfile.Rows[0].Pid -eq 3 -and $integers.PerformanceImpactTable[0].Count -eq 1) 'whole numeric values and legacy decimal digit strings'
$flood=Join-Path $dir.FullName 'too-many-rows.json'
# Null slots still count against both limits. Use compact data to keep this a small fixture.
foreach ($excess in @(
    @{Text=('{"TopFiles":['+('null,'*110000)+'null],"TopScans":[{"Duration":1}]}');Pattern='Too many input rows*'},
    @{Text=('{"TopFiles":['+('null,'*109999)+'null],"TopScans":{"Duration":1}}');Pattern='Too many input rows*'},
    @{Text=('{"TopScans":['+('null,'*100000)+'{"Duration":1}]}');Pattern='*100,000 scan rows*'}
)) {
    [IO.File]::WriteAllText($flood,$excess.Text)
    $blocked=$false
    try { Import-MsDefenderPerformanceReport -Path $flood -Format DefenderRaw -OutputPath $dir.FullName | Out-Null }
    catch { $blocked=$_.Exception.Message -like $excess.Pattern }
    Confirm-Trace $blocked 'bound all supplied rows including nulls and singleton objects'
}
foreach ($invalidDuration in -100, $true, 'oops', 2.5) {
    $raw.TopScans[0].Duration=$invalidDuration
    $raw | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $rawPath -Encoding utf8
    $rejected=$false
    try { Import-MsDefenderPerformanceReport -Path $rawPath -Format DefenderRaw -OutputPath $dir.FullName | Out-Null } catch { $rejected=$true }
    Confirm-Trace $rejected 'invalid tick count rejected'
}
$shared=Join-Path $dir.FullName 'shared.html'
Confirm-Trace ([IO.File]::ReadAllText($saved.JsonReport) -match 'fixture-private-compiler\.exe') 'private process marker exists in original'
Export-MsDefenderDashboard -ReportPath $saved.JsonReport -OutputPath $shared -Redact | Out-Null
Confirm-Trace ([IO.File]::ReadAllText($shared) -notmatch 'fixture-private-compiler\.exe|file\.obj|unit\.dll|skip\.tmp') 'profile omitted from redaction'
Write-Host "[PASS] $checks scan timing, overlap, coverage and portable import checks."
