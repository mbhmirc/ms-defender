#Requires -Version 5.1
# Synthetic Defender Watch v1 windows and processor journals. No collector.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$module=Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force -PassThru
$folder=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('watch-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Check-Watch([bool]$Pass,[string]$Test) {
    if (-not $Pass) {throw "Window history check failed for $Test"}
    $script:checks++
}
$base=Join-Path $folder 'logs'
$windows=[IO.Directory]::CreateDirectory((Join-Path $base 'windows')).FullName
$journal=[IO.Directory]::CreateDirectory((Join-Path $base 'cpu')).FullName
$a=Join-Path $windows 'first.json'
$b=Join-Path $windows 'last.json'
$c=Join-Path $journal 'part.jsonl'
$utf8=[Text.UTF8Encoding]::new($false)
$start=[datetimeoffset]::Parse('2026-03-01T10:00:00.0123456Z').UtcDateTime
function Set-WatchFile($File,$Value) {
    [IO.File]::WriteAllText($File,(ConvertTo-Json -InputObject $Value -Depth 20 -Compress),$utf8)
}
$raw=[ordered]@{
    schema=1;start=$start.ToString('o');end=$start.AddSeconds(32).ToString('o')
    recordSeconds=30;collectorSeconds=0.135;totalScanSeconds=6.1250001
    paths=@(
        @{path='D:\sample\app\lib';depth=4;seconds=3.0;count=2;maxSeconds=2.25}
        @{path='D:\sample\tmp';depth=3;seconds=1.5;count=1;maxSeconds=1.5}
        @{path='AMSI memory scans';depth=1;seconds=0.6250001;count=7;maxSeconds=0.111}
    )
    files=@(@{path='D:\sample\app\lib\unit.OBJ';seconds=3;count=5;maxSeconds=2.3})
    processes=@(@{path='C:\Tools\Builder.exe';seconds=5;count=15;maxSeconds=3})
    extensions=@(@{extension='.OBJ';seconds=4;count=13;maxSeconds=1})
}
Set-WatchFile $a $raw
$second=[ordered]@{
    schema=1;start=$start.AddSeconds(120).ToString('o');end=$start.AddSeconds(155).ToString('o')
    recordSeconds=30;collectorSeconds=0.02;totalScanSeconds=4.5
    paths=@{path='D:\sample\app\lib';depth=4;seconds=4.5;count=6;maxSeconds=2.75}
    files=$null
    processes=@(@{path='';seconds=4.5;count=6;maxSeconds=2.75})
    extensions=@(@{extension='';seconds=4.5;count=6;maxSeconds=2.75})
}
Set-WatchFile $b $second
$lines=@(foreach ($i in 0..60) {
    [ordered]@{t=$start.AddSeconds($i*5).ToString('o');pct=10}|ConvertTo-Json -Compress
})
[IO.File]::WriteAllLines($c,[string[]]($lines[60..0]+@($lines[0])),$utf8)
$options=@{WindowPath=@($b,$a,$b);CpuPath=@($c);OutputPath=$folder;SourceHost='Workstation example'}
$run=Import-MsDefenderWatchHistory @options
$data=[IO.File]::ReadAllText($run.JsonReport)|ConvertFrom-Json
$q=$data.WatchHistory
$s=$q.Summary
Check-Watch ($data.ReportMetadata.Kind -eq 'WatchHistory' -and -not $data.PerformanceImpactTable) 'separate imported source from a complete scan report'
Check-Watch ($q.Windows.Count -eq 2 -and $q.Samples.Count -eq 61 -and $s.DuplicateSamples -eq 1 -and $s.DuplicateSources -eq 1) 'chronological union without double counting inputs'
Check-Watch ($q.Sources.Count -eq 3 -and @($q.Sources|Where-Object Sha256 -eq (Get-FileHash -LiteralPath $a).Hash).Count -eq 1) 'hash the actual opened files'
Check-Watch ($q.Windows[0].OffsetTicks -eq 0 -and $q.Windows[1].OffsetTicks -eq 1200000000 -and $q.Windows[0].SpanTicks -eq 320000000) 'exact clocks across Windows PowerShell and PowerShell 7'
Check-Watch ($s.RecordSeconds -eq 60 -and $s.CoveredTicks -eq 670000000 -and $s.OverlapTicks -eq 0 -and $s.GapTicks -eq 880000000) 'envelope overhead and uncovered gaps remain separate from recorded seconds'
Check-Watch ($s.ScanTicks -eq 106250001 -and $s.ListedTicks -eq 96250001 -and $s.AmsiTicks -eq 6250001 -and $s.MissingLabels -eq 1) 'root cost separate from returned leaf costs and non-file scans'
Check-Watch ($q.Windows[0].CpuSamples -eq 7 -and $q.Windows[0].MeanCpu -eq 10 -and $q.Windows[1].CpuSamples -eq 8 -and $q.Windows[1].PeakCpu -eq 10) 'align CPU samples to the full reported envelope including endpoints'
$subject=@($q.Series|Where-Object Item -ceq 'D:\sample\app\lib')
Check-Watch ($subject.Count -eq 1 -and $subject[0].WindowIds.Count -eq 2 -and $subject[0].WindowIds[1] -eq 2 -and
    $subject[0].Counts[1] -eq 6 -and $subject[0].Totals[1] -eq 45000000 -and $subject[0].Peaks[1] -eq 27500000 -and
    $subject[0].TotalTicks -eq 75000000 -and $subject[0].PeakTicks -eq 27500000 -and $subject[0].Count -eq 8) 'cumulative count, integer time and peak keyed by source window'
Check-Watch ($q.Series.Length -eq 8 -and $s.Measurements -eq 9 -and $s.ThresholdPct -eq 5 -and $s.AverageMinutes -eq 5 -and
    $s.CadenceSeconds -eq 5 -and $s.HighSamples -eq 7 -and $s.Episodes -eq 1 -and $s.MeanCpu -eq 10) 'rolling alert coverage and repeated subject counts'
Check-Watch ($q.Samples[0].State -eq 'Insufficient' -and $q.Samples[-1].State -eq 'High' -and $q.Samples[-1].RollingPct -eq 10 -and
    $q.Samples[-1].WindowSamples -eq 61 -and $q.Samples[-1].SpanTicks -eq 3000000000) 'sort CPU samples before alert decisions'
$fromFolder=Import-MsDefenderWatchHistory -DataDirectory $base -OutputPath $folder -ThresholdPct 10 -AverageMinutes 1
$onDisk=([IO.File]::ReadAllText($fromFolder.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($onDisk.Summary.HighSamples -eq 0 -and $onDisk.Samples[-1].State -eq 'Normal' -and $onDisk.Summary.DuplicateSources -eq 0) 'directory input, threshold is strict'
$gap=Join-Path $folder 'gap.jsonl'
[IO.File]::WriteAllLines($gap,[string[]]@($lines[0],$lines[60]),$utf8)
$sparse=Import-MsDefenderWatchHistory -WindowPath $a -CpuPath $gap -OutputPath $folder
$seen=([IO.File]::ReadAllText($sparse.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($seen.Samples[-1].State -eq 'Insufficient' -and $seen.Summary.HighSamples -eq 0) 'a five-minute blind spot is not sustained pressure'
$recovered=Join-Path $folder 'recovered.jsonl'
$after=@($lines[0])+@(foreach ($i in 20..80) {
    [ordered]@{t=$start.AddSeconds($i*5).ToString('o');pct=10}|ConvertTo-Json -Compress
})
[IO.File]::WriteAllLines($recovered,[string[]]$after,$utf8)
$checkGap=Import-MsDefenderWatchHistory -WindowPath $a -CpuPath $recovered -OutputPath $folder
$recovery=([IO.File]::ReadAllText($checkGap.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($recovery.Samples[-7].WindowSamples -eq 55 -and $recovery.Samples[-7].State -eq 'Insufficient' -and
    $recovery.Samples[-2].State -eq 'Insufficient' -and $recovery.Samples[-1].State -eq 'High') 'hold until the known gap has fully left the averaging interval'
[IO.File]::Copy($checkGap.HtmlReport,(Join-Path $OutputRoot 'watch-recovery.html'),$true)
$quiet=Import-MsDefenderWatchHistory -WindowPath $b -OutputPath $folder
$without=([IO.File]::ReadAllText($quiet.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($without.Samples.Count -eq 0 -and $null -eq $without.Summary.MeanCpu -and $null -eq $without.Windows[0].MeanCpu) 'absent CPU is different from zero'
$partial=Join-Path $folder 'overlap.json'
$second.start=$start.AddSeconds(15).ToString('o')
$second.end=$start.AddSeconds(45).ToString('o')
Set-WatchFile $partial $second
$over=Import-MsDefenderWatchHistory -WindowPath $a,$partial -OutputPath $folder
$limited=([IO.File]::ReadAllText($over.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($limited.Summary.CoveredTicks -eq 450000000 -and $limited.Summary.OverlapTicks -eq 170000000 -and $limited.Summary.GapTicks -eq 0) 'flag overlapping windows without changing measured source totals'
# Windows PowerShell serializes a few rounded scan times to their
# 17-digit floating point round-trip spelling. Both collapse to exact ticks.
$legacy=Join-Path $folder 'legacy.json'
$body=([IO.File]::ReadAllText($a)).Replace('"seconds":0.6250001','"seconds":0.066378499999999993').Replace('"maxSeconds":0.111','"maxSeconds":0.014003699999999999')
[IO.File]::WriteAllText($legacy,$body,$utf8)
$old=Import-MsDefenderWatchHistory -WindowPath $legacy -OutputPath $folder
$spelling=([IO.File]::ReadAllText($old.JsonReport)|ConvertFrom-Json).WatchHistory
Check-Watch ($spelling.Summary.AmsiTicks -eq 663785 -and $spelling.Series[2].PeakTicks -eq 140037) 'recover the original tick for legacy serializer spellings'
$bad=Join-Path $folder 'broken.json'
$cpuBad=Join-Path $folder 'broken.jsonl'
# Any other failure, such as an unreachable network path, is not a refusal.
function Reject-Watch([string]$Case,[scriptblock]$Operation,
    [string]$Expected='Invalid window history\.|well-formed JSON|numeric range or precision|Expected an array|Expected a text field|Repeated JSON key') {
    $rejected=$false
    try { & $Operation | Out-Null }
    catch {
        $rejected=$_.Exception.Message -match $Expected
        if (!$rejected) {throw}
    }
    Check-Watch $rejected "reject $Case"
}
foreach($case in 'schema','early','unspecified','precision','fraction','proportion','maximum','absent','type','depth','label','line','null','range','near','duplicate','malformed','trailing','conflict') {
    $r=([IO.File]::ReadAllText($a)|ConvertFrom-Json)
    $r.start=$raw.start;$r.end=$raw.end
    switch ($case) {
        schema {$r.schema=2}
        early {$r.end=$r.start}
        unspecified {$r.end=$r.end.TrimEnd('Z')}
        precision {$r.paths[1].seconds=1.50000001}
        fraction {$r.paths[0].count=3.1}
        proportion {$r.files[0].maxSeconds=0.1}
        maximum {$r.paths[0].maxSeconds=3.1}
        absent {$r.PSObject.Properties.Remove('processes')}
        type {$r.files=$false}
        depth {$r.paths[0].depth=2}
        label {$r.files[0].path=3}
        line {$r.files[0].path="label"+[char]10+"one"}
        null {$r.paths=@($null)}
        range {$r.recordSeconds=7000}
        conflict {$r.collectorSeconds=0.7}
    }
    $str=$r|ConvertTo-Json -Depth 16 -Compress
    if($case -eq 'near') {$str=$str.Replace('6.1250001','6.12500010000000001')}
    if($case -eq 'duplicate') {$str='{"SCHEMA":1,'+$str.Substring(1)}
    if($case -eq 'malformed') {$str=$str.Substring(0,$str.Length-1)}
    if($case -eq 'trailing') {$str+='{}'}
    [IO.File]::WriteAllText($bad,$str,$utf8)
    $inputFiles=if($case -eq 'conflict') {@($a,$bad)} else {$bad}
    Reject-Watch $case {Import-MsDefenderWatchHistory -WindowPath $inputFiles -OutputPath $folder}
}
foreach($p in 'null','-0.01','100.0000000000000001','"10"','10.005','NaN','[50]','9','1,"PCT":10') {
    [IO.File]::WriteAllLines($cpuBad,[string[]]@($lines[0],('{"t":"'+$raw.start+'","pct":'+$p+'}')),$utf8)
    Reject-Watch "invalid or conflicting CPU $p" {Import-MsDefenderWatchHistory -WindowPath $a -CpuPath $cpuBad -OutputPath $folder}
}
[IO.File]::WriteAllText($cpuBad,('{"t":"'+$raw.start+'","pct":10}'+(' '*4096)),$utf8)
Reject-Watch 'oversize CPU entry' {Import-MsDefenderWatchHistory -WindowPath $a -CpuPath $cpuBad -OutputPath $folder}
Reject-Watch 'remote input' {Import-MsDefenderWatchHistory -WindowPath '\\example.invalid\test\a.json' -OutputPath $folder} '\AUse a private local filesystem path'
Reject-Watch 'remote folder' {Import-MsDefenderWatchHistory -DataDirectory '//example.invalid/test' -OutputPath $folder} '\AUse a private local filesystem path'
Reject-Watch 'remote output' {Import-MsDefenderWatchHistory -WindowPath $a -OutputPath '\\example.invalid\test'} '\AUse a private local filesystem path'
Reject-Watch 'no windows' {Import-MsDefenderWatchHistory -DataDirectory $journal -OutputPath $folder} 'cpu[\\/]windows'
foreach ($case in 'empty','kind','stamps','clock','counts','id','ids','long','total','cpu','state','peak','span','hash','samples','counters','combined','supplied') {
    $copy=& $module { param($path) Read-DefenderReport $path } $run.JsonReport
    $w=$copy.WatchHistory
    switch ($case) {
        empty {$w.Windows=@()}
        kind {$copy.ReportMetadata.Kind='History'}
        stamps {$w.Windows[1].StartUtc=$w.Windows[0].StartUtc}
        clock {$w.Windows[1].OffsetTicks+=1}
        counts {$w.Series[0].Count++}
        id {$w.Windows[1].Id=1}
        ids {$w.Series[0].WindowIds[0]=0}
        long {$w.Series[0].Totals+=1}
        total {$w.Summary.ScanTicks++}
        cpu {$w.Samples[10].CpuPct=200}
        state {$w.Samples[0].State='High'}
        peak {$w.Summary.PeakCpu++}
        span {$w.Samples[3].SpanTicks++}
        hash {$w.Sources[0].Sha256='bad'}
        samples {$w.Samples[8].WindowSamples=1}
        counters {$w.Summary.DuplicateSamples++}
        combined {$w.Summary.HighSamples--}
        supplied {$w.FoldedNames=@('forged')}
    }
    Set-WatchFile $bad $copy
    Reject-Watch "altered report $case" { Export-MsDefenderDashboard -ReportPath $bad -OutputPath (Join-Path $folder "bad-$case.html") }
}
$check=& $module {param($path) Read-DefenderReport $path} $run.JsonReport
$check.WatchHistory.Samples[0]|Add-Member NoteProperty Additional 'Hidden sensitive text'
$check.WatchHistory.Windows[0]|Add-Member NoteProperty Other 'Hidden sensitive text'
$redacted=& $module {param($report) ConvertTo-RedactedReport $report @{} 1} $check
$private=$redacted|ConvertTo-Json -Depth 20
Check-Watch ($private -notmatch 'Hidden sensitive text|2026-03|Workstation example|Builder\.exe|D:|\.OBJ|C:|sample\\|[0-9a-f]{64}' -and
    $redacted.WatchHistory.Samples.Count -eq 61 -and $redacted.WatchHistory.Summary.ScanTicks -eq 106250001) 'allowlisted aliases preserve relative times, omit paths, absolute clocks, hashes and unknown properties'
$paths=@($redacted.WatchHistory.Series|Where-Object Category -eq Path)
Check-Watch ($paths[0].Item.Split('\').Length -eq 4 -and $paths[0].Item.Split('\')[1] -eq $paths[1].Item.Split('\')[1]) 'hierarchy retained under aliases'
$book=Export-MsDefenderWorkbook -ReportPath $run.JsonReport -OutputPath (Join-Path $folder 'watch.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try { $tabs=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
    foreach ($tab in 'WatchSummary','WatchWindows','WatchSeries','WatchSamples','WatchSources','WatchMeasurements') {Check-Watch ($tabs -contains $tab) "include $tab in workbook"}
} finally { $zip.Dispose() }
Export-MsDefenderDashboard -ReportPath $run.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'watch-redacted.html')|Out-Null
[IO.File]::Copy($run.HtmlReport,(Join-Path $OutputRoot 'watch.html'),$true)
[IO.File]::Copy($run.JsonReport,(Join-Path $OutputRoot 'watch.json'),$true)
[IO.File]::Copy($quiet.HtmlReport,(Join-Path $OutputRoot 'watch-quiet.html'),$true)
[IO.File]::Copy($over.HtmlReport,(Join-Path $OutputRoot 'watch-overlap.html'),$true)
$variant=Join-Path $folder 'variant'
$null=[IO.Directory]::CreateDirectory($variant)
$branch=@(foreach($i in 0..2) {
    $win=[ordered]@{
        schema=1;start=$start.AddSeconds($i).ToString('o');end=$start.AddSeconds(30+$i).ToString('o')
        recordSeconds=30;collectorSeconds=0;totalScanSeconds=6
        paths=@(
            @{path='C:\';depth=1;seconds=1;count=1;maxSeconds=1}
            @{path='c:\Work\lib';depth=3;seconds=2;count=2;maxSeconds=1}
            @{path='C:\work\lib';depth=3;seconds=3;count=3;maxSeconds=1})
        files=@(
            @{path='c:\Work\lib\a.OBJ';seconds=1;count=1;maxSeconds=1}
            @{path='C:\work\lib\a.obj';seconds=2;count=2;maxSeconds=1})
        extensions=@(
            @{extension='.obj';seconds=2;count=2;maxSeconds=1}
            @{extension='.OBJ';seconds=1;count=1;maxSeconds=1})
        processes=@(
            @{path='C:\Tools\Builder.EXE';seconds=1;count=1;maxSeconds=1}
            @{path='c:/tools/builder.exe';seconds=2;count=2;maxSeconds=1}
            @{path=[string][char]0x85;seconds=3;count=3;maxSeconds=1}
            @{path=[string][char]0xfeff;seconds=4;count=4;maxSeconds=1})
    }
    $file=Join-Path $variant "$i.json"
    Set-WatchFile $file $win
    $file
})
$variantRun=Import-MsDefenderWatchHistory -WindowPath $branch -OutputPath $variant
$mix=& $module { param($path) Read-DefenderReport $path } $variantRun.JsonReport
$stats=$mix.WatchHistory.Summary
Check-Watch ($stats.OverlapTicks -eq 300000000 -and $stats.CoveredTicks -eq 320000000 -and $stats.GapTicks -eq 0) 'three-way overlap counted once'
Check-Watch ($stats.MissingLabels -eq 6) 'count visually empty byte-order marks and next-line characters consistently'
$mask=& $module {param($report) ConvertTo-RedactedReport $report @{} 1} $mix
Check-Watch ($mask.WatchHistory.FoldedNames[1] -ceq $mask.WatchHistory.FoldedNames[2] -and
    $mask.WatchHistory.Series[1].Item -cne $mask.WatchHistory.Series[2].Item) 'both case-sensitive names and case-insensitive identities preserved'
[IO.File]::Copy($variantRun.HtmlReport,(Join-Path $OutputRoot 'watch-mixed.html'),$true)
[IO.File]::Copy($variantRun.JsonReport,(Join-Path $OutputRoot 'watch-mixed.json'),$true)
Export-MsDefenderDashboard -ReportPath $variantRun.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'watch-mixed-private.html')|Out-Null
Write-Host "[PASS] $checks window history, pressure, rollup and privacy checks."
