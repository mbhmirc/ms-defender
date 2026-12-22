#Requires -Version 5.1
# Synthetic timed launches and a native report. No path from either input is opened.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('trial-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Trial([bool]$Pass,[string]$Case) {
    if (-not $Pass){throw "Trial trace failed for $Case"}
    $script:checks++
}
function Reject-Trial([scriptblock]$Run,[string]$Token) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Trial $why "refuse $Token"
}
$command=Get-Command Import-MsDefenderTrialTrace -ErrorAction SilentlyContinue
Confirm-Trial ($null -ne $command) 'public command'
$epoch=133820500000000001L
$exe='C:\app\hello.exe'
$series=@(
    [ordered]@{Id=1;Label='Warm launch';Target=$exe;Folder='C:\app';Sha256='A'*64}
    [ordered]@{Id=2;Label='Other build';Target='D:\sample\app.exe';Folder='D:\sample';Sha256=$null}
)
function New-Trial($Order,$Group,$Cycle,$Warm,$First,$Last,$Counter) {
    [ordered]@{Ordinal=$Order;SeriesId=$Group;Cycle=$Cycle;Warmup=$Warm;StartFileTime=[string]($epoch+$First)
        EndFileTime=[string]($epoch+$Last);ElapsedQpc=$Counter;ExitCode=0}
}
$entries=@(
    New-Trial 1 1 1 $true 100000 200000 100000
    New-Trial 2 1 2 $false 220000 280000 60000
    New-Trial 3 1 3 $false 300000 390000 90000
    New-Trial 4 1 4 $false 390000 420000 30000
    New-Trial 5 2 1 $false 450000 550000 400000
)
$ledger=[ordered]@{SchemaVersion=1;ComputerName='EXAMPLE';Frequency=10000000;Series=$series;Trials=$entries}
$trial=Join-Path $dir 'rounds.json'
$raw=Join-Path $dir 'raw.json'
$body=ConvertTo-Json -InputObject $ledger -Compress -Depth 6
[IO.File]::WriteAllText($trial,$body,[Text.UTF8Encoding]::new($true,$true))
function New-Scan($First,$Time,$Name,$Process,$Reason) {
    [ordered]@{StartTime=$epoch+$First;EndTime=$epoch+$First+$Time;Duration=$Time;ScanType='RealTimeScan'
        Path=$Name;ProcessPath=$Process;SkipReason=$Reason;Reason='OnAccess'}
}
$scans=@(
    New-Scan 70000 120000 $exe 'C:\bin\start.exe' 'Not skipped'
    New-Scan 150000 95000 'C:\app\lib.dll' $exe 'Not skipped'
    New-Scan 180000 70000 $exe 'C:\bin\host.exe' 'No detail'
    New-Scan 110000 50000 'C:\windows\other.dll' $exe 'Optimization'
    New-Scan 190000 27000 'C:\app2\hello.exe' 'C:\bin\other.exe' 'Not skipped'
)
$profile=[ordered]@{
    Overview=[ordered]@{StartTime=$epoch;EndTime=$epoch+350000;RealTimeScans=5;RealTimeScansDuration=362000
        SkipScanCount=1;MaxScanDuration=120000;MedianScanDuration=70000}
    TopScans=$scans
}
$trace=ConvertTo-Json -InputObject $profile -Compress -Depth 6
[IO.File]::WriteAllText($raw,$trace)
$export=Import-MsDefenderTrialTrace -Path $raw -TrialPath $trial -OutputPath $dir
$text=[IO.File]::ReadAllText($export.JsonReport)
$tree=($text|ConvertFrom-Json).ScanBreakdown
$link=$tree.TrialLink
Confirm-Trial ($tree.Scope.Format -ceq 'TrialRaw' -and $tree.Scope.Sha256 -ceq (Get-FileHash -LiteralPath $raw).Hash -and
    $link.Source.Sha256 -ceq (Get-FileHash -LiteralPath $trial).Hash -and $link.Source.Bytes -eq (Get-Item -LiteralPath $trial).Length) 'source identities'
Confirm-Trial ($link.Source.KnownFamilies -eq 1 -and $link.Source.Listed -eq 5 -and $link.Source.ReportedCount -eq 5 -and
    $link.Source.CountCheck -ceq 'Reported counts match') 'count coverage'
Confirm-Trial ($link.Series.Count -eq 2 -and $link.Trials.Count -eq 5 -and $link.Links.Count -eq 6 -and
    $link.Trials[0].StartFileTime -ceq [string]($epoch+100000)) 'exact clock, preserve trials, links across phases'
$w=$link.Windows[0]
Confirm-Trial ($w.Coverage -ceq 'Covered' -and $w.AllRequests -eq 5 -and $w.Related -eq 4 -and $w.Measured -eq 2 -and
    $w.Skipped -eq 1 -and $w.Unknown -eq 1) 'sibling path boundary, three scan states'
Confirm-Trial ($w.TargetHits -eq 2 -and $w.FolderHits -eq 3 -and $w.CallerHits -eq 2 -and $w.MeasuredSumTicks -eq 140000 -and
    $w.MeasuredBusyTicks -eq 100000 -and $w.FolderBusyTicks -eq 100000 -and $w.TargetBusyTicks -eq 90000 -and
    $w.CallerBusyTicks -eq 50000 -and $w.SkippedBusyTicks -eq 50000 -and $w.UnknownBusyTicks -eq 20000) 'clipped unions and overlapping scopes'
$z=$link.Windows[1]
Confirm-Trial ($z.Coverage -ceq 'Covered' -and $z.MeasuredBusyTicks -eq 25000 -and $z.UnknownBusyTicks -eq 30000 -and
    $z.Related -eq 2 -and $z.WallTicks -eq 60000) 'same scan split across non-overlapping trials'
Confirm-Trial ($link.Windows[2].Coverage -ceq 'Partial' -and $link.Windows[2].CoveredTicks -eq 50000 -and
    $link.Windows[3].Coverage -ceq 'Outside' -and $link.Windows[3].CoveredTicks -eq 0 -and
    $link.Windows[4].Coverage -ceq 'Clock mismatch' -and $link.Windows[4].CounterTicks -eq 400000) 'clock and recording gaps'
$row=$link.Summary[0]
Confirm-Trial ($row.Count -eq 3 -and $row.Warmups -eq 1 -and $row.Covered -eq 1 -and $row.FirstTicks -eq 60000 -and
    $row.RepeatMedianTicks -eq 30000 -and $row.MedianTicks -eq 60000 -and $row.P95Ticks -eq 90000 -and
    $row.MeasuredWindows -eq 1 -and $row.MeasuredBusyTicks -eq 25000 -and $row.SkippedWindows -eq 0 -and $row.RequestLinks -eq 2) 'post-warmup summary'
Confirm-Trial ($null -eq $link.Summary[1].RepeatMedianTicks -and $link.Summary[1].Covered -eq 0) 'single observation'
Confirm-Trial ($link.Links[0].ScanId -eq 1 -and $link.Links[0].OverlapTicks -eq 90000 -and $link.Links[0].Target -and
    $link.Links[1].Caller -and $link.Links[1].Folder -and $link.Links[4].ScanId -eq 2) 'deterministic rank link'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Trial ($text.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0) 'no source parent path'
foreach($ext in 'json','html'){
    Copy-Item -LiteralPath ([IO.Path]::ChangeExtension($export.JsonReport,$ext)) -Destination (Join-Path $OutputRoot "launch.$ext") -Force
}
$less=Join-Path $dir 'less.json'
[IO.File]::WriteAllText($less,$trace.Replace('"RealTimeScans":5','"RealTimeScans":6').Replace('"RealTimeScansDuration":362000','"RealTimeScansDuration":363000'))
$partial=Import-MsDefenderTrialTrace -Path $less -TrialPath $trial -OutputPath $dir
Confirm-Trial (([IO.File]::ReadAllText($partial.JsonReport)|ConvertFrom-Json).ScanBreakdown.TrialLink.Source.CountCheck -ceq 'Partial') 'short list cannot establish all requests'
Copy-Item -LiteralPath $partial.JsonReport -Destination (Join-Path $OutputRoot 'launch-partial.json') -Force
Reject-Trial { Import-MsDefenderTrialTrace -Path $raw -TrialPath $trial -OutputPath $dir -ScanLimit 10 } 'ETL only'
Reject-Trial { Import-MsDefenderTrialTrace -Path $trial -TrialPath $raw -OutputPath $dir } 'trial'
if ($env:OS -eq 'Windows_NT') {
    Reject-Trial { Import-MsDefenderTrialTrace -Path $raw -TrialPath $trial -OutputPath $PSScriptRoot } 'blocked'
    Reject-Trial { Import-MsDefenderTrialTrace -Path $raw -TrialPath '\\server\name' -OutputPath $dir } 'local'
}
foreach($suffix in '..\\outside.bin','lib\\\\data.bin','src\\.\\file.cs','trailing.\\probe.txt','one*','build\\app.dll:meta') {
    $alt=Join-Path $dir 'ambiguous.json'
    [IO.File]::WriteAllText($alt,$trace.Replace('C:\\app2\\hello.exe',('C:\\app\\'+$suffix)))
    $blocked=Import-MsDefenderTrialTrace -Path $alt -TrialPath $trial -OutputPath $dir
    $time=[IO.File]::ReadAllText($blocked.JsonReport)|ConvertFrom-Json
    Confirm-Trial ($time.ScanBreakdown.TrialLink.Windows[0].Related -eq 4) 'ambiguous suffix ignored'
}
# An external tool (e.g. an archive expander) can be the target while its
# output tree is on a different drive. Preserve these scopes independently.
$toolRun=Join-Path $dir 'tool.json'
[IO.File]::WriteAllText($toolRun,$body.Replace('"Folder":"C:\\app"','"Folder":"D:\\build"'))
$tool=Import-MsDefenderTrialTrace -Path $raw -TrialPath $toolRun -OutputPath $dir
$trialView=([IO.File]::ReadAllText($tool.JsonReport)|ConvertFrom-Json).ScanBreakdown.TrialLink
Confirm-Trial ($trialView.Windows[0].FolderHits -eq 0 -and $trialView.Windows[0].TargetHits -eq 2 -and $trialView.Windows[0].CallerHits -eq 2) 'a separate folder does not change exact target matches'
function New-TrialCoverage([string]$Overview) {
    $alt=Join-Path $dir 'alternate.json'
    [IO.File]::WriteAllText($alt,$trace.Replace('"SkipScanCount":1',$Overview))
    Import-MsDefenderTrialTrace -Path $alt -TrialPath $trial -OutputPath $dir
}
$zero='"FileScans":0,"OnDemandScans":0,"ProcessScans":0,'
Reject-Trial {New-TrialCoverage ($zero+'"SkipScanCount":5')} 'trial'
Reject-Trial {New-TrialCoverage ($zero+'"SkipScanCount":3')} 'trial'
$possible=New-TrialCoverage ($zero+'"SkipScanCount":2')
Confirm-Trial (([IO.File]::ReadAllText($possible.JsonReport)|ConvertFrom-Json).ScanBreakdown.TrialLink.Source.CountCheck -ceq 'Partial') 'one skip unconfirmed'
$unseen=New-TrialCoverage '"SkipScanCount":1,"FileScansDuration":3000'
Confirm-Trial (([IO.File]::ReadAllText($unseen.JsonReport)|ConvertFrom-Json).ScanBreakdown.TrialLink.Source.CountCheck -ceq 'Unknown') 'duration in an uncounted family'
$unresolved=New-TrialCoverage '"SkipScanCount":5'
Confirm-Trial (([IO.File]::ReadAllText($unresolved.JsonReport)|ConvertFrom-Json).ScanBreakdown.TrialLink.Source.CountCheck -ceq 'Partial') 'incomplete family counts cannot confirm skipped total'
function Refuse-Series($change,$case) {
    if ($change -ceq $body){throw "Unchanged workload test $case"}
    $f=Join-Path $dir 'malformed.json'
    [IO.File]::WriteAllText($f,$change)
    Reject-Trial {Import-MsDefenderTrialTrace -Path $raw -TrialPath $f -OutputPath $dir} 'trial'
}
Refuse-Series $body.Replace('"SchemaVersion":1','"SchemaVersion":2') 'input 1'
Refuse-Series $body.Replace('"Frequency":10000000','"Frequency":0') 'input 2'
Refuse-Series $body.Replace('"Frequency":10000000','"Frequency":3.0') 'input 3'
Refuse-Series $body.Replace('"Frequency":10000000','"Frequency":10000000,"Frequency":10000000') 'input 4'
Refuse-Series $body.Replace('"Id":2','"Id":3') 'input 5'
Refuse-Series $body.Replace('"Ordinal":1','"Ordinal":2') 'input 6'
Refuse-Series $body.Replace('"SeriesId":1','"SeriesId":7') 'input 7'
Refuse-Series $body.Replace('"Cycle":2','"Cycle":4') 'input 8'
Refuse-Series $body.Replace('"Warmup":false','"Warmup":true') 'input 9'
Refuse-Series $body.Replace('"ElapsedQpc":60000','"ElapsedQpc":100000000000000000000') 'input 10'
Refuse-Series $body.Replace('"ExitCode":0','"ExitCode":1') 'input 11'
Refuse-Series $body.Replace('"ExitCode":0','"ExitCode":0,"Output":"test"') 'input 12'
Refuse-Series $body.Replace('"Label":"Other build"','"Label":"Warm launch"') 'input 13'
Refuse-Series $body.Replace('"Folder":"C:\\app"','"Folder":"C:\\"') 'input 14'
Refuse-Series $body.Replace('"Target":"C:\\app\\hello.exe"','"Target":"\\\\server\\file"') 'input 15'
Refuse-Series $body.Replace('"Folder":"C:\\app"','"Folder":"C:\\app\\..\\x"') 'input 16'
Refuse-Series $body.Replace('"Folder":"C:\\app"','"Folder":"C:\\app\\a."') 'input 17'
Refuse-Series $body.Replace('"Folder":"C:\\app"','"Folder":"C:\\app:*"') 'input 18'
Refuse-Series $body.Replace('"StartFileTime":"133820500000220001"','"StartFileTime":"133820500000199999"') 'input 19'
Refuse-Series $body.Replace('"EndFileTime":"133820500000280001"','"EndFileTime":"133820500000220000"') 'input 20'
Refuse-Series $body.Replace('"EndFileTime":"133820500000280001"','"EndFileTime":133820500000280001') 'input 21'
Refuse-Series $body.Replace('"Sha256":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"','"Sha256":"abc"') 'input 22'
function Refuse-Trial([string]$Change,[string]$Case) {
    if ($Change -ceq $text){throw "Unchanged link test $Case"}
    $bad=Join-Path $dir 'bad.json'
    $dest=Join-Path $dir 'bad.xlsx'
    [IO.File]::WriteAllText($bad,$Change)
    $blocked=$false
    try {Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $dest|Out-Null}
    catch {$blocked=$_.Exception.Message -like '*Invalid scan breakdown*'}
    Confirm-Trial ($blocked -and -not [IO.File]::Exists($dest)) "block $Case"
}
Refuse-Trial $text.Replace('"Ordinal":2,','"Ordinal":6,') 'saved 1'
Refuse-Trial $text.Replace('"Coverage":"Covered"','"Coverage":"Unverified"') 'saved 2'
Refuse-Trial $text.Replace('"Clock mismatch"','"Covered"') 'saved 3'
Refuse-Trial $text.Replace('"Related":4','"Related":5') 'saved 4'
Refuse-Trial $text.Replace('"AllRequests":5','"AllRequests":6') 'saved 5'
Refuse-Trial $text.Replace('"CallerHits":2','"CallerHits":0') 'saved 6'
Refuse-Trial $text.Replace('"Skipped":1','"Skipped":2') 'saved 7'
Refuse-Trial $text.Replace('"MeasuredBusyTicks":100000','"MeasuredBusyTicks":140000') 'saved 8'
Refuse-Trial $text.Replace('"UnknownBusyTicks":20000','"UnknownBusyTicks":21000') 'saved 9'
Refuse-Trial $text.Replace('"MeasuredSumTicks":140000','"MeasuredSumTicks":100000') 'saved 10'
Refuse-Trial $text.Replace('"CoveredTicks":50000','"CoveredTicks":90000') 'saved 11'
Refuse-Trial $text.Replace('"Ordinal":1,"ScanId":1','"Ordinal":1,"ScanId":2') 'saved 12'
Refuse-Trial $text.Replace('"Target":true','"Target":false') 'saved 13'
Refuse-Trial $text.Replace('"Caller":true','"Caller":false') 'saved 14'
Refuse-Trial $text.Replace('"OverlapTicks":90000','"OverlapTicks":50000') 'saved 15'
Refuse-Trial $text.Replace('"RepeatMedianTicks":30000','"RepeatMedianTicks":60000') 'saved 16'
Refuse-Trial $text.Replace('"MeasuredWindows":1','"MeasuredWindows":0') 'saved 17'
Refuse-Trial $text.Replace('"CountCheck":"Reported counts match"','"CountCheck":"Partial"') 'saved 18'
Refuse-Trial $text.Replace('"KnownFamilies":1','"KnownFamilies":4') 'saved 19'
Refuse-Trial $text.Replace('"Path":"C:\\app2\\hello.exe"','"Path":"C:\\app\\hello.exe"') 'saved 20'
Refuse-Trial $text.Replace('"TrialLink":','"triallink":') 'saved 21'
Refuse-Trial $text.Replace('"TrialRaw"','"Raw"') 'saved 22'
Refuse-Trial $text.Replace('"FileName":"rounds.json"','"FileName":"..\\x.json"') 'saved 23'
Refuse-Trial $text.Replace('"CounterTicks":100000','"CounterTicks":1.0e5') 'saved 24'
Refuse-Trial $text.Replace('"FolderHits":3','"FolderHits":3,"FolderHits":3') 'saved 25'
Reject-Trial { Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'redacted.xlsx') -Redact } 'restricted data'
$book=Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'launch.xlsx')
Confirm-Trial ($book.Length -gt 0) 'open workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'TrialSource','TrialSeries','TrialRuns','TrialWindows','TrialLinks','TrialSummary','BreakdownScans') {
        Confirm-Trial ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
# A small pair of requests can otherwise multiply a long field across the
# full CSV. Test the bound before writing any trial dashboard.
& $module {Initialize-DefenderJsonReader}
$scope=[DefenderEvidence.BreakdownScope]::new()
$scope.Format='TrialRaw'
$scope.FileName='input.json'
$scope.Sha256='A'*64
$steps=@(for ($i=0;$i -lt 1100;$i++) {New-Trial ($i+1) 1 ($i+1) $false ($i*100) (($i+1)*100) 100})
$longLog=[ordered]@{SchemaVersion=1;ComputerName='EXAMPLE';Frequency=10000000;Series=@($series[0]);Trials=$steps}
$longText=$longLog|ConvertTo-Json -Compress -Depth 6
$base=[ordered]@{
    Overview=[ordered]@{StartTime=$epoch;EndTime=$epoch+110000;RealTimeScans=2;RealTimeScansDuration=220000}
    TopScans=@(
        New-Scan 0 110000 $exe 'C:\host.exe' 'Unrecognised'
        New-Scan 0 110000 $exe 'C:\companion.exe' 'Unrecognised'
    )
}
$shortText=$base|ConvertTo-Json -Compress -Depth 6
$scope.Bytes=$shortText.Length
$many=[DefenderEvidence.ScanBreakdown]::ImportTrials($scope,$shortText,$longText,'ledger.json',$longText.Length,('A'*64))
Confirm-Trial ($many.TrialLink.Links.Length -eq 2200) 'many short edges'
foreach($key in 'SkipReason','Reason') {
    foreach ($s in $base.TopScans) {$s[$key]='x'*32000}
    $wide=$base|ConvertTo-Json -Compress -Depth 6
    $scope.Bytes=$wide.Length
    $accepted=$false
    try {
        $null=[DefenderEvidence.ScanBreakdown]::ImportTrials($scope,$wide,$longText,'ledger.json',$longText.Length,('A'*64))
        $accepted=$true
    } catch { }
    Confirm-Trial (-not $accepted) "bounded expanded $key"
    foreach ($s in $base.TopScans) {$s[$key]='Unrecognised'}
}
Write-Host "[PASS] $checks trial timing checks."
