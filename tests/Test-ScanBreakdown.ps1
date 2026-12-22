#Requires -Version 5.1
# Synthetic native Performance Analyzer results. No ETW collector or live scan.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('breakdown-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Drill([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Breakdown failed for $Case"}
    $script:checks++
}
function Reject-Drill([scriptblock]$Run,[string]$Token) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Drill $why "refuse $Token"
}
$command=Get-Command Import-MsDefenderScanBreakdown -ErrorAction SilentlyContinue
Confirm-Drill ($null -ne $command) 'public command'
$epoch=133828416000000001L
$first=[ordered]@{
    StartTime=$epoch;EndTime=$epoch+70001L;Duration=70001L;ScanType='RealTimeScan';SkipReason='Not skipped'
    Path='C:\src\first.cs';ProcessPath='C:\build\agent.exe';Image='agent.exe';ProcessId=4294967295L
    ProcessName='agent';Reason='OnOpen';Comments=@('Review the source.','Preserve order.','Review the source.')
}
$second=[ordered]@{
    StartTime=$epoch+60000L;EndTime=$epoch+90003L;Duration=30003L;ScanType='FileScan';SkipReason='Optimization'
    Path='C:\src\first.cs';Reason=''
}
$third=[ordered]@{
    StartTime=$epoch+111000L;EndTime=$epoch+111200L;Duration=200L;ScanType='Other';SkipReason='Future status'
    Path='=note.cs';Reason='Other'
}
$totals=[ordered]@{Count=2;TotalDuration=100004L;MinDuration=30003L;AverageDuration=50002L;MedianDuration=50002L;MaxDuration=70001L}
$file=$totals+[ordered]@{Path=$first.Path;Scans=@($first,$second)}
$process=$totals+[ordered]@{ProcessPath=$first.ProcessPath;Scans=@($first)}
$suffix=$totals+[ordered]@{Extension='.cs';Scans=@($first,$second)}
$folder=$totals+[ordered]@{Path='src';Files=@($file);Scans=@($first,$second);Processes=@($process)}
$overview=[ordered]@{
    StartTime=$epoch;EndTime=$epoch+150000L;RealTimeScans=2;RealTimeScansDuration=70201L
    FileScans=1;FileScansDuration=30003L;SkipScanCount=1;MaxScanDuration=70001L;MedianScanDuration=30003L
    PerfHints=@('Use comparable workloads.','Observe an additional run.')
}
$native=[ordered]@{
    TopFiles=@(($file+[ordered]@{Processes=@($process)}))
    TopProcesses=@(($process+[ordered]@{Files=@($file);Extensions=@($suffix);Folder=@($totals+[ordered]@{Path='C:';Folder=@($totals+[ordered]@{Path='src';Scans=@($first)})})}))
    TopExtensions=@(($suffix+[ordered]@{Processes=@($process);Files=@($file)}))
    TopPaths=@(($totals+[ordered]@{Path='C:';Folder=@($folder)}))
    TopScans=@($first,$second,$third)
    Overview=$overview
}
$source=Join-Path $dir 'rankings.json'
$raw=ConvertTo-Json -InputObject $native -Depth 30 -Compress
[IO.File]::WriteAllText($source,$raw)
$export=Import-MsDefenderScanBreakdown -Path $source -OutputPath $dir
$text=[IO.File]::ReadAllText($export.JsonReport)
$report=$text|ConvertFrom-Json
$b=$report.ScanBreakdown
Confirm-Drill ($report.ReportMetadata.Kind -ceq 'ScanBreakdown' -and $report.ReportMetadata.SchemaVersion -eq 3) 'report schema'
Confirm-Drill ($b.Scope.Format -ceq 'Raw' -and $b.Scope.Sha256 -ceq (Get-FileHash -LiteralPath $source).Hash -and
    $b.Scope.Bytes -eq (Get-Item -LiteralPath $source).Length -and $b.Scope.FileName -ceq 'rankings.json') 'raw identity'
Confirm-Drill ($b.Scope.Sections -ceq 'File|Process|Extension|Folder|Scan' -and $null -eq $b.Scope.TopN -and $null -eq $b.Scope.MinDurationMs) 'raw does not invent query parameters'
Confirm-Drill ($b.Queries.Count -eq 1 -and $b.Queries[0].Name -ceq 'Raw' -and $null -eq $b.Queries[0].DuplicateStartWarnings) 'raw unknown warnings'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Drill ($text.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0) 'no source parent path'
Confirm-Drill ($b.Groups.Count -eq 14 -and @($b.Groups|Where-Object ParentId -eq 0).Count -eq 4) 'retain all group relationships'
Confirm-Drill ($b.Groups[0].Dimension -ceq 'File' -and $b.Groups[0].Label -ceq $first.Path -and
    $b.Groups[0].TotalTicks -ceq '100004' -and $b.Groups[0].MeanTicks -ceq '50002' -and
    $b.Groups[0].Sections -ceq 'Process|Scan') 'file stats and child section coverage'
Confirm-Drill ($b.Groups[1].Dimension -ceq 'Process' -and $b.Groups[1].ParentId -eq 1 -and $b.Groups[1].Label -ceq $first.ProcessPath) 'file to process'
$branch=$b.Groups|Where-Object {$_.ParentId -eq 0 -and $_.Dimension -eq 'Process'}
Confirm-Drill (@($b.Groups|Where-Object ParentId -eq $branch.Id).Count -eq 3) 'process to folders, files and extensions'
$nested=@($b.Groups|Where-Object {$_.Dimension -eq 'Folder' -and $_.ParentId -gt 0 -and $_.Label -ceq 'src'})
Confirm-Drill ($nested.Count -eq 2 -and $nested[0].Id -ne $nested[1].Id) 'preserve repeated folder segments under distinct parents'
$scans=@($b.Scans|Where-Object GroupId -eq 0)
Confirm-Drill ($scans.Count -eq 3 -and $b.Scans.Count -gt 15) 'root and nested examples kept apart'
Confirm-Drill (($scans.State -join ',') -ceq 'Measured,Skipped,Unknown') 'scan state independent of duration'
Confirm-Drill ($scans[0].StartFileTime -ceq [string]$epoch -and $scans[0].EndFileTime -ceq [string]($epoch+70001L) -and $scans[0].Ticks -ceq '70001') 'exact FILETIME and duration'
Confirm-Drill ($null -eq $scans[1].ProcessPath -and $scans[1].Reason -ceq '' -and $null -eq $scans[1].Image) 'preserve missing path and empty reason'
Confirm-Drill ($scans[0].ProcessId -eq 4294967295L -and $scans[0].Image -ceq 'agent.exe') 'full process ID range'
Confirm-Drill (($b.Notes|Where-Object ScanId -eq $scans[0].Id).Count -eq 3 -and @($b.Notes|Where-Object ScanId -eq 0).Count -eq 2) 'preserve repeated comments and provider hints'
Confirm-Drill ($b.Overview.StartFileTime -ceq [string]$epoch -and $b.Overview.RealTimeScans -eq 2 -and $b.Overview.RealTimeTicks -ceq '70201' -and $null -eq $b.Overview.OnDemandScans) 'nullable overview families'
Confirm-Drill (@($b.Scans|Where-Object {$_.GroupId -eq 2 -and $_.Path -ceq $first.Path}).Count -eq 1) 'process within file within scan'
Copy-Item -LiteralPath $export.JsonReport -Destination (Join-Path $OutputRoot 'breakdown.json') -Force
Copy-Item -LiteralPath $export.HtmlReport -Destination (Join-Path $OutputRoot 'breakdown.html') -Force
function Reject-Raw([string]$Body,[string]$Case) {
    if ($Body -ceq $raw) {throw "Missing raw test $Case"}
    $bad=Join-Path $dir 'bad.json'
    [IO.File]::WriteAllText($bad,$Body)
    $where=Join-Path $dir 'bad-raw'
    Reject-Drill {Import-MsDefenderScanBreakdown -Path $bad -OutputPath $where} 'native breakdown'
    Confirm-Drill (-not [IO.Directory]::Exists($where)) "no report for $Case"
}
Reject-Raw $raw.Replace('"Count":2','"Count":1') 'invalid parent count'
Reject-Raw $raw.Replace('"Count":2','"Count":2,"Count":2') 'repeated property'
Reject-Raw $raw.Replace('"Count":2','"count":2') 'aliased field'
Reject-Raw $raw.Replace('"Duration":70001','"Duration":70002') 'incorrect scan duration'
Reject-Raw $raw.Replace('"Duration":70001','"Duration":70001.0') 'fractional token'
Reject-Raw $raw.Replace('"TotalDuration":100004','"TotalDuration":"100004"') 'text ticks in native report'
Reject-Raw $raw.Replace('"TotalDuration":100004','"TotalDuration":100003') 'inconsistent mean'
Reject-Raw $raw.Replace('"MinDuration":30003','"MinDuration":70004') 'bad bounds'
Reject-Raw $raw.Replace('"ProcessId":4294967295','"ProcessId":4294967296') 'overflowing id'
Reject-Raw $raw.Replace('"SkipReason":"Optimization"','"SkipReason":{"Name":"Optimization"}') 'wrong field type'
Reject-Raw $raw.Replace('"Comments":[','"Comments":[false,') 'nontext comment'
Reject-Raw $raw.Replace('"TopFiles":[','"Unsupported":[70],"TopFiles":[') 'unexpected root'
Reject-Raw $raw.Replace('"TopPaths":[','"topPaths":[') 'wrong root spelling'
Reject-Raw $raw.Replace('"TopScans":[','"TopScans":null,"TopScans":[') 'duplicate section'
Reject-Raw $raw.Replace('"Extension":".cs"','"Extension":".dll"') 'incorrect extension membership'
Reject-Raw $raw.Replace('"Path":"src"','"Path":"other"') 'incorrect nested folder membership'
Reject-Raw '{"Overview":{"StartTime":100,"EndTime":110,"MaxScanDuration":50}}' 'impossible scan span'
Reject-Raw '{"Overview":{"RealTimeScans":0,"RealTimeScansDuration":50}}' 'time without a matching family count'
Reject-Raw '{"Overview":{"FileScans":2,"FileScansDuration":71,"MaxScanDuration":35}}' 'family duration outside bounds'
Reject-Raw '{"Overview":{"StartTime":100,"EndTime":110,"MedianScanDuration":11}}' 'impossible median span'
Reject-Raw '{"Overview":{"FileScans":1,"FileScansDuration":3},"TopScans":[{"ScanType":"FileScan","StartTime":10,"EndTime":14,"Duration":4}]}' 'root example exceeds overview family'
$odd='{"TopFiles":[{"Path":"sample","Count":3,"TotalDuration":6,"AverageDuration":2,"MinDuration":1,"MaxDuration":3,"MedianDuration":2'
Reject-Raw ($odd.Replace('"MedianDuration":2','"MedianDuration":1')+'}]}') 'infeasible odd median'
$even='{"TopFiles":[{"Path":"sample","Count":4,"TotalDuration":13,"AverageDuration":3,"MinDuration":1,"MaxDuration":6,"MedianDuration":4}]}'
Reject-Raw $even 'infeasible even median'
$examples=',"Scans":[{"StartTime":50,"EndTime":53,"Duration":3},{"StartTime":60,"EndTime":62,"Duration":2},{"StartTime":70,"EndTime":71,"Duration":1}]}]}'
Reject-Raw ($odd.Replace('"MinDuration":1','"MinDuration":0').Replace('"MaxDuration":3','"MaxDuration":4')+$examples) 'complete examples contradict extrema'
Reject-Raw ($odd+',"Scans":[{"StartTime":50,"EndTime":52,"Duration":2}]}]}') 'first example is shorter than the maximum'
$child=',"Processes":[{"ProcessPath":"app","Count":3,"TotalDuration":6,"AverageDuration":2,"MinDuration":1,"MaxDuration":3,"MedianDuration":2}]}]}'
Reject-Raw ($odd.Replace('"MinDuration":1','"MinDuration":0').Replace('"MaxDuration":3','"MaxDuration":4')+$child) 'complete group contradicts extrema'
$cut=Join-Path $dir 'cut.json'
[IO.File]::WriteAllBytes($cut,[byte[]]([Text.Encoding]::UTF8.GetBytes('{"TopScans":[]}')+0xc2))
Reject-Drill { Import-MsDefenderScanBreakdown -Path $cut -OutputPath $dir } 'native breakdown'
[IO.File]::WriteAllText($cut,$odd+$examples,[Text.UTF8Encoding]::new($true,$true))
$allowed=Import-MsDefenderScanBreakdown -Path $cut -OutputPath $dir
Confirm-Drill ([IO.File]::Exists($allowed.JsonReport)) 'UTF-8 BOM and valid odd median'
[IO.File]::WriteAllText($cut,$even.Replace('"MedianDuration":4','"MedianDuration":3'))
$allowed=Import-MsDefenderScanBreakdown -Path $cut -OutputPath $dir
Confirm-Drill ([IO.File]::Exists($allowed.JsonReport)) 'valid even median'
$fullLeaf='{"TopPaths":[{"Path":"c:","Count":1,"TotalDuration":3,"MaxDuration":3,"MinDuration":3,"AverageDuration":3,"MedianDuration":3,"Folder":[{"Path":"C:\\item.exe","Count":1,"TotalDuration":3,"MaxDuration":3,"MinDuration":3,"AverageDuration":3,"MedianDuration":3,"Scans":[{"Path":"c:\\item.exe","StartTime":1,"EndTime":4,"Duration":3}]}]}]}'
[IO.File]::WriteAllText($cut,$fullLeaf)
$allowed=Import-MsDefenderScanBreakdown -Path $cut -OutputPath $dir
Confirm-Drill ([IO.File]::Exists($allowed.JsonReport)) 'full file name stored as final folder label'
Reject-Raw $fullLeaf.Replace('"Path":"c:"','"Path":"d:"') 'detached full path in folder'
Reject-Raw $raw.Replace('"FileScansDuration":30003','"FileScansDuration":40000') 'single known family sample exhausts declared count'
Reject-Raw $raw.Replace('"SkipScanCount":1','"SkipScanCount":0') 'summary skipped count'
Reject-Raw '{"Overview":{"RealTimeScans":2,"RealTimeScansDuration":10,"MaxScanDuration":6},"TopScans":[{"ScanType":"RealTimeScan","Duration":3,"StartTime":1,"EndTime":4}]}' 'unseen family work would exceed the maximum'
$whole='{"TopFiles":[{"Path":"sample","Count":5,"TotalDuration":15,"AverageDuration":3,"MinDuration":1,"MaxDuration":5,"MedianDuration":3,"Processes":[{"ProcessPath":"app","Count":5,"TotalDuration":15,"AverageDuration":3,"MinDuration":1,"MaxDuration":5,"MedianDuration":2}]}]}'
Reject-Raw $whole 'same population with incompatible medians'
$many=@(foreach($i in 1..520){'{"Path":"'+$i+'","Count":1,"TotalDuration":0,"AverageDuration":0,"MinDuration":0,"MaxDuration":0,"MedianDuration":0}'})
$wide='{"TopPaths":[{"Path":"'+('x'*32740)+'","Count":520,"TotalDuration":0,"AverageDuration":0,"MinDuration":0,"MaxDuration":0,"MedianDuration":0,"Folder":['+($many -join ',')+']}]}'
Reject-Raw $wide 'expanded folder labels exceed the total text limit'
Reject-Raw '{}' 'no analysis'
Reject-Raw ($raw+' {}') 'trailing data'
Reject-Drill {Import-MsDefenderScanBreakdown -Path $source -TopN 2 -OutputPath $dir} 'ETL only'
Reject-Drill {Import-MsDefenderScanBreakdown -Path 'https://example.invalid/x.json' -OutputPath $dir} 'local'
Reject-Drill {Import-MsDefenderScanBreakdown -Path $source -OutputPath '\\example.invalid\evidence'} 'local'
Reject-Drill {Import-MsDefenderScanBreakdown -Path $export.HtmlReport -OutputPath $dir} 'ETL or JSON'
if ($env:OS -eq 'Windows_NT') {
    Reject-Drill {Import-MsDefenderScanBreakdown -Path $source -OutputPath $PSScriptRoot} 'blocked'
}
$only=Join-Path $dir 'single.json'
[IO.File]::WriteAllText($only,'{"TopExtensions":[{"Extension":"","Count":1,"TotalDuration":0,"MinDuration":0,"MaxDuration":0,"MedianDuration":0,"AverageDuration":0,"Scans":[]}]}')
$single=Import-MsDefenderScanBreakdown -Path $only -OutputPath $dir
$lone=([IO.File]::ReadAllText($single.JsonReport)|ConvertFrom-Json).ScanBreakdown
Confirm-Drill ($null -eq $lone.Overview -and $lone.Scans.Count -eq 0 -and $lone.Groups[0].Sections -ceq 'Scan' -and $lone.Groups[0].Label -ceq '') 'empty extension, no summary and known empty list'
Copy-Item -LiteralPath $single.JsonReport -Destination (Join-Path $OutputRoot 'breakdown-one.json') -Force
[IO.File]::WriteAllText($only,'{"TopScans":[],"TopFiles":[]}')
$empty=Import-MsDefenderScanBreakdown -Path $only -OutputPath $dir
Confirm-Drill (([IO.File]::ReadAllText($empty.JsonReport)|ConvertFrom-Json).ScanBreakdown.Scope.Sections -ceq 'File|Scan') 'record empty source sections'
Copy-Item -LiteralPath $empty.JsonReport -Destination (Join-Path $OutputRoot 'breakdown-empty.json') -Force
$trace=Join-Path $dir 'raw.etl'
[IO.File]::WriteAllText($trace,'Not a trace')
function Invoke-DrillMock([string]$Mode) {
    & $module {
        param($Name,$Folder,$Report,$Mode)
        function Read-ScanBreakdownPart($Options) {
            if ($Options.TopScans -ne 4 -or -not $Options.Overview -or -not $Options.Raw -or $Options.MinDuration -cne '0ms') {
                throw 'Expected common options'
            }
            $result=[ordered]@{TopScans=$Report.TopScans;Overview=$Report.Overview;DuplicateStartWarnings=2}
            if ($Options['TopFiles']) {
                if ($Options.TopProcessesPerFile -ne 4 -or $Options.TopScansPerProcessPerFile -ne 3) {throw 'Expected process drill-down'}
                $result.TopFiles=$Report.TopFiles
            } elseif ($Options['TopProcesses']) {
                if ($Options.TopFilesPerProcess -ne 4 -or $Options.TopScansPerExtensionPerProcess -ne 3) {throw 'Expected file drill-down'}
                $result.TopProcesses=$Report.TopProcesses
                if ($Mode -eq 'differ') { $result.TopScans=@() }
            } elseif ($Options['TopExtensions']) {
                if ($Options.TopScansPerFilePerExtension -ne 3 -or $Options.TopPathsPerExtension -ne 4) {throw 'Expected extension drill-down'}
                $result.TopExtensions=$Report.TopExtensions
                if ($Mode -eq 'omit') { $result.Remove('TopExtensions') }
            } elseif ($Options['TopPaths']) {
                if ($Options.TopPathsDepth -ne 3 -or $Options.TopProcessesPerPath -ne 4) {throw 'Expected directory drill-down'}
                $result.TopPaths=$Report.TopPaths
            } else { throw 'Unknown top-level query' }
            $result
        }
        Import-MsDefenderScanBreakdown -Path $Name -OutputPath $Folder -TopN 4 -Nested 4 -ScansPerGroup 3 -PathDepth 3
    } $trace $dir $native $Mode
}
$fake=Invoke-DrillMock good
$combined=([IO.File]::ReadAllText($fake.JsonReport)|ConvertFrom-Json).ScanBreakdown
Confirm-Drill ($combined.Groups.Count -eq $b.Groups.Count -and $combined.Scans.Count -eq $b.Scans.Count -and $combined.Notes.Count -eq $b.Notes.Count) 'four queries share each root example only once'
Confirm-Drill ($combined.Scope.Format -ceq 'ETL' -and $combined.Scope.TopN -eq 4 -and $combined.Scope.PathDepth -eq 3) 'explicit query limits'
Confirm-Drill ($combined.Queries.Count -eq 4 -and @($combined.Queries|Where-Object DuplicateStartWarnings -ne 2).Count -eq 0) 'separate duplicate warning counts'
Copy-Item -LiteralPath $fake.JsonReport -Destination (Join-Path $OutputRoot 'breakdown-trace.json') -Force
Reject-Drill {Invoke-DrillMock differ} 'native breakdown'
Reject-Drill {Invoke-DrillMock omit} 'native breakdown'
function Refuse-Drill([string]$Body,[string]$Case) {
    if ($text -ceq $Body) { throw "Test failed to change $Case" }
    $bad=Join-Path $dir 'invalid.json'
    $dest=Join-Path $dir 'invalid.xlsx'
    [IO.File]::WriteAllText($bad,$Body)
    $blocked=$false
    try {Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $dest|Out-Null}
    catch { $blocked=$_.Exception.Message -like '*Invalid scan breakdown*' -or $_.Exception.Message -like '*Invalid Defender*' }
    Confirm-Drill ($blocked -and -not [IO.File]::Exists($dest)) "block $Case"
}
Refuse-Drill $text.Replace('"Label":".cs"','"Label":".dll"') 'false extension membership'
Refuse-Drill $text.Replace('"Label":"src"','"Label":"other"') 'false folder membership'
Refuse-Drill $text.Replace('"FileTicks":"30003"','"FileTicks":"40000"') 'extra family time'
Refuse-Drill $text.Replace('"FileScans":1','"FileScans":0') 'invalid family count'
Refuse-Drill $text.Replace('"MaxScanTicks":"70001"','"MaxScanTicks":"700010"') 'impossible overview maximum'
Refuse-Drill $text.Replace('"MedianTicks":"50002"','"MedianTicks":"50001"') 'inconsistent median'
Refuse-Drill $text.Replace('"ParentId":0','"ParentId":1') 'parent cycle'
Refuse-Drill $text.Replace('"Position":1','"Position":3') 'position gaps'
Refuse-Drill $text.Replace('"TotalTicks":"100004"','"TotalTicks":"100005"') 'modified totals'
Refuse-Drill $text.Replace('"Label":"C:\\build\\agent.exe"','"Label":"C:\\build\\other.exe"') 'false process context'
Refuse-Drill $text.Replace('"Label":"C:\\src\\first.cs"','"Label":"wrong.cs"') 'false file context'
Refuse-Drill $text.Replace('"Ticks":"70001"','"Ticks":70001') 'numeric saved duration'
Refuse-Drill $text.Replace('"State":"Skipped"','"State":"Measured"') 'false completion'
Refuse-Drill $text.Replace('"Sections":"Process|Scan"','"Sections":"Process"') 'unreported section'
Refuse-Drill $text.Replace('"GroupId":0','"GroupId":999') 'missing owner'
Refuse-Drill $text.Replace('"ScanId":0','"ScanId":999') 'unlinked hints'
Refuse-Drill $text.Replace('"RealTimeScans":2','"RealTimeScans":2,"RealTimeScans":2') 'duplicate overview key'
Refuse-Drill $text.Replace('"SchemaVersion":3','"schemaVersion":3') 'metadata alias'
Refuse-Drill $text.Replace('"ScanBreakdown":','"scanBreakdown":') 'section alias'
Reject-Drill {Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'redacted.xlsx') -Redact} 'restricted data'
$book=Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'breakdown.xlsx')
Confirm-Drill ($book.Length -gt 0) 'open workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'BreakdownScope','BreakdownOverview','BreakdownQueries','BreakdownGroups','BreakdownScans','BreakdownNotes') {
        Confirm-Drill ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks scan breakdown checks."
