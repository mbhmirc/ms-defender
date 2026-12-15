#Requires -Version 5.1
# Import existing data only. No dependency on an installed Linux or macOS sensor.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'mdatp-input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Import([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved activity import failed for $Name"}
    $checks.Add($Name)
}
function Save-Statistics([string]$Content,[string]$Name,[string]$Format='MdatpStatistics',[string]$Suffix='json') {
    $f=Join-Path $dir ('private-host.'+$Suffix)
    [IO.File]::WriteAllText($f,$Content,[Text.UTF8Encoding]::new($false))
    $out=Import-MsDefenderPerformanceReport -Path $f -Format $Format -OutputPath $dir -SourceHost 'private-host' -TopN 2
    $data=Get-Content -LiteralPath $out.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
    Check-Import ($data.SourceInfo.Sha256 -eq (Get-FileHash -LiteralPath $f).Hash -and $data.SourceInfo.Format -eq $Format) "provenance $Name"
    Check-Import (-not $data.PerformanceImpactTable.Count -and -not $data.PSObject.Properties['ExclusionSuggestions']) 'no synthetic duration or policy'
    Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot "$Name.html") -Force
    Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot "$Name.json") -Force
    return $data
}
$inputReport=@'
{"counters":[
 {"id":87001,"name":"builder","path":"/devteam/Bin/builder","totalFilesScanned":120,"secret":"omit_this"},
 {"id":"87012","name":"builder","path":"/devteam/Bin/builder","total_files_scanned":"37","unknownTime":"100"},
 {"id":"87001","name":"builder","path":"/devteam/bin/builder","totalFilesScanned":"42"},
 {"id":87004,"name":"parse","path":"","totalFilesScanned":"0"},
 {"id":1,"name":"unknown","totalFilesScanned":1}
]}
'@
$report=Save-Statistics $inputReport 'mdatp-stats'
$m=$report.Mdatp
Check-Import ($m.Metric -eq 'Real-time scans' -and $m.Count -eq 200 -and $m.Rows.Count -eq 5) 'camel and snake case numeric fields, unused and repeated PID rows'
Check-Import ($m.Groups.Count -eq 2 -and $m.SourceCount -eq 4 -and $m.Groups[0].Count -eq 157 -and $m.Groups[0].SharePct -eq 78.5) 'ranked case-sensitive grouping by path'
Check-Import ($m.Groups[1].Source -ceq '/devteam/bin/builder' -and $m.Groups[1].Count -eq 42 -and $m.Rows[3].Identity -eq 'Name only') 'case, spelling and missing paths'
Check-Import ($null -eq $m.DurationMs -and $null -eq $m.Groups[0].DurationMs -and $m.TimedRows -eq 0) 'unknown time retained as unknown'
Check-Import (($m|ConvertTo-Json -Depth 9) -notmatch 'omit_this|unknownTime') 'ignore unrelated payloads'
$cli=@'
=====================================
Process id: 280
Name: document editor
Path: "/devteam/docs/editor"
Total files scanned: 4
Scan time (ns): "2500123"
Status: Active
=====================================
Process id: 293
Name: writer
Path: "/usr/bin/writer"
Total files scanned: 12
Scan time (ns): "4000000000"
Status: Inactive
'@
$t=(Save-Statistics $cli 'mdatp-text' 'MdatpStatistics' 'txt').Mdatp
Check-Import ($t.Count -eq 16 -and $t.TimedRows -eq 2 -and $t.DurationMs -eq 4002.500123) 'explicit nanoseconds convert exactly once'
Check-Import ($t.Rows[0].DurationMs -eq 2.500123 -and $t.Rows[0].Name -eq 'document editor' -and $t.Groups[0].DurationMs -eq 4000) 'duration and process names in formatted output'
$hot=@'
{"startTime":"1710000000000000","endTime":"1710000015000000","totalEvent":"895","eventSource":[
 {"authCount":"51","notifyCount":"2","path":"/devteam/source/example.js","pidCount":"5","teamId":"omit_this","csId":"omit_this"},
 {"authCount":"11","notifyCount":"3","path":"/devteam/source/Second.js","pidCount":"1"}]}
'@
foreach ($type in 'Files','Executables') {
    $s=(Save-Statistics $hot "mdatp-hot$type" "MdatpHot$type").Mdatp
    Check-Import ($s.Count -eq 67 -and $s.ReportedEvents -eq 895 -and $s.Rows[0].Count -eq 53 -and $s.Rows[0].PidCount -eq 5) 'partial events and independent total'
    Check-Import ($s.Groups[0].Count -eq 53 -and $s.Metric -ne 'Real-time scans' -and ($s|ConvertTo-Json -Depth 10) -notmatch 'omit_this') 'events are not scans'
}
$redacted=Join-Path $OutputRoot 'mdatp-redacted.html'
Export-MsDefenderDashboard -ReportPath (Join-Path $OutputRoot 'mdatp-stats.json') -OutputPath $redacted -Redact -Force|Out-Null
Check-Import ([IO.File]::ReadAllText($redacted) -notmatch ('devteam|private-host|builder|87012|omit_this|'+$report.SourceInfo.Sha256)) 'no source, PID, path or hostname in reduced view'
$bad=Join-Path $dir 'bad.json'
foreach ($inputText in '{"counters":[]}', '{"counters":{"name":"bad","totalFilesScanned":1}}', '{"unexpected":[]}',
    $inputReport.Replace('120','-1'), $inputReport.Replace('120','true'), $inputReport.Replace('120','[5]'),
    $inputReport.Replace('120','9007199254740992'), $inputReport.Replace('120','1.25'),
    $inputReport.Replace('120','120,"total_files_scanned":7'),$inputReport.Replace('87001','-32'),
    $inputReport.Replace('"/devteam/Bin/builder"','{"a":1}'),$hot.Replace('"51"','false'),
    $hot.Replace('"895"','"0"'),$hot.Replace('"11"','"-1"'),$hot.Replace('"/devteam/source/Second.js"','null')) {
    [IO.File]::WriteAllText($bad,$inputText)
    $reject=$false
    $kind=if ($inputText.Contains('eventSource')) {'MdatpHotFiles'} else {'MdatpStatistics'}
    try {Import-MsDefenderPerformanceReport -Path $bad -Format $kind -OutputPath $dir|Out-Null} catch {$reject=$true}
    Check-Import $reject 'reject invalid schema, totals, identifiers and counts'
}
foreach ($item in $cli.Replace('(ns)','(ms)'),$cli.Replace('Status: Inactive','Path: "duplicate"'),$cli.Replace('4000000000','-1')) {
    $badText=Join-Path $dir 'bad.txt'
    [IO.File]::WriteAllText($badText,$item)
    $reject=$false
    try {Import-MsDefenderPerformanceReport -Path $badText -Format MdatpStatistics -OutputPath $dir|Out-Null} catch {$reject=$true}
    Check-Import $reject 'reject ambiguous text units and incomplete groups'
}
Write-Host "[PASS] $($checks.Count) offline mdatp grouped count, time, provenance and privacy checks."
