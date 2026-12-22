#Requires -Version 5.1
# Synthetic reader fixtures. No counter, message, task, process or network access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('station-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Workstation([bool]$Pass,[string]$Context) {
    if (!$Pass) {throw "Workstation review failed for $Context"}
    $script:checks++
}
function Reject-Workstation([scriptblock]$Command,[string]$Token,[string]$Case) {
    $why=$false
    try {& $Command|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Workstation $why "refuse $Case"
}
Confirm-Workstation ($module.ExportedFunctions.ContainsKey('Import-MsDefenderWorkstation')) 'import command'
$csv=[ordered]@{
    Memory=@'
time,os_up_h,boot,os_build,np_mb,pp_bytes_mb,pp_resident_mb,stby_core_mb,stby_norm_mb,stby_res_mb,freezero_mb,avail_mb,commit_mb,commit_limit_mb,modified_mb,cache_resident_mb,drv_resident_mb,code_resident_mb,ws_total_mb,ws_priv_mb,handles,threads,procs,pgin_s,pgout_s,pagefiles
2026-03-01 10:00:00,1,2026-03-01 09:00:00,26100.1,1200,850,770,50,2010,200,40,2300,1600,2000,11,220,10,20,1100,900,4500,760,126,60,10,C=4096
2026-03-01 10:01:00,1.02,2026-03-01 09:00:00,26100.1,1240,880,800,50,510,200,40,800,1800,2000,11,220,10,20,1120,920,4500,761,125,345.6,4,C=4096
2026-03-01 10:02:00,1.03,2026-03-01 09:00:00,26100.1,1250,910,850,na,510,200,40,na,na,2000,11,222,10,21,1115,904,4580,761,125,301.5,4,na
2026-03-01 10:03:00,1.05,2026-03-01 09:00:00,26100.2,1100,811,711,50,1510,200,40,1780,1200,2200,11,202,10,21,1110,905,4580,761,125,215,2,C=4096
2026-03-01 10:10:00,0.07,2026-03-01 10:06:00,26100.2,900,611,601,50,2510,200,40,2801,1100,2200,11,202,10,21,1110,905,4580,761,125,115,2,C=4096
'@
    Response=@'
time,probes,hung,nofg,p50_ms,p90_ms,p99_ms,max_ms,fg_proc,fg_procs_seen,cpu_pct,pgread_s,availmb,fgfault
2026-03-01 10:00:00,20,1,2,2,12.25,28,40,editor,2,45,58,2000,14
2026-03-01 10:01:00,0,0,5,0,0,0,0,-,0,25,na,na,
2026-03-01 10:02:00,40,0,1,1,3,6,9,editor,1,1,10,3000,0
'@
    Desktop=@'
time,dwm_pid,dwm_up_h,os_up_h,cpu_pct,hot_tid,hot_pct,pass_per_s,p50_ms,p90_ms,ms_per_pass,ms_per_pass_hot,private_mb,gpu_local_mb,gpu_pct,handles,threads,top_windows,vis_windows,crd_capturing,gdi_objects,user_objects
2026-03-01 10:00:00,321,1.1,3.8,120,783,79,80,7.2,17.1,5,3,1770,450,10,1200,25,78,10,1,190,258
2026-03-01 10:01:00,321,1.12,3.82,150,783,88,87,7.2,20,6,4,2200,850,9,1300,27,83,10,0,110,220
2026-03-01 10:02:00,511,0.01,3.83,10,,,60,16.67,16.67,2,1,110,,,130,20,60,10,0,90,120
'@
    Cpu=@'
time,machine_pct,busy_cores,acct_cores,proc_total,idle_proc,dpc,isr,n_new,n_gone,n_proc,enum_ms,top1,top1_pct,top2,top2_pct,top3,top3_pct,top4,top4_pct,top5,top5_pct,top6,top6_pct
# start 2026-03-01T10:00:00  interval 5s
2026-03-01 10:00:05,50,8,3.25,16,12,0.15,0.09,2,1,201,125,editor(234),225,worker(1),100,,,,,,,,
2026-03-01 10:00:10,75,12,5,16,10,0.25,0.14,1,2,203,210,editor(234),300,worker(1),200,,,,,,,,
# start 2026-03-01T10:00:59  interval 5s
2026-03-01 10:01:04,20,3.2,1,16,15,0.1,0.2,0,0,179,128,other(4),100,,,,,,,,,,
'@
    Pool=@'
time,os_up_h,os_build,tag,tag_hex,paged_kb,np_kb,paged_allocs,np_allocs,sum_paged_mb,sum_np_mb,pdh_paged_mb,pdh_np_mb,pdh_paged_resident_mb,avail_mb,vmmem_mb
2026-03-01 10:00:00,2.1,26100.2,Abcd,64636241,100,25,1400,90,8,2,8,2,1,1480,na
2026-03-01 10:00:00,2.1,26100.2,Test,74736554,60,11,40,12,8,2,8,2,1,1480,na
2026-03-01 10:03:00,2.15,26100.2,Abcd,64636241,200,26,1800,105,9,3,9,3,2,1130,na
'@
    Processes=@'
"Name","ProcId","CpuPct","PrivMB","WsMB","Handles","Threads"
"editor","321","115","1024","850","120","82"
"editor","652","20","124","30","42","8"
"=untrusted","78","0","48","27","100","11"
'@
    Events=@'
"TimeCreated","Id","ProviderName","LevelDisplayName","Message"
"03/01/2026 10:03:00","41","Provider","Critical","An event, with ""quotes""
and a second line"
"03/01/2026 10:02:00","41","Provider","Critical","</script><img src=x>"
"03/01/2026 10:01:00","1001","Other","Error","=untrusted"
'@
}
$encoding=[Text.UTF8Encoding]::new($false,$true)
$csv.Events=$csv.Events -replace '\r?\n',([string][char]13+[char]10)
$files=@(foreach($name in $csv.Keys) {
    $file=Join-Path $dir "$name.csv"
    $writer=if ($name -eq 'Events') {[Text.UTF8Encoding]::new($true,$true)} else { $encoding }
    [IO.File]::WriteAllText($file,$csv[$name],$writer)
    $file
})
$result=Import-MsDefenderWorkstation -Path $files -OutputPath $dir -LogicalProcessors 8
$data=[IO.File]::ReadAllText($result.JsonReport)
$report=ConvertFrom-Json -InputObject $data
$table=$report.Workstation
Confirm-Workstation ($report.ReportMetadata.Kind -ceq 'Workstation' -and !$report.PerformanceImpactTable.Count -and $table.Version -eq 1) 'workstation identity'
Confirm-Workstation ($table.Sources.Count -eq 7 -and $table.Readings.Count -eq 23 -and $table.Windows.Count -eq 11) 'separate inputs and clock segments'
Confirm-Workstation ($table.AvailableWarningMiB -eq 1024 -and $table.CommitWarningPercent -eq 90 -and $table.LogicalProcessors -eq 8) 'declared screening values'
for ($i=0;$i -lt $files.Count;$i++){
    $src=$table.Sources[$i]
    Confirm-Workstation ($src.FileName -ceq [IO.Path]::GetFileName($files[$i]) -and $src.Id -eq $i+1 -and
        $src.Format -ceq [IO.Path]::GetFileNameWithoutExtension($files[$i]) -and
        $src.Bytes -eq (Get-Item -LiteralPath $files[$i]).Length -and $src.Sha256 -ceq (Get-FileHash -LiteralPath $files[$i]).Hash) "source $i"
}
function Get-Reading([int]$Source,[int]$Record) {
    $table.Readings | Where-Object { $_.SourceId -eq $Source -and $_.Record -eq $Record }
}
function Find-StationTrend([int]$Source,[int]$Segment,[string]$Metric,[string]$Identity) {
    $table.Trends | Where-Object { $_.SourceId -eq $Source -and $_.Segment -eq $Segment -and
        $_.Metric -ceq $Metric -and [string]$_.Identity -ceq $Identity }
}
Confirm-Workstation ($table.Sources[0].Segments -eq 3 -and $table.Windows[1].Boundary -ceq 'Build changed' -and
    $table.Windows[2].Boundary -ceq 'Boot changed') 'build and boot boundaries'
Confirm-Workstation ((Get-Reading 1 1).Values[26] -ceq '80' -and (Get-Reading 1 2).Values[27] -ceq '200' -and
    (Get-Reading 1 1).Values[28] -ceq '0') 'commit ratio, remaining MiB and page state balance'
Confirm-Workstation ((Get-Reading 1 2).Review -ceq 'Low available memory, High commit' -and
    (Get-Reading 1 3).Review -ceq 'Incomplete memory readings' -and
    (Get-Reading 1 4).Review -ceq 'Page state mismatch' -and !(Get-Reading 1 5).Review) 'screen readings and tolerate counter rounding'
$t=Find-StationTrend 1 1 'avail_mb'
Confirm-Workstation ($t.Count -eq 2 -and $t.Missing -eq 1 -and $t.Mean -ceq '1550' -and $t.Change -ceq '-1500' -and
    $t.MinimumRecord -eq 2 -and $t.MaximumRecord -eq 1) 'available memory range without filling a gap'
$t=Find-StationTrend 1 1 'np_mb'
Confirm-Workstation ($t.Change -ceq '50' -and $t.Unit -ceq 'MiB' -and $t.Mean -ceq '1230') 'pool growth within a boot and build'
$t=Find-StationTrend 2 1 'p99_ms'
Confirm-Workstation ($t.Count -eq 2 -and $t.Missing -eq 1 -and $t.Minimum -ceq '6' -and
    (Get-Reading 2 2).Review -ceq 'No foreground probes' -and (Get-Reading 2 1).Values[14] -ceq '5') 'suppress zero-probe placeholders'
Confirm-Workstation ($table.Sources[2].Segments -eq 2 -and (Get-Reading 3 3).Segment -eq 2 -and
    (Find-StationTrend 3 1 'private_mb').Change -ceq '430' -and
    (Find-StationTrend 3 1 'cpu_pct').Maximum -ceq '150') 'desktop process restarts and per-core CPU'
Confirm-Workstation ($table.Sources[3].Segments -eq 2 -and (Get-Reading 4 3).Segment -eq 2 -and (Get-Reading 4 3).Marker -like '# start*') 'appended counter sessions'
Confirm-Workstation ((Get-Reading 4 1).Values[24] -ceq '4' -and (Get-Reading 4 1).Values[25] -ceq '0.75' -and
    (Get-Reading 4 1).Values[26] -ceq '4.75') 'observed processor count kept separate from the source assumption'
$t=Find-StationTrend 5 1 'paged_kb' '64636241'
Confirm-Workstation ($t.Unit -ceq 'KiB' -and $t.Count -eq 2 -and $t.Change -ceq '100' -and $t.MaximumRecord -eq 3) 'pool tag keyed by bytes'
Confirm-Workstation ($table.Sources[4].Segments -eq 1 -and (Get-Reading 5 2).Values[3] -ceq 'Test') 'parallel tag readings'
$g=$table.Groups|Where-Object {$_.SourceId -eq 6 -and $_.Identity -ceq 'editor'}
Confirm-Workstation ($g.Count -eq 2 -and $g.Total -ceq '1148' -and $g.Unit -ceq 'MiB') 'snapshot process grouping'
$g=$table.Groups|Where-Object {$_.SourceId -eq 7 -and $_.Identity -ceq 'Provider' -and $_.Detail -ceq '41'}
Confirm-Workstation ($g.Count -eq 2 -and $g.FirstRecord -eq 1 -and $g.LastRecord -eq 2 -and (Get-Reading 7 1).Values[4].Contains([char]10)) 'event ID and provider group with multiline message'
Confirm-Workstation ((Get-Reading 7 1).Values[0] -ceq '03/01/2026 10:03:00' -and !$table.Windows[-1].FirstLabel) 'unqualified event time remains opaque'
Confirm-Workstation ($report.ReportMetadata.PrivateOutput -and !$table.Sources[6].Missing -and
    (Find-StationTrend 6 1 PrivMB).Change -eq $null) 'snapshot has no time delta'
Confirm-Workstation ((Get-Reading 4 1).Values[27] -ceq '0.075' -and (Get-Reading 4 1).Values[28] -ceq '0.045') 'scale system DPC and interrupt rates for eight logical processors'
$reopened=Export-MsDefenderDashboard -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'again.html')
Confirm-Workstation ([IO.File]::Exists($reopened.FullName)) 'saved report can be revalidated'
Reject-Workstation {Export-MsDefenderDashboard -ReportPath $result.JsonReport -OutputPath (Join-Path $dir 'masked.html') -Redact} 'restricted data' 'unavailable redaction'
$book=Join-Path $dir 'station.xlsx'
$null=Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath $book
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book)
try {
    $stream=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$index=$stream.ReadToEnd()} finally {$stream.Dispose()}
    foreach ($item in @('Options','Sources','Windows','Trends','Groups')+@($csv.Keys)) {
        Confirm-Workstation ($index.Contains('name="Station'+$item+'"')) "worksheet $item"
    }
    $doc=[xml]$index
    $sheet=@($doc.workbook.sheets.sheet | Where-Object name -eq 'StationEvents')[0].sheetId
    $stream=[IO.StreamReader]::new($archive.GetEntry("xl/worksheets/sheet$sheet.xml").Open())
    try {
        $xml=New-Object Xml.XmlDocument
        $parser=[Xml.XmlReader]::Create($stream)
        try { $xml.Load($parser) } finally { $parser.Dispose() }
    } finally { $stream.Dispose() }
    $messages=@($xml.SelectNodes("//*[local-name()='t']")|ForEach-Object {$_.InnerText})
    Confirm-Workstation ($messages -ccontains (Get-Reading 7 1).Values[4]) 'exact CRLF in workbook message'
    Confirm-Workstation ($messages -ccontains '=untrusted' -and !$xml.SelectNodes("//*[local-name()='f']").Count) 'formula-like messages remain text'
} finally {$archive.Dispose()}
# Let PowerShell 5.1 and 7 use the same raw CSV and JSON text, including
# double-quoted cells, unqualified dates and one embedded line break.
function Edit-StationInput([string]$Content,[string]$Expected,[string]$Case) {
    $infile=Join-Path $dir 'bad.csv'
    [IO.File]::WriteAllText($infile,$Content,$encoding)
    Reject-Workstation {Import-MsDefenderWorkstation -Path $infile -OutputPath $dir} $Expected $Case
}
Edit-StationInput ($csv.Memory.Replace('np_mb','NP_MB')) 'header' 'header case'
Edit-StationInput ($csv.Response.Replace('20,1,2,','20,21,2,')) 'count' 'more hung windows than probes'
Edit-StationInput ($csv.Response.Replace('20,1,2,','20.5,1,2,')) 'count' 'fractional probes'
Edit-StationInput ($csv.Response.Replace(',12.25,28,40,',',35,28,40,')) 'percentiles' 'reversed percentiles'
Edit-StationInput ($csv.Response.Replace(',0,0,5,0,0,0,0,',',0,0,5,0,1,1,1,')) 'percentiles' 'latency without a probe'
Edit-StationInput ($csv.Response.Replace('45,58,2000','150,58,2000')) 'utilization' 'invalid system load'
Edit-StationInput ($csv.Pool.Replace('64636241','41626364')) 'tag bytes' 'byte order'
Edit-StationInput ($csv.Pool.Replace('Test,74736554','Abcd,64636241')) 'Duplicate pool' 'duplicate parallel sample'
Edit-StationInput ($csv.Pool.Replace('10:00:00,2.1,26100.2,Test,74736554','10:00:00.000,2.1,26100.2,Abcd,64636241')) 'Duplicate pool' 'duplicate at equivalent fractional time'
Edit-StationInput ($csv.Pool.Replace('1400,90','4294967296,90')) '32-bit' 'allocation overflow'
Edit-StationInput ($csv.Desktop.Replace(',78,10,1,',',78,10,2,')) 'count' 'nonboolean capture'
Edit-StationInput ($csv.Cpu.Replace('2026-03-01T10','2026-13-01T10')) 'time label' 'marker date'
Edit-StationInput ($csv.Cpu.Replace('5s','0s')) 'marker' 'marker interval'
Edit-StationInput ($csv.Cpu+[char]10+'# start 2026-03-01T10:01:59  interval 5s') 'without readings' 'empty session'
Edit-StationInput ($csv.Cpu.Replace('worker(1),100',',100')) 'top process' 'detached CPU value'
Edit-StationInput ($csv.Cpu.Replace('worker(1),100','editor(234),100')) 'top process' 'repeated top process'
Edit-StationInput ($csv.Cpu.Replace('50,8,3.25','50,8,NaN')) 'decimal' 'nonfinite number'
Edit-StationInput ($csv.Processes.Replace('"652"','"321"')) 'PID' 'repeated snapshot PID'
Edit-StationInput ($csv.Events.Replace('"1001"','"65536"')) 'unsigned' 'event range'
Edit-StationInput ($csv.Events.Replace('Other','O"ther')) 'CSV' 'broken cell quote'
Edit-StationInput ($csv.Events.TrimEnd().TrimEnd([char]34)) 'quoted CSV' 'unterminated string'
Edit-StationInput ($csv.Events.Replace('Other','Other'+[char]0)) 'control' 'NUL'
Edit-StationInput ($csv.Events.Replace('Other','a'*1025)) 'text limit' 'long provider'
Edit-StationInput ($csv.Memory.Split([char]10)[0]) 'at least one reading' 'empty export'
Edit-StationInput ($csv.Memory.Replace(',26100.1,',',26100,1,')) 'column count' 'shifted cells'
Edit-StationInput ($csv.Memory.Replace('09:00:00','25:00:00')) 'time label' 'invalid boot label'
Edit-StationInput ($csv.Memory.Replace(',345.6,',',3e20,')) 'decimal' 'unbounded exponent'
Reject-Workstation {Import-MsDefenderWorkstation -Path $files[0],$files[0] -OutputPath $dir} 'Repeated CSV content' 'double counted source'
Reject-Workstation {Import-MsDefenderWorkstation -Path $result.JsonReport -OutputPath $dir} 'CSV file' 'unexpected input extension'
$infile=Join-Path $dir 'bad.csv'
[IO.File]::WriteAllBytes($infile,([byte[]]($encoding.GetBytes($csv.Events)+[byte]240)))
Reject-Workstation {Import-MsDefenderWorkstation -Path $infile -OutputPath $dir} 'UTF-8' 'truncated utf-8'
[IO.File]::WriteAllBytes($infile,([byte[]]::new(8MB+1)))
Reject-Workstation {Import-MsDefenderWorkstation -Path $infile -OutputPath $dir} 'size or file' 'oversize CSV'

# Character-preserving UTF-16LE and mixed old/new desktop rows. Chronology
# within a file matters, and the wall time cannot determine elapsed UTC.
$older=Join-Path $dir 'earlier.csv'
$oldLines=$csv.Desktop.Trim() -split '\r?\n'
$oldLines[0]=$oldLines[0].Replace(',gdi_objects,user_objects','')
$oldLines[1]=$oldLines[1].Replace(',190,258','')
$oldLines[2]=$oldLines[2].Replace('10:01:00','10:00:00.000')
[IO.File]::WriteAllText($older,($oldLines -join [char]10),[Text.Encoding]::Unicode)
$another=Join-Path $dir 'additional.csv'
[IO.File]::WriteAllText($another,$csv.Cpu.Replace(',3.25,16,12,',',3.25,-1.00,12,'),$encoding)
$tags=Join-Path $dir 'tags.csv'
[IO.File]::WriteAllText($tags,$csv.Pool.Replace('Test,74736554,60,11,40,12','T..x,787F0054,60,11,-1,-2147483648'),$encoding)
$encoded=Import-MsDefenderWorkstation -Path $older,$another,$tags -OutputPath $dir
$back=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($encoded.JsonReport))
Confirm-Workstation ($back.Workstation.Sources[0].Segments -eq 3 -and $back.Workstation.Windows[1].Boundary -ceq 'Clock did not advance' -and
    $back.Workstation.Readings[0].Width -eq 20 -and !$back.Workstation.Readings[0].Values[20] -and
    $back.Workstation.Readings[1].Width -eq 22) 'mixed desktop schema and non-increasing time'
Confirm-Workstation (!$back.Workstation.LogicalProcessors -and !$back.Workstation.Readings[3].Values[24] -and
    !$back.Workstation.Readings[3].Values[25] -and !$back.Workstation.Readings[3].Values[27] -and
    $back.Workstation.Readings[3].Values[26] -ceq '4.75') 'capacity never assumed from the import host'
$sentinel=$back.Workstation.Trends | Where-Object { $_.SourceId -eq 2 -and $_.Segment -eq 1 -and $_.Metric -eq 'proc_total' }
Confirm-Workstation ($sentinel.Count -eq 1 -and $sentinel.Missing -eq 1 -and $sentinel.Minimum -ceq '16') 'ignore unavailable process total'
Confirm-Workstation ($back.Workstation.Readings[7].Values[17] -ceq '4294967295' -and $back.Workstation.Readings[7].Values[18] -ceq '2147483648') 'recover unsigned allocation values'
$null=Export-MsDefenderDashboard -ReportPath $encoded.JsonReport -OutputPath (Join-Path $dir 'again-older.html')

# Legacy response records predate the final three paging counters. The
# upstream writer replaces only the header, so both widths can coexist.
$reply=Join-Path $dir 'short-response.csv'
$oldReply=$csv.Response.Replace('45,58,2000,14','45').Replace('20,1,2,','3,1,2,')
[IO.File]::WriteAllText($reply,$oldReply,$encoding)
$short=Import-MsDefenderWorkstation -Path $reply -OutputPath $dir
$replyTable=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($short.JsonReport))).Workstation
Confirm-Workstation ($replyTable.Readings[0].Width -eq 11 -and !$replyTable.Readings[0].Values[12] -and
    $replyTable.Readings[0].Values[14] -ceq '33.333333' -and $replyTable.Readings[2].Width -eq 14) 'mixed response rows'
Edit-StationInput ($csv.Response.Replace('45,58,2000,14','45,58,2000')) 'column count' 'unknown partial response schema'
$null=Export-MsDefenderDashboard -ReportPath $short.JsonReport -OutputPath (Join-Path $dir 'short-again.html')

function Test-StationChange([scriptblock]$Change,[string]$Case) {
    $fake=ConvertFrom-Json -InputObject $data
    $t=$fake.Workstation
    & $Change
    $text=ConvertTo-Json -InputObject $fake -Depth 20 -Compress
    Reject-Workstation {& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $text} 'Invalid workstation' $Case
}
Test-StationChange {$fake.ReportMetadata.PrivateOutput=$false} 'removed privacy marker'
Test-StationChange {$t.Sources[0].Bytes=1} 'declared source smaller than header'
# The smallest representation requires quotes around the comma and a
# doubled quote. Long CJK text fits only as BOM-prefixed UTF-16LE here.
$shortest='TimeCreated,Id,ProviderName,LevelDisplayName,Message'+[char]10+'t,42,s,f,"a,""b"'
$unicodeCsv=Join-Path $dir 'unicode.csv'
[IO.File]::WriteAllText($unicodeCsv,$shortest,$encoding)
$exact=Import-MsDefenderWorkstation -Path $unicodeCsv -OutputPath $dir
$rawExact=[IO.File]::ReadAllText($exact.JsonReport)
$null=& $module { param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $rawExact
$boundary=ConvertFrom-Json -InputObject $rawExact
$boundary.Workstation.Sources[0].Bytes--
$changed=ConvertTo-Json -InputObject $boundary -Depth 20 -Compress
Reject-Workstation {& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $changed} 'Invalid workstation' 'minimum quoted CSV minus one byte'
$large=$shortest.Replace('a,',(([string][char]0x6C34)*250)+',')
[IO.File]::WriteAllText($unicodeCsv,$large,[Text.Encoding]::Unicode)
$wide=Import-MsDefenderWorkstation -Path $unicodeCsv -OutputPath $dir
$rawWide=[IO.File]::ReadAllText($wide.JsonReport)
$null=& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $rawWide
$boundary=ConvertFrom-Json -InputObject $rawWide
$boundary.Workstation.Sources[0].Bytes++
$changed=ConvertTo-Json -InputObject $boundary -Depth 20 -Compress
Reject-Workstation {& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $changed} 'Invalid workstation' 'odd count below UTF-8 minimum'
foreach ($field in 'PrivateOutput','Kind','SchemaVersion','PerformanceImpactTable') {
    $old='"'+$field+'":'
    $adjusted=[regex]::new([regex]::Escape($old)).Replace($data,$old.ToLowerInvariant(),1)
    Confirm-Workstation ($adjusted -cne $data) 'header mutation'
    Reject-Workstation {& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $adjusted} 'Invalid workstation' 'header case'
}
Test-StationChange {$t.Version=2} 'unknown version'
Test-StationChange {$t.LogicalProcessors=16} 'wrong processor correction'
Test-StationChange {$t.Sources[2].Records++} 'record totals'
Test-StationChange {$t.Sources[0].Columns[11]='other'} 'substituted metric label'
Test-StationChange {$t.Sources[0].FileName='..\example.csv'} 'nonlocal filename'
Test-StationChange {$t.Sources[0].Sha256=$t.Sources[1].Sha256} 'repeated hash'
Test-StationChange {$t.Windows[0].LastRecord++} 'segment extent'
Test-StationChange {$t.Readings[0].Review='Normal'} 'edited conclusion'
Test-StationChange {$t.Readings[1].Values[11]='500'} 'edited reading'
Test-StationChange {$t.Readings[0].Values[26]='88'} 'edited ratio'
Test-StationChange {$t.Readings[4].Segment=1} 'segment label'
Test-StationChange {$t.Readings[11].Marker='other'} 'session marker'
Test-StationChange {$t.Trends[0].Mean='0'} 'recomputed mean'
Test-StationChange {$t.Trends[1].MaximumRecord++} 'maximum row link'
Test-StationChange {$t.Groups[0].Identity='changed'} 'summary group'
foreach ($broken in $data.Replace('"Version":1,','"Version":1,"Version":1,'),$data.Replace('"Version":1,','"Version":1e0,'),$data.Replace('"Version":1,','"version":1,')) {
    Confirm-Workstation ($broken -cne $data) 'fixture mutation'
    Reject-Workstation {& $module {param($s) ConvertFrom-DefenderReportJson $s 'synthetic'} $broken} 'Invalid workstation' 'ambiguous version'
}
if ($env:OS -eq 'Windows_NT') {
    $prior=$env:OneDrive
    try {
        $blocked=Join-Path $dir 'mock-sync'
        $env:OneDrive=$blocked
        foreach ($restricted in $blocked,(Split-Path -Parent $PSScriptRoot)) {
            Reject-Workstation {Import-MsDefenderWorkstation -Path $files -OutputPath $restricted} 'blocked' 'unsafe output'
            Reject-Workstation {Export-MsDefenderDashboard -ReportPath $result.JsonReport -OutputPath (Join-Path $restricted 'view.html')} 'blocked' 'unsafe re-export'
            Reject-Workstation {Export-MsDefenderWorkbook -ReportPath $result.JsonReport -OutputPath (Join-Path $restricted 'view.xlsx')} 'blocked' 'unsafe workbook'
        }
        $env:OneDrive=$dir
        Reject-Workstation {Import-MsDefenderWorkstation -Path $files -OutputPath (Join-Path (Split-Path -Parent $dir) 'other')} 'blocked' 'synced input path'
        Confirm-Workstation (![IO.Directory]::Exists($blocked)) 'no partial report'
    } finally { $env:OneDrive=$prior }
}
$null=[IO.Directory]::CreateDirectory($OutputRoot)
Copy-Item -LiteralPath $wide.JsonReport -Destination (Join-Path $OutputRoot 'workstation-wide.json') -Force
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'workstation.json') -Force
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'workstation.html') -Force
Copy-Item -LiteralPath $short.JsonReport -Destination (Join-Path $OutputRoot 'workstation-earlier.json') -Force
Copy-Item -LiteralPath $encoded.JsonReport -Destination (Join-Path $OutputRoot 'workstation-edge.json') -Force
$uncertain=@($table.Groups|Where-Object {$_.SourceId -eq 2 -and $_.Identity -ceq 'Unattributed'})
$single=@($table.Groups|Where-Object {$_.SourceId -eq 2 -and $_.Identity -ceq 'editor'})
Confirm-Workstation ($uncertain.Count -eq 1 -and $uncertain[0].Detail -ceq 'Multiple foreground names' -and
    $uncertain[0].Count -eq 1 -and $uncertain[0].Total -ceq '1' -and
    $single.Count -eq 1 -and $single[0].Total -ceq '0') 'never assign a mixed-window timeout to the most frequent foreground process'
$continuity=Join-Path $dir 'continuity.csv'
$clock=$csv.Pool.Replace('10:00:00,2.1,26100.2,Test','10:00:30,na,26100.2,Test').Replace('10:03:00,2.15,','10:03:00,0.02,')
[IO.File]::WriteAllText($continuity,$clock,$encoding)
$session=Join-Path $dir 'session.csv'
$clock=$csv.Desktop.Replace('321,1.12,3.82','321,na,na').Replace('511,0.01,3.83','321,0.01,3.83')
[IO.File]::WriteAllText($session,$clock,$encoding)
$system=Join-Path $dir 'uptime.csv'
[IO.File]::WriteAllText($system,$clock.Replace('0.01,3.83','1.2,0.02'),$encoding)
$split=Import-MsDefenderWorkstation -Path $continuity,$session,$system -OutputPath $dir
$splitData=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($split.JsonReport))).Workstation
Confirm-Workstation ($splitData.Windows.Count -eq 6 -and $splitData.Windows[1].Boundary -ceq 'Uptime decreased' -and
    $splitData.Windows[3].Boundary -ceq 'Desktop process changed' -and $splitData.Windows[5].Boundary -ceq 'Uptime decreased') 'remember the last uptime across missing observations'
$null=Export-MsDefenderDashboard -ReportPath $split.JsonReport -OutputPath (Join-Path $dir 'again-split.html')
Copy-Item -LiteralPath $split.JsonReport -Destination (Join-Path $OutputRoot 'workstation-split.json') -Force
$missingTags=Join-Path $dir 'missing.csv'
[IO.File]::WriteAllText($missingTags,$csv.Pool.Replace('1400,90','na,').Replace('1480,na','1480,1200').Replace('1130,na','1130,1200'),$encoding)
$plain=Import-MsDefenderWorkstation -Path $missingTags -OutputPath $dir
$rawTable=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($plain.JsonReport))).Workstation
Confirm-Workstation ($rawTable.Sources[0].Missing -eq 2) 'count missing signed allocation counters once'
Copy-Item -LiteralPath $plain.JsonReport -Destination (Join-Path $OutputRoot 'workstation-allocations.json') -Force
Write-Host "[PASS] $checks workstation checks."
