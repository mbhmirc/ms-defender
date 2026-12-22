#Requires -Version 5.1
# Synthetic AvProfiler schema, with independent arithmetic. No ETW session.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$module=Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force -PassThru
$folder=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('fileio-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Check-FileIo([bool]$Pass,[string]$Description) {
    if (-not $Pass) { throw "File I/O check failed for $Description" }
    $script:checks++
}
$clock='2026-03-04T10:11:12.1234567Z'
$base=@{Create=10;Read=20;Write=30;Delete=40}
function New-FileIoRow([string]$Op,[int]$Us,[long]$Status=0,[string]$Name='Build.exe',[string]$Target='D:\sample\src\alpha.OBJ') {
    [ordered]@{TimestampUtc=$clock;ProcessId=501;ProcessName=$Name;Operation=$Op;Path=$Target;DurationMicroseconds=$Us;NtStatus=$Status}
}
$events=@(
    New-FileIoRow Create 0
    New-FileIoRow Read 21
    New-FileIoRow Write 300 3221225473
    New-FileIoRow Close 31 2147483653
    New-FileIoRow Cleanup 81 1073741824 'build.exe' 'D:\sample\tmp\cache.obj'
    New-FileIoRow Other 27 0 'build.exe' 'relative-file'
    New-FileIoRow Write 99 0 '' ''
)
$envelope=[ordered]@{
    SchemaVersion=1
    Summary=[ordered]@{
        CapturedUtc=$clock;EventsCaptured=7;TotalLatencyMicroseconds=559;EstimatedAvTaxFraction=0.25
        ProcessFilter='private-filter';Description='private-description';Recommendations=@(@{Commands=@{Other='never-export'}})
        Minifilters=@(@{DriverName='SampleFilter';Altitude=12345.7;Instances=1;VendorProduct='Sample product'})
        HotPaths=@(@{Key='D:\sample\src';EventCount=4;TotalLatencyMicroseconds=352;MeanLatencyMicroseconds=88;P95LatencyMicroseconds=300;BaselineMultiplier=3.52})
        HotExtensions=@();HotProcesses=@()
        RawEvents=$events
    }
}
$file=Join-Path $folder 'example.json'
$utf8=[Text.UTF8Encoding]::new($false)
$body=$envelope|ConvertTo-Json -Depth 14 -Compress
[IO.File]::WriteAllText($file,$body,$utf8)
$options=@{Path=$file;OutputPath=$folder}
$plain=Import-MsDefenderFileIo @options
$raw=[IO.File]::ReadAllText($plain.JsonReport)
$report=$raw|ConvertFrom-Json
$q=$report.IoTrace
$s=$q.Summary
Check-FileIo ($report.ReportMetadata.Kind -eq 'FileIo' -and -not $report.PerformanceImpactTable -and $null -eq $report.ReportMetadata.RecordDuration) 'I/O wall time stays separate from scan time and coverage'
Check-FileIo ($s.Origin -eq 'AvProfiler 1' -and $s.SourceHash -eq (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -and $s.ImportedGroups -eq 1) 'source digest and verified group linkage'
Check-FileIo ($s.Retained -eq 7 -and $s.TotalUs -eq 559 -and $s.P50Us -eq 31 -and $s.P95Us -eq 300 -and $s.P99Us -eq 300) 'nearest ranks include zero and failed requests'
Check-FileIo ($s.Errors -eq 1 -and $s.Warnings -eq 1 -and $s.Informational -eq 1 -and $s.Success -eq 4 -and $s.MissingPaths -eq 1 -and $s.MissingNames -eq 1) 'NTSTATUS classes and sparse identity'
Check-FileIo ($q.Rows.Count -eq 7 -and $q.Rows[2].StatusCode -eq '0xC0000001' -and $q.Rows[3].Status -eq 'Warning' -and
    $s.Clock -eq 'Observer time' -and $null -eq $q.Rows[0].OffsetTicks) 'original status and observer-time boundary'
Check-FileIo ($raw -notmatch 'never-export|private-filter|private-description' -and $s.ReportedFraction -eq 0.25 -and
    $null -eq $s.AboveBaselineUs -and $q.Filters[0].DriverName -eq 'SampleFilter') 'skip commands and optional labels, retain reported estimate separately'
$paths=@($q.Groups|Where-Object Dimension -eq 'Directory')
Check-FileIo ($paths.Count -eq 3 -and $paths[0].Key -eq 'D:\sample\src' -and $paths[0].Requests -eq 4 -and $paths[0].TotalUs -eq 352 -and
    $paths[0].SourceRatio -eq 3.52 -and $null -eq $paths[0].Ratio) 'verify and retain supplied ratio independently, exclude the missing directory'
$procs=@($q.Groups|Where-Object Dimension -eq 'Process')
Check-FileIo ($procs.Count -eq 2 -and $procs[0].Key -ceq 'Build.exe' -and $procs[1].Key -ceq 'build.exe') 'case-sensitive process grouping'
$ext=@($q.Groups|Where-Object Dimension -eq 'Extension')
Check-FileIo ($ext.Count -eq 2 -and $ext[0].Key -eq '.obj' -and $ext[1].Key -eq '(no extension)' -and $ext[1].TotalUs -eq 126) 'case-insensitive extension and missing suffix'
$render=Import-MsDefenderFileIo @options -BaselineUs $base -IncludeSourceContext
$document=[IO.File]::ReadAllText($render.JsonReport)
$d=$document|ConvertFrom-Json
$io=$d.IoTrace
$s=$io.Summary
Check-FileIo ($document -match 'private-filter' -and $document -match 'private-description' -and $document -notmatch 'never-export') 'opt-in labels, commands remain omitted'
Check-FileIo ($s.AboveBaselineUs -eq 388 -and $s.BaselineUs -eq 190 -and [math]::Abs($s.Ratio-559/190) -lt 1e-8) 'per-request excess without netting, weighted reference for close, cleanup and other'
$g=@($io.Groups|Where-Object Dimension -eq 'Extension')[0]
Check-FileIo ($g.LegacyMeanUs -eq 86 -and $g.MeanUs -eq 86.6 -and $g.MinUs -eq 0 -and $g.MaxUs -eq 300 -and $g.P50Us -eq 31 -and
    [math]::Abs($g.Ratio-433/140) -lt 1e-8 -and [math]::Abs($g.LegacyRatio-86/28) -lt 1e-8) 'fractional and integer-mean ratios clearly separated'
Check-FileIo (@($io.Groups|Where-Object Dimension -eq 'Operation').Count -eq 6 -and @($io.Groups|Where-Object Dimension -eq 'File').Count -eq 3) 'include file and operation drill-down'
$limited=Import-MsDefenderFileIo @options -TopN 1
$l=([IO.File]::ReadAllText($limited.JsonReport)|ConvertFrom-Json).IoTrace
Check-FileIo ($l.Groups.Count -eq 5 -and $l.Summary.AvailableGroups -eq 16 -and $l.Rows.Count -eq 7) 'limit groups separately from raw event coverage'
$empty=(@{SchemaVersion=1;Summary=@{CapturedUtc=$clock;EventsCaptured=0;TotalLatencyMicroseconds=0;RawEvents=@()}}|ConvertTo-Json -Depth 6)
[IO.File]::WriteAllText($file,$empty,$utf8)
$emptyRun=Import-MsDefenderFileIo @options
$zero=([IO.File]::ReadAllText($emptyRun.JsonReport)|ConvertFrom-Json).IoTrace
Check-FileIo ($zero.Summary.Retained -eq 0 -and $zero.Rows.Count -eq 0 -and $null -eq $zero.Summary.P95Us -and $null -eq $zero.Summary.Ratio) 'empty capture keeps no synthetic percentile'
function Reject-FileIo([string]$InputJson,[string]$Case) {
    if ($InputJson -ceq $body) {throw "Invalid test fixture $Case"}
    [IO.File]::WriteAllText($file,$InputJson,$utf8)
    $failed=$false
    # The reader must refuse the content itself, not fail to reach it.
    try { Import-MsDefenderFileIo @options|Out-Null }
    catch {
        $failed=$_.Exception.Message -match 'Expected an AvProfiler v1 summary|Expected a complete, well-formed JSON|Invalid or inconsistent file operation field|Reference value |Expected a finite nonnegative number|reference budget'
        if (!$failed) {throw}
    }
    Check-FileIo $failed $Case
}
Reject-FileIo ($body+'x') 'unexpected trailing content'
Reject-FileIo ($body.Substring(0,$body.Length-1)) 'missing root closure'
Reject-FileIo ($body.Replace('"SchemaVersion":1','"SchemaVersion":2')) 'unknown envelope'
Reject-FileIo ($body.Replace('"SchemaVersion":1','"SchemaVersion":1,"schemaversion":1')) 'duplicate header'
Reject-FileIo ($body.Replace('"RawEvents"','"SomeOtherList"')) 'missing raw events'
Reject-FileIo ($body.Replace('"EventsCaptured":7','"EventsCaptured":3')) 'contradictory capture count'
Reject-FileIo ($body.Replace('"TotalLatencyMicroseconds":559','"TotalLatencyMicroseconds":558')) 'contradictory total time'
Reject-FileIo ($body.Replace('"MeanLatencyMicroseconds":88','"MeanLatencyMicroseconds":87')) 'contradictory aggregate'
Reject-FileIo ($body.Replace('"NtStatus":0','"NtStatus":4294967296')) 'status exceeds UInt32'
Reject-FileIo ($body.Replace('"NtStatus":0','"NtStatus":0,"ntstatus":0')) 'repeated row property'
Reject-FileIo ($body.Replace('"Read"','"List"')) 'unknown operation'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":0.001')) 'fractional microsecond'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":-1')) 'negative latency'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":"0"')) 'string latency'
Reject-FileIo ($body.Replace($clock,'2026-03-04 10:11:12')) 'missing UTC clock'
Reject-FileIo ($body.Replace('Build.exe','Build\u0000x')) 'embedded NUL'
Reject-FileIo ($body.Replace('"EstimatedAvTaxFraction":0.25','"EstimatedAvTaxFraction":1.0000000000000001')) 'exact maximum'
Reject-FileIo ($body.Replace('"EstimatedAvTaxFraction":0.25','"EstimatedAvTaxFraction":1e-500')) 'fraction underflow'
Reject-FileIo ($body.Replace('"EstimatedAvTaxFraction":0.25','"EstimatedAvTaxFraction":1.1')) 'out of range reported fraction'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":-0')) 'integer tokens must be unsigned'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":00')) 'leading zero'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":0e5')) 'duration exponent'
Reject-FileIo ($body.Replace('"DurationMicroseconds":0','"DurationMicroseconds":18446744073709551616')) 'oversized duration'
Reject-FileIo ($body.Replace('"TimestampUtc":','"TimestampUtc":"2026-03-04T10:11:12Z","Time\u0073tampUtc":')) 'duplicate via escaped name'
Reject-FileIo ($body.Replace('"NtStatus":','"NewStatus":')) 'missing required status'
Reject-FileIo ($body.Replace('"ProcessId":501','"ProcessId":2147483648')) 'PID upper bound'
Reject-FileIo ($body.Replace($clock,'2026-02-29T10:10:10Z')) 'invalid leap day'
Reject-FileIo ($body.Replace($clock,'2026-02-10T29:10:10Z')) 'invalid hour'
Reject-FileIo ($body.Replace($clock,'2026-02-10T01:10:10.Z')) 'empty fractional field'
Reject-FileIo ($body.Replace('"TimestampUtc":"'+$clock+'"','"TimestampUtc":"2026-02-10T01:10:10.Z"')) 'empty observation fraction'
Reject-FileIo ($body.Replace('"TimestampUtc":"'+$clock+'"','"TimestampUtc":"2026-02-10T01:10:10.00000001Z"')) 'excess observation precision'
$escaped=$body.Replace('"TimestampUtc"','"Time\u0073tampUtc"').Replace('"Write"','"Wr\u0069te"').Replace('"ProcessName"', '"Unknown":{"nested":[1,true]},"processname"').Replace($clock,'2024-02-29T00:00:00.1Z')
[IO.File]::WriteAllText($file,$escaped,$utf8)
$escapedOutput=Import-MsDefenderFileIo @options
$escapedResult=[IO.File]::ReadAllText($escapedOutput.JsonReport)
Check-FileIo ($escapedResult -match '2024-02-29T00:00:00.1000000Z' -and $escapedResult -notmatch 'nested' -and $escapedResult -match 'Write') 'escaped fields and valid leap time remain exact, unrelated metadata omitted'
$ties=@(foreach ($i in 1..128) { New-FileIoRow 'Read' ($i%10) 0 'example.exe' "C:\set\$i\item.tmp" })
$ordered=@{SchemaVersion=1;Summary=@{CapturedUtc=$clock;EventsCaptured=128;TotalLatencyMicroseconds=576;RawEvents=$ties}}
[IO.File]::WriteAllText($file,($ordered|ConvertTo-Json -Depth 10 -Compress),$utf8)
$limited=Import-MsDefenderFileIo @options -TopN 5
$top=([IO.File]::ReadAllText($limited.JsonReport)|ConvertFrom-Json).IoTrace
$topFiles=@($top.Groups|Where-Object Dimension -eq 'File')
Check-FileIo ($topFiles.Count -eq 5 -and $topFiles[0].Key -eq 'C:\set\9\item.tmp' -and
    $topFiles[-1].Key -eq 'C:\set\49\item.tmp' -and $topFiles[-1].P95Us -eq 9 -and $top.Summary.AvailableGroups -eq 259) 'stable first occurrence for cutoff ties'
$short=$body.Replace('"HotProcesses":[]','"HotProcesses":[{"Key":"Build.exe","EventCount":4,"TotalLatencyMicroseconds":352,"MeanLatencyMicroseconds":88,"P95LatencyMicroseconds":300,"BaselineMultiplier":3.52},{"Key":"build.exe","EventCount":2,"TotalLatencyMicroseconds":108,"MeanLatencyMicroseconds":54,"P95LatencyMicroseconds":81,"BaselineMultiplier":1.8}]')
[IO.File]::WriteAllText($file,$short,$utf8)
$small=Import-MsDefenderFileIo @options -TopN 1
$readSmall=([IO.File]::ReadAllText($small.JsonReport)|ConvertFrom-Json).IoTrace
Check-FileIo ($readSmall.Summary.ImportedGroups -eq 3) 'validate imported groups beyond requested ranking'
$outside=$short.Replace('"P95LatencyMicroseconds":81','"P95LatencyMicroseconds":80')
[IO.File]::WriteAllText($file,$outside,$utf8)
$failed=$false
try { Import-MsDefenderFileIo @options -TopN 1 | Out-Null } catch { $failed=$_.Exception.Message -like '*Process summary*' }
Check-FileIo $failed 'corruption beyond the requested rank still rejected'
[IO.File]::WriteAllText($file,$body,$utf8)
foreach ($bad in @(@{Create=1;Read=1;Write=1;Delete=0;Count=4},@{Create=1;Read=1},@{Create=-1;Read=1;Write=1;Delete=0},@{Create='5';Read=1;Write=1;Delete=0},@{Create=1;Read=1;Write=1;Delete=0;Unknown=0})) {
    $failed=$false
    try { Import-MsDefenderFileIo @options -BaselineUs $bad|Out-Null }
    catch { $failed=$_.Exception.Message -match '\A(Supply Create, Read, Write and Delete baselines|Invalid Create baseline\.)' }
    Check-FileIo $failed 'invalid reference rejected'
}
$blocked=$false
try {Import-MsDefenderFileIo -Path '\\invalid\source\file.json' -OutputPath $folder|Out-Null}
catch {$blocked=$_.Exception.Message -like 'Use a private local filesystem path*'}
Check-FileIo $blocked 'network input rejected'
Reject-FileIo ($empty.Replace('"RawEvents"','"rawEvents"').Replace('[]','[{}]')) 'wrong-case nonempty events cannot bypass validation'
Reject-FileIo ($body.Replace('"RawEvents"','"raWEveNts"').Replace('"Write"','"bogus"')) 'wrong-case event key cannot bypass field checks'
$tricky=@(New-FileIoRow 'Read' 30 0 'Count' 'D:sample.obj'
    New-FileIoRow 'Read' 20 0 'WorkerA' 'D:\sample\\alpha.obj'
    New-FileIoRow 'Read' 10 0 'WorkerB' 'D:\sample\\beta.obj'
)
$mixedNames=@{SchemaVersion=1;Summary=@{CapturedUtc=$clock;EventsCaptured=3;TotalLatencyMicroseconds=60;RawEvents=$tricky}}
[IO.File]::WriteAllText($file,($mixedNames|ConvertTo-Json -Depth 10 -Compress),$utf8)
$names=Import-MsDefenderFileIo @options
[IO.File]::Copy($names.HtmlReport,(Join-Path $OutputRoot 'io-names.html'),$true)
$namesData=[IO.File]::ReadAllText($names.JsonReport)|ConvertFrom-Json
$q=& $module { param($report) ConvertTo-RedactedReport $report @{} 1 } $namesData
Check-FileIo ((@($q.IoTrace.Rows.ProcessName|Sort-Object -Unique)).Count -eq 3) 'a Count process cannot shadow the alias counter'
Check-FileIo ($namesData.IoTrace.Rows[0].Directory -eq 'D:' -and $namesData.IoTrace.Rows[1].Directory -eq 'D:\sample' -and
    $namesData.IoTrace.Rows[1].Directory -eq $namesData.IoTrace.Rows[2].Directory) 'canonical drive-relative path and duplicate separators'
Export-MsDefenderDashboard -ReportPath $names.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'io-names-private.html')|Out-Null
$badBefore=Join-Path $folder 'bad-before.json'
$corrupt=$document|ConvertFrom-Json
$corrupt.IoTrace.Groups[0].MeanUs=999999
[IO.File]::WriteAllText($badBefore,($corrupt|ConvertTo-Json -Depth 16 -Compress),$utf8)
foreach ($kind in 'view','private','book','privateBook') {
    $fail=$false
    try {
        $params=@{ReportPath=@($badBefore,$render.JsonReport);Redact=$kind.StartsWith('private')}
        if ($kind -like '*book') { Export-MsDefenderWorkbook @params -OutputPath (Join-Path $folder "$kind.xlsx")|Out-Null }
        else { Export-MsDefenderDashboard @params -OutputPath (Join-Path $folder "$kind.html")|Out-Null }
    } catch { $fail=$_.Exception.Message -match 'Invalid|inconsistent|file operation' }
    Check-FileIo $fail "reject false baseline in $kind"
}
foreach ($case in 'groupCount','clock','outcome','time','driver','type','status','imported','rank','date','path','aliasClaim','aliasString') {
    $bad=$document|ConvertFrom-Json
    $t=$bad.IoTrace
    switch ($case) {
        groupCount {$t.Summary.ImportedGroups=99999}
        clock {$t.Summary.Clock='Exact start'}
        outcome {$t.Rows[2].Status='Success'}
        time {$t.Rows[0].Utc='2026-02-29T04:05:06Z'}
        driver {$t.Filters[0].Instances=-2}
        type {$t.Rows[0].ProcessName=@('invalid')}
        status {$t.Rows[1].StatusCode='0xab'}
        imported {$t.Groups[0].SourceRatio=$null}
        rank {$t.Groups[0].Rank=2}
        date {$t.Summary.CapturedUtc='2026-04-31T12:23:00Z'}
        path {$t.Rows[0].Directory='wrong'}
        aliasClaim {$bad.ReportMetadata|Add-Member NoteProperty Redacted $true}
        aliasString {$bad.ReportMetadata|Add-Member NoteProperty Redacted 'false'}
    }
    [IO.File]::WriteAllText($badBefore,($bad|ConvertTo-Json -Depth 16 -Compress),$utf8)
    $fail=$false
    try { Export-MsDefenderDashboard -ReportPath $badBefore -OutputPath (Join-Path $folder "bad-$case.html")|Out-Null }
    catch { $fail=$true }
    Check-FileIo $fail "reject corrupt saved $case"
}
$variant=@(New-FileIoRow 'Read' 15 0 ' ' ('D:\sample\alpha.'+[char]0x130)
    New-FileIoRow 'Read' 8 0 '   ' ('D:\sample\beta.A'+[char]0x3a3)
    New-FileIoRow 'Read' 4 0 'WorkerC' ('D:\sample\other.'+[char]0x212a)
    New-FileIoRow 'Read' 2 0 'WorkerC' ('D:\sample\letter.'+[char]0xc4)
    New-FileIoRow 'Read' 1 0 'WorkerC' ('D:\sample\script.'+[char]::ConvertFromUtf32(0x104b0))
)
$mixedNames.Summary.RawEvents=$variant
$mixedNames.Summary.TotalLatencyMicroseconds=30
$mixedNames.Summary.EventsCaptured=5
[IO.File]::WriteAllText($file,($mixedNames|ConvertTo-Json -Depth 10 -Compress),$utf8)
$variantRun=Import-MsDefenderFileIo @options
[IO.File]::Copy($variantRun.HtmlReport,(Join-Path $OutputRoot 'io-variant.html'),$true)
Export-MsDefenderDashboard -ReportPath $variantRun.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'io-variant-private.html')|Out-Null
[IO.File]::Copy($variantRun.JsonReport,(Join-Path $OutputRoot 'io-variant.json'),$true)
$exts=([IO.File]::ReadAllText($variantRun.JsonReport)|ConvertFrom-Json).IoTrace.Rows.Extension
Check-FileIo ($exts[0] -ceq ('.'+[char]0x130) -and $exts[1] -ceq ('.a'+[char]0x3c3) -and $exts[2] -ceq '.k' -and
    $exts[3] -ceq ('.'+[char]0xe4) -and $exts[4] -ceq ('.'+[char]::ConvertFromUtf32(0x104d8))) 'invariant extension keys agree across editions'
$aliases=& $module { param($report) ConvertTo-RedactedReport $report @{} 1 } ([IO.File]::ReadAllText($variantRun.JsonReport)|ConvertFrom-Json)
Check-FileIo ($aliases.IoTrace.Rows[0].ProcessName -and $aliases.IoTrace.Rows[0].ProcessName -cne $aliases.IoTrace.Rows[1].ProcessName) 'distinct whitespace process names remain separate aliases'
$book=Export-MsDefenderWorkbook -ReportPath $render.JsonReport -OutputPath (Join-Path $folder 'io.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try { $tabs=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
    foreach ($tab in 'IoSummary','IoGroups','IoOperations','IoFilters') {Check-FileIo ($tabs -contains $tab) "include $tab in workbook"}
} finally { $zip.Dispose() }
$projected=& $module { param($report) ConvertTo-RedactedReport $report @{} 1 } $d
$private=$projected|ConvertTo-Json -Depth 20
Check-FileIo ($private -notmatch 'private-filter|private-description|never-export|SampleFilter|Sample product|src|2026-03|C0000001|Build\.exe|D:|\.obj|relative-file|ProcessId|SourceHash') 'only numeric facts, names replaced, omit raw clocks, filter names, paths, codes and PID'
$aliasRows=$projected.IoTrace.Rows
$aliasGroups=$projected.IoTrace.Groups
Check-FileIo ($aliasRows.Count -eq 7 -and $aliasGroups.Count -eq 16 -and $aliasRows[2].Status -eq 'Error' -and
    $aliasRows[0].ProcessName -cne $aliasRows[4].ProcessName -and $aliasRows[0].Extension -eq $aliasRows[4].Extension -and
    $aliasRows[0].Directory -eq $aliasGroups[0].Key -and $aliasRows[0].Directory -ne $aliasRows[4].Directory) 'case-sensitive aliases and linked groups'
Export-MsDefenderDashboard -ReportPath $render.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'io-redacted.html')|Out-Null
$events[0].DurationMicroseconds=701
$envelope.Summary.TotalLatencyMicroseconds=1260
$envelope.Summary.HotPaths=@()
[IO.File]::WriteAllText($file,($envelope|ConvertTo-Json -Depth 10 -Compress),$utf8)
$second=Import-MsDefenderFileIo @options
[IO.File]::Copy($emptyRun.JsonReport,(Join-Path $OutputRoot 'io-empty.json'),$true)
[IO.File]::Copy($second.JsonReport,(Join-Path $OutputRoot 'io-after.json'),$true)
Export-MsDefenderDashboard -ReportPath $render.JsonReport,$second.JsonReport -Redact -Force -OutputPath (Join-Path $OutputRoot 'io-pair.html')|Out-Null
[IO.File]::Copy($render.HtmlReport,(Join-Path $OutputRoot 'io.html'),$true)
[IO.File]::Copy($render.JsonReport,(Join-Path $OutputRoot 'io.json'),$true)
[IO.File]::Copy($emptyRun.HtmlReport,(Join-Path $OutputRoot 'io-empty.html'),$true)
Write-Host "[PASS] $checks file latency, reference, status and import checks."
