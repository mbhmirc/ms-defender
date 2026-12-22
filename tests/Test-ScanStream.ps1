#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
[void][IO.Directory]::CreateDirectory($OutputRoot)
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-ScanStream([bool]$Pass,[string]$Name) {
        if (-not $Pass) {throw "Scan stream failed for $Name"}
        $checks.Add($Name)
    }
    Initialize-ScanReader
    $s=[DefenderEvidence.ScanWindow]::new(4,3)
    $base=[datetimeoffset]::Parse('2026-03-02T03:04:05.0010001Z').UtcDateTime.ToFileTimeUtc()
    $a=[guid]::NewGuid();$b=[guid]::NewGuid();$c=[guid]::NewGuid()
    $s.Track($true,$a,1,$base,'C:\Synthetic\x<test>.cs','C:\Build\demo.exe',42)
    $s.Track($true,$b,2,($base+10),'C:\Synthetic\z.cs','C:\Build\other.exe',81)
    $s.Track($false,$b,2,($base+30),'','',81)
    $s.Track($false,$a,1,($base+40004),'','',42)
    $view=$s.Snapshot(4)
    Check-ScanStream ($view.Pairs -eq 2 -and $view.Rows.Count -eq 2 -and $view.Pending -eq 0) 'concurrent interleaved pairs'
    Check-ScanStream ($view.Rows[1].DurationMs -eq 4.0004 -and $view.Rows[1].DurationTicks -eq 40004) 'duration precision'
    Check-ScanStream ($view.Rows[1].Pid -eq 42 -and $view.Rows[1].Process -eq 'C:\Build\demo.exe') 'process identity'
    Check-ScanStream ($view.Rows[0].StartFileTime -eq ($base+10) -and $view.Rows[1].Activity -eq [string]$a) 'raw time and activity'
    Check-ScanStream ($view.TotalTicks -eq 40024 -and $view.Starts -eq 2 -and $view.Stops -eq 2) 'total and event counts'
    $s.Track($false,$a,1,($base+50000),'','',42)
    $s.Track($true,[guid]::Empty,3,$base,'a','b',42)
    $s.Track($true,$b,3,($base+60000),'a','b',42)
    $s.Track($false,$b,3,($base+59999),'a','b',42)
    $s.Track($true,$b,7,($base+61000),'a','b',42)
    $s.Track($false,$b,8,($base+62000),'a','b',42)
    $s.Track($true,$b,9,($base+63000),'a','b',42)
    $s.Track($true,$b,9,($base+64000),'a','b',42)
    $s.Track($false,$b,9,($base+65000),'a','b',42)
    $d=$s.Snapshot(20)
    Check-ScanStream ($d.Pairs -eq 2 -and $d.OrphanStops -eq 1 -and $d.MissingActivity -eq 1) 'unpaired and missing GUID'
    Check-ScanStream ($d.InvalidTimes -eq 1 -and $d.IdConflicts -eq 1) 'rejected timing and ID conflicts'
    Check-ScanStream ($d.DuplicateStarts -eq 1 -and $d.AmbiguousStops -eq 1) 'withhold ambiguous pairs'
    $s.Track($true,$b,1,$base,'a','b',10)
    $s.Track($true,$a,2,$base,'a','b',10)
    $s.Track($true,$c,3,$base,'a','b',10)
    $s.Track($true,[guid]::NewGuid(),4,$base,'a','b',10)
    Check-ScanStream ($s.Snapshot(2).Pending -eq 3 -and $s.Snapshot(2).DroppedStarts -eq 1) 'pending budget'
    $s=[DefenderEvidence.ScanWindow]::new(4,8)
    foreach ($i in 1..6) {
        $s.Track($true,$a,$i,($base+$i*5000),"C:\Synthetic\file$i.cs",'test.exe',11)
        $s.Track($false,$a,$i,($base+$i*5000+1234),'','',11)
    }
    $limited=$s.Snapshot(2)
    Check-ScanStream ($limited.Rows.Count -eq 2 -and $limited.Rows[0].RequestId -eq 5 -and $limited.Omitted -eq 4) 'live tail'
    Check-ScanStream ($s.Snapshot(10).Rows.Count -eq 4 -and $s.Snapshot(10).Omitted -eq 2 -and $s.Snapshot(10).TotalTicks -eq 7404) 'retention and total'
    Check-ScanStream ($view.Rows.Count -eq 2 -and $view.Pairs -eq 2) 'snapshot remains stable'
    $empty=[DefenderEvidence.ScanWindow]::new(1,1)
    Check-ScanStream ($empty.Snapshot(5).Rows.Count -eq 0) 'empty stream'
    if ($env:OS -eq 'Windows_NT' -and [IntPtr]::Size -eq 8) {
        Check-ScanStream ([DefenderEvidence.ScanReader]::ValidLayout()) 'Windows event record layout'
    }
    $stale=[DefenderEvidence.ScanWindow]::new(4,2)
    $stale.Track($true,$a,1,$base,'C:\First\old.cs','build.exe',1)
    $stale.Track($true,$b,2,$base,'C:\Again\old.cs','build.exe',1)
    $stale.Track($true,$b,2,$base,'C:\Conflict\old.cs','build.exe',1)
    $later=$base+[TimeSpan]::FromMinutes(10).Ticks
    $stale.Track($true,$c,3,$later,'x','y',1)
    Check-ScanStream ($stale.Snapshot(4).DroppedStarts -eq 1) 'age boundary includes exactly ten minutes'
    $stale.Track($true,$c,3,($later+1),'x','y',1)
    $stale.Track($false,$c,3,($later+100),'x','y',1)
    $stale.Track($false,$a,1,($later+101),'','',1)
    $old=$stale.Snapshot(4)
    Check-ScanStream ($old.ExpiredStarts -eq 2 -and $old.Pending -eq 0 -and $old.Pairs -eq 1 -and $old.OrphanStops -eq 1) 'stale and ambiguous starts release the budget'
    $zero=[DefenderEvidence.ScanWindow]::new(1,1)
    $zero.Track($true,$b,2,$base,'','',0)
    $zero.Track($false,$b,2,$base,'','',0)
    $point=$zero.Snapshot(1);$point.Measure()
    Check-ScanStream ($point.Pairs -eq 1 -and $point.BusyMs -eq 0 -and $point.Peak -eq 0 -and $point.OverlapMs -eq 0) 'zero-duration request'
    $large=[DefenderEvidence.ScanWindow]::new(2,2)
    $large.Track($true,$a,1,$base,('x'*32768),'p.exe',0)
    $large.Track($true,$a,2,[long]::MaxValue,'x','p.exe',0)
    Check-ScanStream ($large.Snapshot(2).InvalidSchema -eq 1 -and $large.Snapshot(2).InvalidTimes -eq 1) 'invalid length and clock'
    Check-ScanStream ($view.Rows[1].EndUtc -ceq '2026-03-02T03:04:05.0050005Z') 'exact completion time'
    if ($env:OS -eq 'Windows_NT' -and [IntPtr]::Size -eq 8) {
        foreach ($inputName in '\\invalid.example\share\ignored.etl','FileSystem::C:\ignored.etl','D:relative.etl','C:\x.etl:extra.etl','x.evtx') {
            $denied=$false
            try { Watch-MsDefenderScan -OutputPath (Join-Path $env:LOCALAPPDATA 'Defender2') -ReplayPath $inputName|Out-Null }
            catch { $denied=$_.Exception.Message -like 'Use a local ETL*' }
            Check-ScanStream $denied 'local regular ETL path only'
        }
    }
    $begin=[pscustomobject]@{Pid=7;Created=101;Kernel=90000000L;User=500L;AtMs=123;Clock=10000L;Cores=4;Source='Process'}
    $end=[pscustomobject]@{Pid=7;Created=101;Kernel=100000000L;User=20000500L;AtMs=2123;Clock=10000L+2*[Diagnostics.Stopwatch]::Frequency;Cores=4;Source='Process'}
    $time=Get-EngineTimeDifference $begin $end
    Check-ScanStream ($time.Status -eq 'Measured' -and $time.KernelMs -eq 1000 -and $time.UserMs -eq 2000 -and $time.TotalMs -eq 3000) 'kernel and user deltas'
    Check-ScanStream ($time.SpanMs -eq 2000 -and $time.HostPercent -eq 37.5 -and $time.Cores -eq 4) 'capacity from elapsed monotonic time and processors'
    $same=Get-EngineTimeDifference $begin $begin
    Check-ScanStream ($same.Status -eq 'ClockUnavailable' -and $null -eq $same.TotalMs) 'no interval means unknown'
    $restart=$end.psobject.Copy();$restart.Created++
    Check-ScanStream ((Get-EngineTimeDifference $begin $restart).Status -eq 'ProcessChanged') 'PID reuse cannot be joined'
    $fall=$end.psobject.Copy();$fall.User=1L
    Check-ScanStream ((Get-EngineTimeDifference $begin $fall).Status -eq 'CounterReset') 'counter reset'
    $fall=$end.psobject.Copy();$fall.Cores=8
    Check-ScanStream ((Get-EngineTimeDifference $begin $fall).Status -eq 'CapacityChanged') 'processor capacity change'
    $fall=$end.psobject.Copy();$fall.Source='CIM'
    Check-ScanStream ((Get-EngineTimeDifference $begin $fall).Status -eq 'SourceChanged') 'provider change'
    Check-ScanStream ((Get-EngineTimeDifference $null $end).Status -eq 'Unavailable') 'unavailable baseline'
    $early=$end.psobject.Copy();$early.AtMs=1
    Check-ScanStream ((Get-EngineTimeDifference $begin $early).HostPercent -eq 37.5) 'wall clock changes do not distort CPU'
    $idle=$end.psobject.Copy();$idle.User=$begin.User;$idle.Kernel=$begin.Kernel
    Check-ScanStream ((Get-EngineTimeDifference $begin $idle).TotalMs -eq 0) 'observed idle interval'
    Check-ScanStream ((Get-Command Watch-MsDefenderEngineTime).Parameters.ContainsKey('Chart')) 'console chart API'
    # Simulate the timer firing during a synchronous counter read.
    $timer=[pscustomobject]@{ElapsedMilliseconds=300}
    $consumer=[pscustomobject]@{Active=$true}
    $samples=[Collections.Generic.List[object]]::new()
    $stats=@{LateSamples=0;CounterErrors=0}
    function Get-MsDefenderResourceSample {
        param([switch]$Detail)
        $timer.ElapsedMilliseconds+=400
        [pscustomobject]@{AtMs=123;DefenderCpu=75}
    }
    Add-ScanStreamSample $consumer $timer 1000 $samples $stats
    Check-ScanStream ($samples.Count -eq 1 -and $stats.LateSamples -eq 0) 'sample within session'
    Add-ScanStreamSample $consumer $timer 1000 $samples $stats
    Check-ScanStream ($samples.Count -eq 1 -and $stats.LateSamples -eq 1) 'reject sample beyond deadline'
    $timer.ElapsedMilliseconds=200
    function Get-MsDefenderResourceSample {
        param([switch]$Detail)
        $consumer.Active=$false
        [pscustomobject]@{AtMs=123;DefenderCpu=95}
    }
    Add-ScanStreamSample $consumer $timer 1000 $samples $stats
    Check-ScanStream ($samples.Count -eq 1 -and $stats.LateSamples -eq 2) 'reader stopped mid sample'
    if ([IntPtr]::Size -eq 8) {
        if (-not ('ScanShutdownTest.ScanReader' -as [type])) {
            $code=[IO.File]::ReadAllText((Join-Path $script:RepositoryRoot 'analysis/NativeScanReader.cs'))
            $probe=[IO.File]::ReadAllText((Join-Path $script:RepositoryRoot 'tests/fixtures/TraceStopProbe.cs'))
            $code=$code.Replace('namespace DefenderEvidence','namespace ScanShutdownTest')
            Add-Type -TypeDefinition ($code+[environment]::NewLine+$probe) -ErrorAction Stop
        }
        Check-ScanStream ([ScanShutdownTest.ScanReader]::CheckStop(0,0) -eq '1|1|') 'normal drain and idempotent disposal'
        Check-ScanStream ([ScanShutdownTest.ScanReader]::CheckStop(1,7007) -eq '2|1|') 'transient stop failure then successful close pending'
        $timerError=[ScanShutdownTest.ScanReader]::CheckStop(1,0,$true)
        Check-ScanStream ($timerError -match '2\|1\|.*interrupted.*5') 'successful retry cannot hide the lost buffer window'
        $failed=[ScanShutdownTest.ScanReader]::CheckStop(9,0)
        Check-ScanStream ($failed -match '^[34]\|1\|.*DefenderEvidence-Synthetic.*5') 'bounded retry includes session name and Windows error'
        $closeFailed=[ScanShutdownTest.ScanReader]::CheckStop(0,6)
        Check-ScanStream ($closeFailed -match '1\|1\|.*6') 'consumer failure reported separately'
    }
    $sampleEngine=[DefenderEvidence.ScanWindow]::new(1024,24)
    $who='C:\Tools\builder.exe'
    foreach ($i in 1..36) {
        $path=if ($i -eq 1) {'C:\Source\</script><img src=x onerror=alert(1)>.cs'} else {"C:\Source\class$($i%4).cs"}
        $t=$base+($i*2000000)
        $sampleEngine.Track($true,$a,$i,$t,$path,$who,21)
        $sampleEngine.Track($false,$a,$i,($t+$i*12500),'','',21)
    }
    $sampleEngine.Track($false,$a,0,$base,'','',0)
    $sampleEngine.Track($true,$b,990,$base,'pending','',0)
    $fixture=$sampleEngine.Snapshot(1000)
    $report=New-ScanStreamReport -Snapshot $fixture -Name 'Sample workstation' -RunId 'sample' -Mode 'Replay' -Seconds 8 -Samples @() -LostEvents 0 -LostBuffers 1 -CounterErrors 0 -RecordCount 74 -Digest ('A'*64)
    Check-ScanStream ($report.ReportMetadata.Kind -eq 'ScanStream' -and $report.TraceStream.Pairs -eq 36) 'native trace report'
    Check-ScanStream ($null -eq $report.ReportMetadata.RecordDuration -and $report.TraceStream.SpanMs -gt 0) 'retention is not recording duration'
    Check-ScanStream ($report.TraceStream.Pending -eq 1 -and $report.TraceStream.OrphanStops -eq 1 -and $report.TraceStream.LostBuffers -eq 1) 'loss and unmatched counters'
    Check-ScanStream ($report.TraceStream.Rows[0].StartUtc -ceq '2026-03-02T03:04:05.2010001Z' -and $report.TraceStream.Rows[0].AtMs -eq ([datetimeoffset]::Parse('2026-03-02T03:04:05.201Z')).ToUnixTimeMilliseconds()) 'display clock and exact clock'
    Check-ScanStream ($report.TraceStream.P95Ms -eq 43.75 -and $report.TraceStream.Peak -eq 1 -and $report.TraceStream.BusyMs -eq 832.5) 'independent interval checks'
    $overlap=New-ScanStreamReport -Snapshot $view -Name 'local' -RunId 'sample' -Mode 'Live' -Seconds 1 -Samples @()
    Check-ScanStream ($overlap.TraceStream.Peak -eq 2 -and $overlap.TraceStream.BusyMs -eq 4.0004 -and $overlap.TraceStream.OverlapMs -eq 0.002) 'overlap counted once'
    $nil=New-ScanStreamReport -Snapshot ($empty.Snapshot(1)) -Name 'empty' -RunId 'sample' -Mode 'Live' -Seconds 1 -Samples @()
    Check-ScanStream ($null -eq $nil.TraceStream.BusyMs -and $null -eq $nil.TraceStream.P95Ms -and $nil.TraceStream.Rows.Count -eq 0) 'no invented timings'
    $report | Add-Member NoteProperty EngineTime $time
    # PS 7.4 reserializes DateTime values without insignificant trailing zeros.
    $whole=[DefenderEvidence.ScanWindow]::new(1,1)
    $exact=[datetimeoffset]::Parse('2026-03-02T03:04:05Z').ToFileTime()
    $whole.Track($true,$a,19,$exact,'C:\test.dat','compiler.exe',7)
    $whole.Track($false,$a,19,($exact+10000),'','',7)
    $round=New-ScanStreamReport -Snapshot ($whole.Snapshot(1)) -Name 'Synthetic' -RunId 'sample' -Mode 'Replay' -Seconds 0 -Samples @()
    $wholeFile=Join-Path $Root 'stream-whole.json'
    $round|ConvertTo-Json -Depth 10 |Set-Content -LiteralPath $wholeFile -Encoding UTF8
    Export-MsDefenderDashboard -ReportPath $wholeFile -OutputPath (Join-Path $Root 'stream-whole.html') -Force | Out-Null
    $nil|ConvertTo-Json -Depth 10 |Set-Content -LiteralPath (Join-Path $Root 'stream-empty.json') -Encoding UTF8
    $json=Join-Path $Root 'stream.json'
    $report|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $json -Encoding UTF8
    Check-ScanStream ([IO.File]::ReadAllText($json) -match '"RecordDuration"\s*:\s*null') 'serialize unknown replay duration as JSON null'
    $html=Join-Path $Root 'stream.html'
    Export-MsDefenderDashboard -ReportPath $json -OutputPath $html -Force | Out-Null
    $body=[IO.File]::ReadAllText($html)
    Check-ScanStream ($body -match '"TraceStream"' -and -not $body.Contains('</script><img')) 'inert HTML payload'
    $privateHtml=Join-Path $Root 'stream-redacted.html'
    Export-MsDefenderDashboard -ReportPath $json -OutputPath $privateHtml -Redact -Force|Out-Null
    $privacy=[IO.File]::ReadAllText($privateHtml)
    $protected=[regex]::Match($privacy,'(?s)<script[^>]+id="report-data"[^>]*>(.*?)</script>').Groups[1].Value
    Check-ScanStream ($protected -and $protected -notmatch 'class[0-9]|builder|workstation|(?i)C:\\|2026-03-02|alert\(1\)|A{64}|StartFileTime|"Activity"|RequestId|SnapshotMs|Pid"') 'private stream identifiers and anchors removed'
    $safeStream=($protected|ConvertFrom-Json).Reports[0].TraceStream
    Check-ScanStream (($protected|ConvertFrom-Json).Reports[0].EngineTime.HostPercent -eq 37.5) 'redacted CPU still useful'
    Check-ScanStream ($safeStream.IsReplay -eq $true) 'preserve replay scope under redaction'
    Check-ScanStream ($safeStream.Mode -eq 'Redacted' -and $safeStream.Rows.Count -eq 36 -and $safeStream.Rows[0].AtMs -eq 0 -and $safeStream.Rows[1].AtMs -eq 200) 'relative stream clock'
    Check-ScanStream ($safeStream.Rows[0].Process -eq 'Process 01' -and $safeStream.Rows[1].Path -eq 'File 02' -and $safeStream.Rows[0].DurationTicks -eq 12500) 'aliases and exact duration'
    $book=Export-MsDefenderWorkbook -ReportPath $json -OutputPath (Join-Path $Root ('stream-'+[guid]::NewGuid().ToString('N')+'.xlsx'))
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $xmlReader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
        try { $tabs=([xml]$xmlReader.ReadToEnd()).workbook.sheets.sheet.name } finally { $xmlReader.Dispose() }
        Check-ScanStream ($tabs -contains 'StreamSummary' -and $tabs -contains 'StreamPairs') 'workbook output'
        $sheetNumber=[array]::IndexOf($tabs,'StreamSummary')+1
        $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$sheetNumber.xml").Open())
        try { $header=@(([xml]$reader.ReadToEnd()).worksheet.sheetData.row[0].c | ForEach-Object {$_.is.t.InnerText}) }
        finally { $reader.Dispose() }
        Check-ScanStream ($header -contains 'CaptureId' -and @($header|Sort-Object -Unique).Count -eq $header.Count) 'unambiguous summary columns'
    } finally { $zip.Dispose() }
    $report.TraceStream.Mode='Live'
    $report.TraceStream.IsReplay=$false
    $report.TraceStream.SnapshotMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    $report|Add-Member NoteProperty ResourceSamples @([pscustomobject]@{AtMs=$report.TraceStream.SnapshotMs;DefenderCpu=8})
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'stream-live.html') -LiveRefreshSeconds 5 -Force |Out-Null
    $caseSource=$report|ConvertTo-Json -Depth 10 |ConvertFrom-Json
    $caseSource.TraceStream.Rows[2].Process='C:\Tools\Builder.exe'
    $caseSource.TraceStream.Rows[2].Path='C:\Source\CLASS2.cs'
    $caseView=ConvertTo-RedactedReport $caseSource @{} 1
    Check-ScanStream ($caseView.TraceStream.Rows[2].Process -ne $caseView.TraceStream.Rows[0].Process -and
                      $caseView.TraceStream.Rows[2].Path -ne $caseView.TraceStream.Rows[6].Path) 'preserve case-distinct names'
    $api=Get-Command Watch-MsDefenderScan
    Check-ScanStream ($api.Parameters.ContainsKey('ReplayPath') -and $api.Parameters.ContainsKey('DurationSeconds')) 'read-only API'
    Write-Host "[PASS] $($checks.Count) scan stream pairing, retention and coverage checks."
} $OutputRoot
