#Requires -Version 5.1
# Resource measurements are point samples. A chart bucket is not a reading.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-Reading([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Resource activity failed for $Test"}
        $checks.Add($Test)
    }
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ('resource-'+[guid]::NewGuid().ToString('N')))).FullName
    $folder=[IO.Directory]::CreateDirectory((Join-Path $dir DefenderHistory)).FullName
    $since=[datetimeoffset]::Parse('2026-03-01T00:00:00Z')
    $start=$since.ToUnixTimeMilliseconds()
    $hostName='Sample'
    function New-Counter([int]$Seconds,$Cpu,$Ram,$Browser) {
        [pscustomobject]@{
            AtMs=$start+$Seconds*1000;IntervalSeconds=1;DefenderCpu=$Cpu;HostRam=$Ram;DefenderMiB=700
            HostCpu=if ($Cpu -is [int]) { [math]::Min(100,$Cpu+7) } else { $null }
            Groups=@(@{Group='Browsers';Cpu=$Browser;MiB=123;IoMiBs=1.5;Count=3},@{Group='private-name';Cpu=98})
            Top=@(@{Name='private-process';Cpu=95})
        }
    }
    $rows=@(
        New-Counter 0 0 80 0
        New-Counter 1 32 70 14
        New-Counter 2 60 $null 18
        New-Counter 3 35 50 12
        New-Counter 4 $null 40 1
        New-Counter 5 31 200 $null
        New-Counter 10 51 24 6
        New-Counter 11 52 16 17
        New-Counter 12 -1 0 12
        New-Counter 13 101 10 7
        New-Counter 14 '70' 10 30
        New-Counter 61 3 20 24
    )
    $report=Get-DefenderResourceReview -Samples $rows -IntervalSeconds 1 -AlertCpu 30 -IncludeGroups
    $s=$report.Summary
    $a=$report.Activity
    Check-Reading ($s.Count -eq 12 -and $s.DefenderCpuSamples -eq 8 -and $s.DefenderCpuMean -eq 33 -and $s.DefenderCpuPeak -eq 60) 'arithmetic means use valid samples only'
    Check-Reading ($s.HostRamSamples -eq 10 -and $s.HostRamPeak -eq 80) 'invalid percentages dropped independently'
    Check-Reading ($a.CpuP50 -eq 32 -and $a.CpuP95 -eq 60 -and $a.PeakAtMs -eq $start+2000) 'nearest-rank quantiles include zero'
    Check-Reading ($a.AboveCount -eq 6 -and $a.MissingCpu -eq 4 -and $a.Gaps -eq 2) 'gap and missing counts independent of threshold'
    Check-Reading ($a.WindowCount -eq 3 -and $a.Windows.Count -eq 3 -and $a.RepeatedWindows -eq 2) 'missing and gaps split windows'
    $window=$a.Windows | Where-Object PeakCpu -eq 60
    Check-Reading ($window.StartMs -eq $start+1000 -and $window.EndMs -eq $start+3000 -and $window.SpanMs -eq 2000 -and $window.Readings -eq 3 -and $window.MeanCpu -eq 42.333 -and $window.HostAtPeak -eq 67) 'span, peak context and mean'
    Check-Reading (($a.Windows | Where-Object PeakCpu -eq 31).SpanMs -eq 0) 'a single high point never becomes a duration'
    Check-Reading ($a.Groups.Count -eq 1 -and $a.Groups[0].Group -eq 'Browsers' -and $a.Groups[0].CpuSamples -eq 11 -and $a.Groups[0].CpuPeak -eq 30 -and $a.Groups[0].IoMiBsMean -eq 1.5) 'allowlisted group counters only'
    $none=Get-DefenderResourceReview -Samples @((New-Counter 2 $null $null 3)) -IntervalSeconds 5
    Check-Reading ($none.Activity.Groups.Count -eq 0 -and $none.Activity.Windows.Count -eq 0 -and $null -eq $none.Activity.CpuP95 -and $null -eq $none.Summary.DefenderCpuPeak) 'absent data stays unknown'
    $reversed=Get-DefenderResourceReview -Samples @($rows[3],$rows[1],$rows[1]) -IntervalSeconds 1
    Check-Reading ($reversed.Activity.OutOfOrder -eq 2 -and $reversed.Activity.WindowCount -eq 3) 'a reversed or repeated timestamp cannot extend an interval'
    $raw=@(foreach($i in 0..549) { New-Counter ($i*5) (30+$i%60) 20 0 })
    $large=Get-DefenderResourceReview -Samples $raw -IntervalSeconds 1
    Check-Reading ($large.Activity.Windows.Count -eq 250 -and $large.Activity.OmittedWindows -eq 300 -and $large.Activity.WindowCount -eq 550 -and $large.Activity.Windows[0].PeakCpu -eq 89) 'bounded strongest windows and accurate counts'
    $journal=Join-Path $folder ('DefenderResource_Sample_20260301_'+('a'*32)+'.jsonl')
    $lines=@($rows | ForEach-Object {ConvertTo-Json -InputObject $_ -Compress -Depth 7})
    $lines+='{"AtMs":"not-a-time","DefenderCpu":99}'
    $lines+='{truncated'
    [IO.File]::WriteAllLines($journal,[string[]]$lines)
    $params=@{HistoryDirectory=$dir;ComputerName=$hostName;Since=$since;Until=$since.AddHours(1);MaxPoints=120;AlertCpu=30;WarningAction='SilentlyContinue'}
    $file=Export-MsDefenderHistory @params -IncludeGroups
    $text=[IO.File]::ReadAllText($file.JsonReport)
    $h=Read-DefenderReport $file.JsonReport
    Check-Reading ($h.ResourceSamples.Count -eq 2 -and $h.ResourceSummary.Count -eq 12 -and $h.ResourceSummary.DefenderCpuSamples -eq 8) 'bound chart points without losing original counts'
    Check-Reading ($h.ResourceSummary.DefenderCpuMean -eq 33 -and $h.ResourceSummary.DefenderCpuPeak -eq 60) 'overall mean and peak independent of compaction'
    Check-Reading ($h.ResourceSamples[0].DefenderCpu -eq 37.286 -and $h.ResourceSamples[0].DefenderCpuSamples -eq 7 -and $h.ResourceSamples[0].Readings -eq 11 -and $h.ResourceSamples[0].LastAtMs -eq $start+14000) 'individual bucket coverage and clock'
    Check-Reading ($h.ReportMetadata.RecordDuration -eq 61 -and $h.ResourceActivity.Malformed -eq 2 -and $h.ResourceActivity.WindowCount -eq 3) 'clock and journal quality'
    Check-Reading ($text -notmatch 'private-name|private-process|[a]{32}' -and $h.ResourceActivity.Groups.Count -eq 1) 'no raw process names or session IDs projected'
    Copy-Item -LiteralPath $file.HtmlReport -Destination (Join-Path $Root 'resource-activity.html') -Force
    # One timestamp includes four modern states and two old-style records.
    # Only the two confirmed measurements belong in CPU alignment or timing.
    $timed=$h.PSObject.Copy()
    $at=$timed.ResourceSamples[-1].AtMs
    $contexts=@(foreach ($state in 'Measured','Skipped','Unspecified','Unknown','Legacy','LegacySkip','Invalid') {
        $row=[ordered]@{StartUnixMs=$at;StartTimeLocal='2026-03-01 09:00:00';DurationMs=1.5;TargetPath="$state.example";ProcessPath='source.exe'}
        if ($state -eq 'Legacy') { $row.SkipReason='Not skipped' }
        elseif ($state -eq 'LegacySkip') { $row.SkipReason='Optimization' }
        elseif ($state -eq 'Invalid') { $row.ScanState='Measured';$row.DurationMs=-1 }
        else { $row.ScanState=$state }
        [pscustomobject]$row
    })
    $timed|Add-Member NoteProperty TopScanContexts $contexts -Force
    $timedPath=Join-Path $dir 'timed.json'
    [IO.File]::WriteAllText($timedPath,($timed|ConvertTo-Json -Depth 20))
    Export-MsDefenderDashboard -ReportPath $timedPath -OutputPath (Join-Path $Root 'timed-resources.html') -Force | Out-Null
    $params.MaxPoints=5000
    $other=Read-DefenderReport (Export-MsDefenderHistory @params).JsonReport
    Check-Reading ($other.ResourceSummary.DefenderCpuMean -eq $h.ResourceSummary.DefenderCpuMean -and $other.ResourceSamples.Count -eq $rows.Count -and $other.ResourceActivity.Groups.Count -eq 0) 'same statistics with full resolution and no group opt-in'
    $shared=Export-MsDefenderDashboard -ReportPath $file.JsonReport -OutputPath (Join-Path $dir 'shared.html') -Redact
    $safe=[IO.File]::ReadAllText($shared.FullName)
    Check-Reading (-not $safe.Contains([string]$start) -and -not $safe.Contains('"ResourceActivity":')) 'no absolute clocks or activity details in shared model'
    $redacted=ConvertTo-RedactedReport $h @{} 1
    Check-Reading ($redacted.ResourceSummary.DefenderCpuMean -eq 33 -and $redacted.ResourceSummary.DefenderCpuSamples -eq 8 -and $redacted.ResourceSummary.DefenderCpuPeak -eq 60) 'shared numeric summary uses original readings'
    $book=Export-MsDefenderWorkbook -ReportPath $file.JsonReport -OutputPath (Join-Path $dir 'activity.xlsx')
    $archive=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
        try { $names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
        Check-Reading ('ResourceActivity' -in $names -and 'CpuWindows' -in $names -and 'WorkloadGroups' -in $names) 'activity, intervals and groups in the workbook'
    } finally { $archive.Dispose() }
    $second=Join-Path $folder ('DefenderResource_Sample_20260301_'+('b'*32)+'.jsonl')
    [IO.File]::WriteAllLines($journal,[string[]]@($lines[1],$lines[2]))
    [IO.File]::WriteAllLines($second,[string[]]@($lines[3]))
    $split=Read-DefenderReport (Export-MsDefenderHistory @params).JsonReport
    Check-Reading ($split.ResourceActivity.WindowCount -eq 2 -and $split.ResourceActivity.Sessions -eq 2) 'separate sampling sessions'
    $old=@(('{"AtMs":'+($start+1000)+',"DefenderCpu":70}'),('{"AtMs":'+($start+2000)+',"DefenderCpu":80}'))
    [IO.File]::WriteAllLines($journal,[string[]]$old)
    $legacy=Read-DefenderReport (Export-MsDefenderHistory @params).JsonReport
    Check-Reading ($legacy.ResourceActivity.UnknownCadence -eq 2 -and $legacy.ResourceActivity.RepeatedWindows -eq 0) 'unknown cadence cannot prove adjacency'
    Write-Host "[PASS] $($checks.Count) resource history, threshold windows, sampling quality and privacy checks."
} $OutputRoot
