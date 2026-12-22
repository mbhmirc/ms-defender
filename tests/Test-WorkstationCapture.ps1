#Requires -Version 5.1
# Fabricated raw perf frames only. No live query, UI interaction or event log.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=Join-Path ([IO.Path]::GetTempPath()) ('memory-'+[guid]::NewGuid().ToString('N'))
$repo=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-StationCapture([bool]$Pass,[string]$Label) {
    if (!$Pass) {throw "Workstation capture failed for $Label"}
    $script:checks++
}
Confirm-StationCapture ($module.ExportedFunctions.ContainsKey('Measure-MsDefenderWorkstation')) 'capture command'
& $module {
    $script:fixtureCalls=0
    $script:fixtureScenario='Complete'
    function script:Read-StationHost([switch]$Pagefiles) {
        [pscustomobject]@{
            Cores=4;Boot=[datetime]::FromFileTimeUtc(133545564000000000L);Build='26100.42'
            PhysicalKiB=8*1024*1024;Pagefiles=if($Pagefiles){'C=2048'}else{'na'}
        }
    }
    function script:Wait-StationInterval($Clock,$Period) {}
    function script:Read-StationFrame {
        $step=$script:fixtureCalls++
        $tick=133545600000000000L+($step*10000000L)
        $timer=5000000000L+($step*5000000L)
        if ($script:fixtureScenario -eq 'ShortTick') {
            # Consecutive memory readings at .005 and .995 in one second.
            $tick+=1400000L-($step*100000L); $timer-=50000L*$step
        }
        $frequency=5000000L
        if ($script:fixtureScenario -eq 'HalfTick') {
            $frequency=20000000L
            $timer=5000000000L+($step*20000001L)
            $tick+=$step
        }
        if ($script:fixtureScenario -eq 'Fraction') { $tick+=19571L*$step }
        if ($script:fixtureScenario -eq 'ClockDrift') { $tick+=15000L*$step }
        # Memory and process providers disagree by a full timezone offset.
        # Only the performance timer from each object defines sample alignment.
        $read=[pscustomobject]@{
            Timestamp_PerfTime=[uint64]($timer-$frequency/8);Frequency_PerfTime=[uint64]$frequency
            Timestamp_Sys100NS=[uint64]($tick+36000000000L-1250000L)
            PoolNonpagedBytes=[uint64]((210+$step)*1MB);PoolPagedBytes=760MB;PoolPagedResidentBytes=456MB
            StandbyCacheCoreBytes=64MB;StandbyCacheNormalPriorityBytes=500MB;StandbyCacheReserveBytes=120MB
            FreeAndZeroPageListBytes=40MB;AvailableMBytes=724;CommittedBytes=9GB;CommitLimit=10GB
            ModifiedPageListBytes=60MB;SystemCacheResidentBytes=300MB;SystemDriverResidentBytes=9MB;SystemCodeResidentBytes=5MB
            PagesInputPersec=[uint32](600+$step*12);PagesOutputPersec=[uint32](900+$step*4)
        }
        if ($script:fixtureScenario -eq 'CounterReset' -and $step -eq 1) {
            $read.PagesOutputPersec=[uint32]22
            $read.PoolPagedResidentBytes=$null
        }
        if ($script:fixtureScenario -eq 'Stale' -and $step -eq 1) { $read.Timestamp_PerfTime-=5000000L }
        if ($script:fixtureScenario -eq 'NoOverlap') { $read.Timestamp_PerfTime-=4375000L }
        if ($script:fixtureScenario -eq 'OldSample') { $read.Timestamp_PerfTime-=19000000L }
        if ($script:fixtureScenario -eq 'Skew') { $read.Timestamp_PerfTime-=600000000L }
        $items=@(
            @('_Total',0,0,40000000,4000,0),@('Idle',0,0,20000000,0,0),
            @('MsMpEng',42,1,4000000,400,1),@('dwm',45,2,2000000,120,2),
            @('NisSrv',99,3,2000000,40,1),@('test-snapshot-name',71,4,5000000,160,1)
        )
        if ($script:fixtureScenario -eq 'Unicode') {
            $items[5][0]='Stra'+[char]0xDF+'e'
            $items+=,@('Strasse',72,5,111111,100,1)
        }
        $processes=@(foreach($row in $items) {
            $start=133545564000000000L+$row[2]
            if ($script:fixtureScenario -eq 'Restart' -and $row[1] -eq 45 -and $step -ge 2) { $start=133545600014000000L }
            if ($script:fixtureScenario -eq 'FastReuse' -and $row[1] -eq 45) {
                $start=if ($step -eq 0) {133545564000000002L} elseif ($step -eq 1) {133545600009000000L} else {133545600012000000L}
            }
            $name=$row[0]
            if ($script:fixtureScenario -eq 'Busy' -and $name -eq 'MsMpEng') { $row[3]=11000000 }
            if ($script:fixtureScenario -eq 'Gap' -and $name -eq 'MsMpEng' -and $step -eq 0) { $start-- }
            if ($script:fixtureScenario -eq 'Conflict' -and $name -eq 'Idle') { $row[3]=32000000 }
            if ($script:fixtureScenario -eq 'Siblings' -and $row[1] -eq 71) { $name='DWM#1' }
            if ($script:fixtureScenario -eq 'PidLabels' -and $name -ne '_Total') { $name+="_$($row[1])" }
            if ($script:fixtureScenario -eq 'Lookalike' -and $row[1] -eq 45) { $name='dwm_135' }
            if ($script:fixtureScenario -eq 'OldLookalike' -and $row[1] -eq 45 -and !$step) { $name='dwm_135' }
            [pscustomobject]@{
                Name=$name;IDProcess=[uint32]$row[1];ElapsedTime=[uint64]$start
                Timestamp_Sys100NS=[uint64]$tick;Timestamp_PerfTime=[uint64]$timer;Frequency_PerfTime=[uint64]$frequency
                PercentProcessorTime=[uint64](9007199254740993L+($step*$row[3]))
                WorkingSet=[uint64]($row[4]*1MB);WorkingSetPrivate=[uint64]($row[4]*512KB)
                PrivateBytes=[uint64](($row[4]+10)*1MB)
                ThreadCount=[uint32]30;HandleCount=[uint32]90
                IOReadBytesPersec=[uint64](99007199254740993L+$step*1MB*$row[5])
                IOWriteBytesPersec=[uint64](99007199254741993L+$step*1MB*$row[5])
            }
        })
        [pscustomobject]@{Memory=$read;Processes=$processes}
    }
}
function Read-FixtureCapture([string]$Scenario) {
    & $module { param($value) $script:fixtureCalls=0;$script:fixtureScenario=$value } $Scenario
    Measure-MsDefenderWorkstation -OutputPath $dir -Samples 3 -IntervalSeconds 1 -IncludeDesktop -IncludePagefiles -IncludeProcesses -IncludeWorkbook:($Scenario -eq 'Complete')
}
if ($env:OS -eq 'Windows_NT') {
    $prior=$env:OneDrive
    try {
        $env:OneDrive=$dir
        foreach($unsafe in $dir,$repo) {
            $why=$false
            try {Measure-MsDefenderWorkstation -OutputPath $unsafe -Samples 2 |Out-Null} catch {$why=$_.Exception.Message -like '*blocked*'}
            Confirm-StationCapture ($why -and (& $module {$script:fixtureCalls}) -eq 0) 'output checked before any sample'
        }
    } finally { $env:OneDrive=$prior }
}
$basic=Measure-MsDefenderWorkstation -OutputPath $dir -Samples 2 -IntervalSeconds 1
Confirm-StationCapture ($basic.Sources.Count -eq 1 -and $basic.Samples -eq 2 -and (& $module {$script:fixtureCalls}) -eq 3) 'one primer plus two samples'
$baseJson=[IO.File]::ReadAllText($basic.JsonReport)
$baseHistory=[IO.File]::ReadAllText($basic.HistoryJson)
Confirm-StationCapture (!$baseHistory.Contains('test-snapshot-name') -and !$baseJson.Contains('test-snapshot-name') -and
    !$baseHistory.Contains('"Processes":') -and !$baseJson.Contains('C=2048')) 'opt-in process and drive detail'
$full=Read-FixtureCapture 'Complete'
foreach ($file in @($full.Sources)+@($full.JsonReport,$full.HtmlReport,$full.HistoryJson,$full.HistoryHtml,$full.TimingJson)) {
    Confirm-StationCapture ([IO.File]::Exists($file) -and $file.StartsWith($dir)) 'private outputs'
}
$station=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($full.JsonReport))).Workstation
$resource=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($full.HistoryJson))
$timing=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($full.TimingJson))
Confirm-StationCapture ($station.Sources.Count -eq 2 -and $station.Readings.Count -eq 6 -and $station.LogicalProcessors -eq 4) 'memory and desktop files'
Confirm-StationCapture ($resource.ReportMetadata.PrivateOutput -and $resource.ResourceSamples.Count -eq 3 -and
    $resource.ResourceSamples[0].DefenderCpu -eq 15 -and $resource.ResourceSamples[0].HostCpu -eq 50 -and
    $resource.ResourceSamples[0].Processes.Count -eq 4) 'matched Windows process families'
Confirm-StationCapture ($station.Sources[0].Sha256 -ceq (Get-FileHash -LiteralPath $full.Sources[0]).Hash -and
    $station.Sources[1].Sha256 -ceq (Get-FileHash -LiteralPath $full.Sources[1]).Hash) 'hashes match saved inputs'
$first=$station.Readings[0]
Confirm-StationCapture ($first.Values[4] -ceq '211' -and $first.Values[11] -ceq '724' -and
    $first.Values[23] -ceq '12' -and $first.Values[24] -ceq '4' -and $first.Values[25] -ceq 'C=2048' -and
    $first.Values[26] -ceq '90' -and $first.Values[27] -ceq '1024' -and $first.Values[28] -ceq '0' -and
    $first.Review -ceq 'Low available memory, High commit') 'MiB, page rates, gauges and flags'
Confirm-StationCapture ($first.Values[0] -ceq [datetime]::FromFileTimeUtc(133545600008750000L).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss.fff',[cultureinfo]::InvariantCulture) -and
    $first.Values[2] -ceq [datetime]::FromFileTimeUtc(133545564000000000L).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss',[cultureinfo]::InvariantCulture)) 'memory clock tied to the performance timer'
Confirm-StationCapture ($timing.Frames.Count -eq 3 -and $timing.Frames[0].MemoryLeadMs -eq 125 -and
    $timing.Frames[0].MemoryClockOffsetMs -eq 3600000 -and $timing.Frames[0].MemoryElapsedMs -eq 1000 -and
    $timing.Frames[0].ProcessAtMs -eq $resource.ResourceSamples[0].AtMs) 'retain provider clock offset'
Confirm-StationCapture ($timing.Frames[0].ProcessPerformanceMs -eq 1000 -and
    $timing.Frames[0].ProcessClockDriftMs -eq 0 -and $timing.Frames[0].MemoryLeadBeforeMs -eq 125 -and
    $timing.Frames[0].MemoryAtMs -eq $timing.Frames[0].ProcessAtMs-125 -and
    $timing.WorkstationSha256 -ceq (Get-FileHash -LiteralPath $full.JsonReport).Hash -and
    $timing.HistorySha256 -ceq (Get-FileHash -LiteralPath $full.HistoryJson).Hash) 'independent interval clocks and report identities'
Confirm-StationCapture ([IO.File]::Exists($full.CombinedHtml) -and [IO.File]::Exists($full.Workbook) -and
    $null -eq $basic.Workbook) 'paired review and optional workbook'
Confirm-StationCapture ($resource.ReportMetadata.Kind -ceq 'WorkstationHistory' -and
    $resource.StationTiming.Version -eq 1 -and $resource.StationTiming.MemorySha256 -ceq $station.Sources[0].Sha256 -and
    $resource.StationTiming.Frames[2].ProcessAtMs -eq $timing.Frames[2].ProcessAtMs -and $resource.StationTiming.ProcessDetails -and
    !(ConvertFrom-Json -InputObject $baseHistory).StationTiming.ProcessDetails) 'independent private capture marker and clock receipt'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$file=[IO.Compression.ZipFile]::OpenRead($full.Workbook)
try {
    $stream=[IO.StreamReader]::new($file.GetEntry('xl/workbook.xml').Open())
    try {$sheets=[xml]$stream.ReadToEnd()} finally {$stream.Dispose()}
    foreach ($item in @(@('StationCapture',1),@('StationIntervals',3),@('StationFamilies',12))) {
        $sheet=@($sheets.workbook.sheets.sheet|Where-Object name -eq $item[0])
        Confirm-StationCapture ($sheet.Count -eq 1) "worksheet $($item[0])"
        $stream=[IO.StreamReader]::new($file.GetEntry("xl/worksheets/sheet$($sheet[0].sheetId).xml").Open())
        try {$xml=[xml]$stream.ReadToEnd()} finally {$stream.Dispose()}
        Confirm-StationCapture ($xml.worksheet.sheetData.row.Count -eq ($item[1]+1)) "$($item[0]) row count"
        if ($item[0] -eq 'StationFamilies') {
            Confirm-StationCapture ($xml.OuterXml.Contains('test-snapshot-name') -and !$xml.SelectNodes("//*[local-name()='f']").Count) 'family values remain text'
        }
    }
} finally {$file.Dispose()}
$original=[IO.File]::ReadAllText($full.HistoryJson)
function Reject-StationHistory([string]$Text,[string]$Label) {
    $why=$false
    try { & $module { param($value) ConvertFrom-DefenderReportJson $value 'workstation history' } $Text|Out-Null }
    catch { $why=$_.Exception.Message -like '*workstation history*' -or $_.Exception.Message -like '*evidence field casing*' }
    Confirm-StationCapture $why "refuse $Label"
}
foreach ($key in '"PrivateOutput":true,','"StationTiming":{','"Kind":"WorkstationHistory"','"Frames":[') {
    Reject-StationHistory ($original.Replace($key,('"x'+$key.Substring(1)))) "missing field $key"
}
Reject-StationHistory ($original.Replace('"PrivateOutput":true','"PrivateOutput":false')) 'removed privacy'
Reject-StationHistory ($original.Replace('"StationTiming"', '"stationTiming"')) 'timing case'
Reject-StationHistory ($original.Replace('"Record":2','"Record":1')) 'frame order'
Reject-StationHistory ($original.Replace('"MemoryLeadMs":125','"MemoryLeadMs":5')) 'timer skew'
Reject-StationHistory ($original.Replace('"ProcessClockDriftMs":0','"ProcessClockDriftMs":1')) 'timer drift'
Reject-StationHistory ($original.Replace('"MemoryOffsetMinutes":','"MemoryOffsetMinutes":1440,"extra":')) 'time zone offset'
Reject-StationHistory ($original.Replace('"ProcessDetails":true','"ProcessDetails":false')) 'unexpected process detail'
Reject-StationHistory ($original.Replace('"MemorySha256":"','"MemorySha256":"0')) 'invalid source digest'
Reject-StationHistory ($original.Replace('"ProcessAtMs":','"ProcessAtMs":0,"ProcessAtMs":')) 'duplicate clock field'
if ($env:OS -eq 'Windows_NT') {
    $unsafe=Join-Path $dir 'drive'
    try {
        $env:OneDrive=$unsafe
        foreach ($type in 'html','xlsx') {
            $blocked=$false
            try {
                if ($type -eq 'html') { Export-MsDefenderDashboard -ReportPath $full.HistoryJson -OutputPath (Join-Path $unsafe 'x.html')|Out-Null }
                else { Export-MsDefenderWorkbook -ReportPath $full.HistoryJson -OutputPath (Join-Path $unsafe 'x.xlsx')|Out-Null }
            } catch { $blocked=$_.Exception.Message -like '*blocked*' }
            Confirm-StationCapture ($blocked -and ![IO.Directory]::Exists($unsafe)) "standalone history keeps $type private"
        }
    } finally { $env:OneDrive=$prior }
}
$noFamilies=ConvertFrom-Json -InputObject $original
$noFamilies.StationTiming.ProcessDetails=$false
foreach ($item in $noFamilies.ResourceSamples) { $item.PSObject.Properties.Remove('Processes') }
Reject-StationHistory (ConvertTo-Json -InputObject $noFamilies -Depth 20 -Compress) 'top processes without opt-in'
foreach ($bad in 'unknown top','extra instances','omitted group','impossible CPU','impossible private memory','lost pair','unassigned on conflict') {
    $changed=ConvertFrom-Json -InputObject $original
    $s=$changed.ResourceSamples[0]
    switch($bad) {
        'unknown top' { $s.Top[0].Name='not-in-history' }
        'extra instances' { $s.Processes[0].Count++ }
        'omitted group' { $s.Groups=@($s.Groups[1]) }
        'impossible CPU' { $s.Processes[0].Cpu=101 }
        'impossible private memory' { $s.Processes[0].PrivateMiB=2048 }
        'lost pair' { $s.ProcessPairs-- }
        'unassigned on conflict' { $s.CpuConflict=$true }
    }
    Reject-StationHistory (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) $bad
}
$offsets=ConvertFrom-Json -InputObject $original
foreach($i in 1,2) {
    $offsets.StationTiming.Frames[$i].ProcessElapsedMs=1000.9
    $offsets.ResourceSamples[$i].CounterElapsedMs=1000.9
    $offsets.StationTiming.Frames[$i].ProcessClockDriftMs=0.9
}
Reject-StationHistory (ConvertTo-Json -InputObject $offsets -Depth 20 -Compress) 'cumulative UTC mismatch'
$odd=Read-FixtureCapture 'HalfTick'
$boundary=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($odd.HistoryJson)))
Confirm-StationCapture ($boundary.StationTiming.Frames[0].ProcessPerformanceMs -eq 1000 -and
    $boundary.StationTiming.Frames[0].ProcessClockDriftMs -eq 0.0001) 'derive drift after rounding the performance duration once'
foreach($key in 'summary','activity','threshold','group','pressure','metadata','coverage') {
    $changed=ConvertFrom-Json -InputObject $original
    switch ($key) {
        'summary' { $changed.ResourceSummary.DefenderCpuMean=99 }
        'activity' { $changed.ResourceActivity.PeakAtMs++ }
        'threshold' { $changed.ResourceActivity.Threshold=99 }
        'group' { $changed.ResourceActivity.Groups[0].CpuSamples-- }
        'pressure' { $changed.ResourcePressure.Status='Unknown' }
        'metadata' { $changed.ReportMetadata.RecordDuration=0 }
        'coverage' { $changed.ResourcePressure.CoverageMet=$false }
    }
    Reject-StationHistory (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) "altered $key"
}
$burst=Read-FixtureCapture 'Busy'
$peak=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($burst.HistoryJson))
Confirm-StationCapture ($peak.ResourceActivity.Windows[0].Readings -eq 3 -and $peak.ResourceActivity.AboveCount -eq 3) 'computed high-CPU windows'
$peak.ResourceActivity.Windows[0].MeanCpu=0
Reject-StationHistory (ConvertTo-Json -InputObject $peak -Depth 20 -Compress) 'altered window mean'
$missing=Read-FixtureCapture 'Gap'
$unseen=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($missing.HistoryJson))
Confirm-StationCapture ($unseen.ResourceSummary.DefenderCpuSamples -eq 2 -and $unseen.ResourcePressure.CoveragePct -eq 66.7 -and
    !$unseen.ResourcePressure.CoverageMet) 'the primer interval counts toward expected readings'
foreach($which in 'Cpu','MiB','PrivateMiB','IoMiBs') {
    $changed=ConvertFrom-Json -InputObject $original
    $row=@($changed.ResourceSamples[0].Processes|Where-Object Group -eq 'Windows')[0]
    $row.$which+=1
    Reject-StationHistory (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) "single family $which"
    $changed=ConvertFrom-Json -InputObject $original
    $row=@($changed.ResourceSamples[0].Processes|Where-Object Group -eq 'Defender')[0]
    $row.$which+=0.1
    Reject-StationHistory (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) "aggregate family $which"
}
$changed=ConvertFrom-Json -InputObject $original
$changed.ResourceSamples[0].Top[0].Cpu=99
Reject-StationHistory (ConvertTo-Json -InputObject $changed -Depth 20 -Compress) 'top instance above family'
$culture=[Threading.Thread]::CurrentThread.CurrentCulture
try {
    $variant=[cultureinfo]::GetCultureInfo('th-TH').Clone()
    $variant.DateTimeFormat.TimeSeparator='.'
    [Threading.Thread]::CurrentThread.CurrentCulture=$variant
    $localized=Read-FixtureCapture 'Unicode'
} finally { [Threading.Thread]::CurrentThread.CurrentCulture=$culture }
$international=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($localized.HistoryJson))
Confirm-StationCapture ($international.ReportMetadata.GeneratedAt -ceq '2024-03-10 16:00:03 UTC' -and
    $international.ResourceSamples[0].Processes.Count -eq 5) 'invariant UTC and two non-equivalent Unicode identities'
$null=Export-MsDefenderDashboard -ReportPath $localized.HistoryJson -OutputPath (Join-Path $dir 'locale.html')
$issue=Read-FixtureCapture 'Conflict'
$clash=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($issue.HistoryJson))).ResourceSamples
Confirm-StationCapture ($clash[1].CpuConflict -and $null -eq $clash[1].UnassignedCpu -and $clash[1].ProcessPairs -gt 0) 'preserve CPU disagreement without inventing a remainder'
$multi=Read-FixtureCapture 'Siblings'
$siblings=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($multi.HistoryJson))).ResourceSamples
Confirm-StationCapture ($siblings[1].Processes.Count -eq 3 -and $siblings[1].Top.Count -eq 4) 'top may include multiple members of a process family'
$masked=Export-MsDefenderDashboard -ReportPath $full.HistoryJson -OutputPath (Join-Path $dir 'redacted.html') -Redact
$doc=[IO.File]::ReadAllText($masked.FullName)
Confirm-StationCapture (!$doc.Contains($station.Sources[0].Sha256) -and !$doc.Contains('test-snapshot-name')) 'redaction leaves out absolute clocks, digest and names'
$short=Read-FixtureCapture 'ShortTick'
$shortRows=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($short.JsonReport))).Workstation
Confirm-StationCapture ($shortRows.Sources[0].Segments -eq 1 -and $shortRows.Readings[0].Values[0].EndsWith('.005') -and
    $shortRows.Readings[1].Values[0].EndsWith('.995')) 'closely spaced samples preserve milliseconds within a second'
$fractional=Read-FixtureCapture 'Fraction'
$ticks=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($fractional.TimingJson))
Confirm-StationCapture ($ticks.Frames[1].ProcessElapsedMs -eq 1001.9571 -and $ticks.Frames[1].ProcessClockDriftMs -eq 1.9571) 'exact FILETIME ticks survive a non-binary decimal'
$shifted=Read-FixtureCapture 'ClockDrift'
$receipt=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($shifted.TimingJson))
Confirm-StationCapture ($receipt.Frames[1].ProcessPerformanceMs -eq 1000 -and $receipt.Frames[1].ProcessClockDriftMs -eq 1.5 -and
    $receipt.Frames[1].ProcessElapsedMs -eq 1001.5 -and $receipt.Frames[1].MemoryElapsedMs -eq 1000) 'wall and performance elapsed kept separate'
$desktop=$station.Readings[3].Values
Confirm-StationCapture ($desktop[1] -ceq '45' -and $desktop[4] -ceq '20' -and $desktop[12] -ceq '130' -and
    $desktop[15] -ceq '90' -and $desktop[16] -ceq '30' -and !$desktop[5] -and !$desktop[19]) 'desktop counters only, no estimated UI observations'
$edge=Read-FixtureCapture 'CounterReset'
$r=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($edge.JsonReport))).Workstation.Readings[0]
Confirm-StationCapture ($r.Values[24] -ceq 'na' -and $r.Values[6] -ceq 'na' -and $r.Values[23] -ceq '12') 'a reset removes one rate only'
$changed=Read-FixtureCapture 'Restart'
$after=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($changed.JsonReport))).Workstation
Confirm-StationCapture ($after.Sources.Count -eq 3 -and $after.Readings[4].Values[4] -ceq 'na') 'do not reuse a desktop PID across restarts'
$fast=Read-FixtureCapture 'FastReuse'
$repeat=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($fast.JsonReport))).Workstation
Confirm-StationCapture ($repeat.Sources.Count -eq 3 -and $repeat.Sources[1].Records -eq 1 -and $repeat.Sources[2].Records -eq 2 -and
    $repeat.Readings[4].Values[4] -ceq 'na' -and $repeat.Readings[5].Values[4] -ceq '20' -and
    $repeat.Sources[2].FileName -notlike '*133545*') 'one desktop series per lifetime even when replacement uptime is greater'
$label=Read-FixtureCapture 'PidLabels'
Confirm-StationCapture ($label.Sources.Count -eq 2) 'recognise desktop on a provider with process-ID labels'
$other=Read-FixtureCapture 'Lookalike'
Confirm-StationCapture ($other.Sources.Count -eq 1) 'do not treat a numeric process name suffix as desktop on the default provider'
$lookalike=Read-FixtureCapture 'OldLookalike'
$prev=(ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($lookalike.JsonReport))).Workstation
Confirm-StationCapture ($prev.Readings[3].Values[4] -ceq 'na') 'do not calculate a delta against a different desktop name'
foreach ($case in 'Stale','Skew','NoOverlap','OldSample') {
    $refused=$false
    try { Read-FixtureCapture $case|Out-Null } catch { $refused=$_.Exception.Message -like '*clock*' }
    Confirm-StationCapture $refused "invalid $case timers"
}
$null=[IO.Directory]::CreateDirectory($OutputRoot)
Copy-Item -LiteralPath $full.CombinedHtml -Destination (Join-Path $OutputRoot 'station-combined.html') -Force
Copy-Item -LiteralPath $full.JsonReport -Destination (Join-Path $OutputRoot 'station-live.json') -Force
Copy-Item -LiteralPath $full.HtmlReport -Destination (Join-Path $OutputRoot 'station-live.html') -Force
Copy-Item -LiteralPath $burst.HistoryHtml -Destination (Join-Path $OutputRoot 'station-busy.html') -Force
Copy-Item -LiteralPath $missing.HistoryHtml -Destination (Join-Path $OutputRoot 'station-gap.html') -Force
Copy-Item -LiteralPath $localized.HistoryHtml -Destination (Join-Path $OutputRoot 'station-localized.html') -Force
Copy-Item -LiteralPath $issue.HistoryHtml -Destination (Join-Path $OutputRoot 'station-conflict.html') -Force
Copy-Item -LiteralPath $multi.HistoryHtml -Destination (Join-Path $OutputRoot 'station-siblings.html') -Force
Copy-Item -LiteralPath $full.HistoryJson -Destination (Join-Path $OutputRoot 'station-history.json') -Force
Copy-Item -LiteralPath $full.HistoryHtml -Destination (Join-Path $OutputRoot 'station-history.html') -Force
Remove-Module MSDefender
Import-Module (Join-Path $repo 'MSDefender/MSDefender.psd1') -Force
Write-Host "[PASS] $checks workstation capture checks."
