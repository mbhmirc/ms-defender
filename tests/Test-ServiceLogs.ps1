#Requires -Version 5.1
# Synthetic saved text only. No live collection or policy actions.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('service-log-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-ServiceLog([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved service evidence failed for $Name"}
    $checks.Add($Name)
}
$main=Join-Path $src 'MPLog-Example.log'
$back=Join-Path $src 'MPLog-Previous.log.bak'
$now='2024-02-29T04:05:06.123456789Z'
$lines=@(
    'Microsoft Defender Antivirus (local) Service Log'
    'Started On 02/29/2024 03:00:00 UTC'
    'OS install time: 02/28/2024 08:00:00 UTC'
    'Current time: 02/29/2024 04:04:04.010203004 UTC (3844000 ms since boot)'
    "$now Service started - build 2"
    "$now Version: Product: 1.2.3.4, Service: 1.2.3.4, Engine: 1.2.3.8, AS: 5.6.7.8, AV: 5.6.7.8"
    "$now ProcessImageName: C:\Private\demo.exe, Pid: 42, TotalTime: 4308, Count: 3, MaxTime: 1735, MaxTimeFile: C:\Private\demo, EstimatedImpact: 8%"
    'Per-process counts: ProcessImageName: C:\Private, Count: 27'
    '2024-02-29T07:15:02+03:30 SDN:Issuing SDN query for C:\Private'
    '2024-02-29T07:15:03+03:30 SDN:SDN query completed: 0'
    "$now DETECTION_ADD#1 SyntheticFile file:C:\Private"
    "$now DETECTIONEVENT MPSOURCE_REALTIME SyntheticFile file:C:\Private"
    "$now [RTP] DETECTION_CLEANEVENT MPSOURCE_REALTIME MP_ACTION_REMOVE 0x00000000 SyntheticFile"
    "$now Engine:command line reported as lowfi: private-value"
    "$now Engine:command line reported as threat: private-value"
    "$now Engine:EMS scan for process: C:\Private\one.exe pid: 3, sigseq: 42, sendMemoryScanReport: 1, source: 11"
    "$now Engine:EMS detection: private-value, type=1"
    "$now Engine:Setting original file name ""one.exe"" for ""C:\Private\one.exe"", hr=0x00000000"
    "$now [RTP] [Mini-filter] Blocked file(1): C:\Private\one.exe. Process: C:\Private\two.exe, Status: 0x80000005, State: 3"
    "$now [RTP] [Mini-filter] Unsuccessful scan status: C:\Private\one.exe. Process: x, Status: 0x80000005"
    "$now Lua SetAttribute:Filter caching disabled for C:\Private"
    "$now [RTP] [Exclusion] C:\Private -> C:\Another"
    "$now [RTP] [ProcessExclusion] C:\Private -> C:\Another"
    "$now [RTP] [RtpConfig] Config change detected, type: 11"
    'Begin Resource Scan'
    'Start Time: 2-29-2024 1:15:08.34'
    'Path: C:\Private'
    'End Scan'
    'Beginning threat actions'
    'Start time: 2024-02-29 01:30:25'
    'Finished threat actions'
    'BEGIN BM telemetry'
    'CreationTime: 02/29/2024 01:55:32'
    'ProcessCreationTime: 133536123456789000'
    'END BM telemetry'
    '*****RTP Perf Log*****'
    'RTP Start: N/A'
    'END RTP Perf Log'
    '2024-02-29T08:15:55.034 Service stopped with exit code 1'
    '2024-02-30T08:00:00Z Version: Product: 1.2.3.4'
    '2024-02-29T08:00:00+16:00 Version: Product: 1.2.3.4'
    "$now A newly introduced event"
    'Unexpected fragment'
    ''
    "broken$([char]0)line"
    ('a'*8193)
    'Begin Resource Scan'
    'Start Time: 02/29/2024 08:03:00'
    "$now [Cloud] Start a request"
    'BEGIN BM telemetry'
)
$more=@(
    "$now [DC] Entering CDeviceControlEngine::GetConfiguration."
    "$now [DC] MpDeviceControlIsAvailable: IsEnabled[1]"
    "$now OnDemandScan skipped a file scan for [C:\Private]. Reason [Scan error]. Error Code [0x80070005]."
    "$now [RTP] Monitoring"
    "$now DETECTION SyntheticFile"
    "$now Dynamic signature dropped"
    'Dynamic Signature has been dropped'
    'Dynamic Signature Type:Signature Update'
    'Signature Path:C:\Private'
    'Time remaining:17'
    'AMSI Result:unknown'
    'IDynamicConfig::GetValue value=private-value hr=0'
    'Internal signature match:private-value'
    "$now [EmergencySigManager] Example"
    "$now [NRI] Example"
    "$now [WSC] Example"
    "$now [ESU] Example"
    "$now Job Notification: Process removed"
    "$now Engine:Process 140 will scan"
    "$now Engine-HIPS:Loaded ASR vdm"
    'Finished threat actions'
)
[IO.File]::WriteAllLines($main,$lines,[Text.Encoding]::Unicode)
[IO.File]::WriteAllLines($back,$more,[Text.UTF8Encoding]::new($false))
[IO.File]::Copy($main,(Join-Path $src 'MPLog-Backup.log.bak'))
$one=Import-MsDefenderSupportBundle -Path $main -OutputPath (Join-Path $dir 'one')
$raw=[IO.File]::ReadAllText($one.JsonReport)
$report=ConvertFrom-Json -InputObject $raw
$index=$report.SupportBundle.ServiceLogs
$s=$index.Sources[0]
Check-ServiceLog ($s.Sha256 -eq (Get-FileHash -LiteralPath $main).Hash -and $s.Verified -and $s.Status -eq 'Parsed' -and $s.Lines -eq 50) 'one saved source, exact lines and digest'
Check-ServiceLog ($s.Malformed -eq 1 -and $s.LongLines -eq 1) 'separate corruption and bounded lines'
$byLine=@{}
$next=1
foreach ($packed in $index.Entries) {
    $parts=$packed.Split('|')
    Check-ServiceLog ($parts.Count -eq 7 -and $parts[0] -eq '1' -and [int]$parts[1] -eq $next) "packed index coverage at $next"
    $byLine[$next]=$parts
    $next+=[int]$parts[2]
}
Check-ServiceLog ($next -eq 51 -and $index.Entries.Count -eq $s.Attempts) 'all lines accounted for exactly once'
Check-ServiceLog ($byLine[1][2] -eq 4 -and $byLine[1][4] -eq '2024-02-29 04:04:04.010203004Z' -and $byLine[1][6] -eq 'BootMs=3844000') 'UTC header and boot milliseconds'
Check-ServiceLog ($byLine[7][6] -eq 'Pid=42 Total=4308 Count=3 Max=1735 Impact=8' -and $byLine[7][4] -eq '2024-02-29 04:05:06.123456789Z') 'process impact and nine fractional digits'
Check-ServiceLog ($byLine[8][4] -eq '' -and $byLine[8][6] -eq 'Count=27') 'a continuation has no invented time'
Check-ServiceLog ($byLine[9][4] -eq '2024-02-29 07:15:02+03:30') 'retain explicit zone'
Check-ServiceLog ($byLine[13][6] -eq 'Hr=0x00000000') 'real-time prefix leaves structured result intact'
Check-ServiceLog ($byLine[16][6] -match 'Pid=3' -and $byLine[19][6] -match 'Status=0x80000005') 'typed scan and filter markers'
Check-ServiceLog ($byLine[25][4] -eq '2024-02-29 01:15:08.34' -and $byLine[25][2] -eq 4 -and $byLine[29][4] -eq '2024-02-29 01:30:25' -and $byLine[32][4] -eq '2024-02-29 01:55:32' -and $byLine[36][4] -eq '') 'unqualified block clocks and unavailable values'
Check-ServiceLog ($byLine[40][5] -eq 'Invalid clock' -and $byLine[41][5] -eq 'Invalid clock' -and $byLine[40][4] -eq '') 'bad dates and out-of-range time zones'
Check-ServiceLog ($byLine[42][3] -eq 'Other' -and $byLine[43][3] -eq 'Unclassified line' -and $byLine[44][3] -eq 'Blank' -and $byLine[45][3] -eq 'Malformed' -and $byLine[46][3] -eq 'Long line') 'explicit unknown and damaged lines'
Check-ServiceLog ($byLine[47][5] -eq 'Incomplete' -and $byLine[47][2] -eq 2 -and $byLine[49][3] -eq 'Cloud' -and $byLine[50][5] -eq 'Incomplete') 'unterminated blocks stop at the next record or member boundary'
$sequence='Header|Service start|Versions|Process impact|Process counts|Cloud query|Query result|Detection added|Detection event|Detection action|Low fidelity command|Threat command|Memory scan|Memory detection|Original name|Blocked file|Unsuccessful scan|Filter cache|Exclusion|Process exclusion|Real-time configuration|Resource scan|Threat actions|Behavior telemetry|Real-time performance|Service stop'
Check-ServiceLog ((($byLine.Keys|Sort-Object|Where-Object {$_ -lt 40}|ForEach-Object {$byLine[$_][3]}) -join '|') -ceq $sequence) 'all 26 primary record types'
Check-ServiceLog (($index|ConvertTo-Json -Depth 20) -notmatch 'Private|SyntheticFile|Another|\.exe|[Cc]ommand line') 'no raw strings, locations or content in service index'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$package=Join-Path $dir 'logs.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($src,$package)
$summary=Import-MsDefenderSupportBundle -Path $package -OutputPath (Join-Path $dir 'summary')
$basic=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($summary.JsonReport))
Check-ServiceLog (-not $basic.SupportBundle.PSObject.Properties['ServiceLogs']) 'lightweight archive remains available'
$deep=Import-MsDefenderSupportBundle -Path $package -OutputPath (Join-Path $dir 'deep') -DeepArchive
$again=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'indexed') -IncludeServiceLogs
foreach ($file in $deep.JsonReport,$again.JsonReport) {
    $result=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($file))
    $h=$result.SupportBundle.ServiceLogs
    Check-ServiceLog ($h.Sources.Count -eq 3 -and @($h.Sources|Where-Object DuplicateOf).Count -eq 1 -and $h.Entries.Count -eq $s.Attempts+$more.Count) 'duplicate suppression with active and backup data'
    Check-ServiceLog (($h.Groups.Kind -contains 'Device control') -and ($h.Groups.Kind -contains 'Skipped scan') -and ($h.Groups.Kind -contains 'Dynamic signature') -and ($h.Groups.Kind -contains 'Detection')) 'device, skip, signature and detection records'
    Check-ServiceLog (($h.Groups.Lines|Measure-Object -Sum).Sum -eq 71 -and ($h.Groups.Records|Measure-Object -Sum).Sum -eq $h.Entries.Count) 'group counts include all lines'
    Check-ServiceLog (($h|ConvertTo-Json -Depth 20) -notmatch 'Private|SyntheticFile|Another|\.exe|[Cc]ommand line') 'service log projection excludes raw directory text'
}
$book=Export-MsDefenderWorkbook -ReportPath $one.JsonReport,$deep.JsonReport -OutputPath (Join-Path $dir 'service.xlsx')
Check-ServiceLog ($book.Length -gt 0) 'reopening and workbook'
$module=Get-Module MSDefender
$null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved service' } $raw
$shield=Join-Path $dir 'MPLog-block.log'
[IO.File]::WriteAllLines($shield,@(
    'Begin Resource Scan'
    'Path: C:\Private\Client Service Log'
    'End Scan'
    'Signature Path:C:\Private\Client Service Log'
    'Time remaining:17'
    'AMSI Result:unknown'
    'BEGIN BM telemetry'
),[Text.Encoding]::Unicode)
$shieldInput=Import-MsDefenderSupportBundle -Path $shield -OutputPath (Join-Path $dir 'shield')
$shieldData=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($shieldInput.JsonReport))
$records=$shieldData.SupportBundle.ServiceLogs
Check-ServiceLog ($records.Entries.Count -eq 5 -and $records.Entries[0].Split('|')[2] -eq '3' -and $records.Entries[2].Split('|')[6] -eq 'Remaining=17' -and $records.Entries[3].Split('|')[3] -eq 'AMSI') 'a service log suffix inside a path is never a banner'
$coverage=Join-Path $dir 'coverage.zip'
$archive=[IO.Compression.ZipFile]::Open($coverage,[IO.Compression.ZipArchiveMode]::Create)
try {
    $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$main,'MPLog.log')
    $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$main,'MPLog.log.bak')
    $null=[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,$back,'MPLog-second.log')
    $null=$archive.CreateEntry('MPLog-empty.log')
} finally { $archive.Dispose() }
$allLogs=Import-MsDefenderSupportBundle -Path $coverage -IncludeServiceLogs -OutputPath (Join-Path $dir 'coverage')
$allText=[IO.File]::ReadAllText($allLogs.JsonReport)
$full=& $module { param($text) ConvertFrom-DefenderReportJson $text 'complete index' } $allText
Check-ServiceLog ($full.SupportBundle.ServiceLogs.Sources.Count -eq 3 -and $full.SupportBundle.ServiceLogs.Sources[1].DuplicateOf -eq 1) 'include all nonempty service logs, including a backup copy'
foreach ($remaining in 1,2) {
    $altered=ConvertFrom-Json -InputObject $allText
    $inc=$altered.SupportBundle.ServiceLogs
    $inc.Sources=@($inc.Sources|Select-Object -First $remaining)
    $inc.Groups=@($inc.Groups|Where-Object SourceId -eq 1)
    $inc.Entries=@($inc.Entries|Where-Object { $_.StartsWith('1|') })
    $forged=ConvertTo-Json -InputObject $altered -Depth 35 -Compress
    $rejected=$false
    try { $null=& $module {param($t) ConvertFrom-DefenderReportJson $t 'partial index'} $forged }
    catch { $rejected=$_.Exception.Message -like '*Invalid service logs*' }
    Check-ServiceLog $rejected "all eligible sources must remain with $remaining visible"
}
Copy-Item -LiteralPath $allLogs.JsonReport -Destination (Join-Path $OutputRoot 'service-members.json') -Force
$skipDir=[IO.Directory]::CreateDirectory((Join-Path $dir 'skip-logs')).FullName
[IO.File]::WriteAllText((Join-Path $skipDir 'MPScanSkip.log'),'2024-02-29T04:05:06.123456789Z OnDemandScan skipped a file scan for [x]. Reason [Scan Error]. Error Code [80070005].')
[IO.File]::WriteAllText((Join-Path $skipDir 'MPScanSkip-earlier.log.bak'),'2024-02-29T04:05:06Z Engine skipped a requested scan for [x]. Reason[Scan Error]')
[IO.File]::WriteAllText((Join-Path $skipDir 'MPScanSkip-other.log.bak'),'Reason[Not Supported]')
$skipPack=Join-Path $dir 'skips.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($skipDir,$skipPack)
$skipEvidence=Import-MsDefenderSupportBundle -Path $skipPack -OutputPath (Join-Path $dir 'skips')
$skipResult=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($skipEvidence.JsonReport))
Check-ServiceLog ($skipResult.CABIntelligence.ScanSkips.TotalSkipped -eq 3 -and $skipResult.CABIntelligence.ScanSkips.Sources.Count -eq 3 -and $skipResult.CABIntelligence.Manifest.ParsedFileCount -eq 3) 'active and backup skips parsed even for a lightweight archive'
$fullSkips=Import-MsDefenderSupportBundle -Path $skipPack -IncludeServiceLogs -OutputPath (Join-Path $dir 'skips-indexed')
$skipped=(& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved skips' } ([IO.File]::ReadAllText($fullSkips.JsonReport))).SupportBundle.ServiceLogs
Check-ServiceLog (@($skipped.Entries|Where-Object { $_ -like '*|Skipped scan|*' }).Count -eq 3) 'legacy skip spellings and compact reasons also in service index'
$clockPath=Join-Path $dir 'MPLog-header.log'
$clocks=@(
    'Microsoft Defender Antivirus Service Log'
    'Current time: 02/29/2024 04:04:04'
    'Microsoft Defender Antivirus Service Log'
    'Current time: 2024-02-29T04:04:04+01:00'
    'Microsoft Defender Antivirus Service Log'
    'Current time: 02/29/2024 04:04:04 UTC'
    'Microsoft Defender Antivirus Service Log'
    'Current time: 02/29/2023 04:04:04 UTC'
)
[IO.File]::WriteAllLines($clockPath,$clocks,[Text.Encoding]::Unicode)
$timeData=Import-MsDefenderSupportBundle -Path $clockPath -OutputPath (Join-Path $dir 'headers')
$savedClocks=(& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved clock' } ([IO.File]::ReadAllText($timeData.JsonReport))).SupportBundle.ServiceLogs
Check-ServiceLog ($savedClocks.Groups[0].Timed -eq 3 -and $savedClocks.Groups[0].Zoned -eq 2 -and $savedClocks.Groups[0].Issues -eq 1) 'clock policy applies equally to header records'
Check-ServiceLog ($savedClocks.Entries[0].Split('|')[4] -eq '2024-02-29 04:04:04' -and $savedClocks.Entries[1].Split('|')[4] -eq '2024-02-29 04:04:04+01:00') 'header offsets and unzoned dates round-trip'
$clockBook=Export-MsDefenderWorkbook -ReportPath $timeData.JsonReport -OutputPath (Join-Path $dir 'clocks.xlsx')
Check-ServiceLog ($clockBook.Length -gt 0) 'header clocks reopen in workbook'
Copy-Item -LiteralPath $timeData.JsonReport -Destination (Join-Path $OutputRoot 'service-clocks.json') -Force
$long=Join-Path $dir 'MPLog-preview.log'
[IO.File]::WriteAllLines($long,@('Begin Resource Scan')+@('Detail: N')*999+@('End Scan'),[Text.Encoding]::Unicode)
$longReport=Import-MsDefenderSupportBundle -Path $long -OutputPath (Join-Path $dir 'preview')
Copy-Item -LiteralPath $longReport.HtmlReport -Destination (Join-Path $OutputRoot 'service-preview.html') -Force
Copy-Item -LiteralPath $long -Destination (Join-Path $OutputRoot 'service-preview.log') -Force
$init=Join-Path $dir 'MPDetection-local.log'
[IO.File]::WriteAllLines($init,@(
    "$now [init][RTP] RTPPlugin initialization"
    "$now [Service] Leaving EnableIOAVWorker"
    "$now OS boot count: 6"
    "$now Verifying license file..."
    "$now [TaskUpdate] Run lost signature update"
    "$now [SigReleaseHb] Initialized"
    "$now [DLP] Create FeatureControlState instance"
    "$now Resource usage Monitoring is enabled"
    "$now Engine loaded."
    "$now Example [Service] Leaving EnableIOAVWorker"
    "$now [DC] Unknown configuration"
    "$now [DC] [RTP] [Exclusion] C:\Private"
),[Text.Encoding]::Unicode)
$startup=Import-MsDefenderSupportBundle -Path $init -OutputPath (Join-Path $dir 'startup')
$startupLog=(& $module { param($text) ConvertFrom-DefenderReportJson $text 'startup service' } ([IO.File]::ReadAllText($startup.JsonReport))).SupportBundle.ServiceLogs
Check-ServiceLog ($startupLog.Entries.Count -eq 12 -and $startupLog.Sources[0].Ignored -eq 1 -and $startupLog.Entries[9].Split('|')[3] -eq 'Other' -and $startupLog.Entries[-1].Split('|')[3] -eq 'Device control') 'source-specific startup records and opaque nested labels'

foreach ($bad in 'shape','line','span','time','status','fields','source','secret','type','member','counts','order','limit','missing','repeated','scope','anchor','clock','marker','fake','parts','incomplete','short','crowded','cacheFamily') {
    $old=ConvertFrom-Json -InputObject $raw
    $log=$old.SupportBundle.ServiceLogs
    $row=$log.Entries[0].Split('|')
    switch ($bad) {
        shape {$row[0]='01'}
        line {$row[1]='2'}
        span {$row[2]='3'}
        time {$row[4]='2023-02-29 12:00:00Z'}
        status {$row[5]='Read'}
        fields {$row[6]='BootMs=-1'}
        source {$row[0]='2'}
        secret {$row[6]='BootMs=SECRET'}
        type {$row[3]='Fake'}
        member {$log.Sources[0].Sha256='A'*64}
        counts {$log.Groups[0].Lines=9}
        order {$log.Entries[1]=$log.Entries[2]}
        limit {$row[2]='1035'}
        missing {$log.Entries=$log.Entries[0..4]}
        repeated {$row[6]='BootMs=1 BootMs=1'}
        scope {$row[6]='Pid=42'}
        anchor {$log.Groups[0].FirstLine=3}
        clock {$row[4]='2024-01-01 01:23:45+23:59'}
        marker {$log.Sources[0].Malformed=0}
        fake {$log.Sources[0].WarningLines=0}
        parts {$row[6]='BootMs=2|hidden'}
        incomplete {$log.Entries[-1]+='Pid=123'}
        short {$log.Entries[-1]=$log.Entries[-1].Replace('||Incomplete','|2024-01-01 01:23:45Z|Incomplete')}
        cacheFamily {
            $i=0
            while (-not $log.Entries[$i].StartsWith('1|36|')) { $i++ }
            $log.Entries[$i]+='NTFSInstanceCacheHits=34'
        }
        crowded {
            $i=0
            while (-not $log.Entries[$i].StartsWith('1|32|')) { $i++ }
            $log.Entries[$i]+=' Pid=123 Session=0 Level=3'
        }
    }
    $log.Entries[0]=$row -join '|'
    $changed=ConvertTo-Json -InputObject $old -Depth 35 -Compress
    $rejected=$false
    try { $null=& $module {param($t) ConvertFrom-DefenderReportJson $t 'saved service'} $changed }
    catch { $rejected=$_.Exception.Message -like '*Invalid service logs*' }
    Check-ServiceLog $rejected "reject forged entry $bad"
}
$typed=[IO.Directory]::CreateDirectory((Join-Path $dir 'typed')).FullName
$sample=Join-Path $typed 'MPLog.log'
$recorded=@(
    "$now Version: Product 1.2.3.4 Service 1.2.3.5 Engine 1.2.3.6 AS 1.2.3.7 AV 1.2.3.8"
    "$now [DC] MpDeviceControlIsAvailable: IsE3[1] IsE5[0] IsServerSKU[0] IsAvailable[1]"
    "$now [DC] MpDeviceControlOnServiceStartup: fDeviceControlAvailable[1] fDeviceControlEnabled[0] configOrigin[4] fDeviceControlPolicyPresent[0]"
    "$now [DC] Status: hr=[0] Type=[1] WddServiceExists=[1] WddActive=[1] DeviceControlState=[2]"
    "$now OnDemandScan skipped a file scan for [C:\Private]. Reason [Scan Error]. Error Code [8007000A]."
    "$now OnDemandScan skipped a file scan for [test]. Reason[Scan Error]"
    "$now OnDemandScan skipped a file scan for [test]. Reason [Password Protected]. Error Code [0]."
    "$now OnDemandScan skipped a file scan for [test]. Reason [private-value]. Error Code [PRIVATE]."
    "$now [RTP] [Mini-filter] Unsuccessful scan status: test. Process: private, Status: 0x80000005, State: 3, ScanRequest #1591, FileId: 0, Reason: OnClose"
    "$now Engine:EMS scan for process: private pid: 3, sigseq: 0x0, sendMemoryScanReport: 1, source: 11"
    'BEGIN BM telemetry'
    'SignatureID: 45'
    'ThreatLevel: 3'
    'ProcessID: 238'
    'SessionID: 1'
    'END BM telemetry'
    '*****RTP Perf Log*****'
    'Scans: 61'
    'Pending: 4'
    'Hits: 710'
    'NTFS Cache Statistics (Instance Cache Type 1):'
    'InstanceCacheHits: 34'
    'InstanceCacheHits: 100'
    'CSVFS Cache Statistics (Instance Cache Type 1):'
    'InstanceCacheHits: 1'
    'REFS Cache Statistics (Instance Cache Type 1):'
    'InstanceCacheHits: 2'
    'END RTP Perf Log'
    'Begin Resource Scan'
    'Scan Source: 13'
    'Result Count: 1'
    'ID: 24'
    'Severity: 3'
    'Number of Resources: 2'
    'End Scan'
)
[IO.File]::WriteAllLines($sample,$recorded,[Text.Encoding]::Unicode)
$records=Import-MsDefenderSupportBundle -Path $sample -OutputPath (Join-Path $dir 'typed-result')
$model=& $module { param($text) ConvertFrom-DefenderReportJson $text 'typed service' } ([IO.File]::ReadAllText($records.JsonReport))
$values=@{}
foreach ($entry in $model.SupportBundle.ServiceLogs.Entries) {
    $parts=$entry.Split('|')
    $values[[int]$parts[1]]=$parts[6]
}
Check-ServiceLog ($values[1] -eq 'Product=1.2.3.4 Service=1.2.3.5 Engine=1.2.3.6 AS=1.2.3.7 AV=1.2.3.8') 'unpunctuated version inventory'
Check-ServiceLog ($values[2] -eq 'IsE3=1 IsE5=0 IsServerSKU=0 IsAvailable=1' -and $values[3] -match 'fDeviceControlEnabled=0' -and $values[4] -match 'DeviceControlState=2') 'device availability, enablement and status stay separate'
Check-ServiceLog ($values[5] -eq 'Reason=ScanError Error=8007000A' -and $values[6] -eq 'Reason=ScanError' -and $values[7] -eq 'Reason=PasswordProtected Error=0' -and $values[8] -eq '') 'skip reason variants, missing codes, bare hex and unknowns'
Check-ServiceLog ($values[9] -eq 'Status=0x80000005 State=3 Request=1591 Reason=OnClose' -and $values[10] -match 'Sequence=0x0') 'filter request, phase and hex sequence number'
Check-ServiceLog ($values[11] -eq 'SignatureID=45 Level=3 Pid=238 Session=1') 'behavior record scalar values'
Check-ServiceLog ($values[17] -eq 'Scans=61 Pending=4 Hits=710 NTFSInstanceCacheHits=34 CSVFSInstanceCacheHits=1 REFSInstanceCacheHits=2') 'cache families remain separate and repeated labels do not inflate totals'
Check-ServiceLog ($values[29] -eq 'Source=13 Count=1 Id=24 Severity=3 Resources=2') 'resource scan totals'
Copy-Item -LiteralPath $records.JsonReport -Destination (Join-Path $OutputRoot 'service-typed.json') -Force
Copy-Item -LiteralPath $deep.HtmlReport -Destination (Join-Path $OutputRoot 'service-logs.html') -Force
Copy-Item -LiteralPath $one.HtmlReport -Destination (Join-Path $OutputRoot 'service-log.html') -Force
Copy-Item -LiteralPath $one.JsonReport -Destination (Join-Path $OutputRoot 'service-log.json') -Force
Copy-Item -LiteralPath $main -Destination (Join-Path $OutputRoot 'service-example.log') -Force
Write-Host "[PASS] $($checks.Count) service log record, timestamp, coverage and validation checks."
