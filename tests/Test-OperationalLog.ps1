#Requires -Version 5.1
# Synthetic operational text. No event log or Defender operations.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('operational-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Export([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved operational export failed for $Name"}
    $checks.Add($Name)
}
function Read-ExportTest($result) {
    & $module { param($text) ConvertFrom-DefenderReportJson $text 'saved operational export' } ([IO.File]::ReadAllText($result.JsonReport))
}
function New-TestHeader([int]$Id,[string]$Stamp='3/17/2026 10:11:12 AM',[string]$Execution='(pid:7 - tid:9)',[string]$Provider='Microsoft-Windows-Windows Defender',[string]$Level='Information') {
    ($Stamp,$Provider,$Level,'','',[string]$Id,'SensitiveMachine',$Execution) -join [char]9
}
$file=Join-Path $src 'MPOperationalEvents.txt'
$second=Join-Path $src 'MPOperationalEvents.txt.bak'
$sep='*'*79
$scan='864361ab-ee44-42b3-8670-772dcb6e505c'
$path='HKLM\SOFTWARE\Microsoft\Windows Defender\Scan\AvgCPULoadFactor'
$lines=@(
    $sep
    New-TestHeader 5007
    'Configuration changed.'
    "    Old value: $path = 0x1e"
    "    New value: $path = 40"
    $sep
    New-TestHeader 1000 '4/3/2026 11:15:12 PM'
    "Scan ID: {$scan}"
    'Scan Resources: C:\Sensitive\private.exe'
    'Scan Only If Idle: Deaktiviert'
    'Low CPU Priority for Scans: Enabled'
    'Thread Priority: 7'
    $sep
    New-TestHeader 1001 '17/03/2026 22:15:12'
    "Scan ID: {$scan}"
    'Scan Time: 00:01:53'
    $sep
    New-TestHeader 1151 '2024-02-29T04:05:06.1122334Z'
    'Platform version: 4.18.25.0'
    'Engine version: 1.1.2.3'
    'RTP state: Aktiviert'
    'OA state: Enabled'
    'IOAV state: Disabled'
    'BM state: Aktiviert'
    'Last quick scan age: 12'
    'Last full scan end time: 2026-03-16T12:33:40Z'
    'Product status: 0x00000000'
    $sep
    New-TestHeader 1116 '2026-04-04 23:59:59-05:30' -Level 'Warning'
    'Name: Virus:DOS/EICAR_Test_File'
    'ID: 2147483500'
    'User: SensitiveUser'
    'Process Name: C:\Sensitive\secret.ps1'
    $sep
    New-TestHeader 2001 '2/29/2025 4:32:10 PM' -Level 'Error'
    'Error Code: 0x80000001'
    'Error code: 0x00000000'
    'Update Type: Voll'
    $sep
    New-TestHeader 1152 '2026-03-04 13:15:12' '(pid:7 - tid:3 Missing'
    'Process ID: 345'
    'Startup After Dirty Shutdown: True'
    'Initialization Duration (ms): 24'
    $sep
    New-TestHeader 5007
    "Old Value: $path = 4"
    'New Value: Default\Scan\AvgCPULoadFactor = 5'
    $sep
    New-TestHeader 5007
    'Old Value:'
    "New Value: $path = 0x20"
    $sep
    New-TestHeader 5007
    'Old Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\private.exe = 0x0'
    'New Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes\private.exe = 0x1'
    $sep
    New-TestHeader 5007
    "Old Value: $path = 0x1"
    "Old Value: $path = 0x2"
    "New Value: $path = 0x3"
    $sep
    New-TestHeader 5007
    "Old Value: $path = 4"
    New-TestHeader 5007 -Provider Other
    "New Value: $path = 5"
    $sep
    New-TestHeader 2010
    'Current security intelligence Version: 1.2.3.4'
    'Cloud protection intelligence Version: 2.3.4.5'
    'Persistence Path: C:\Sensitive\file'
    'Persistence Limit Type: Dauer'
    'Persistence Limit: 5'
    ($sep+'Microsoft-Windows-Windows Defender')
    'Persistence Limit: 6'
    $sep
    New-TestHeader 2000
    'Previous security intelligence Version: 1.2.3.4'
    'Current security intelligence Version: 1.2.3.5'
    'Update Type: Delta'
    New-TestHeader 7000
    'Error Code: 0x1'
    'ID: 42'
    $sep
    New-TestHeader 1150
)
$back=@(
    New-TestHeader 5007
    "Old value: $path = 0x1"
    "New value: $path = 1"
    $sep
    New-TestHeader 5007
    'Old value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\EngineVersion = 1.2.3.4'
    'New value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\EngineVersion = 1.2.3.5'
    $sep
    New-TestHeader 5007
    "Old value: $path = 0x1"
    ('New value: '+[char]0+$path+' = 0x5')
    $sep
    New-TestHeader 1117
    'Name: Unrecognised private'
    'Error Code: 0x0'
    $sep
)
[IO.File]::WriteAllLines($file,$lines,[Text.UnicodeEncoding]::new($false,$false))
[IO.File]::WriteAllLines($second,$back,[Text.Encoding]::Unicode)
$one=Import-MsDefenderSupportBundle -Path $file -OutputPath (Join-Path $dir 'one')
$raw=[IO.File]::ReadAllText($one.JsonReport)
$primary=(Read-ExportTest $one).SupportBundle.OperationalLog
$s=$primary.Sources[0]
$ev=$primary.Events
$ch=$primary.Changes
Check-Export ($primary.Format -ceq 'OperationalIndex/1' -and $primary.Sources.Count -eq 1 -and $s.Lines -eq $lines.Count -and $s.Verified -and $s.Sha256 -ceq (Get-FileHash -LiteralPath $file).Hash) 'BOM-less UTF16LE and content digest'
Check-Export ($ev.Count -eq 16 -and $s.Attempts -eq $ev.Count -and $ch.Count -eq 6 -and $s.Ignored -eq 6) 'complete source coverage'
Check-Export ($ev[0].Line -eq 2 -and $ev[0].LastLine -eq 6 -and $ev[0].Pid -eq 7 -and $ev[0].Tid -eq 9 -and $ev[0].Boundary -eq 'Separator') 'valid header and span'
Check-Export (($ev[0..6].Clock -join ',') -ceq 'Month first,Ambiguous,Day first,UTC,Offset,Invalid,ISO') 'do not assume a locale or time zone'
Check-Export ($ev[6].Execution -eq 'Malformed' -and $null -eq $ev[6].Pid -and $null -eq $ev[6].Tid -and $ev[6].Measurements -match 'InitMs=24') 'damaged execution context isolated'
Check-Export ($ev[1].Measurements -ceq "1:ScanId=$scan 3:Idle=Deaktiviert 4:LowCpu=Enabled 5:Priority=7" -and $ev[2].Measurements -match 'Duration=00:01:53') 'scoped scan details with original line offsets'
Check-Export ($ev[3].Measurements -match 'Rtp=Aktiviert' -and $ev[3].Measurements -match 'FullEnd=2026-03-16T12:33:40Z' -and $ev[3].Measurements -match 'ProductStatus=0x00000000') 'health details'
Check-Export ($ev[4].Measurements -ceq '1:Test=EICAR 2:ThreatId=2147483500' -and $ev[4].Level -eq 'Warning') 'test marker and threat number'
Check-Export ($ev[5].Conflicts -eq 1 -and $ev[5].Measurements -ceq '3:Update=Voll') 'duplicate codes cannot imply success'
Check-Export ($ev[11].Boundary -eq 'Interrupted' -and $ev[12].Boundary -eq 'Broken separator' -and $ev[12].Measurements -match 'Limit=5$' -and $ev[13].Boundary -eq 'Next header') 'foreign provider, broken delimiter and adjacent headers'
Check-Export ($ev[14].Measurements -ceq '' -and $ev[15].Boundary -eq 'File end' -and $ev[15].Line -eq $ev[15].LastLine) 'unknown IDs and truncated tail'
Check-Export ($ch[0].Line -eq 2 -and $ch[0].OldLine -eq 4 -and $ch[0].NewLine -eq 5 -and $ch[0].OldValue -ceq '30' -and $ch[0].NewValue -ceq '40' -and $ch[0].OldPath -ceq 'Defender\Scan\AvgCPULoadFactor') 'paired numeric observation'
Check-Export (($ch.Result -join ',') -ceq 'Changed number,Different keys,Only new,Withheld,Conflict,Incomplete') 'separate keys and missing sides'
Check-Export ($ch[4].OldState -eq 'Repeated' -and $null -eq $ch[4].OldValue -and $null -eq $ch[4].OldPath -and $ch[5].NewState -eq 'Missing') 'dropped duplicates and scope boundary'
Check-Export (($primary|ConvertTo-Json -Depth 10) -notmatch 'Sensitive|Private|Secret|\.exe|\.ps1|[A-Z]:\\') 'no raw text, paths, users or machines'
$variant=[IO.Directory]::CreateDirectory((Join-Path $dir 'extended')).FullName
$sample=Join-Path $variant 'MPOperationalEvents.txt'
[IO.File]::WriteAllLines($sample,@(
    (New-TestHeader 2014),'Microsoft Defender Antivirus platform update to 4.18.25.0 has succeeded.',$sep,
    (New-TestHeader 2014),'User: Microsoft Defender Antivirus platform update to 4.18.25.0 has succeeded.',$sep,
    (New-TestHeader 1013),'Time: 2024-02-29T04:05:06Z',$sep,
    (New-TestHeader 2010),'Cloud protection intelligence Compilation Timestamp: 24.03.2026 23:12:34','Persistence Limit: 1.13.4.0',$sep,
    (New-TestHeader 2010),'Cloud protection intelligence Compilation Timestamp: 30.02.2026 25:12:34','Persistence Limit: 0x4',$sep,
    (New-TestHeader 2014),'Microsoft Defender Antivirus platform update to 4.18.25.0 has succeeded.','Product Version: 1.0.0.1',$sep,
    (New-TestHeader 1013),'Time: 2025-02-29T04:05:06Z',$sep,
    (New-TestHeader 2010),'Cloud protection intelligence Compilation Timestamp: 03.04.2026 23:12:34',$sep
))
$extra=(Read-ExportTest (Import-MsDefenderSupportBundle $sample (Join-Path $dir 'extended-result'))).SupportBundle.OperationalLog.Events
Check-Export ($extra[0].Measurements -ceq '1:Platform=4.18.25.0' -and $extra[1].Measurements -ceq '') 'bounded platform version outside private text'
Check-Export ($extra[2].Measurements -ceq '1:HistoryTime=2024-02-29T04:05:06Z' -and $extra[6].Measurements -ceq '') 'history clock leap day'
Check-Export ($extra[3].Measurements -ceq '1:Compiled=24.03.2026T23:12:34 2:Limit=1.13.4.0' -and $extra[4].Measurements -ceq '' -and $extra[7].Measurements -ceq '1:Compiled=03.04.2026T23:12:34') 'dotted clock and version limit'
Check-Export ($extra[5].Measurements -ceq '' -and $extra[5].Conflicts -eq 1) 'version conflict'
$dotted=Join-Path ([IO.Directory]::CreateDirectory((Join-Path $dir 'dotted')).FullName) 'MPOperationalEvents.txt'
[IO.File]::WriteAllLines($dotted,[string[]]@(
    (New-TestHeader 5007 '17.03.2026 22:15:12'),"Old value: $path = 1","New value: $path = 2",$sep,
    (New-TestHeader 5007 '3.4.2026 07:15:12'),"Old value: $path = 2","New value: $path = 3",$sep,
    (New-TestHeader 1150 '03.17.2026 22:15:12'),$sep,
    (New-TestHeader 1150 '4.4.2026 22.15.12'),$sep,
    (New-TestHeader 1150 '17-03-2026 22.15.12'),$sep,
    (New-TestHeader 1150 '2026.03.17 22:15:12'),$sep,
    (New-TestHeader 1150 '17.03/2026 22:15:12'),$sep,
    (New-TestHeader 1150 '17.03.2026 22:15.12'),$sep
))
$dayFirst=Read-ExportTest (Import-MsDefenderSupportBundle $dotted (Join-Path $dir 'dotted-result') -IncludeOperationalLog)
$log=$dayFirst.SupportBundle.OperationalLog
Check-Export ((@($log.Events.Clock) -join ',') -ceq 'Day first,Day first,Invalid,Day first,Day first,ISO') 'dotted dates are day first and never month first'
Check-Export ($log.Events[1].Stamp -ceq '3.4.2026 07:15:12' -and (@($log.Changes.Result) -join ',') -ceq 'Changed number,Changed number' -and
    $log.Sources[0].Ignored -eq 4) 'dotted headers keep their changes, mixed separators do not'
Check-Export ((@($dayFirst.CABIntelligence.ChangeSources.Events.Clock) -join ',') -ceq 'Day first,Day first' -and
    $dayFirst.CABIntelligence.ChangeHistory.Count -eq 4) 'registry fields under dotted headers'
Copy-Item -LiteralPath (Get-ChildItem -LiteralPath (Join-Path $dir 'dotted-result') -Filter *.html | Select-Object -First 1).FullName -Destination (Join-Path $OutputRoot 'operational-dotted.html') -Force
$privacy=[IO.Directory]::CreateDirectory((Join-Path $dir 'policy-names')).FullName
[IO.File]::WriteAllLines((Join-Path $privacy 'MPOperationalEvents.txt'),@(
    (New-TestHeader 5007),
    'Old value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\ProxyServer = 192.0.2.1',
    'New value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\ProxyServer = 192.0.2.2',$sep,
    (New-TestHeader 5007),
    'Old value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\SenseVersion = 10.1.2.3',
    'New value: HKLM\SOFTWARE\Microsoft\Windows Defender\Features\SenseVersion = 10.1.2.4',$sep,
    (New-TestHeader 5007),
    'Old value: HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\MpAiModelsVersion = 1.2.3',
    'New value: HKLM\SOFTWARE\Microsoft\Windows Defender\Signature Updates\MpAiModelsVersion = 1.2.4',$sep,
    (New-TestHeader 5007),
    'Old value: Default\CustomVersion = 192.0.2.1','New value: Default\CustomVersion = 192.0.2.2',$sep,
    (New-TestHeader 5007),
    'Old value: ',
    'New value: HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\ASROnlyExclusions\payroll.exe = 0x0',$sep
))
$typed=Read-ExportTest (Import-MsDefenderSupportBundle $privacy (Join-Path $dir 'typed') -IncludeOperationalLog)
$fields=$typed.SupportBundle.OperationalLog.Changes
Check-Export (($fields.Result -join ',') -ceq 'Same key,Changed version,Changed version,Same key,Withheld' -and ($fields|ConvertTo-Json -Depth 10) -notmatch '192\.0\.2\.') 'only known version fields can carry dotted values'
Check-Export (($typed|ConvertTo-Json -Depth 24) -notmatch 'payroll' -and $typed.CABIntelligence.ChangeHistory[-1].Setting -ceq 'Withheld') 'ASR-only exclusion entries withheld from recorded changes'
$boundaries=[IO.Directory]::CreateDirectory((Join-Path $dir 'boundaries')).FullName
$saved=Join-Path $boundaries 'MPOperationalEvents.txt'
$sequence=[Collections.Generic.List[string]]::new()
foreach($gap in @(
    (('','Microsoft-Windows-Windows Defender','Information','','','5007') -join [char]9),
    ('Microsoft-Windows-Windows Defender'+[char]9+'Information'),
    '****',
    ('********'+[char]0+'*'),
    (New-TestHeader 5007 '13/3/2026 01:01:01 PM' -Provider 'Foreign'),
    '*******************damaged',
    ('***'+'x'*9500)
)) {
    $sequence.AddRange([string[]]@((New-TestHeader 5007),"Old value: $path = 1",$gap,"New value: $path = 2",$sep))
}
$sequence.Add((New-TestHeader 2000))
foreach($i in 1..510){$sequence.Add('filler')}
$sequence.Add($sep)
$sequence.Add((New-TestHeader 2000))
foreach($i in 1..511){$sequence.Add('filler')}
$sequence.Add('Current engine version: 1.33.4.0')
[IO.File]::WriteAllLines($saved,$sequence.ToArray())
$isolated=(Read-ExportTest (Import-MsDefenderSupportBundle $saved (Join-Path $dir 'isolated'))).SupportBundle.OperationalLog
Check-Export ($isolated.Changes.Count -eq 7 -and @($isolated.Changes|Where-Object Result -ne 'Incomplete').Count -eq 0) 'damaged headers and short separators cannot merge events'
Check-Export ($isolated.Events[-2].Boundary -eq 'Separator' -and $isolated.Events[-2].LastLine-$isolated.Events[-2].Line -eq 511 -and $isolated.Events[-1].Boundary -eq 'Block limit' -and $isolated.Events[-1].LastLine-$isolated.Events[-1].Line -eq 510) 'valid and overlong block boundaries'
$light=Read-ExportTest (Import-MsDefenderSupportBundle $src (Join-Path $dir 'light'))
Check-Export (-not $light.SupportBundle.PSObject.Properties['OperationalLog']) 'light profile and legacy summary'
$dupe=[IO.Directory]::CreateDirectory((Join-Path $src 'copy')).FullName
[IO.File]::Copy($file,(Join-Path $dupe 'MPOperationalEvents.txt'))
$deep=Import-MsDefenderSupportBundle $src (Join-Path $dir 'deep') -DeepArchive
$direct=Import-MsDefenderSupportBundle $src (Join-Path $dir 'direct') -IncludeOperationalLog
foreach($packet in $deep,$direct) {
    $index=(Read-ExportTest $packet).SupportBundle.OperationalLog
    Check-Export ($index.Sources.Count -eq 3 -and @($index.Sources|Where-Object DuplicateOf).Count -eq 1 -and $index.Events.Count -eq 20 -and $index.Changes.Count -eq 9) 'deduplication and backup coverage'
    $id=($index.Sources|Where-Object Copy -eq 'Backup').Id
    $subset=@($index.Changes|Where-Object SourceId -eq $id)
    Check-Export (($subset.Result -join ',') -ceq 'Same number,Changed version,Incomplete') 'exact version comparison and malformed new value'
}
$null=Export-MsDefenderWorkbook -ReportPath $one.JsonReport,$deep.JsonReport -OutputPath (Join-Path $dir 'events.xlsx')
foreach($bad in 'digest','scope','type','number','execution','clock','stamp','stamp2','tail','span','extra','secret','repeat','id','key','overlap','range','orphan','lost','missing','before','after','pair','state','address','payload','line','warning','total','coverage','oversize','limit','ip','late','longend') {
    $old=ConvertFrom-Json -InputObject $raw
    $root=$old.SupportBundle.OperationalLog
    $a=$root.Events
    $b=$root.Changes
    switch($bad){
        late { $b[4].OldLine=$b[4].NewLine-1 }
        longend { $a[-1].LastLine+=511;$root.Sources[0].Lines+=511 }
        ip { $b[0].OldValue='192.0.2.1';$b[0].NewValue='192.0.2.2';$b[0].OldState=$b[0].NewState='Version';$b[0].Result='Changed version' }
        digest { $root.Sources[0].Sha256='F'*64 }
        scope { $a[1].Measurements='1:Error=0x0' }
        type { $a[1].Id='1000' }
        number { $a[0].Pid=4294967296 }
        execution { $a[6].Pid=8 }
        clock { $a[5].Clock='ISO' }
        stamp { $a[3].Stamp='SECRET' }
        stamp2 { $a[3].Stamp='2023-02-29 04:05:06Z' }
        tail { $a[-1].Boundary='Separator' }
        span { $a[0].LastLine=8 }
        extra { $a[0].Measurements='1:Fake=1' }
        secret { $a[1].Measurements='1:ScanId=SECRET' }
        repeat { $a[1].Measurements='1:Priority=7 2:Priority=7' }
        id { $a[2].Id=65536 }
        key { $a[3].Measurements='1:FullEnd=2023-02-29T00:00:00Z' }
        overlap { $a[1].Measurements='1:Priority=7 1:Idle=Enabled' }
        range { $a[1].Measurements='6:Priority=7' }
        orphan { $b[0].SourceId=2 }
        lost { $root.Changes=$b[1..5] }
        missing { $b[0].NewValue=$null }
        before { $b[0].OldPath='Defender\Exclusions\Processes\private.exe' }
        after { $b[0].NewPath='Defender\Other' }
        pair { $b[0].Result='Same number' }
        state { $b[0].OldState='Blank' }
        address { $b[0].OldLine=$b[0].NewLine }
        payload { $b[0].NewValue='private' }
        line { $b[0].NewLine=$a[0].LastLine }
        warning { $root.Sources[0].FirstWarning=0 }
        total { $root.Sources[0].Ignored++ }
        coverage { $root.Sources[0].Malformed=$root.Sources[0].Lines }
        oversize { $root.Sources[0].LongLines=$root.Sources[0].Lines }
        limit { $root.Sources[0].Status='Sampled';$root.Sources[0].Limit='Index size limit' }
    }
    $rejected=$false
    try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'operational log' } ($old|ConvertTo-Json -Depth 24) }
    catch { $rejected=$_.Exception.Message -like 'Invalid operational log*' }
    Check-Export $rejected "reject altered $bad"
}
Copy-Item -LiteralPath $one.HtmlReport -Destination (Join-Path $OutputRoot 'operational-log.html') -Force
Copy-Item -LiteralPath $one.JsonReport -Destination (Join-Path $OutputRoot 'operational-log.json') -Force
Copy-Item -LiteralPath $deep.HtmlReport -Destination (Join-Path $OutputRoot 'operational-logs.html') -Force
Write-Host "[PASS] $($checks.Count) operational log, change and integrity checks."
