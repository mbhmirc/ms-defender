#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
Add-Type -AssemblyName System.IO.Compression
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
$checks=[Collections.Generic.List[string]]::new()
function Check([bool]$Test,[string]$Label) {
    if (-not $Test) { throw "Support check failed for $Label" }
    $checks.Add($Label)
}
$fixtureHeaders=@(& (Get-Module MSDefender) {
    $time=[datetime]::SpecifyKind([datetime]::new(2026,1,1,12,30,45),[DateTimeKind]::Utc)
    foreach($suffix in 'Operational','WHC','PrivateChannel') {
        $event=[pscustomobject]@{
            LogName='Microsoft-Windows-Windows Defender/'+$suffix;TimeCreated=$time;Level=4
            ProviderName='Microsoft-Windows-Windows Defender';Id=2000;RecordId=68
        }
        ConvertTo-DefenderEventHeader $event 'saved.evtx'
    }
})
Check ($fixtureHeaders.Count -eq 3 -and $fixtureHeaders[0].Channel -ceq 'Microsoft-Windows-Windows Defender/Operational' -and
    $fixtureHeaders[1].Channel -ceq 'Microsoft-Windows-Windows Defender/WHC' -and $null -eq $fixtureHeaders[2].Channel -and
    $fixtureHeaders[0].Timestamp -ceq '2026-01-01 12:30:45Z') 'original Defender channels separate from archive name'
$sampleIndex=[pscustomobject]@{
    ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Support';ComputerName='Example';BundleType='EVTX';GeneratedAt='2026-01-01 12:30:45'}
    PerformanceImpactTable=@()
    SupportBundle=[pscustomobject]@{Files=@();Events=$fixtureHeaders}
}
$headers=Join-Path $dir 'headers.json'
[IO.File]::WriteAllText($headers,(ConvertTo-Json -InputObject $sampleIndex -Depth 10))
$null=Export-MsDefenderDashboard -ReportPath $headers -OutputPath (Join-Path $dir 'headers.html')
Copy-Item -LiteralPath (Join-Path $dir 'headers.html') -Destination (Join-Path $OutputRoot 'event-headers.html') -Force
Copy-Item -LiteralPath $headers -Destination (Join-Path $OutputRoot 'event-headers.json') -Force
$original=[IO.File]::ReadAllText($headers)
$channel='Microsoft-Windows-Windows Defender/Operational'
$token='"'+$channel+'"'
foreach ($item in '"PrivateChannel"','["Microsoft-Windows-Windows Defender/Operational"]','false','"Microsoft-Windows-Windows Defender/Operational\n"') {
    $changed=Join-Path $dir 'changed.json'
    [IO.File]::WriteAllText($changed,$original.Replace($token,$item))
    $stopped=$false
    try { Export-MsDefenderWorkbook -ReportPath $changed -OutputPath (Join-Path $dir 'unexpected.xlsx')|Out-Null }
    catch { $stopped=$_.Exception.Message -like '*event channel*' }
    Check $stopped 'reject unrecognized archived channels before export'
}
$legacy=ConvertFrom-Json -InputObject $original
foreach ($entry in $legacy.SupportBundle.Events) { $entry.PSObject.Properties.Remove('Channel') }
[IO.File]::WriteAllText($changed,(ConvertTo-Json -InputObject $legacy -Depth 10))
$oldBook=Export-MsDefenderWorkbook -ReportPath $changed -OutputPath (Join-Path $dir 'legacy.xlsx')
Check $oldBook.Exists 'older headers without channels remain readable'
function New-TestArchive($Members) {
    $path=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.zip')
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::Create($path),[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($row in $Members) {
            $entry=$zip.CreateEntry($row[0])
            if ($row.Length -gt 2) { $entry.ExternalAttributes=$row[2] }
            $stream=$entry.Open()
            try {
                if ($row[1] -is [byte[]]) { $bytes=$row[1] } else { $bytes=[Text.Encoding]::UTF8.GetBytes([string]$row[1]) }
                $stream.Write($bytes,0,$bytes.Length)
            } finally { $stream.Dispose() }
        }
    } finally { $zip.Dispose() }
    $path
}
function Test-Blocked($Members,[string]$Message) {
    $path=New-TestArchive $Members
    try { Import-MsDefenderSupportBundle -Path $path -OutputPath $dir -MaxFileMB 1 -MaxTotalMB 1 | Out-Null }
    catch { if ($_.Exception.Message -like "*$Message*") { $checks.Add($Message);return };throw }
    throw "Support parser accepted invalid $Message"
}
$xml=@'
<MDEResults>
 <general><scriptVersion displayName="Analyzer version">1.2.3</scriptVersion></general>
 <EDRCompInfo><state displayName="Sensor"><value>Available</value><alert>None</alert></state></EDRCompInfo>
 <events>
  <event id="A100"><severity>Error</severity><category>Connectivity</category><check>Connectivity check</check><checkresult>Example failure</checkresult><guidance>Review proxy. &lt;img src=x&gt;</guidance></event>
  <event id="A101"><severity>Warning</severity><category>State</category><check>Agent status</check><checkresult>Example warning</checkresult></event>
 </events>
</MDEResults>
'@
$members=@(
    @('SystemInfoLogs/MDEClientAnalyzer.xml',$xml),
    @('SystemInfoLogs/dsregcmd.txt',"AzureAdJoined : YES`nTenantId : do-not-copy-id"),
    @('SystemInfoLogs/AddRemovePrograms.csv',"DisplayName,DisplayVersion,Publisher`nExample,2.1,Publisher"),
    @('SystemInfoLogs/CertValidate.log','Error 0x80000002'),
    @('SystemInfoLogs/RegOnboardedInfoCurrent.Json','{"orgId":"example-a"}'),
    @('SystemInfoLogs/RegOnboardingInfoPolicy.Json','{"body":"{\"orgId\":\"example-b\"}"}'),
    @('MdeConfigMgrLogs/policies.json','{"policies":[{"PolicyId":"Example","Status":"Tested"}]}'),
    @('MDEClientAnalyzer.htm','<script>do-not-copy-script</script>'),
    @('Defender/MPScanSkip-1.log',"Reason[Error]`nReason[Test]"),
    @('Defender/MPRegistry.txt',"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths`n    D:\Example\out    REG_DWORD    0x0"),
    @('Defender/MPLog-1.log',"PathExclusion: D:\Example\out`nProcessExclusion: D:\History\build.exe")
)
$effective=@'
{"settings":[
 {"settingName":"DisableRealtimeMonitoring","val":0,"configuredBy":"Origin_Default","mdmName":"AllowRealtimeMonitoring"},
 {"settingName":"DisableLocalAdminMerge","val":1,"configuredBy":"Origin_Policy"},
 {"settingName":"Paths","key":"Exclusions","val":["D:\\Example\\out",{"value":"D:\\Example\\second","configuredBy":"Origin_MDM"}],"mdmName":"ExcludedPaths","configuredBy":"Origin_Policy"},
 {"settingName":"Extensions","key":"Exclusions","val":[".log"],"configuredBy":"Origin_UserPrefences"},
 {"settingName":"Processes","key":"Exclusions","val":[],"configuredBy":"Origin_Default"}
]}
'@
$members+=,@('Defender/MPSupportEffectiveConfig.json',$effective)
$members+=,@('Defender/MPOperationalEvents.txt',"********************`n4/3/2026 9:15:00 PM Event ID: 5007`nOld Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\Example\old = 0`nNew Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\Example\out = 0")
foreach ($n in 2..6) {
    $members+=,@("Defender/MPLog-$n.log","2026-04-04T06:00:00Z`nProcessImageName: build$n.exe`nEstimatedImpact: Low")
}
# Treat the switches strictly as strings in a log. The Analyzer never runs here.
$flags='h','l','c','b','i','e','a','v','t','q','cfa','d','z','k','o','g','r','m','n','w'
$argsLog="outside`n-i`n### MDE CommandLine usage information ###`n-File`n-do-not-copy`n-"+($flags -join "`n-")+"`n-wfp`n-Geo`n### End"
$pcap=[byte[]]::new(44)
$pcap[0]=0xd4;$pcap[1]=0xc3;$pcap[2]=0xb2;$pcap[3]=0xa1;$pcap[4]=2;$pcap[6]=4
$pcap[16]=255;$pcap[20]=1;$pcap[32]=4;$pcap[36]=4
$pcapng=[byte[]]::new(84)
$pcapng[0]=10;$pcapng[1]=13;$pcapng[2]=13;$pcapng[3]=10;$pcapng[4]=28
$pcapng[8]=77;$pcapng[9]=60;$pcapng[10]=43;$pcapng[11]=26;$pcapng[12]=1
foreach ($i in 16..23) { $pcapng[$i]=255 }
$pcapng[24]=28;$pcapng[28]=1;$pcapng[32]=20;$pcapng[36]=1;$pcapng[40]=255;$pcapng[44]=20
$pcapng[48]=6;$pcapng[52]=36;$pcapng[68]=4;$pcapng[72]=4;$pcapng[80]=36
$mdm=New-TestArchive @(@('Report.xml','<Policies><Policy/><Policy/></Policies>'),
    @('MPSupportEffectiveConfig.json','{"settings":[{"settingName":"do-not-copy"}]}'),
    @('ArcLogs.zip','do-not-copy'))
$members+=@(
    @('SystemInfoLogs/MDEClientAnalyzer.txt',$argsLog),
    @('SystemInfoLogs/SCHANNEL.txt',"HKEY_LOCAL_MACHINE\System\SCHANNEL\Protocols\TLS 1.2\Client`n Enabled REG_DWORD 0x1`nHKEY_LOCAL_MACHINE\Else`n Enabled REG_DWORD 0x0"),
    @('SystemInfoLogs/EnabledCiphers.txt',"TLS_AES_256_GCM_SHA384`nTLS_AES_128_GCM_SHA256"),
    @('NetTraces/NetStatOutputAtStart.txt',"  TCP  127.0.0.1:42  do-not-copy  ESTABLISHED`n  UDP  127.0.0.1:12"),
    @('NetTraces/pfirewall.log','2026-04-04 01:23:00 DROP TCP do-not-copy'),
    @('NetTraces/ConvertedTrace.pcapng',$pcapng),
    @('NetTraces/test.pcap',$pcap),
    @('NetTraces/broken.pcapng',[byte[]]$pcapng[0..81]),
    @('DLP/DLPDiagnosing.log',"WARN: Audit policy not found`nERROR: minimum requisites`nMode: audit"),
    @('DefenderAV/CfaDiags.txt',"C:\do-not-copy`nD:\do-not-copy"),
    @('DefenderAV/PerfReport.txt',"TopScans : {do-not-copy}`nTotalScans : 124"),
    @('WindowsProxyInfo.txt',"ProxyServer REG_SZ do-not-copy`nProxyEnable REG_DWORD 0x1"),
    @('SystemInfo.txt',"OS Version: 10.0.26100 do-not-copy`nSystem Type: ARM64-based PC`nKB5000000"),
    @('WdatpInfo.txt','OnboardingState REG_DWORD 0x1'),
    @('Procmonlog.csv',"Operation,Result,Path`nReadFile,SUCCESS,do-not-copy`nReadFile,ACCESS DENIED,do-not-copy"),
    @('Procmonlog.pml','PML_do-not-copy'),
    @('Defender/blob.bin','do-not-copy'),
    @('Defender/wfpstate.xml','<filters><filterKey>do-not-copy</filterKey><action>FWP_ACTION_BLOCK</action>'),
    @('Defender/SecurityHealthAppx.txt',"Status : OK`nVersion : 1.0.4.3`nPublisher : do-not-copy"),
    @('Defender/ACPIInfo.txt','Standby (S3)'),
    @('Defender/SnapshotInfo.txt','Shadow Copy ID: do-not-copy'),
    @('Defender/data.db',"SQLite format 3`0do-not-copy"),
    @('Defender/SecurityHealthRegistry.txt','"OnboardingState"=dword:00000001'),
    @('Defender/diagerr.xml','<Entry level="error"/><Entry level="warning"/>'),
    @('sense.dmp','MDMPdo-not-copy'),
    @('WfpState.xml','<State><Filter/><Filter/><Provider name="do-not-copy"/></State>'),
    @('Events.json','[{"severity":"Warning","name":"do-not-copy"},{"status":"failed"}]'),
    @('MDM/MDMLogs.zip',[IO.File]::ReadAllBytes($mdm)),
    @('FullSenseClient.etl','deliberately invalid'),
    @('perf.blg','deliberately invalid'),
    @('EventLogs/Example.evtx','deliberately invalid')
)
$zip=New-TestArchive $members
$result=Import-MsDefenderSupportBundle -Path $zip -OutputPath $dir -SourceHost 'demo'
$report=Get-Content -LiteralPath $result.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
$s=$report.SupportBundle
$c=$report.CABIntelligence
Check ($s.Findings.Count -eq 2 -and $s.Findings[0].Id -eq 'A100') 'structured findings'
Check ($s.Components.Count -eq 3 -and $s.Software[0].Product -eq 'Example') 'inventory and registration'
Check ($s.Diagnostics[0].Codes -eq '0x80000002' -and $s.Diagnostics[0].ErrorLines -eq 1) 'certificate signals'
Check ($s.Policies[0].Fields.PolicyId -eq 'Example' -and $s.OnboardingOrgMatches -eq $false) 'onboarding mismatch and policy records'
Check ($s.Files.Count -eq $members.Count+3) 'full member and MDM inventory'
function Member([string]$Path) { $s.Files | Where-Object File -eq $Path }
Check ($s.Options.Count -eq $flags.Count) 'short and long options deduplicated'
foreach ($flag in $flags) {
    $observed=$s.Options | Where-Object Option -eq "-$flag"
    Check ($null -ne $observed -and -not [string]::IsNullOrWhiteSpace($observed.Scenario)) "recorded option $flag"
}
Check (($s.Options | Where-Object Option -eq '-cfa').Evidence -eq '1 related, 1 processed') 'option matched by file'
Check (($s.Options | Where-Object Option -eq '-z').Evidence -eq 'No corresponding file found') 'missing output remains visible'
Check (($s.Options | Where-Object Option -eq '-r').Evidence -eq 'Context only') 'context switch has no file requirement'
Check ((Member 'MDM/MDMLogs.zip').Status -eq 'Expanded' -and (Member 'MDM/MDMLogs.zip/Report.xml').Signals -match 'Policy 2') 'nested MDM structures'
Check ((Member 'MDM/MDMLogs.zip/ArcLogs.zip').Status -eq 'Inventory only') 'nested ZIP depth bound'
Check ((Member 'SystemInfoLogs/SCHANNEL.txt').Signals -match 'TLS 1.2 Client Enabled 0x1') 'value bound to Schannel key'
Check ((Member 'SystemInfoLogs/EnabledCiphers.txt').Signals -match 'TLS suites 2') 'cipher counts'
Check ((Member 'NetTraces/NetStatOutputAtStart.txt').Signals -match 'ESTABLISHED 1') 'network connection states'
Check ((Member 'NetTraces/pfirewall.log').Signals -match 'DROP 1') 'firewall action totals'
Check ((Member 'DLP/DLPDiagnosing.log').Signals -match 'policy not found 1' -and (Member 'DLP/DLPDiagnosing.log').Scenario -eq 'Endpoint DLP') 'DLP diagnostic keywords'
Check ((Member 'DefenderAV/CfaDiags.txt').Signals -match 'Folder references 2') 'CFA references'
Check ((Member 'DefenderAV/PerfReport.txt').Signals -match 'TotalScans 124') 'performance counts'
Check ((Member 'WindowsProxyInfo.txt').Signals -match 'Proxy fields present 1') 'proxy presence'
Check ((Member 'SystemInfo.txt').Signals -match 'OS Version 10.0.26100') 'system build'
Check ((Member 'WdatpInfo.txt').Signals -match 'OnboardingState 0x1') 'sensor state'
Check ((Member 'Procmonlog.csv').Signals -match 'ReadFile 2' -and (Member 'Procmonlog.csv').Signals -match 'ACCESS DENIED 1') 'file operation and result counts'
Check ((Member 'Procmonlog.pml').Status -eq 'Header only' -and (Member 'sense.dmp').Signals -like 'Minidump*') 'binary privacy'
Check ((Member 'Defender/wfpstate.xml').Status -eq 'XML text only' -and (Member 'Defender/wfpstate.xml').Signals -match 'FWP_ACTION_BLOCK 1') 'partial WFP markup explicitly limited'
Check ((Member 'Defender/SecurityHealthAppx.txt').Signals -match 'Version 1.0.4.3') 'security app package version'
Check ((Member 'Defender/ACPIInfo.txt').Signals -match 'S3 references 1') 'ACPI state mention'
Check ((Member 'Defender/SnapshotInfo.txt').Signals -match 'Shadow Copy ID references 1') 'snapshot reference'
Check ((Member 'Defender/blob.bin').Status -eq 'Metadata only' -and (Member 'Defender/blob.bin').Signals -match 'SHA-256 [A-F0-9]{64}$') 'opaque file fingerprint'
Check ((Member 'Defender/data.db').Signals -like 'SQLite*') 'database header recognised'
Check ((Member 'Defender/diagerr.xml').Signals -match 'Level error 1') 'multiple diagnostic XML fragments'
Check ((Member 'Defender/SecurityHealthRegistry.txt').Signals -match 'OnboardingState 0x00000001') 'registry export keys'
Check ((Member 'WfpState.xml').Signals -match 'Filter 2') 'WFP element totals'
Check ((Member 'Events.json').Signals -match 'severity Warning 1') 'JSON summary'
foreach ($name in 'test.pcap','ConvertedTrace.pcapng') {
    Check ((Member "NetTraces/$name").Signals -eq 'Interfaces 1, packets 1, captured bytes 4') "packet header $name"
}
Check ((Member 'NetTraces/broken.pcapng').Status -eq 'Unreadable or malformed') 'truncated capture rejected'
$prefixes=[ordered]@{'mzone=1'='Text-like prefix';'REGFILE notes'='Text-like prefix';'pml_notes'='Text-like prefix'
    "MZ$([char]0x90)"='Windows executable';'regf0000'='Registry hive';'PML_0000'='Process Monitor'}
foreach ($prefix in $prefixes.Keys) {
    $probe=Join-Path $OutputRoot ('prefix-'+[guid]::NewGuid().ToString('N')+'.bin')
    [IO.File]::WriteAllText($probe,$prefix)
    try { $hint=& (Get-Module MSDefender) { param($p) Get-DefenderFileHint $p } $probe }
    finally { Remove-Item -LiteralPath $probe -Force }
    Check ($hint -eq $prefixes[$prefix]) "file magic is case-sensitive for $prefix"
}
# Three one-byte packets against a limit of two, then exactly three.
$many=[byte[]]::new(24+3*17)
[Array]::Copy($pcap,$many,24)
foreach ($i in 0..2) { $many[24+17*$i+8]=1;$many[24+17*$i+12]=1 }
$probe=Join-Path $OutputRoot ('packets-'+[guid]::NewGuid().ToString('N')+'.pcap')
[IO.File]::WriteAllBytes($probe,$many)
try {
    $bounded=& (Get-Module MSDefender) { param($p) try { Get-NetworkCaptureSummary $p 2 } catch { $_.Exception.Message };Get-NetworkCaptureSummary $p 3 } $probe
} finally { Remove-Item -LiteralPath $probe -Force }
Check ($bounded[0] -eq 'Block limit reached. At least: Interfaces 1, packets 2, captured bytes 2') 'packet limit keeps bounded counts'
Check ($bounded[1] -eq 'Interfaces 1, packets 3, captured bytes 3') 'exact packet limit is complete'
# The import marks such a capture Truncated. A small limit stands in for the real one.
$capture=New-TestArchive (,@('NetTraces/many.pcap',$many))
& (Get-Module MSDefender) {
    $script:captureReader=${function:Get-NetworkCaptureSummary}
    ${function:script:Get-NetworkCaptureSummary}={ param([string]$Path) & $script:captureReader $Path 2 }
}
try { $large=Import-MsDefenderSupportBundle -Path $capture -OutputPath $dir -SourceHost 'demo' }
finally { & (Get-Module MSDefender) { ${function:script:Get-NetworkCaptureSummary}=$script:captureReader } }
$large=@((Get-Content -LiteralPath $large.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json).SupportBundle.Files | Where-Object File -eq 'NetTraces/many.pcap')
Check ($large.Count -eq 1 -and $large[0].Status -eq 'Truncated' -and $large[0].Signals -like 'Block limit reached*packets 2,*') 'a capture over the limit is truncated, not malformed'
foreach ($name in 'FullSenseClient.etl','perf.blg','EventLogs/Example.evtx') {
    Check ((Member $name).Status -in 'Unreadable or malformed','Requires Windows','Requires Import-Counter') "missing platform or invalid $name"
}
Check ($c.EffectiveConfig.RealTimeProtectionEnabled -and $c.EffectiveConfig.DisableLocalAdminMerge -eq 1) 'nested effective settings'
Check ($c.SettingsSummary.Count -eq 5 -and $c.SettingsSummary.Sources.Count -eq 3) 'source grouping'
Check ($c.MPLogHighlights.FileCount -eq 6 -and $c.MPLogHighlights.ImpactRecords.Count -eq 5) 'more than three logs'
Check ($c.ScanSkips.TotalSkipped -eq 2) 'skip reasons'
Check ($c.PolicySummary.ChangeEvents -eq 1 -and $c.ChangeHistory.Count -eq 2) '5007 change history'
$paths=@($c.ExclusionEvidence | Where-Object Type -eq Paths)
Check ($paths.Count -eq 3) 'current and historical path observations'
$first=$paths | Where-Object Value -eq 'D:\Example\out'
Check ($first.Effective -eq 'Listed' -and $first.RegistryStores -eq 'Policy registry' -and $first.ListConfiguredBy -eq 'Origin_Policy' -and -not $first.EntryConfiguredBy) 'no inferred rule owner'
Check (($paths | Where-Object Value -eq 'D:\Example\second').EntryConfiguredBy -eq 'Origin_MDM') 'explicit rule origin'
Check (($paths | Where-Object Value -eq 'D:\Example\old').Assessment -eq 'Historical only') 'historical entry never promoted'
Check (($c.ExclusionEvidence | Where-Object Type -eq Processes).Effective -eq 'Not observed') 'empty effective list'
$html=[IO.File]::ReadAllText($result.HtmlReport)
Check ($html -notmatch 'do-not-copy|<img src=x>|DefenderReview_[0-9a-f]{32}') 'no arbitrary script, registration id or temporary location'
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'support.html') -Force
$evil=@'
<!DOCTYPE D [<!ENTITY x SYSTEM "file:///nonexistent">]><MDEResults><general>&x;</general></MDEResults>
'@
$conflict=New-TestArchive @(
    @('DefenderAV/MPSupportEffectiveConfig.json',$effective),
    @('Cabinet/MPSupportEffectiveConfig.json','{"DisableRealtimeMonitoring":1}'),
    @('MPOperationalEvents.txt',"Text containing 5007`nNew Value: HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\D:\Example = 0"),
    @('RegOnboardedInfoCurrent.json','{"orgId":"first"}'),@('other/RegOnboardedInfoCurrent.json','{"orgId":"another"}'),
    @('RegOnboardingInfoPolicy.json','{"orgId":"first"}')
)
$conflicting=Import-MsDefenderSupportBundle -Path $conflict -OutputPath $dir
$contradiction=Get-Content -LiteralPath $conflicting.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Check ($null -eq $contradiction.CABIntelligence.EffectiveConfig -and $contradiction.SupportBundle.Files[0].Status -eq 'Conflicting snapshots') 'no arbitrary choice of effective config'
Check ($null -eq $contradiction.SupportBundle.OnboardingOrgMatches) 'ambiguous organisation stays unknown'
Check ($contradiction.CABIntelligence.PolicySummary.ChangeEvents -eq 0) 'incidental 5007 ignored'
$broken=New-TestArchive @(@('MDEClientAnalyzer.xml',$evil),@('MPSupportEffectiveConfig.json','{broken'),@('diagerr.xml',$evil))
$partial=Import-MsDefenderSupportBundle -Path $broken -OutputPath $dir
$data=Get-Content -LiteralPath $partial.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Check ($data.SupportBundle.Files[0].Status -eq 'Unreadable or malformed' -and $data.SupportBundle.ParseWarnings -ge 1) 'DTD and malformed JSON rejected'
Check ($data.SupportBundle.Files[2].Status -eq 'Unreadable or malformed') 'no DTD fallback'
Check ($null -eq $data.SupportBundle.OnboardingOrgMatches) 'absent organisation stays unknown'
foreach ($name in '..\outside.txt','/absolute.txt','C:\x.txt','folder/file:stream','CON.txt','a/../file','a/trailing.','folder/./file') {
    Test-Blocked (,@($name,'X')) 'Unsafe'
}
Test-Blocked @(@('A.txt','one'),@('a.TXT','two')) 'duplicate'
$unsafeZip=New-TestArchive (,@('../bad.log','x'))
Test-Blocked (,@('ArcLogs.zip',[IO.File]::ReadAllBytes($unsafeZip))) 'Unsafe'
if ($env:OS -eq 'Windows_NT') {
    $clipped=New-TestArchive @(@('large.evtx',[byte[]]::new(1MB+1)),@('empty.evtx',''),@('other.txt','Sample'))
    $capture=Import-MsDefenderSupportBundle -Path $clipped -OutputPath $dir -MaxFileMB 1 -MaxTotalMB 1
    $info=(Get-Content -LiteralPath $capture.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json).SupportBundle
    Check ($info.Activity.Limited -and $info.Activity.Selections.Count -eq 2) 'skipped event logs limit operational coverage'
    Check ($info.MitigationActivity.Limited -and $info.MitigationActivity.Selections.Count -eq 2) 'skipped event logs limit mitigation coverage'
    foreach ($review in $info.Activity,$info.MitigationActivity) {
        Check (@($review.Selections|Where-Object Unavailable).Count -eq 2 -and $review.Selections.Log -contains 'large.evtx' -and
            $review.Selections.Log -contains 'empty.evtx') 'which sources were skipped'
    }
    Check ($s.Activity.Limited -and $s.MitigationActivity.Limited -and $s.MitigationActivity.Selections[0].Unavailable) 'malformed EVTX limits both selections'
    Copy-Item -LiteralPath $capture.HtmlReport -Destination (Join-Path $OutputRoot 'skipped-events.html') -Force
}
$large=New-TestArchive @(@('large.dmp',[byte[]]::new(1MB+1)),@('safe.txt','Error'))
$small=Import-MsDefenderSupportBundle -Path $large -OutputPath $dir -MaxFileMB 1 -MaxTotalMB 1
$l=Get-Content -LiteralPath $small.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Check ($l.SupportBundle.Files[0].Status -eq 'Over limit' -and $l.SupportBundle.Files[1].Status -eq 'Analysed') 'oversize dump not staged'
Test-Blocked (,@('MPRegistry.txt','a',0xa1ff0000)) 'Links'
Test-Blocked (,@('MPRegistry.txt',('f'*(1MB+1)))) 'budget'
Test-Blocked @(@('MPLog-1.log',('a'*600KB)),@('MPLog-2.log',('b'*600KB))) 'budget'
$folder=Join-Path $dir 'folder'
[void][IO.Directory]::CreateDirectory($folder)
$reg=Join-Path $folder 'MPRegistry.txt'
@'
HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions
    log REG_DWORD 0
HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions
    .LOG REG_DWORD 0
'@ | Set-Content -LiteralPath $reg -Encoding UTF8
$group=Get-MsDefenderCabIntelligence $folder
Check ($group.ExclusionEvidence.Count -eq 1 -and $group.ExclusionEvidence[0].Assessment -eq 'Multiple stores' -and $group.ExclusionEvidence[0].Effective -eq 'Unknown') 'both stores without precedence claim'
if ($env:OS -eq 'Windows_NT') {
    $cabPath=Join-Path $dir 'MpSupportFiles.cab'
    & (Join-Path ([Environment]::SystemDirectory) 'makecab.exe') $reg $cabPath *> $null
    if ($LASTEXITCODE) { throw 'Could not make test cabinet.' }
    $nested=New-TestArchive (,@('Support/MpSupportFiles.cab',[IO.File]::ReadAllBytes($cabPath)))
    $wfp=New-TestArchive (,@('NetTraces/WfpDiag.cab',[IO.File]::ReadAllBytes($cabPath)))
    $network=Import-MsDefenderSupportBundle -Path $wfp -OutputPath $dir
    $net=Get-Content -LiteralPath $network.JsonReport -Encoding UTF8 -Raw | ConvertFrom-Json
    Check ($net.SupportBundle.Files[0].Status -eq 'Expanded' -and $net.SupportBundle.Files[1].Parser -eq 'Text signals' -and -not $net.CABIntelligence.ExclusionEvidence) 'network CAB separated from Defender state'
    if ($PSVersionTable.PSEdition -ne 'Desktop' -or (Get-Command Import-Counter -ErrorAction SilentlyContinue)) {
        $path=Join-Path $folder 'perf.blg'
        # The PS7 Get-Counter object and the Windows PowerShell Export-Counter
        # proxy are different types. Generate a native BLG in the same process.
        $create={
            param($Destination)
            $ProgressPreference='SilentlyContinue'
            $ErrorActionPreference='Stop'
            Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 2 |
                Export-Counter -Path $Destination -FileFormat BLG
        }
        if ($PSVersionTable.PSEdition -eq 'Desktop') { & $create $path }
        else {
            & (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe') -NoProfile -NonInteractive -Command $create -Args $path
            if ($LASTEXITCODE -or -not (Test-Path -LiteralPath $path)) { throw 'BLG creation failed.' }
        }
        $counters=Import-MsDefenderSupportBundle -Path $folder -OutputPath $dir
        $test=Get-Content -LiteralPath $counters.JsonReport -Encoding UTF8 -Raw | ConvertFrom-Json
        $sample=$test.SupportBundle.Files | Where-Object File -eq 'perf.blg'
        Check ($sample.Status -eq 'Sampled' -and $sample.Signals -match 'host peak') 'Windows performance counter archive'
    }
    foreach ($inputPath in $cabPath,$nested) {
        $expanded=Import-MsDefenderSupportBundle -Path $inputPath -OutputPath $dir
        $result=Get-Content -LiteralPath $expanded.JsonReport -Encoding UTF8 -Raw | ConvertFrom-Json
        Check ($result.CABIntelligence.ExclusionEvidence[0].Assessment -eq 'Multiple stores') 'native CAB and embedded CAB'
    }
}
# Run the standalone static reader outside module scope. Missing dependencies
# must fail here even if a previous test imported the full module.
$names='wprpTraceH','wprpTraceL','AppCompatC','BootTraceB','NetTraceI','WDLiteTraceE','WDPerfTraceA',
    'WDVerboseTraceV','DlpT','DlpQ','DoCfaDiagnostics','CrashDumpD','FullCrashDumpZ','NotMyFault',
    'OnboardingScriptPath','GeoRegion','RemoteRun','MinutesToRun','NetTrace','wfpTrace'
$parameters=for ($i=0;$i -lt $flags.Count;$i++) { "[Alias('$($flags[$i])')]"+'$'+$names[$i] }
$synthetic='param('+($parameters -join ',')+')'+[Environment]::NewLine+
    "throw 'Never execute this file.' # MDE CommandLine usage information"
$package=New-TestArchive (,@('MDEClientAnalyzer.ps1',$synthetic))
& (Join-Path $PSScriptRoot 'Test-AnalyzerPackage.ps1') -Path $package
Write-Host "[PASS] $($checks.Count) support archive, provenance and safety checks."
