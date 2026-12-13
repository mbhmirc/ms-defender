#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot=(Join-Path $PSScriptRoot 'results/insights'))
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
Add-Type -AssemblyName System.IO.Compression
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N')))).FullName
$checks=[Collections.Generic.List[string]]::new()
function Check([bool]$Test,[string]$Label) {
    if (-not $Test) { throw "Support check failed for $Label" }
    $checks.Add($Label)
}
function New-TestArchive($Members) {
    $path=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.zip')
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::Create($path),[IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($row in $Members) {
            $entry=$zip.CreateEntry($row[0])
            if ($row.Length -gt 2) { $entry.ExternalAttributes=$row[2] }
            $stream=$entry.Open()
            try {
                $bytes=if ($row[1] -is [byte[]]) { $row[1] } else { [Text.Encoding]::UTF8.GetBytes([string]$row[1]) }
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
$zip=New-TestArchive $members
$result=Import-MsDefenderSupportBundle -Path $zip -OutputPath $dir -SourceHost 'demo'
$report=Get-Content -LiteralPath $result.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
$s=$report.SupportBundle
$c=$report.CABIntelligence
Check ($s.Findings.Count -eq 2 -and $s.Findings[0].Id -eq 'A100') 'structured findings'
Check ($s.Components.Count -eq 3 -and $s.Software[0].Product -eq 'Example') 'inventory and registration'
Check ($s.Diagnostics[0].Codes -eq '0x80000002' -and $s.Diagnostics[0].ErrorLines -eq 1) 'certificate signals'
Check ($s.Policies[0].Fields.PolicyId -eq 'Example' -and $s.OnboardingOrgMatches -eq $false) 'onboarding mismatch and policy records'
Check ($s.Files.Count -eq $members.Count) 'full member inventory'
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
$broken=New-TestArchive @(@('MDEClientAnalyzer.xml',$evil),@('MPSupportEffectiveConfig.json','{broken'))
$partial=Import-MsDefenderSupportBundle -Path $broken -OutputPath $dir
$data=Get-Content $partial.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Check ($data.SupportBundle.Files[0].Status -eq 'Unreadable or malformed' -and $data.SupportBundle.ParseWarnings -ge 1) 'DTD and malformed JSON rejected'
foreach ($name in '..\outside.txt','/absolute.txt','C:\x.txt','folder/file:stream','CON.txt','a/../file','a/trailing.','folder/./file') {
    Test-Blocked (,@($name,'X')) 'Unsafe'
}
Test-Blocked @(@('A.txt','one'),@('a.TXT','two')) 'duplicate'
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
    foreach ($inputPath in $cabPath,$nested) {
        $expanded=Import-MsDefenderSupportBundle -Path $inputPath -OutputPath $dir
        $result=Get-Content -LiteralPath $expanded.JsonReport -Encoding UTF8 -Raw | ConvertFrom-Json
        Check ($result.CABIntelligence.ExclusionEvidence[0].Assessment -eq 'Multiple stores') 'native CAB and embedded CAB'
    }
}
Write-Host "[PASS] $($checks.Count) support archive, provenance and safety checks."
