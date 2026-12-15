#Requires -Version 5.1
# Synthetic Client Analyzer values only. All reports stay on the local filesystem.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('components-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Component([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved Analyzer components failed for $Name"}
    $checks.Add($Name)
}
function Open-Components([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'Analyzer components' } $Text
}
$private=[ordered]@{
    devInfo='deviceName,domainName,SystemWideProxy,CurlProxy,AzureResourceId'
    AVCompInfo='DefenderAVProxy'
    EDRCompInfo='DeviceId,Location,MachineAuthId,OrgId,SenseCustomPolicy,SenseGroupIds,SenseProxyConfig,StateReg'
    MDEDevConfig='AADDeviceID,AADTenantId,IntuneDeviceID,SCPTenantID,SCPTenantName'
}
$xml='<MDEResults><general><scriptVersion displayName="Analyzer version">1.2.3</scriptVersion></general>'
foreach ($section in $private.Keys) {
    $xml+="<$section>"
    foreach ($field in ($private[$section] -split ',')) {
        $xml+='<'+$field+' displayName="private-heading"><value>private-'+$field+'</value><alert>private-alert</alert></'+$field+'>'
    }
    $xml+="</$section>"
}
$xml+=@'
<AVCompInfo>
 <UnknownValue displayName="private-heading"><value>private-scalar</value></UnknownValue>
 <AVPlatformVersion displayName="Platform"><value>4.18.25010.1</value><alert>None</alert></AVPlatformVersion>
 <DefenderState displayName="Mode"><value>Active</value></DefenderState>
 <DefenderState displayName="Tamper status"><value>True</value></DefenderState>
 <DefenderState displayName="Bad"><value>private-first</value><value>private-second</value></DefenderState>
 <DefenderServiceStatus displayName="Service"><value><other>private-nested</other></value></DefenderServiceStatus>
 <DefenderAVProxy><value>private-config</value><alert>High</alert></DefenderAVProxy>
</AVCompInfo>
<MDEDevConfig>
 <aadTENANTid displayName="private-id">private-other</aadTENANTid>
 <AzureADJoined displayName="Joined"><value>Yes</value></AzureADJoined>
</MDEDevConfig>
</MDEResults>
'@
[IO.File]::WriteAllText((Join-Path $src 'MDEClientAnalyzer.xml'),$xml)
$out=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'main')
$text=[IO.File]::ReadAllText($out.JsonReport)
Check-Component ($text -notmatch 'private-' -and [IO.File]::ReadAllText($out.HtmlReport) -notmatch 'private-(heading|config|other|scalar|nested|alert|first|second|aadtenantid)') 'withhold identifiers in labels, values, malformed structures and alerts'
$report=Open-Components $text
$bundle=$report.SupportBundle
$components=$bundle.Components
Check-Component ($bundle.ComponentSchema -ceq 'AnalyzerComponents/2' -and $components.Count -eq 29) 'all component rows including repeated fields'
Check-Component (@($components|Where-Object Withheld).Count -eq 24) 'known sensitive, unknown and malformed fields withheld'
Check-Component (($components|Where-Object {$_.Field -eq 'DefenderAVProxy' -and $_.Alert -eq 'High'}).Value -ceq 'Withheld') 'preserve an explicit alert even when the value is private'
Check-Component (@($components|Where-Object {$_.Field -eq 'DefenderState' -and !$_.Withheld}).Count -eq 2) 'preserve two distinct observations under a shared control name'
foreach ($row in $components) {
    Check-Component ($row.SourceHash -ceq $bundle.Files[0].Sha256 -and $row.SourceFile -ceq $bundle.Files[0].File) 'source digest for every field'
}
foreach ($edit in @(
    {$o[1].Value='sensitive'}
    {$o[1].Alert='uncontrolled'}
    {$o[1].Setting='unexpected'}
    {$o[1].Withheld=$false}
    {$o[1].SourceHash='0'*64}
    {$o[1].SourceFile='other'}
    {$clone.SupportBundle.Files[0].Status='Empty'}
    {$clone.SupportBundle.Files[0].Bytes=0}
    {$clone.CABIntelligence.Manifest.Files[0].Parser='Text signals'}
    {$clone.CABIntelligence.Manifest.Files[0].ParserStatus='Failed'}
    {$clone.CABIntelligence.Manifest.Files[0].Bytes=1}
    {$clone.SupportBundle.Components=@($o[0..27])}
    {$o[0].Setting=[string][char]0xfeff}
    {$o[0].Setting=[string][char]0x85}
    {$o[1].Observation=999}
    {$clone.SupportBundle.PSObject.Properties.Remove('ComponentSchema')}
    {$clone.SupportBundle.Files[0].Parser='Text signals'}
    {$o[1].Field='NotAField'}
    {$o[1].Section='general'}
    {$o[1]|Add-Member NoteProperty Additional 'sensitive'}
    {$o[0].Value=@(1)}
    {$o[0].Withheld=0}
    {$clone.SupportBundle.ComponentSchema='Unknown'}
)) {
    $clone=Open-Components $text
    $o=$clone.SupportBundle.Components
    . $edit
    $caught=$false
    try { $null=Open-Components ($clone|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*Analyzer components*' }
    Check-Component $caught ('altered component '+$edit.ToString())
}
foreach ($token in '1.00000000000000000001','1e0','1,"Observation":1') {
    $damaged=$text -creplace '("Observation"\s*:\s*)1(?=\s*[,}])',('$1'+' '+$token)
    $caught=$false
    try { $null=Open-Components $damaged } catch { $caught=$true }
    Check-Component ($text -cne $damaged -and $caught) 'strict observation token or duplicate'
}
$reg=[IO.Directory]::CreateDirectory((Join-Path $dir 'registration')).FullName
$lines=@('AzureADJoined : yes','DomainJoined : NO','TenantId : private-org','TpmProtected : private-state',
    'DeviceAuthStatus : SUCCESS','WamDefaultSet : YES private-tail','NgcSet : UNKNOWN')
[IO.File]::WriteAllLines((Join-Path $reg 'dsregcmd.txt'),[string[]]$lines)
$join=Import-MsDefenderSupportBundle -Path $reg -OutputPath (Join-Path $dir 'registration-result')
$stored=[IO.File]::ReadAllText($join.JsonReport)
$record=Open-Components $stored
$c=$record.SupportBundle.Components
Check-Component ($stored -notmatch 'private-' -and $c.Count -eq 6 -and $c[0].Field -ceq 'AzureAdJoined' -and
    $c[0].Value -ceq 'YES' -and $c[2].Withheld -and $c[3].Value -ceq 'SUCCESS' -and $c[4].Withheld) 'bounded registration values'
$record.SupportBundle.Components[0].Value='unstaged'
$caught=$false
try { $null=Open-Components ($record | ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$true }
Check-Component $caught 'invented registration reading'
$secondary=Join-Path $reg 'MDMLogs.zip'
Add-Type -AssemblyName System.IO.Compression
$stream=[IO.File]::Open($secondary,[IO.FileMode]::CreateNew)
try {
    $archive=[IO.Compression.ZipArchive]::new($stream,[IO.Compression.ZipArchiveMode]::Create)
    try {
        $writer=[IO.StreamWriter]::new($archive.CreateEntry('dsregcmd.txt').Open())
        try { $writer.WriteLine('DomainJoined : YES') } finally { $writer.Dispose() }
    } finally { $archive.Dispose() }
} finally { $stream.Dispose() }
$isolated=Import-MsDefenderSupportBundle -Path $reg -OutputPath (Join-Path $dir 'secondary')
$proof=(Open-Components ([IO.File]::ReadAllText($isolated.JsonReport))).SupportBundle
Check-Component (@($proof.Components | Where-Object Field -eq 'DomainJoined').Count -eq 1 -and $proof.Components.Count -eq 6 -and
    ($proof.Files | Where-Object File -eq 'MDMLogs.zip/dsregcmd.txt').Parser -ceq 'Text signals') 'secondary registration stays outside host summary'
[IO.File]::WriteAllLines((Join-Path $reg 'dsregcmd.txt'),[string[]](@('DomainJoined : NO')*5001))
$bounded=Import-MsDefenderSupportBundle -Path $reg -OutputPath (Join-Path $dir 'registration-bound')
$limited=(Open-Components ([IO.File]::ReadAllText($bounded.JsonReport))).SupportBundle
Check-Component (($limited.Files|Where-Object File -eq 'dsregcmd.txt').Status -ceq 'Truncated' -and $limited.Components.Count -eq 5000 -and
    $limited.Components[-1].Observation -eq 5000) 'shared observation budget and truncation'
$odd=[IO.Directory]::CreateDirectory((Join-Path $dir 'labels')).FullName
[IO.File]::WriteAllText((Join-Path $odd 'MDEClientAnalyzerResult.xml'),@'
<MDEResults><AVCompInfo>
 <DefenderState displayName="&#xFEFF;"><value>Active</value></DefenderState>
 <DefenderState displayName="&#x85;"><value>Passive</value></DefenderState>
 <DefenderAVProxy><value>private-a</value><value>private-b</value><alert>High</alert></DefenderAVProxy>
 <DefenderAVProxy><alert>Medium</alert></DefenderAVProxy>
 <DefenderAVProxy><value>private-c</value><alert>None</alert><alert>High</alert></DefenderAVProxy>
 <DefenderAVProxy><value>private-d</value><alert><unknown>High</unknown></alert></DefenderAVProxy>
 <DefenderState displayName="Mode"><value>Active</value><alert/></DefenderState>
 <DefenderState displayName="Mode"><value>Active</value><alert> Medium </alert></DefenderState>
</AVCompInfo></MDEResults>
'@)
$check=Import-MsDefenderSupportBundle -Path $odd -OutputPath (Join-Path $dir 'alerts')
$alerts=[IO.File]::ReadAllText($check.JsonReport)
$a=(Open-Components $alerts).SupportBundle.Components
Check-Component ($a[0].Setting -ceq 'DefenderState' -and $a[1].Setting -ceq 'DefenderState') 'invisible labels fall back to canonical field'
Check-Component ($a.Count -eq 8 -and $alerts -notmatch 'private-' -and $a[2].Alert -ceq 'High' -and $a[3].Alert -ceq 'Medium' -and
   $null -eq $a[4].Alert -and $null -eq $a[5].Alert) 'independent unambiguous alert retention'
Check-Component (!$a[6].Withheld -and $a[6].Setting -eq 'Mode' -and !$a[6].Alert -and !$a[7].Withheld -and $a[7].Alert -ceq 'Medium') 'blank and padded alerts'
Copy-Item -LiteralPath $check.JsonReport -Destination (Join-Path $OutputRoot 'analyzer-labels.json') -Force
$legacy=Open-Components $text
$legacy.SupportBundle.ComponentSchema='AnalyzerComponents/1'
$legacy.SupportBundle.PSObject.Properties.Remove('SensorIdentity')
foreach ($member in $legacy.SupportBundle.Files) {
    $member.PSObject.Properties.Remove('ComponentCount')
    $member.PSObject.Properties.Remove('SensorSourceId')
}
$legacyJson=$legacy|ConvertTo-Json -Depth 40 -Compress
Check-Component ((Open-Components $legacyJson).SupportBundle.Components.Count -eq 29) 'read original version before per-member counts'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'analyzer-legacy.json'),$legacyJson)
foreach ($bom in $false,$true) {
    $broken=[IO.Directory]::CreateDirectory((Join-Path $dir ('decode-'+$bom))).FullName
    [byte[]]$bytes=[Text.Encoding]::UTF8.GetBytes("DomainJoined : YES$([char]13)$([char]10)"+('x'*4096))+[byte[]]@(255,255)
    if ($bom) { $bytes=[byte[]]@(239,187,191)+$bytes }
    [IO.File]::WriteAllBytes((Join-Path $broken 'dsregcmd.txt'),$bytes)
    $saved=Import-MsDefenderSupportBundle -Path $broken -OutputPath (Join-Path $dir ('decode-result-'+$bom))
    $damaged=(Open-Components ([IO.File]::ReadAllText($saved.JsonReport))).SupportBundle
    Check-Component ($damaged.Components.Count -eq 0 -and $damaged.Files[0].Status -ceq 'Unreadable or malformed') 'no provisional rows from a damaged member'
}
Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot 'analyzer-components.json') -Force
Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot 'analyzer-components.html') -Force
Write-Host "[PASS] $($checks.Count) Client Analyzer component privacy and source checks."
