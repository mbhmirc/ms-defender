#Requires -Version 5.1
# Synthetic documents only. No tenant lookup, registration or policy operations.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('identity-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Sensor([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved identity check failed for $Name"}
    $checks.Add($Name)
}
function Open-Sensor([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'snapshot' } $Text
}
function Save-Sensor([string]$Name,[Collections.IDictionary]$Files) {
    $src=[IO.Directory]::CreateDirectory((Join-Path $dir $Name)).FullName
    foreach ($member in $Files.Keys) {
        $path=Join-Path $src $member
        $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        if ($Files[$member] -is [byte[]]) { [IO.File]::WriteAllBytes($path,$Files[$member]) }
        else { [IO.File]::WriteAllText($path,$Files[$member]) }
    }
    Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir ($Name+'-result'))
}
function Outcome($Data,$Field,$Left,$Right) {
    $rows=@($Data.Checks | Where-Object { $_.Field -ceq $Field -and $_.Left -ceq $Left -and $_.Right -ceq $Right })
    if ($rows.Count -eq 1) { return $rows[0].Outcome }
    return 'No comparison'
}
$current='RegOnboardedInfoCurrent.Json'
$policy='RegOnboardingInfoPolicy.Json'
$off='RegOffboardingInfo.Json'
$mapping='MdeAadTenantIdMapping.json'
$analyzer='MDEClientAnalyzerResult.xml'
$files=[ordered]@{
    "SystemInfoLogs/$current"='{"orgId":"example-private-one","vortexGeoLocation":"private-data-1","partnerGeoLocation":"private-partner"}'
    "SystemInfoLogs/$policy"='{"body":"{\"orgId\":\"EXAMPLE-PRIVATE-ONE\",\"vortexGeoLocation\":\"private-data-2\",\"partnerGeoLocation\":\"private-partner\"}"}'
    "SystemInfoLogs/$off"='{"body":{"orgId":"example-private-two"}}'
    "Cabinet/$mapping"='{"orgId":"example-private-one","mdeAadTenantId":"13456789-0123-4567-89ab-abcedf019237"}'
    $analyzer=@'
<MDEResults>
 <EDRCompInfo><OrgId><value>example-private-one</value></OrgId></EDRCompInfo>
 <MDEDevConfig>
  <AADTenantId><value>{13456789-0123-4567-89AB-ABCEDF019237}</value></AADTenantId>
  <SCPTenantID><value>private-scp</value></SCPTenantID>
 </MDEDevConfig>
</MDEResults>
'@
}
$example=Save-Sensor 'full' $files
$text=[IO.File]::ReadAllText($example.JsonReport)
Check-Sensor ($text -notmatch 'private-|13456789' -and [IO.File]::ReadAllText($example.HtmlReport) -notmatch '13456789|example-private|private-data-|private-partner|private-scp') 'identifiers and region names stay private'
$report=Open-Sensor $text
$b=$report.SupportBundle
Check-Sensor ($b.OnboardingOrgMatches -eq $true -and ($b.Files|Where-Object File -like "*/$off").Parser -eq 'Onboarding') 'offboarding member kept separate from current-policy comparison'
$data=$b.SensorIdentity
Check-Sensor ($data.Format -ceq 'SensorIdentity/1' -and $data.Sources.Count -eq 5 -and $data.Readings.Count -eq 12 -and $data.Checks.Count -eq 15) 'five roles, all readings and available pairs'
Check-Sensor ((Outcome $data 'Organisation' 'Current' 'Onboarding policy') -eq 'Match' -and
    (Outcome $data 'Organisation' 'Current' 'Offboarding policy') -eq 'Mismatch') 'only compare like organisation fields'
Check-Sensor ((Outcome $data 'Data region' 'Current' 'Onboarding policy') -eq 'Mismatch' -and
    (Outcome $data 'Partner region' 'Current' 'Onboarding policy') -eq 'Match') 'regions compared separately'
Check-Sensor ((Outcome $data 'Directory' 'Analyzer' 'SCP') -eq 'Mismatch' -and
    (Outcome $data 'Directory' 'Analyzer' 'Tenant mapping') -eq 'Match') 'directory ID and service connection point'
Check-Sensor ($null -eq $report.CABIntelligence.MDEOnboarding.Onboarded -and $report.CABIntelligence.MDEOnboarding.HasTenant) 'mapping metadata only'
foreach ($source in $data.Sources) {
    $member=$b.Files|Where-Object File -ceq $source.File
    Check-Sensor ($source.Sha256 -ceq $member.Sha256 -and $source.Id -eq $member.SensorSourceId -and $source.Status -ceq $member.Status) 'member anchor'
}
foreach ($edit in @(
    {$d.Format='Unknown'}
    {$d.Sources[0].Id=2}
    {$d.Sources[0].Role='Other'}
    {$d.Sources[0].Sha256='F'*64}
    {$d.Sources[0].File='other'}
    {$d.Sources[0].Status='Empty'}
    {$d.Sources=@($d.Sources[0..3])}
    {$d.Readings[0].State='Absent'}
    {$d.Readings[0].Group=90}
    {$d.Readings[0].Occurrences=0}
    {$d.Readings[0].Field='Other'}
    {$d.Readings[0].Side='Unknown'}
    {$d.Readings[0].Observation=876}
    {$d.Readings[0].SourceId=3}
    {$d.Readings[0] | Add-Member NoteProperty Original 'private-value'}
    {$d.Readings=@($d.Readings[0..10])}
    {$d.Checks[0].Outcome='Inconclusive'}
    {$d.Checks[0].Left='Other'}
    {$d.Checks[0].Right='Other'}
    {$d.Checks=@($d.Checks[1..14])}
    {$copy.SupportBundle.OnboardingOrgMatches=$false}
    {$copy.CABIntelligence.MDEOnboarding.HasTenant=$false}
    {$copy.CABIntelligence.MDEOnboarding.Onboarded=$true}
    {$copy.SupportBundle.PSObject.Properties.Remove('SensorIdentity')}
    {
        $copy.SupportBundle.PSObject.Properties.Remove('SensorIdentity')
        foreach ($member in $copy.SupportBundle.Files) { $member.PSObject.Properties.Remove('SensorSourceId') }
        $copy.SupportBundle.OnboardingOrgMatches=$false
    }
    {
        $copy.SupportBundle.PSObject.Properties.Remove('SensorIdentity')
        foreach ($member in $copy.SupportBundle.Files) { $member.PSObject.Properties.Remove('SensorSourceId') }
        $copy.SupportBundle.ComponentSchema='AnalyzerComponents/1'
        $copy.SupportBundle.Files[0] | Add-Member NoteProperty ComponentLimited $false
    }
)) {
    $copy=Open-Sensor $text
    $d=$copy.SupportBundle.SensorIdentity
    . $edit
    $caught=$false
    try { $null=Open-Sensor ($copy|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*sensor identity*' }
    Check-Sensor $caught ('altered record '+$edit.ToString())
}
$ok='{"orgId":"private-first"}'
foreach ($bad in @(
    '', '{"orgId":"private-first","orgId":"private-other"}','{"orgId":"private-first","ORGID":"private-first"}',
    '[{"orgId":"private-first"}]','{"orgId":["private-first"]}','{"orgId":"unknown"}','{"orgId":null}',
    '{"body":"{\"orgId\":\"private-first\",\"OrgId\":\"private-other\"}"}','{"body":{"orgId":"private-first"},"orgId":"private-first"}',
    '{"body":false,"orgId":"private-first"}','{"body":{"body":{"orgId":"private-first"}}}',
    '{"orgId":"00000000-0000-0000-0000-000000000000"}','{"orgId":"private-first"}{}'
)) {
    $saved=Save-Sensor ('broken-'+$checks.Count) @{$current=$ok;$policy=$ok;"other/$current"=$bad}
    $temp=[IO.File]::ReadAllText($saved.JsonReport)
    $v=(Open-Sensor $temp).SupportBundle
    Check-Sensor ($null -eq $v.OnboardingOrgMatches -and $temp -notmatch 'private-' -and
        (Outcome $v.SensorIdentity 'Organisation' 'Current' 'Onboarding policy') -eq 'Incomplete') 'bad or missing extra source prevents a definite result'
}
$cases=Save-Sensor 'mixed' @{$current=$ok;$policy=$ok;"other/$current"='{"orgId":"private-second"}';$off=$ok}
$conflict=(Open-Sensor ([IO.File]::ReadAllText($cases.JsonReport))).SupportBundle
Check-Sensor ($null -eq $conflict.OnboardingOrgMatches -and (Outcome $conflict.SensorIdentity 'Organisation' 'Current' 'Onboarding policy') -eq 'Conflict') 'disagreeing copies stay uncertain'
$cases=Save-Sensor 'missing-policy' @{$current=$ok;$off=$ok}
$absent=(Open-Sensor ([IO.File]::ReadAllText($cases.JsonReport))).SupportBundle
Check-Sensor ($null -eq $absent.OnboardingOrgMatches -and (Outcome $absent.SensorIdentity 'Organisation' 'Current' 'Onboarding policy') -eq 'Missing') 'offboarding cannot stand in for onboarding'
$firstMap='{"orgId":"private-first","mdeAadTenantId":"private-tenant"}'
$otherMap='{"orgId":"private-other","mdeAadTenantId":"private-tenant"}'
$cases=Save-Sensor 'mapping-copies' @{$current=$ok;$mapping=$firstMap;"other/$mapping"=$firstMap}
$copies=Open-Sensor ([IO.File]::ReadAllText($cases.JsonReport))
$data=$copies.SupportBundle.SensorIdentity
Check-Sensor ((Outcome $data 'Organisation' 'Current' 'Tenant mapping') -eq 'Match' -and
    @($data.Readings|Where-Object State -eq 'Duplicate').Count -eq 2) 'mapping copies counted once'
Copy-Item -LiteralPath $cases.JsonReport -Destination (Join-Path $OutputRoot 'sensor-duplicate.json') -Force
$cases=Save-Sensor 'mapping-conflict' @{$current=$ok;$mapping=$firstMap;"other/$mapping"=$otherMap}
$torn=Open-Sensor ([IO.File]::ReadAllText($cases.JsonReport))
Check-Sensor ((Outcome $torn.SupportBundle.SensorIdentity 'Organisation' 'Current' 'Tenant mapping') -eq 'Conflict' -and
    @($torn.SupportBundle.SensorIdentity.Readings|Where-Object State -eq 'Conflict').Count -eq 4) 'distinct mapping files do not establish any shared tenant'
Copy-Item -LiteralPath $cases.JsonReport -Destination (Join-Path $OutputRoot 'sensor-conflict.json') -Force
$cases=Save-Sensor 'mapping-bad' @{$current=$ok;$mapping='[{"orgId":"private-first"}]';$analyzer='<invalid';$policy=[byte[]]@(255,254,123)}
$invalid=Open-Sensor ([IO.File]::ReadAllText($cases.JsonReport))
Check-Sensor ((Outcome $invalid.SupportBundle.SensorIdentity 'Organisation' 'Current' 'Tenant mapping') -eq 'Incomplete' -and
    @($invalid.SupportBundle.SensorIdentity.Sources|Where-Object Status -eq 'Unreadable or malformed').Count -eq 3) 'unreadable XML, singleton array or incomplete UTF-16'
Copy-Item -LiteralPath $cases.JsonReport -Destination (Join-Path $OutputRoot 'sensor-invalid.json') -Force
$duplicates=@'
<MDEResults>
 <EDRCompInfo>
   <OrgId><value>private-first</value></OrgId>
   <OrgId><value>private-other</value></OrgId>
 </EDRCompInfo>
 <MDEDevConfig>
   <AADTenantId><value>private-tenant</value></AADTenantId>
   <aadTENANTid><value>PRIVATE-TENANT</value></aadTENANTid>
   <SCPTenantID><value>private-tenant</value><value>private-other</value></SCPTenantID>
 </MDEDevConfig>
</MDEResults>
'@
$cases=Save-Sensor 'repeated-xml' @{$current=$ok;$analyzer=$duplicates;$mapping=$firstMap}
$raw=[IO.File]::ReadAllText($cases.JsonReport)
$repeat=(Open-Sensor $raw).SupportBundle.SensorIdentity
Check-Sensor ($raw -notmatch 'private-' -and (Outcome $repeat 'Organisation' 'Current' 'Analyzer') -eq 'Conflict' -and
    (Outcome $repeat 'Directory' 'Analyzer' 'Tenant mapping') -eq 'Match' -and
    (Outcome $repeat 'Directory' 'Analyzer' 'SCP') -eq 'Incomplete') 'repeated, disagreeing and malformed XML elements'
Copy-Item -LiteralPath $cases.JsonReport -Destination (Join-Path $OutputRoot 'sensor-repeat.json') -Force
$mirror=Save-Sensor 'mirror' @{$current=$ok;$policy=$ok}
$fake=Open-Sensor ([IO.File]::ReadAllText($mirror.JsonReport))
$z=$fake.SupportBundle.SensorIdentity
($z.Readings|Where-Object {$_.Field -eq 'Organisation' -and $_.Side -eq 'Onboarding policy'}).Group=2
($z.Checks|Where-Object Field -eq 'Organisation').Outcome='Mismatch'
$fake.SupportBundle.OnboardingOrgMatches=$false
$raw=$fake|ConvertTo-Json -Depth 40 -Compress
$caught=$false
try { $null=Open-Sensor $raw } catch { $caught=$_.Exception.Message -like '*sensor identity*' }
Check-Sensor $caught 'identical bytes cannot disagree about the same field'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'sensor-mirror-edited.json'),$raw)
foreach ($mode in 'Size','Clock','Date','Reverse') {
    $copy=Open-Sensor $text
    $row=$copy.SupportBundle.Files|Where-Object File -eq "SystemInfoLogs/$current"
    $other=$copy.CABIntelligence.Manifest.Files|Where-Object File -eq $row.File
    switch ($mode) {
        Size { $row.Bytes=4194305;$other.Bytes=$row.Bytes }
        Clock { $row.ModifiedUtc='2001-02-13T04:05:06.0000000Z' }
        Date { $row.ModifiedUtc='2001-02-31T04:05:06.0000000Z';$other.ModifiedUtc=$row.ModifiedUtc }
        Reverse {
            # Keep both inventories the same length so that only the sensor
            # check can notice an onboarding document missing from the bundle.
            $third=$other.PSObject.Copy()
            $third.File='other/'+$current
            $copy.CABIntelligence.Manifest.Files+=$third
            $listed=$row.PSObject.Copy()
            $listed.File=$third.File
            $listed.Parser='Unsupported'
            # A leftover null reference would be refused for its own sake.
            $listed.PSObject.Properties.Remove('SensorSourceId')
            $copy.SupportBundle.Files+=$listed
        }
    }
    $caught=$false
    try { $null=Open-Sensor ($copy|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*sensor identity*' }
    Check-Sensor $caught ('inconsistent source '+$mode)
}
foreach ($stub in 'Withheld','REDACTED','not-applicable','not-configured','NOT_ASSIGNED') {
    $placeholder='{"orgId":"'+$stub+'"}'
    $entry=Save-Sensor ('hidden-'+$checks.Count) @{$current=$placeholder;$policy=$placeholder}
    $unknown=(Open-Sensor ([IO.File]::ReadAllText($entry.JsonReport))).SupportBundle
    Check-Sensor ($null -eq $unknown.OnboardingOrgMatches -and (Outcome $unknown.SensorIdentity 'Organisation' 'Current' 'Onboarding policy') -ceq 'Incomplete') 'two placeholders cannot establish a match'
}
$alertXml='<MDEResults><EDRCompInfo><OrgId>private-first</OrgId></EDRCompInfo><events>'+('<event/>'*5001)+'</events></MDEResults>'
$entry=Save-Sensor 'many-alerts' @{$current=$ok;$analyzer=$alertXml}
$full=(Open-Sensor ([IO.File]::ReadAllText($entry.JsonReport))).SupportBundle
Check-Sensor ($full.Findings.Count -eq 5000 -and $full.Components.Count -eq 1 -and
    (Outcome $full.SensorIdentity 'Organisation' 'Current' 'Analyzer') -ceq 'Match') 'finding limit separate from component coverage'
Copy-Item -LiteralPath $entry.JsonReport -Destination (Join-Path $OutputRoot 'sensor-limited-findings.json') -Force
# The previous reader treated an event limit as a limit on all readings.
# With no component values it omitted both the schema and the limit marker.
$entry=Save-Sensor 'legacy-events' @{$analyzer=('<MDEResults><events>'+('<event/>'*5001)+'</events></MDEResults>')}
$old=Open-Sensor ([IO.File]::ReadAllText($entry.JsonReport))
$source=$old.SupportBundle.Files[0]
Check-Sensor ($old.SupportBundle.Components.Count -eq 0 -and $source.Status -eq 'Truncated' -and
    !$source.ComponentLimited -and $old.SupportBundle.SensorIdentity.Checks.Count -eq 1 -and
    $old.SupportBundle.SensorIdentity.Checks[0].Outcome -ceq 'Missing') 'events-only limit'
$source.PSObject.Properties.Remove('ComponentLimited')
foreach ($row in $old.SupportBundle.SensorIdentity.Readings) {$row.State='Unavailable'}
$old.SupportBundle.SensorIdentity.Checks[0].Outcome='Incomplete'
$original=$old | ConvertTo-Json -Depth 40 -Compress
$legacy=Open-Sensor $original
Check-Sensor ($legacy.SupportBundle.Findings.Count -eq 5000) 'older unversioned readings remain unavailable'
[IO.File]::WriteAllText((Join-Path $OutputRoot 'sensor-legacy-events.json'),$original)
$old.SupportBundle.Findings=@($old.SupportBundle.Findings[0..4998])
$caught=$false
try { $null=Open-Sensor ($old|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*sensor identity*' }
Check-Sensor $caught 'legacy limit still requires a full selection'
$manyXml='<MDEResults><EDRCompInfo><OrgId>private-first</OrgId>'+('<Service>Running</Service>'*4999)+'<OrgId>private-other</OrgId></EDRCompInfo></MDEResults>'
$entry=Save-Sensor 'many-components' @{$current=$ok;$analyzer=$manyXml}
$full=(Open-Sensor ([IO.File]::ReadAllText($entry.JsonReport))).SupportBundle
Check-Sensor ($full.Components.Count -eq 5000 -and (Outcome $full.SensorIdentity 'Organisation' 'Current' 'Analyzer') -ceq 'Incomplete') 'unread later components prevent certainty'
Copy-Item -LiteralPath $entry.JsonReport -Destination (Join-Path $OutputRoot 'sensor-limited-components.json') -Force
Copy-Item -LiteralPath $example.JsonReport -Destination (Join-Path $OutputRoot 'sensor-identity.json') -Force
Copy-Item -LiteralPath $example.HtmlReport -Destination (Join-Path $OutputRoot 'sensor-identity.html') -Force
Write-Host "[PASS] $($checks.Count) saved sensor identity and comparison checks."
