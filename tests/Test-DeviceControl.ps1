#Requires -Version 5.1
# Offline examples. No device or account lookup, and no policy writes.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Confirm-Device([bool]$Pass,[string]$Test) {
    if (-not $Pass) {throw "Device policy failed for $Test"}
    $script:checks++
}
$root=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('device-'+[guid]::NewGuid().ToString('N')))).FullName
$cab=[IO.Directory]::CreateDirectory((Join-Path $root 'input')).FullName
$groupPath=Join-Path $root 'groups.xml'
$rulePath=Join-Path $root 'rules.xml'
$log=Join-Path $cab 'MPOperationalEvents.txt'
$groups=@'
<PolicyGroups>
  <Group Id="{11111111-1111-4111-8111-111111111111}" Type="Device"><Name>Storage</Name><MatchType>MatchAny</MatchType>
    <DescriptorIdList><PrimaryId>RemovableMediaDevices</PrimaryId><PrimaryId>CdRomDevices</PrimaryId></DescriptorIdList></Group>
  <Group Id="22222222-2222-4222-8222-222222222222"><Name>Example product</Name><MatchType>MatchAll</MatchType>
    <DescriptorIdList><VID_PID>34AB_12*</VID_PID><SerialNumberId>TEST-01</SerialNumberId></DescriptorIdList></Group>
  <Group Id="33333333-3333-4333-8333-333333333333"><Name>Review exception</Name><MatchType>MatchAny</MatchType>
    <DescriptorIdList><InstancePathId>USB\TRAINING&amp;ID=42</InstancePathId></DescriptorIdList></Group>
  <Group Id="44444444-4444-4444-8444-444444444444" Type="File" MatchType="MatchAny">
    <DescriptorIdList><PathId>*.example</PathId></DescriptorIdList></Group>
</PolicyGroups>
'@
$rules=@'
<PolicyRules>
  <PolicyRule Id="{aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa}"><Name>Storage rule &amp; &lt;/script&gt;</Name>
    <IncludedIdList><GroupId>{11111111-1111-4111-8111-111111111111}</GroupId><GroupId>{22222222-2222-4222-8222-222222222222}</GroupId></IncludedIdList>
    <ExcludedIdList><GroupId>{33333333-3333-4333-8333-333333333333}</GroupId></ExcludedIdList>
    <Entry Id="{bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb}"><Type>Deny</Type><AccessMask>19</AccessMask><Options>0</Options>
      <ComputerSid>S-1-5-21-1-2-3-123</ComputerSid><Sid>S-1-5-21-1-2-3-456</Sid>
      <Parameters MatchType="MatchAll"><File MatchType="MatchAny"><GroupId>{44444444-4444-4444-8444-444444444444}</GroupId></File></Parameters></Entry>
    <Entry Id="{cccccccc-cccc-4ccc-8ccc-cccccccccccc}"><Type>AuditDenied</Type><AccessMask>64</AccessMask><Options>2</Options></Entry>
  </PolicyRule>
  <PolicyRule Id="{dddddddd-dddd-4ddd-8ddd-dddddddddddd}"><Name>Unresolved target</Name>
    <IncludedIdList><GroupId>{99999999-9999-4999-8999-999999999999}</GroupId></IncludedIdList>
    <Entry Id="{eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee}"><Type>Allow</Type><AccessMask>128</AccessMask></Entry>
  </PolicyRule>
</PolicyRules>
'@
[IO.File]::WriteAllText($rulePath,$rules)
[IO.File]::WriteAllText($groupPath,$groups.Replace('PolicyGroups','Groups'))
$opts=@{Format='DeviceControl';OutputPath=$root;Path=$rulePath;GroupPath=$groupPath}
$report=Import-MsDefenderPolicy @opts
$model=Get-Content -LiteralPath $report.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
$dc=$model.Endpoint.DeviceControlPolicy
Confirm-Device ($dc.Sources.Count -eq 2 -and $dc.Rules.Count -eq 2 -and $dc.Groups.Count -eq 4 -and $dc.Descriptors.Count -eq 6 -and $dc.Entries.Count -eq 3) 'rules and groups from separate files'
Confirm-Device ($dc.Sources[0].SourceHash -eq (Get-FileHash -LiteralPath $rulePath).Hash -and $dc.Groups[0].SourceHash -eq (Get-FileHash -LiteralPath $groupPath).Hash) 'exact input hashes'
Confirm-Device ($null -eq $dc.Groups[-1].Name -and $null -eq $dc.Entries[1].Sid -and $null -eq $dc.Entries[2].Options) 'missing optional fields remain null on every PowerShell version'
Confirm-Device ($dc.Groups[-1].Type -eq 'File' -and $dc.Groups[-1].MatchType -eq 'MatchAny') 'parameter group match attribute'
Confirm-Device ($dc.Rules[0].Included.Count -eq 2 -and $dc.Rules[0].Excluded.Count -eq 1 -and $dc.Rules[0].Unresolved.Count -eq 0) 'conjunction and exclusion kept distinct'
Confirm-Device ($dc.Rules[1].Unresolved.Count -eq 1 -and $dc.MissingGroups -eq 1) 'unresolved group remains visible'
$entry=$dc.Entries[0]
Confirm-Device ($entry.AccessMask -eq 19 -and ($entry.Operations -join ',') -eq 'Disk read,Disk write,File write') 'bit mask decoded independently'
Confirm-Device ($entry.Action -eq 'Deny' -and $entry.Sid -like '*456' -and $entry.ComputerSid -like '*123' -and
    $entry.ParameterGroups.Count -eq 1 -and $entry.Restricted -and $entry.Order -eq 1) 'user, device and parameter conditions'
Confirm-Device ($dc.Entries[1].Action -eq 'AuditDenied' -and $dc.Entries[1].Order -eq 2 -and $dc.Entries[1].Operations[0] -eq 'Print') 'separate notification and enforcement'
Confirm-Device ($dc.Entries[2].UnknownBits -eq 128 -and $dc.Entries[2].Operations.Count -eq 0) 'unknown mask bits not reinterpreted'
Confirm-Device (-not $dc.DefaultEnforcement -and -not $dc.Verdict -and -not [IO.File]::ReadAllText($report.HtmlReport).Contains('Storage rule & </script>')) 'no implied default or access verdict and safe embedding'
Copy-Item -LiteralPath $report.HtmlReport -Destination (Join-Path $OutputRoot 'device-policy.html') -Force
[IO.File]::WriteAllText($groupPath,$groups.Replace('MatchAll','MatchExcludeAll'))
$alternative=Import-MsDefenderPolicy @opts
Copy-Item -LiteralPath $alternative.HtmlReport -Destination (Join-Path $OutputRoot 'device-exclude.html') -Force
# Both comparisons use real imports of local synthetic XML. Change a field in
# each policy section, keep the same identities, and vary the source hashes.
$newRules=$rules.Replace('<Type>Deny</Type>','<Type>AuditAllowed</Type>').Replace('<AccessMask>19','<AccessMask>17')
$newRules=$newRules.Replace('<GroupId>{22222222-2222-4222-8222-222222222222}</GroupId>','')
$newGroups=$groups.Replace('TEST-01','TEST-02').Replace('Review exception','Reviewed exception').Replace('CdRomDevices','WpdDevices')
[IO.File]::WriteAllText($rulePath,$newRules)
[IO.File]::WriteAllText($groupPath,$newGroups)
$changed=Import-MsDefenderPolicy @opts
$separate=Import-MsDefenderPolicy -Format DeviceControl -Path $rulePath -OutputPath $root
$compareDir=Join-Path $root 'compare'
& (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $report.JsonReport -CurrentReport $changed.JsonReport -OutputPath $compareDir -NoOpenReport 6>$null
$comparisonFile=(Get-ChildItem -LiteralPath $compareDir -Filter '*.json').FullName
$comparison=Get-Content -LiteralPath $comparisonFile -Raw -Encoding UTF8|ConvertFrom-Json
$updates=$comparison.ConfigurationReview.Changes
Confirm-Device ($updates.Count -eq 6 -and $comparison.CABIntelligenceChanges.Count -eq 0) 'six policy changes without file churn'
Confirm-Device (($updates|Where-Object Setting -eq 'Action').Current -eq '"AuditAllowed"' -and
    ($updates|Where-Object Setting -eq 'AccessMask').Baseline -eq '19') 'entry action and access mask'
Confirm-Device (($updates|Where-Object Setting -eq 'Included').Current -notmatch '22222222' -and
    ($updates|Where-Object Setting -eq 'Name').Area -eq 'Device groups') 'rule membership and group rename'
Confirm-Device (($updates|Where-Object Setting -eq 'PrimaryId').State -eq 'Value changed' -and
    ($updates|Where-Object Setting -eq 'SerialNumberId').Current -eq '"TEST-02"') 'multiple descriptors are set values rather than conflicting assignments'
[IO.File]::Copy([IO.Path]::ChangeExtension($comparisonFile,'html'),(Join-Path $OutputRoot 'device-compare-saved.html'),$true)
Export-MsDefenderDashboard -ReportPath $report.JsonReport,$changed.JsonReport -OutputPath (Join-Path $OutputRoot 'device-compare-pair.html') -Force | Out-Null
& (Get-Module MSDefender) {
    param($original,$second,$rulesOnly)
    $right=Read-DefenderReport $second
    $missing=Get-DefenderConfigurationReview $original (Read-DefenderReport $rulesOnly)
    if (@($missing.Changes|Where-Object Area -in 'Device groups','Device descriptors').Count -or
        ($missing.Coverage|Where-Object Area -eq 'Device groups').Status -ne 'Baseline only') {throw 'Never infer absent groups from a rules-only file.'}
    $leftPolicy=$original.Endpoint.DeviceControlPolicy
    $dc=$right.Endpoint.DeviceControlPolicy
    $cab=[pscustomobject]@{CABIntelligence=@{DeviceControlPolicy=$dc}}
    $fromArchive=Get-DefenderConfigurationReview $original $cab
    if ($fromArchive.Changes.Count -ne 6) {throw 'CAB comparison must use the same policy fields.'}
    [array]::Reverse($leftPolicy.Rules[0].Included)
    [array]::Reverse($leftPolicy.Descriptors)
    $changed=Get-DefenderConfigurationReview $original $right
    if ($changed.Changes.Count -ne 6) {throw 'Reordering descriptor values must not produce new policy changes.'}
    $dc.DefaultEnforcement='DefaultDeny'
    $leftPolicy.DefaultEnforcement='DefaultAllow'
    $defaults=Get-DefenderConfigurationReview $original $right
    if (($defaults.Changes|Where-Object Setting -eq 'DefaultEnforcement').State -ne 'Value changed') {throw 'Missing default enforcement difference.'}
} $model $changed.JsonReport $separate.JsonReport
[IO.File]::WriteAllText($rulePath,$rules)
[IO.File]::WriteAllText($groupPath,$groups.Replace('PolicyGroups','Groups'))
$joined=$groups+[environment]::NewLine+$rules
foreach ($level in 0,1,2) {
    $escaped=$joined
    for ($i=0;$i -lt $level;$i++) { $escaped=[Net.WebUtility]::HtmlEncode($escaped) }
    [IO.File]::WriteAllText($log,('private-log-content'+[environment]::NewLine+'DefaultEnforcement: DefaultDeny'+[environment]::NewLine+$escaped),[Text.Encoding]::Unicode)
    $packed=Import-MsDefenderPolicy -Path $log -Format DeviceControl -OutputPath $root
    $doc=[IO.File]::ReadAllText($packed.JsonReport)
    $p=($doc|ConvertFrom-Json).Endpoint.DeviceControlPolicy
    Confirm-Device ($p.Groups.Count -eq 4 -and $p.Rules.Count -eq 2 -and $p.Entries.Count -eq 3 -and $p.DefaultEnforcement -eq 'DefaultDeny' -and
        $p.Descriptors[4].Value -eq 'USB\TRAINING&ID=42' -and $p.Sources[0].DecodingLayers -eq $level -and
        $doc -notmatch 'private-log-content') "raw or encoded XML layer $level"
}
$intel=Get-MsDefenderCabIntelligence -ExtractedDirectory $cab
Confirm-Device ($intel.DeviceControlPolicy.Groups.Count -eq 4 -and $intel.DeviceControlPolicy.Rules.Count -eq 2 -and $intel.DeviceControlPolicy.Sources[0].SourceFile -eq 'MPOperationalEvents.txt') 'automatic recognition in support logs'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$bundle=Join-Path $root 'device.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($cab,$bundle)
$package=Import-MsDefenderSupportBundle -Path $bundle -OutputPath $root
$z=Get-Content -LiteralPath $package.JsonReport -Raw -Encoding UTF8|ConvertFrom-Json
Confirm-Device ($z.CABIntelligence.DeviceControlPolicy.Entries.Count -eq 3 -and $z.CABIntelligence.DeviceControlPolicy.Sources[0].SourceHash -eq (Get-FileHash -LiteralPath $log).Hash) 'support bundle source'
Copy-Item -LiteralPath $package.HtmlReport -Destination (Join-Path $OutputRoot 'device-bundle.html') -Force
$worksheet=Export-MsDefenderWorkbook -ReportPath $report.JsonReport,$package.JsonReport -OutputPath (Join-Path $root 'device.xlsx')
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($worksheet.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try {$names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name)} finally {$reader.Dispose()}
    foreach ($n in 'DeviceSources','DeviceGroups','DeviceDescriptors','DeviceRules','DeviceEntries') {
        Confirm-Device ($names -contains $n) "$n worksheet"
    }
} finally {$zip.Dispose()}
$partial=Import-MsDefenderPolicy -Format DeviceControl -Path $rulePath -OutputPath $root
$unresolved=(Get-Content -LiteralPath $partial.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json).Endpoint.DeviceControlPolicy
Confirm-Device ($unresolved.MissingGroups -eq 5 -and $unresolved.Groups.Count -eq 0) 'missing groups including parameters'
foreach ($invalid in @(
    'text without a known policy'
    ($groups+$rules+$groups.Replace('TEST-01','TEST-02'))
    ('<!DOCTYPE x [<!ENTITY fail "bad">]>'+$groups)
    ([Net.WebUtility]::HtmlEncode('<!DOCTYPE x [<!ENTITY fail "bad">]>'+$groups))
    $groups.Replace('22222222-2222-4222-8222-222222222222','11111111-1111-4111-8111-111111111111')
    $rules.Replace('19</AccessMask>','-1</AccessMask>')
    $rules.Replace('19</AccessMask>','1</AccessMask><AccessMask>3</AccessMask>')
    $rules.Replace('99999999-9999-4999-8999-999999999999','not-a-guid')
    $rules.Replace('</PolicyRules>','')
    ('<PolicyGroups>'+('<a>'*30)+('</a>'*30)+'</PolicyGroups>')
)) {
    [IO.File]::WriteAllText($log,$invalid)
    $refused=$false
    try {Import-MsDefenderPolicy -Path $log -Format DeviceControl -OutputPath $root | Out-Null}
    catch {
        $refused=$_.Exception.Message -match 'device (policy|group identifier|access mask)|policy identifier'
        if (!$refused) {throw}
    }
    Confirm-Device $refused 'invalid input cannot yield an apparent match'
    [IO.File]::Open($log,'Open','ReadWrite','None').Dispose()
}
[IO.File]::WriteAllText($log,$groups+$rules+$groups.Replace('TEST-01','TEST-02'))
$ambiguous=Get-MsDefenderCabIntelligence -ExtractedDirectory $cab
Confirm-Device (-not $ambiguous.DeviceControlPolicy -and $ambiguous.Findings.FindingId -contains 'DeviceControl.UnresolvedPolicy') 'ambiguous operational snapshots withheld'
# One snapshot with ordered entries, overlapping bit masks, different
# parameter scopes and a recorded default. No user or device lookup.
$access=@'
DefaultEnforcement = DefaultDeny
<Groups>
  <Group Id="11111111-1111-4111-8111-111111111111"><Name>USB family</Name><MatchType>MatchAll</MatchType>
    <DescriptorIdList><PrimaryId>RemovableMediaDevices</PrimaryId><VID_PID>0751_</VID_PID></DescriptorIdList></Group>
  <Group Id="22222222-2222-4222-8222-222222222222"><Name>Product</Name><MatchType>MatchAny</MatchType>
    <DescriptorIdList><VID_PID>_55E0</VID_PID></DescriptorIdList></Group>
  <Group Id="33333333-3333-4333-8333-333333333333"><Name>Exception</Name><MatchType>MatchAny</MatchType>
    <DescriptorIdList><PID>9999</PID></DescriptorIdList></Group>
  <Group Id="44444444-4444-4444-8444-444444444444" Type="File" MatchType="MatchAny">
    <Name>Training file</Name><DescriptorIdList><PathId>*.example</PathId></DescriptorIdList></Group>
  <Group Id="55555555-5555-4555-8555-555555555555" Type="Network" MatchType="MatchAll">
    <Name>Public training network</Name><DescriptorIdList><NameId>Lab*</NameId><NetworkCategoryId>Public</NetworkCategoryId></DescriptorIdList></Group>
  <Group Id="66666666-6666-4666-8666-666666666666"><Name>Printer</Name><MatchType>MatchAll</MatchType>
    <DescriptorIdList><PrimaryId>PrinterDevices</PrimaryId><PrinterConnectionId>Network</PrinterConnectionId></DescriptorIdList></Group>
  <Group Id="77777777-7777-4777-8777-777777777777" Type="PrintJob" MatchType="MatchAny">
    <DescriptorIdList><PrintDocumentNameId>*.pdf</PrintDocumentNameId></DescriptorIdList></Group>
  <Group Id="88888888-8888-4888-8888-888888888888" Type="VPNConnection" MatchType="MatchAll">
    <DescriptorIdList><NameId>Mock VPN</NameId><VPNConnectionStatusId>Connected</VPNConnectionStatusId></DescriptorIdList></Group>
  <Group Id="99999999-9999-4999-8999-999999999999"><Name>Encrypted sample</Name><MatchType>MatchAll</MatchType>
    <DescriptorIdList><VID>0751</VID><DeviceEncryptionStateId>BitlockerEncrypted</DeviceEncryptionStateId></DescriptorIdList></Group>
</Groups>
<Rules>
  <Rule Id="10000000-1111-4111-8111-111111111111"><Name>Example storage</Name>
    <IncludedIdList><GroupId>{11111111-1111-4111-8111-111111111111}</GroupId></IncludedIdList>
    <ExcludedIdList><GroupId>{33333333-3333-4333-8333-333333333333}</GroupId></ExcludedIdList>
    <Entry Id="01000000-1111-4111-8111-111111111111"><Type>Allow</Type><AccessMask>9</AccessMask></Entry>
    <Entry Id="02000000-1111-4111-8111-111111111111"><Type>Deny</Type><AccessMask>11</AccessMask><Options>4</Options></Entry>
    <Entry Id="03000000-1111-4111-8111-111111111111"><Type>AuditDenied</Type><AccessMask>2</AccessMask><Options>3</Options></Entry>
    <Entry Id="04000000-1111-4111-8111-111111111111"><Type>AuditAllowed</Type><AccessMask>9</AccessMask><Options>2</Options></Entry>
    <Entry Id="05000000-1111-4111-8111-111111111111"><Type>Deny</Type><AccessMask>16</AccessMask>
      <Sid>S-1-5-21-1-2-3-444</Sid><ComputerSid>aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa</ComputerSid>
      <Parameters MatchType="MatchAll">
        <Network MatchType="MatchAny"><GroupId>{ 55555555-5555-4555-8555-555555555555 }</GroupId></Network>
        <File MatchType="MatchAny"><GroupId>44444444-4444-4444-8444-444444444444</GroupId></File>
      </Parameters></Entry>
    <Entry Id="06000000-1111-4111-8111-111111111111"><Type>Allow</Type><AccessMask>16</AccessMask></Entry>
  </Rule>
  <Rule Id="20000000-1111-4111-8111-111111111111"><Name>Overlapping rights</Name>
    <IncludedIdList><GroupId>22222222-2222-4222-8222-222222222222</GroupId></IncludedIdList>
    <Entry Id="07000000-1111-4111-8111-111111111111"><Type>Allow</Type><AccessMask>6</AccessMask></Entry>
  </Rule>
  <Rule Id="30000000-1111-4111-8111-111111111111"><Name>Network printer</Name>
    <IncludedIdList><GroupId>66666666-6666-4666-8666-666666666666</GroupId></IncludedIdList>
    <Entry Id="08000000-1111-4111-8111-111111111111"><Type>Allow</Type><AccessMask>64</AccessMask>
      <Parameters MatchType="MatchAny">
        <PrintJob MatchType="MatchAny"><GroupId>77777777-7777-4777-8777-777777777777</GroupId></PrintJob>
        <VPNConnection><GroupId>88888888-8888-4888-8888-888888888888</GroupId></VPNConnection>
      </Parameters></Entry>
  </Rule>
  <Rule Id="40000000-1111-4111-8111-111111111111"><Name>Encrypted media</Name>
    <IncludedIdList><GroupId>99999999-9999-4999-8999-999999999999</GroupId></IncludedIdList>
    <Entry Id="09000000-1111-4111-8111-111111111111"><Type>Allow</Type><AccessMask>32</AccessMask></Entry>
  </Rule>
</Rules>
'@
$accessLog=Join-Path $root 'policy.txt'
[IO.File]::WriteAllText($accessLog,$access)
$preview=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
$accessText=[IO.File]::ReadAllText($preview.JsonReport)
$example=($accessText|ConvertFrom-Json).Endpoint.DeviceControlPolicy
Confirm-Device ($example.AccessModel -eq 1 -and $example.Rules.Count -eq 4 -and $example.Groups.Count -eq 9 -and $example.Entries.Count -eq 9 -and $example.Unparsed -eq 0) 'alternate container and descriptor families'
Confirm-Device ($example.Conditions.Count -eq 4 -and $example.Conditions[0].Type -ceq 'Network' -and $example.Conditions[0].GroupIds[0] -ceq '55555555-5555-4555-8555-555555555555') 'typed condition block with padded reference'
Confirm-Device ($example.Entries[4].ConditionMode -ceq 'MatchAll' -and $example.Entries[4].ConditionCount -eq 2 -and $example.Entries[4].EntryKnown -and $example.Entries[7].ConditionMode -ceq 'MatchAny') 'parameter relationship retained'
Confirm-Device ($example.Conditions[3].MatchType -ceq 'MatchAny' -and $example.Conditions[3].Type -ceq 'VPNConnection') 'one group does not require connective'
Confirm-Device ($example.Descriptors[-1].Supported -and $example.Descriptors[-1].Property -ceq 'DeviceEncryptionStateId') 'encryption descriptor'
foreach($kind in 'Json','Html') {
    Copy-Item -LiteralPath $preview.($kind+'Report') -Destination (Join-Path $OutputRoot ('device-access.'+$kind.ToLowerInvariant())) -Force
}
$module=Get-Module MSDefender
$null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved device policy' } $accessText
foreach ($bad in 'order','mask','unknown','operation','entry','identity','parameter','condition','scope','falseMode','wrongType',
    'extra','references','source','document','digest','descriptor','missing','group','empty','default','known','rows','property','action','badFlag','zero','downgrade','badSid','orphan','kind','origin') {
    $old=ConvertFrom-Json -InputObject $accessText
    $v=$old.Endpoint.DeviceControlPolicy
    switch ($bad) {
        downgrade { $v.PSObject.Properties.Remove('AccessModel');$v.Entries[1].AccessMask=4 }
        badSid { $v.Entries[4].Sid='S-1-5-4294967296' }
        orphan { $v.Sources[0].GroupCount=2 }
        kind { $v.Conditions[0].Type='File' }
        origin { $v.Sources[0].RuleDocument=$false }
        order { $v.Entries[1].Order=1 }
        mask { $v.Entries[1].AccessMask=4 }
        unknown { $v.Entries[1].UnknownBits=128 }
        operation { $v.Entries[1].Operations[0]='Print' }
        entry { $v.Entries[1].EntryId=$v.Entries[0].EntryId }
        identity { $v.Entries[4].Restricted=$false }
        parameter { $v.Conditions[1].GroupIds[0]=$v.Groups[0].GroupId }
        condition { $v.Conditions=$v.Conditions[0..2] }
        scope { $v.Rules[1].Included=@() }
        falseMode { $v.Entries[4].ConditionMode='All' }
        wrongType { $v.Conditions[0].Type='Unknown' }
        extra { $v.Entries+=$v.Entries[0] }
        references { $v.Rules[1].Excluded=@('42') }
        source { $v.Rules[1].SourceFile='mismatch.txt' }
        document { $v.Sources[0].Documents=0 }
        digest { $v.Sources[0].SourceHash='A'*64 }
        descriptor { $v.Descriptors=$v.Descriptors[0..3] }
        missing { $v.MissingGroups=10 }
        group { $v.Descriptors[2].GroupId=$v.Groups[0].GroupId }
        empty { $v.Descriptors[2].Value='' }
        default { $v.DefaultEnforcement='DefaultAllow' }
        known { $v.Groups[1].MatchType='n/a' }
        rows { $v.Rules[1].Entries=0 }
        property { $v.Descriptors[-1].Value='invalid' }
        action { $v.Entries[4].Action='Approve' }
        badFlag { $v.Entries[0].EntryKnown='true' }
        zero { $v.Entries[0].AccessMask=0;$v.Entries[0].Operations=@() }
    }
    $rejected=$false
    try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved device policy' } ($old|ConvertTo-Json -Depth 20) }
    catch { $rejected=$_.Exception.Message -like 'Invalid device policy*' }
    Confirm-Device $rejected "reject altered $bad"
}
foreach ($evidence in '8','16') {
    [IO.File]::WriteAllText($accessLog,$access.Replace('<Type>Allow</Type><AccessMask>9</AccessMask>',"<Type>Allow</Type><AccessMask>18</AccessMask><Options>$evidence</Options>"))
    $snapshot=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
    $model=& $module {param($p) Read-DefenderReport $p} $snapshot.JsonReport
    $v=$model.Endpoint.DeviceControlPolicy
    Confirm-Device ($v.Unparsed -eq 0 -and $v.Entries[0].EntryKnown -and $v.Entries[0].Options -ceq $evidence) "Allow with file evidence option $evidence"
}
Copy-Item -LiteralPath $snapshot.HtmlReport -Destination (Join-Path $OutputRoot 'device-evidence.html') -Force
$unknowns=@(
    $access.Replace('<Type>Deny</Type><AccessMask>11</AccessMask><Options>4</Options>','<Type>Deny</Type><AccessMask>11</AccessMask><Options>8</Options>')
    $access.Replace('<Type>AuditAllowed</Type><AccessMask>9</AccessMask><Options>2</Options>','<Type>AuditAllowed</Type><AccessMask>9</AccessMask><Options>8</Options>')
    $access.Replace('<VID>0751','<VID>XYZ1')
    $access.Replace('<Network MatchType="MatchAny">','<Network MatchType="Other">')
    $access.Replace('<Sid>S-1-5-21-1-2-3-444</Sid>','<Sid/>')
    $access.Replace('<AccessMask>9</AccessMask>','<AccessMask>129</AccessMask>')
    $access.Replace('<Options>4</Options>','<Options>7</Options>')
    $access.Replace('<AccessMask>16</AccessMask>','<AccessMask>16</AccessMask><Unexpected/>')
    $access.Replace('<AccessMask>6</AccessMask>','<AccessMask Flag="x">6</AccessMask>')
    $access.Replace('<PrimaryId>RemovableMediaDevices','<PrimaryId>unknown')
    $access.Replace('<Type>Allow</Type>','<Type>Other</Type>')
    $access.Replace('<VID_PID>0751_','<VID_PID>075_')
    $access.Replace('<Rule Id="100','<Rule Action="ignored" Id="100')
    ('DefaultEnforcement=DefaultAllow'+[Environment]::NewLine+$access)
)
foreach ($unknown in $unknowns) {
    [IO.File]::WriteAllText($accessLog,$unknown)
    $snapshot=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
    $model=& $module {param($p) Read-DefenderReport $p} $snapshot.JsonReport
    Confirm-Device ($model.Endpoint.DeviceControlPolicy.Unparsed -gt 0) 'unrecognised or ambiguous fields stay visible'
}
$null=Export-MsDefenderWorkbook -ReportPath $preview.JsonReport -OutputPath (Join-Path $root 'conditions.xlsx')
foreach($extra in '<Rules/>','<Rules />','<PolicyGroups/>','<Groups></Groups>') {
    [IO.File]::WriteAllText($accessLog,($access+[Environment]::NewLine+$extra))
    $refused=$false
    try {Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root|Out-Null} catch {$refused=$_.Exception.Message -like 'Multiple device policy snapshots*'}
    Confirm-Device $refused 'contradictory empty snapshot rejected'
}
[IO.File]::WriteAllText($accessLog,('<Groups/>'+$access.Substring($access.IndexOf('<Rules>'))))
$empty=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
$model=& $module {param($p) Read-DefenderReport $p} $empty.JsonReport
Confirm-Device ($model.Endpoint.DeviceControlPolicy.GroupsCollected -and -not $model.Endpoint.DeviceControlPolicy.Groups.Count) 'real empty group document is distinguishable'
$old=Get-Content -LiteralPath $partial.JsonReport -Raw -Encoding utf8|ConvertFrom-Json
$old.Endpoint.DeviceControlPolicy.GroupsCollected=$true
$refused=$false
try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved device policy' } ($old|ConvertTo-Json -Depth 20) }
catch { $refused=$_.Exception.Message -like 'Invalid device policy*' }
Confirm-Device $refused 'cannot invent missing group document'
# Marker removal never downgrades a new policy graph. A legacy graph without
# any of these additions still reopens and compares the shared fields.
$legacy=ConvertFrom-Json -InputObject $accessText
$d=$legacy.Endpoint.DeviceControlPolicy
$d.PSObject.Properties.Remove('AccessModel')
$d.PSObject.Properties.Remove('Conditions')
foreach ($row in $d.Sources) {
    foreach ($field in 'ReportedDefault','DefaultConflict','RuleDocument','GroupDocument','RuleCount','GroupCount') { $row.PSObject.Properties.Remove($field) }
}
foreach ($row in $d.Entries) {
    foreach ($field in 'EntryKnown','ConditionCount','ConditionMode') { $row.PSObject.Properties.Remove($field) }
}
$legacy=& $module { param($text) ConvertFrom-DefenderReportJson $text 'legacy device policy' } ($legacy|ConvertTo-Json -Depth 20)
$equivalent=& $module { param($a,$b) Get-DefenderConfigurationReview $a (Read-DefenderReport $b) } $legacy $preview.JsonReport
Confirm-Device ($equivalent.Changes.Count -eq 0) 'legacy data lacks condition coverage without implying an entry change'
$unknownRef=$access.Replace('<File MatchType="MatchAny"><GroupId>44444444-4444-4444-8444-444444444444','<File MatchType="MatchAny"><GroupId>55555555-5555-4555-8555-555555555555')
[IO.File]::WriteAllText($accessLog,$unknownRef)
$inconsistent=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
$old=& $module {param($p) Read-DefenderReport $p} $inconsistent.JsonReport
$v=$old.Endpoint.DeviceControlPolicy
Confirm-Device ($v.Unparsed -eq 1 -and -not $v.Entries[4].EntryKnown -and -not $v.Conditions[1].Supported) 'mismatched group type prevents projection'
$v.Conditions[0].GroupIds[0]='12345678-4321-4321-8321-000000000001'
$refused=$false
try { $null=& $module { param($text) ConvertFrom-DefenderReportJson $text 'saved device policy' } ($old|ConvertTo-Json -Depth 20) }
catch { $refused=$_.Exception.Message -like 'Invalid device policy*' }
Confirm-Device $refused 'parameter references remain bound on incomplete entry'
foreach ($invalid in 'S-1-5-4294967296','S-1-281474976710656-1','S-1-5-000000000000000000001','00000000-0000-0000-0000-000000000000') {
    [IO.File]::WriteAllText($accessLog,$access.Replace('S-1-5-21-1-2-3-444',$invalid))
    $inconsistent=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
    $old=& $module {param($p) Read-DefenderReport $p} $inconsistent.JsonReport
    Confirm-Device (-not $old.Endpoint.DeviceControlPolicy.Entries[4].EntryKnown) 'invalid SID or object ID must remain unknown'
}
$dateName='2026-01-02T03:04:05.0010000Z'
[IO.File]::WriteAllText($accessLog,$access.Replace('Lab*',$dateName).Replace('Example storage',$dateName))
$dated=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
$old=& $module {param($p) Read-DefenderReport $p} $dated.JsonReport
$v=$old.Endpoint.DeviceControlPolicy
Confirm-Device ($v.Rules[0].Name -is [string] -and $v.Rules[0].Name -ceq $dateName -and
    $v.Descriptors[5].Value -is [string] -and $v.Descriptors[5].Value -ceq $dateName) 'ISO-shaped names remain exact strings'
# A known matching audit can accompany the reported default. An audit for
# the opposite outcome does not become applicable because it has a condition.
$auditXml=$access.Replace('<Type>AuditDenied</Type><AccessMask>2</AccessMask><Options>3</Options>',
    '<Type>AuditDenied</Type><AccessMask>4</AccessMask><Options>2</Options>').Replace(
    '<Type>AuditAllowed</Type><AccessMask>9</AccessMask>',
    '<Type>AuditAllowed</Type><Sid>S-1-5-21-1-2-3-444</Sid><AccessMask>4</AccessMask>')
[IO.File]::WriteAllText($accessLog,$auditXml)
$audited=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
Copy-Item -LiteralPath $audited.HtmlReport -Destination (Join-Path $OutputRoot 'device-default.html') -Force
$damagedPath=Join-Path $root 'malformed.json'
foreach ($mutation in 'EntryRule','EmptyEntry','PartEntry','PartRule','GroupKey','ParentKey','MaskArray','Subject','ModeArray','ActionCase','Origin','DigestArray') {
    $old=ConvertFrom-Json -InputObject $accessText
    $v=$old.Endpoint.DeviceControlPolicy
    switch ($mutation) {
        EntryRule { $v.Entries[0].RuleId=@() }
        EmptyEntry { $v.Entries[0].EntryId=@() }
        PartEntry { $v.Conditions[0].EntryId=@($v.Entries[4].EntryId) }
        PartRule { $v.Conditions[0].RuleId=@() }
        GroupKey { $v.Descriptors[0].GroupId=$v.Groups[0].GroupId.ToUpperInvariant().Replace('1111','aaaa') }
        ParentKey { $v.Descriptors[0].GroupId=@($v.Groups[0].GroupId) }
        MaskArray { $v.Entries[2].Operations[0]=@('Disk write') }
        Subject { $v.Entries[4].Sid=@() }
        ModeArray { $v.Conditions[0].MatchType=@('MatchAny') }
        ActionCase { $v.Entries[0].Action=@('Allow') }
        Origin { $old.ReportMetadata.SourceSha256=@() }
        DigestArray { $v.Entries[0].SourceHash=$v.Sources[0].SourceHash.ToLowerInvariant() }
    }
    [IO.File]::WriteAllText($damagedPath,($old|ConvertTo-Json -Depth 20))
    $refused=$false
    try { $null=Export-MsDefenderDashboard -ReportPath $damagedPath -OutputPath (Join-Path $root 'malformed.html') -Force }
    catch { $refused=$_.Exception.Message -like 'Invalid device policy*' }
    Confirm-Device $refused "invalid keys do not reach dashboard $mutation"
}
$blank=@'
DefaultEnforcement=DefaultDeny
<Groups><Group Id="{11111111-1111-4111-8111-111111111111}" MatchType="MatchAny">
  <DescriptorIdList><VID>34AB</VID></DescriptorIdList>
</Group></Groups>
<Rules/>
'@
[IO.File]::WriteAllText($accessLog,$blank)
$empty=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
$model=& $module {param($p) Read-DefenderReport $p} $empty.JsonReport
Confirm-Device ($model.Endpoint.DeviceControlPolicy.RulesCollected -and -not $model.Endpoint.DeviceControlPolicy.Entries.Count) 'valid empty rule set still has an applicable default'
Copy-Item -LiteralPath $empty.HtmlReport -Destination (Join-Path $OutputRoot 'device-blank.html') -Force
[IO.File]::WriteAllText($accessLog,$joined.Replace('InstancePathId','HardwareId'))
$hardware=Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root
Copy-Item -LiteralPath $hardware.HtmlReport -Destination (Join-Path $OutputRoot 'device-hardware.html') -Force
foreach ($large in $blank.Replace('MatchAny',('a'*2049)),$blank.Replace('MatchType=',('Type="'+('b'*2049)+'" MatchType='))) {
    [IO.File]::WriteAllText($accessLog,$large)
    $refused=$false
    try {Import-MsDefenderPolicy -Format DeviceControl -Path $accessLog -OutputPath $root|Out-Null} catch {$refused=$_.Exception.Message -like 'Device group attribute limit*'}
    Confirm-Device $refused 'oversized attributes rejected on input'
}
Write-Host "[PASS] $checks device control scope, masks, referenced groups and offline import checks."
