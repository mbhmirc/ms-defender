#Requires -Version 5.1
# Synthetic cabinet member, no live preferences, collection or registry access.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (!$OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('origins-'+[guid]::NewGuid().ToString('N')))).FullName
$src=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=[Collections.Generic.List[string]]::new()
function Check-Origin([bool]$Pass,[string]$Name) {
    if (!$Pass) {throw "Saved configuration origins failed for $Name"}
    $checks.Add($Name)
}
function Read-OriginReport([string]$Text) {
    & $module { param($json) ConvertFrom-DefenderReportJson $json 'setting origins' } $Text
}
$config=Join-Path $src 'MPSupportEffectiveConfig.json'
$example=@'
{
  "settings": [
    {"settingName":"ExampleMode","mdmName":"ExampleCsp","val":1,"org":"Origin_Default","configuredBy":"Origin_Default",
     "pol":[{"org":"Origin_Default","val":1},{"org":"Origin_MDM","val":0,"proc":"private-caller.exe"}],
     "tr":["Origin_Default","Flag_FromConfig","Info_Mode","private-token"],"impactedBy":"ExampleMode","mdmFlipValue":true},
    {"settingName":"LateSetting","key":"ExampleKey","val":false,"configuredBy":"Origin_MDM","org":"Origin_Test",
     "impactedBy":"examplecsp","pol":[{"org":"Origin_MDM","val":false},{"org":"Origin_MDM","val":0}],
     "mdmFlipValue":false,"tr":[]},
    {"settingName":"PrivateSetting","val":"private-secret","pol":[{"org":"not-for-display","val":"private-secret"}],
     "impactedBy":"unlinked-private","org":"private-location","tr":"private-note"},
    {"settingName":"Paths","key":"Exclusions","mdmName":"ExcludedPaths","val":[{"path":"D:\\Sample","configuredBy":"Entry owner"}],
     "org":"Origin_Default","configuredBy":"List label","pol":[{"org":"Origin_One","val":["D:\\Sample"]},{"org":"Origin_Two","val":["D:\\private-other"]}]},
    {"settingName":"SettingB","key":"Local","val":1,"impactedBy":"ExampleMode"},
    {"val":"ignored-row"},
    {"settingName":"SettingB","key":"Policy","val":2,"impactedBy":"SettingB"},
    {"settingName":"TextNumeric","val":"1","pol":[{"org":"Origin_B","val":"1"},{"org":"Origin_C","val":"02"}]},
    {"settingName":"InvalidLabels","val":0,"pol":[null,{"org":{"secret":"private-org"},"proc":null,"val":{}}],
      "tr":[null,12,"Origin_A","Flag_B","Info_Sample"],"mdmFlipValue":1,"impactedBy":["ExampleMode"]},
    {"settingName":"UnsupportedShape","val":true,"pol":"private-string","tr":null,"org":false},
    {"settingName":"NoPolicies","val":null,"pol":[],"tr":["Origin_Default","Origin_Default"]},
    {"settingName":"LargeNumeric","val":0,"pol":[{"org":"Origin_Synthetic","val":9007199254740992}]}
  ]
}
'@
[IO.File]::WriteAllText($config,$example)
$out=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'reports')
$text=[IO.File]::ReadAllText($out.JsonReport)
$report=Read-OriginReport $text
$cab=$report.CABIntelligence
Check-Origin ([bool]$cab.PSObject.Properties['SettingOrigins']) 'new section'
$h=$cab.SettingOrigins
Check-Origin ($h.Format -ceq 'SettingOrigins/1' -and !$h.Limited -and $h.File -ceq 'MPSupportEffectiveConfig.json' -and
    $h.Sha256 -ceq (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash) 'source digest'
Check-Origin ($h.InputCount -eq 12 -and $h.Rows.Count -eq 11 -and $h.Policies.Count -eq 12 -and $h.Trace.Count -eq 11) 'all observed slots'
Check-Origin ($h.Rows[5].Record -eq 7 -and $h.Rows[5].SettingIndex -eq 6 -and $h.Rows[-1].Record -eq 12) 'stable source and projected row positions'
Check-Origin ($h.Rows[0].ImpactState -ceq 'Self reference' -and $h.Rows[0].ImpactIndex -eq 1 -and $h.Rows[0].MdmFlip -ceq 'True') 'self reference is distinct'
Check-Origin ($h.Rows[1].ImpactState -ceq 'Linked' -and $h.Rows[1].ImpactIndex -eq 1 -and $h.Rows[1].MdmFlip -ceq 'False') 'case-insensitive policy field link'
Check-Origin ($h.Rows[5].ImpactState -ceq 'Ambiguous' -and $null -eq $h.Rows[5].ImpactIndex) 'two scopes are not one match'
Check-Origin ($h.Rows[2].ImpactState -ceq 'Unresolved' -and $h.Rows[7].ImpactState -ceq 'Unresolved' -and $h.Rows[2].Origin -ceq 'Withheld') 'no unknown label copied'
Check-Origin ($h.Rows[0].OriginMatch -ceq 'Same' -and $h.Rows[1].OriginMatch -ceq 'Different' -and $h.Rows[2].OriginMatch -ceq 'Unavailable') 'compare org with configuredBy only'
Check-Origin ($h.Rows[0].PolicyCount -eq 2 -and $h.Rows[0].Different -eq 1 -and $h.Rows[0].Compared -eq 2) 'setting-level counters'
Check-Origin ($h.Policies[1].SettingIndex -eq 1 -and $h.Policies[1].Position -eq 2 -and $h.Policies[1].Comparison -ceq 'Different' -and
    $h.Policies[1].Origin -ceq 'Origin_MDM' -and $h.Policies[1].Value -ceq '0' -and $h.Policies[1].ProcessField) 'second policy entry with caller field'
Check-Origin ($h.Policies[2].Comparison -eq 'Same' -and $h.Policies[3].Comparison -eq 'Not comparable' -and $h.Rows[1].Compared -eq 1) 'false boolean is not the number zero'
Check-Origin ($h.Policies[4].Kind -eq 'Text omitted' -and $null -eq $h.Policies[4].Value -and $h.Policies[5].Kind -eq 'Array' -and
    $h.Policies[7].Kind -eq 'Literal' -and $h.Policies[7].Comparison -eq 'Same' -and $h.Policies[8].Comparison -eq 'Different') 'compare only supported values of one type'
Check-Origin ($h.Policies[-1].Kind -eq 'Unsupported' -and !$h.Policies[-1].Value) 'no unsafe JavaScript integer'
Check-Origin ($h.Rows[7].MdmFlip -eq 'Invalid' -and $h.Rows[8].PoliciesState -eq 'Invalid' -and $h.Rows[9].PoliciesState -eq 'List' -and
    !$h.Rows[9].PolicyCount -and $h.Rows[2].TraceState -eq 'Invalid' -and $h.Rows[4].TraceState -eq 'Absent') 'empty lists, missing fields and bad shapes'
Check-Origin ($h.Trace[1].Token -eq 'Flag_FromConfig' -and $h.Trace[2].Token -eq 'Info_Mode' -and $h.Trace[3].Token -eq 'Withheld' -and
    $h.Trace[-1].Position -eq 2 -and $h.Trace[-1].Token -eq $h.Trace[-2].Token) 'ordered trace labels and withheld unknowns'
Check-Origin ($text -notmatch 'private-|not-for-display|ignored-row') 'no arbitrary process names, text or policy-only paths'
Check-Origin ($cab.ExclusionEvidence[0].ListConfiguredBy -eq 'List label' -and $cab.ExclusionEvidence[0].EntryConfiguredBy -eq 'Entry owner' -and
    $cab.ExclusionEvidence[0].Sources -notmatch 'Origin_') 'a policy observation does not identify an entry owner'
$redacted=Join-Path $dir 'redacted.html'
$rejected=$false
try {Export-MsDefenderDashboard -ReportPath $out.JsonReport -OutputPath $redacted -Redact | Out-Null}
catch {$rejected=$_.Exception.Message -like '*restricted data*'}
Check-Origin ($rejected -and !(Test-Path -LiteralPath $redacted)) 'support evidence remains private'
$plain=ConvertFrom-Json -InputObject $text
$plain.PSObject.Properties.Remove('SupportBundle')
$plain.ReportMetadata.Kind='Audit'
$private=Join-Path $dir 'audit.json'
$plain|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $private -Encoding UTF8
Export-MsDefenderDashboard -ReportPath $private -OutputPath $redacted -Redact|Out-Null
Check-Origin ([IO.File]::ReadAllText($redacted) -notmatch 'Origin_One|Entry owner|LateSetting|Info_Mode|private-caller|D:\\Sample') 'redacted audit'
$book=Join-Path $dir 'origins.xlsx'
$null=Export-MsDefenderWorkbook -ReportPath $out.JsonReport -OutputPath $book
Check-Origin (Test-Path -LiteralPath $book -PathType Leaf) 'private workbook'
foreach ($edit in @(
    {$o.Rows[0].SettingIndex=2}
    {$o|Add-Member NoteProperty Additional 'private'}
    {$o.Policies[0]|Add-Member NoteProperty proc 'private'}
    {$o.Trace[0]|Add-Member NoteProperty extra 'private'}
    {$o.Rows[0]|Add-Member NoteProperty proc 'private'}
    {$o.Rows[4].Record=$o.Rows[3].Record}
    {$o.InputCount=5}
    {$o.Rows[1].OriginMatch='Same'}
    {$o.Rows[5].ImpactIndex=5}
    {$o.Rows[0].ImpactState='Linked'}
    {$o.Rows[1].ImpactIndex=3}
    {$o.Rows[0].MdmFlip='invalid'}
    {$o.Rows[0].TraceCount=1}
    {$o.Rows[0].Different=0}
    {$o.Rows[0].PoliciesState='Absent'}
    {$o.Policies[0].Position=2}
    {$o.Policies[1].ProcessField=1}
    {$o.Policies[1].Comparison='Same'}
    {$o.Policies[1].Value='1'}
    {$o.Policies[1].Origin='not-a-label'}
    {$o.Policies[2].Value='0'}
    {$o.Policies[3].SettingIndex=1}
    {$o.Policies[4].Value='private'}
    {$o.Policies[-1].Kind='Integer'}
    {$o.Trace[0].Token='unrecognised'}
    {$o.Trace[0].Position=4}
    {$o.Sha256='0'*64}
    {$o.File='other.json'}
    {$o.Limited=$true}
    {$clone.CABIntelligence.Settings[0].SourceHash='0'*64}
    {$clone.CABIntelligence.Settings[0].Value=0}
    {$clone.SupportBundle.Files[0].Sha256='F'*64}
)) {
    $clone=ConvertFrom-Json -InputObject $text
    $o=$clone.CABIntelligence.SettingOrigins
    . $edit
    $bad=$clone|ConvertTo-Json -Depth 40 -Compress
    $caught=$false
    try { $null=Read-OriginReport $bad } catch { $caught=$_.Exception.Message -like '*setting origin*' }
    Check-Origin $caught ('decline inconsistent evidence '+$edit.ToString())
}
# Record-local comparison must not collapse duplicate setting names into
# a single global source. Preserve raw list order and withheld labels.
$scoped='{"settings":[{"settingName":"Example","key":"A","val":1,"org":"Origin_X","pol":[{"val":0}]},{"settingName":"Example","key":"B","val":0,"pol":[{"val":0}]},{"settingName":"Conflict","key":"C","val":0,"pol":[{"val":0}]},{"settingName":"Conflict","key":"C","val":1,"pol":[{"val":0}]}]}'
[IO.File]::WriteAllText($config,$scoped)
$multi=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'scoped')
$section=(Read-OriginReport ([IO.File]::ReadAllText($multi.JsonReport))).CABIntelligence
Check-Origin (($section.Settings.Projection -join ',') -ceq 'Multiple scopes,Multiple scopes,Conflict,Conflict') 'scope and conflict remain explicit'
Check-Origin (($section.SettingOrigins.Policies.Comparison -join ',') -ceq 'Different,Same,Same,Different') 'compare the policy value only to the same record'
Check-Origin (!$section.EffectiveConfig.PSObject.Properties['Example'] -and !$section.EffectiveConfig.PSObject.Properties['Conflict']) 'no unscoped projection'
foreach ($invalid in @(
    '{"settings":[{"settingName":"Example","val":1,"val":2,"org":"Origin_1"}]}'
    '{"settings":[{"settingName":"Example","val":1,"pol":[{"val":1,"\u0076al":2}]}]}'
    '{"settings":[{"settingName":"Example","val":1,"org":"Origin_1","Org":"Origin_2"}]}'
    '{"settings":[{"settingName":"Example","val":1,"org":"Origin_1","tr":[]}],"settings":[]}'
)) {
    [IO.File]::WriteAllText($config,$invalid)
    $snapshot=Get-MsDefenderCabIntelligence -ExtractedDirectory $src -WarningAction SilentlyContinue
    Check-Origin (!$snapshot.PSObject.Properties['SettingOrigins'] -and !$snapshot.PSObject.Properties['Settings'] -and
        'EffectiveConfig.ParseFailed' -in $snapshot.Findings.FindingId) 'no projection from ambiguous JSON'
}
foreach ($field in @(
    '"key":11'
    '"key":null'
    '"key":["private-key"]'
    '"mdmName":["private-policy"]'
    '"key":{"name":"private-nested"}'
    '"mdmName":false'
)) {
    $record='{"settings":[{"settingName":"DisableRealtimeMonitoring","val":1,"org":"Origin_X",'+$field+'},{"settingName":"DisableRealtimeMonitoring","val":1}]}'
    [IO.File]::WriteAllText($config,$record)
    $snapshot=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
    Check-Origin ($null -eq $snapshot.EffectiveConfig.RealTimeProtectionEnabled -and
        $snapshot.SettingsSummary.InvalidScopes -eq 1 -and $snapshot.Settings[1].Projection -eq 'Invalid scope' -and
        $snapshot.Settings[0].Projection -eq 'Invalid scope' -and ($snapshot|ConvertTo-Json -Depth 40) -notmatch 'private-') 'invalid scope never collapses to a global scalar'
}
$nullInventory=$plain.PSObject.Copy()
$nullInventory.CABIntelligence.Manifest=$null
$caught=$false
try { $null=Read-OriginReport ($nullInventory|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*setting origin*' }
Check-Origin $caught 'source must be an actual inventory'
$integral='{"settings":[{"settingName":"Example","val":1.0,"org":"Origin_X","pol":[{"val":1},{"val":1e0},{"val":0.0}]}]}'
[IO.File]::WriteAllText($config,$integral)
$intReport=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'numeric')
$intData=Read-OriginReport ([IO.File]::ReadAllText($intReport.JsonReport))
Check-Origin (($intData.CABIntelligence.SettingOrigins.Policies.Comparison -join ',') -ceq 'Same,Same,Different') 'exact integer values independent of number spelling'
foreach ($token in '1e-400','-1e-500','1.00000000000000000000001','2.0000000000000001','9.999999999999999999e-1'){
    [IO.File]::WriteAllText($config,$integral.Replace('1e0',$token))
    $unsafe=Get-MsDefenderCabIntelligence -ExtractedDirectory $src -WarningAction SilentlyContinue
    Check-Origin (!$unsafe.PSObject.Properties['SettingOrigins'] -and !$unsafe.PSObject.Properties['Settings']) 'raw decimal cannot masquerade as an integer'
}
foreach ($token in @(
    $text -replace '("SettingIndex":\s*)1,','${1}1.0,'
    $text -replace '("Value":\s*)1,','${1}1.0000000000000000001,'
)) {
    $caught=$false
    try { $null=Read-OriginReport $token } catch { $caught=$_.Exception.Message -like '*setting origin*' }
    Check-Origin ($text -cne $token -and $caught) 'reject coerced numbers on reopening'
}
$invalidScope=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($multi.JsonReport))
$invalidScope.CABIntelligence.Settings[0].Projection='Scalar'
$caught=$false
try { $null=Read-OriginReport ($invalidScope|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*setting origin*' }
Check-Origin $caught 'inconsistent sibling scope'
$max=24000
$record='{"settings":[{"settingName":"Example","val":1,"tr":['+(('"Origin_Sample",' * $max)+'"Origin_Sample"')+']}]}'
[IO.File]::WriteAllText($config,$record)
$cap=Get-MsDefenderCabIntelligence -ExtractedDirectory $src
Check-Origin ($cap.SettingOrigins.Limited -and $cap.Settings.Count -eq 1 -and !$cap.SettingOrigins.Rows.Count -and !$cap.SettingOrigins.Trace.Count) 'no partial trace labels above the row budget'
$limited=Import-MsDefenderSupportBundle -Path $src -OutputPath (Join-Path $dir 'limited')
$limitedData=Read-OriginReport ([IO.File]::ReadAllText($limited.JsonReport))
$limitedData.CABIntelligence.Settings[0].SourceHash='0'*64
$caught=$false
try { $null=Read-OriginReport ($limitedData|ConvertTo-Json -Depth 40 -Compress) } catch { $caught=$_.Exception.Message -like '*setting origin*' }
Check-Origin $caught 'source binding remains mandatory at the limit'
Copy-Item -LiteralPath $limited.JsonReport -Destination (Join-Path $OutputRoot 'origins-limited.json') -Force
Copy-Item -LiteralPath $multi.JsonReport -Destination (Join-Path $OutputRoot 'origins-scoped.json') -Force
Copy-Item -LiteralPath $intReport.JsonReport -Destination (Join-Path $OutputRoot 'origins-number.json') -Force
Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $OutputRoot 'origins.html') -Force
Copy-Item -LiteralPath $out.JsonReport -Destination (Join-Path $OutputRoot 'origins.json') -Force
Copy-Item -LiteralPath $book -Destination (Join-Path $OutputRoot 'origins.xlsx') -Force
Write-Host "[PASS] $($checks.Count) effective setting, source and nested policy checks."
