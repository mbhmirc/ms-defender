#Requires -Version 5.1
# Verify provenance, conservative interpretation and the two public entry points.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Confirm-Finding([bool]$Pass,[string]$Behavior) {
    if (-not $Pass) {throw "CAB evidence failed for $Behavior"}
    $script:checks++
}
$root=Join-Path $OutputRoot ('evidence-'+[guid]::NewGuid().ToString('N'))
$source=[IO.Directory]::CreateDirectory((Join-Path $root 'source'))
function Add-Example([string]$Name,[string]$Text) {
    [IO.File]::WriteAllText((Join-Path $source.FullName $Name),$Text)
}
Add-Example 'MPSupportEffectiveConfig.json' '{"DisableRealtimeMonitoring":false,"DisableBehaviorMonitoring":true}'
Add-Example 'MPStateInfo.txt' "Threat Stats : Threats(1) Suspicious(0)"
Add-Example 'MPRegistry.txt' '    DisableLocalAdminMerge    REG_DWORD    0x1'
Add-Example 'MpCmdRun.log' (@(
    'Command started by private.user@example.invalid'
    'Signature update failed hr=0x80070643 at C:\Private\customer.zip mail alice@example.invalid https://private.test/secret?key=a 10.1.2.3'
    'Command completed hr=0x00000000'
    'Failures: 0'
) -join [Environment]::NewLine)
Add-Example 'MpCmdRun-LocalService.log' 'Finished, hr = 0x00000000'
Add-Example 'WindowsProxyInfo.txt' "WinHTTP proxy: https://private.test/secret$([Environment]::NewLine)Proxy bypass: *.private.test$([Environment]::NewLine)Auto config URL: https://private.test/config.pac"
Add-Example 'WdatpInfo.txt' 'Connectivity health: failed proxy authentication for private.user'
Add-Example 'SecurityHealthAppx.txt' 'Status : OK'
Add-Example 'SecurityHealthRegistry.txt' 'LastHealthCheck: warning stale registration'
Add-Example 'TaskSchedulerInfo-Internal.log' "TaskName: Windows Defender Scheduled Scan$([Environment]::NewLine)State: Disabled$([Environment]::NewLine)Last Run Result: 0x0"
Add-Example 'TaskSchedulerInfo-Windows.xml' '<Tasks><Task><Name>Windows Defender Scheduled Scan</Name><State>Ready</State></Task></Tasks>'
Add-Example 'MPScanSkip-20260403.log' 'Reason[Skipped by policy]'
Add-Example 'unknown.exe' 'Do not open'
$hash=(Get-FileHash -LiteralPath (Join-Path $source.FullName 'MpCmdRun.log') -Algorithm SHA256).Hash
$direct=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName
Confirm-Finding ($direct.Manifest.FileCount -eq 13) 'complete directory manifest'
Confirm-Finding ($direct.Manifest.UnsupportedFileCount -eq 1) 'unrecognised evidence counted separately'
Confirm-Finding ($direct.Redaction.Applied -eq $true -and $direct.SchemaVersion -ge 2) 'default excerpt protection'
Confirm-Finding ($null -eq $direct.HealthState.RealtimeMonitorEnabled) 'absence is unknown'
Confirm-Finding ($direct.MpCmdRunLogs.FailureEventCount -eq 1) 'zero codes and zero failures ignored'
Confirm-Finding ($direct.SecurityHealth.Signals.Count -eq 2 -and $direct.MDEHealth.Signals.Count -eq 1) 'app registration and sensor'
Confirm-Finding ($direct.WindowsProxy.Signals.Count -eq 3) 'proxy evidence without values'
Confirm-Finding ($direct.RegistryPolicyHints.DisableLocalAdminMerge -eq '0x1') 'registry hint kept separate from configuration'
Confirm-Finding ($direct.ScheduledTasks.DisabledSignalCount -eq 1) 'task warning from text'
$coverage=@($direct.Manifest.ParserCoverage | Where-Object Parser -eq 'MpCmdRun')
Confirm-Finding ($coverage.Count -eq 1 -and $coverage[0].ParsedFileCount -eq 2) 'two command logs accounted for'
$local=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName -RedactionLevel None
Confirm-Finding ((@($local.Findings | Where-Object FindingId -eq 'MpCmdRun.FailuresPresent')[0].RawExcerpt -match 'customer.zip') -and -not $local.Redaction.Applied) 'local opt-in excerpt'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=Join-Path $root 'sources.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($source.FullName,$archive)
$saved=Import-MsDefenderSupportBundle -Path $archive -OutputPath $root
$report=Get-Content -LiteralPath $saved.JsonReport -Raw -Encoding UTF8 | ConvertFrom-Json
Confirm-Finding ($report.SupportBundle.Files.Count -eq 13 -and $report.CABIntelligence.Manifest.FileCount -eq 13) 'one row per original member'
Confirm-Finding ((@($report.SupportBundle.Files | Where-Object File -eq 'MpCmdRun.log')[0].Sha256 -eq $hash)) 'digest survives ZIP import'
Confirm-Finding (-not @($report.SupportBundle.Files | Where-Object File -eq 'unknown.exe')[0].Sha256) 'no hash claim for unopened binaries'
foreach($result in @($direct,$report.CABIntelligence)) {
    $hit=@($result.Findings | Where-Object FindingId -eq 'MpCmdRun.FailuresPresent')
    Confirm-Finding ($hit.Count -eq 1 -and $hit[0].SourceFile -eq 'MpCmdRun.log' -and $hit[0].SourceHash -eq $hash) 'lineage without staging paths'
    Confirm-Finding ($hit[0].Severity -eq 'Warning' -and $hit[0].RawExcerpt -match '0x80070643' -and $hit[0].Line -eq 2) 'actionable error and line'
    Confirm-Finding ($result.Findings.FindingId -contains 'EffectiveConfig.BehaviorMonitoringEnabled.Disabled' -and $result.Findings.FindingId -notcontains 'MPStateInfo.RealtimeDisabled') 'only explicit disabled state'
    Confirm-Finding (($result.Findings | ConvertTo-Json -Depth 8) -notmatch 'private|alice|10\.1\.2\.3|customer\.zip|example\.invalid') 'sensitive excerpts omitted'
    Confirm-Finding ($result.Findings.FindingId -contains 'ScanSkips.Present' -and $result.Findings.FindingId -contains 'MPStateInfo.ThreatsPresent') 'historical observations'
}
Copy-Item -LiteralPath $saved.HtmlReport -Destination (Join-Path $OutputRoot 'cab-findings.html') -Force
Add-Example 'MPSupportEffectiveConfig.json' '{bad json'
Add-Example 'MPStateInfo.txt' 'Realtime monitor disabled'
$bad=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName -WarningAction SilentlyContinue
Confirm-Finding ($bad.Manifest.FailedFileCount -eq 1 -and $bad.Findings.FindingId -contains 'EffectiveConfig.ParseFailed') 'parsing failure and coverage'
Confirm-Finding ($bad.Findings.FindingId -contains 'MPStateInfo.RealtimeDisabled') 'explicit disabled state'
Add-Example 'MPSupportEffectiveConfig.json' '{"DisableRealtimeMonitoring":false}'
Add-Example 'Other.evtx' 'not parsed by this directory reader'
Add-Example 'Blob.bin' 'unknown binary data'
Add-Example 'Arbitrary.log' 'OnboardedInfo {"orgId":"customer","version":"1"}'
$bounded=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName
$member=$bounded.Manifest.Files | Where-Object File -eq 'Other.evtx'
Confirm-Finding ($member.Sha256 -eq (Get-FileHash -LiteralPath (Join-Path $source.FullName 'Other.evtx')).Hash -and $member.ParserStatus -eq 'Hashed only') 'supplemental evidence hashed, not promoted to analysed'
Confirm-Finding ($bounded.Manifest.HashedFileCount -eq 15 -and $bounded.Manifest.ParsedFileCount -eq 12) 'separate parsed and hashed totals'
Confirm-Finding (-not ($bounded.Manifest.Files | Where-Object File -eq 'unknown.exe').Sha256) 'no digest on inventory-only executable'
Confirm-Finding (-not $bounded.MDEOnboarding) 'an incidental log cannot assert onboarding'
Add-Example 'MdeAadTenantIdMapping.json' '{"orgId":"private-id","mdeAadTenantId":"private-directory","version":"1"}'
$mapped=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName
Confirm-Finding ($mapped.MDEOnboarding.MappingPresent -and $null -eq $mapped.MDEOnboarding.Onboarded -and
    ($mapped.MDEOnboarding | ConvertTo-Json) -notmatch 'private-|customer') 'mapping presence alone does not establish onboarding or disclose IDs'
$nested=[IO.Directory]::CreateDirectory((Join-Path $source.FullName 'second'))
Add-Example 'second/MPStateInfo.txt' 'Realtime monitor enabled'
Add-Example 'second/MPSupportEffectiveConfig.json' '{"DisableRealtimeMonitoring":true}'
$conflicted=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName
Confirm-Finding ($null -eq $conflicted.HealthState -and $null -eq $conflicted.EffectiveConfig) 'conflicting singleton snapshots withheld'
Confirm-Finding (@($conflicted.Manifest.Files | Where-Object ParserStatus -eq 'Conflict').Count -eq 4) 'all conflicting members marked'
Confirm-Finding ($conflicted.Findings.FindingId -notcontains 'MPStateInfo.RealtimeDisabled' -and $conflicted.Findings.FindingId -notcontains 'EffectiveConfig.RealTimeProtectionEnabled.Disabled') 'no cross-member attribution'
$combined=Import-MsDefenderSupportBundle -Path $source.FullName -OutputPath $root
$s=Get-Content -LiteralPath $combined.JsonReport -Raw -Encoding utf8 | ConvertFrom-Json
Confirm-Finding ($null -eq $s.CABIntelligence.HealthState -and @($s.SupportBundle.Files | Where-Object Status -eq 'Conflicting snapshots').Count -eq 4) 'directory import and direct reader agree'
Add-Example 'second/MPStateInfo.txt' 'Realtime monitor disabled'
$same=Get-MsDefenderCabIntelligence -ExtractedDirectory $source.FullName
Confirm-Finding (@($same.Manifest.Files | Where-Object ParserStatus -eq 'Additional snapshot').Count -eq 1 -and
    @($same.Findings | Where-Object FindingId -eq 'MPStateInfo.RealtimeDisabled').Count -eq 1) 'identical duplicates do not multiply findings'
$clockDir=[IO.Directory]::CreateDirectory((Join-Path $root 'timestamp/child'))
$file=Join-Path $clockDir.FullName 'MPSupportEffectiveConfig.json'
[IO.File]::WriteAllText($file,'{"settings":[{"settingName":"ExampleDate","val":"2026-03-05T12:00:00Z"},{"settingName":"ExampleFlag","val":false},{"settingName":"ExampleCounter","val":0}]}')
$clock=Get-MsDefenderCabIntelligence -ExtractedDirectory $clockDir.Parent.FullName
Confirm-Finding ($clock.Settings[0].Value -ceq 'Value omitted') 'date coercion never changes the approved value types'
Confirm-Finding ($clock.Settings[1].Value -is [bool] -and -not $clock.Settings[1].Value -and $clock.Settings[2].Value -eq 0) 'retain false and zero'
Confirm-Finding ($clock.Settings[0].File -eq 'child/MPSupportEffectiveConfig.json' -and $clock.Settings[0].SourceHash -eq (Get-FileHash -LiteralPath $file).Hash) 'nested source digest on every setting'
$single=[IO.Directory]::CreateDirectory((Join-Path $root 'single'))
$policy=Join-Path $single.FullName 'MPSupportEffectiveConfig.json'
$one='{"settingName":"DisableRealtimeMonitoring","key":"AV","configuredBy":"A","val":1}'
$zero='{"settingName":"DisableRealtimeMonitoring","key":"AV","configuredBy":"B","val":0}'
$missing='{"settingName":"DisableRealtimeMonitoring","key":"AV","configuredBy":"B","val":"private-value"}'
foreach ($observations in @(@($zero,$one),@($one,$zero),@($one,$zero,$one),@($one,$missing),@($missing,$one))) {
    [IO.File]::WriteAllText($policy,'{"settings":['+($observations -join ',')+']}')
    $sameName=Get-MsDefenderCabIntelligence -ExtractedDirectory $single.FullName
    Confirm-Finding ($null -eq $sameName.EffectiveConfig.RealTimeProtectionEnabled -and
        $null -eq $sameName.EffectiveConfig.DisableRealtimeMonitoring) 'conflicting or incomplete scalar state withheld regardless of order'
    Confirm-Finding ($sameName.Settings.Count -eq $observations.Count -and $sameName.SettingsSummary.Conflicts -eq 1 -and
        @($sameName.Settings|Where-Object Projection -eq 'Conflict').Count -eq $observations.Count) 'conflicting rows and sources retained'
    Confirm-Finding ($sameName.Findings.FindingId -contains 'EffectiveConfig.Conflicts' -and
        $sameName.Findings.FindingId -notcontains 'EffectiveConfig.RealTimeProtectionEnabled.Disabled') 'warn instead of asserting an ambiguous disabled state'
    Confirm-Finding (($sameName|ConvertTo-Json -Depth 18) -notmatch 'private-value') 'withheld evidence stays private'
}
$ambiguous=Import-MsDefenderSupportBundle -Path $single.FullName -OutputPath (Join-Path $root 'policy-report')
Copy-Item -LiteralPath $ambiguous.HtmlReport -Destination (Join-Path $OutputRoot 'ambiguous-settings.html') -Force
[IO.File]::WriteAllText($policy,'{"settings":['+$one+','+$one+']}')
$duplicate=Get-MsDefenderCabIntelligence -ExtractedDirectory $single.FullName
Confirm-Finding ($duplicate.EffectiveConfig.RealTimeProtectionEnabled -is [bool] -and
    -not $duplicate.EffectiveConfig.RealTimeProtectionEnabled -and $duplicate.SettingsSummary.Conflicts -eq 0) 'identical scalar reports agree'
[IO.File]::WriteAllText($policy,'{"settings":['+$one+','+$zero.Replace('"AV"','"Other"')+']}')
$scoped=Get-MsDefenderCabIntelligence -ExtractedDirectory $single.FullName
Confirm-Finding ($null -eq $scoped.EffectiveConfig.RealTimeProtectionEnabled -and $scoped.SettingsSummary.Conflicts -eq 0 -and
    $scoped.SettingsSummary.MultipleScopes -eq 1 -and $scoped.Settings[0].Projection -eq 'Multiple scopes') 'distinct policy keys never collapse into a single global state'
Write-Host "[PASS] $checks CAB source, health, uncertainty and excerpt checks."
