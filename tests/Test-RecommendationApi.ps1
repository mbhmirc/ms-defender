#Requires -Version 5.1
# The exported recommendation command must apply the same review gate as an audit.
# Synthetic data only. No Defender commands are issued.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Confirm-Api([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Recommendation API check failed: $Case"}
    $script:checks++
}
$tool='D:\Tools\builder.exe'
function New-Reading([double]$Ms,[string]$Skip='Not skipped') {
    [pscustomobject]@{Path='D:\Review\obj\a.pdb';ProcessPath=$tool;Duration=$Ms;ScanType='RealTimeScan';SkipReason=$Skip}
}
function New-Capture([double]$Ms,[string]$Skip='Not skipped') {
    @{TopExtensions=@(@{Extension='pdb';TotalDuration=6000.0;Count=2;Scans=@(New-Reading $Ms $Skip)})}
}
function Get-Review($Report,$Pressure) {
    $call=@{PerfReport=$Report;DiscoveredExclusions=@{Paths=@();Processes=@();Extensions=@()};ContextualExclusionsSupported=$true}
    if ($null -ne $Pressure) { $call.ResourcePressure=$Pressure }
    Get-MsDefenderRecommendationResult @call
}
$elevated=[pscustomobject]@{Status='Elevated';CoveragePct=100;CoverageMet=$true;MeanThreshold=15;PeakThreshold=30;MinimumTargetShare=20;MinimumTargetMs=2000}

# The engine alone ranks a status-less row as a preferred command with no evidence.
$legacy=New-Capture 4000 ''
$raw=& (Get-Module MSDefender) { param($r) Get-DefenderRecommendationResult $r @{Paths=@();Processes=@();Extensions=@()} $true $false } $legacy
Confirm-Api (@($raw.Suggestions).Count -eq 1 -and $raw.Suggestions[0].EvidenceMs -eq 0 -and $raw.Suggestions[0].TierOrder -eq 1) 'engine precondition'

$held=Get-Review $legacy $elevated
Confirm-Api (@($held.Suggestions).Count -eq 0) 'zero-evidence command withheld even under elevated CPU'
Confirm-Api (@($held.WithheldEvidence).Count -eq 1 -and $held.WithheldEvidence[0].Reason -match 'No verified measurement') 'zero-evidence item listed with its reason'
Confirm-Api (-not (($held | ConvertTo-Json -Depth 10) -match 'Add-MpPreference')) 'withheld items carry no command'

$verified=New-Capture 4000
$default=Get-Review $verified $null
Confirm-Api (@($default.Suggestions).Count -eq 0 -and $default.ResourcePressure.Status -eq 'Unknown') 'no pressure evidence holds every candidate'
Confirm-Api (@($default.WithheldEvidence).Count -eq 1 -and $default.WithheldEvidence[0].Reason -match 'Unknown') 'held for unknown CPU evidence'

$kept=Get-Review $verified $elevated
Confirm-Api (@($kept.Suggestions).Count -eq 1 -and $kept.Suggestions[0].EvidenceMs -eq 4000 -and @($kept.WithheldEvidence).Count -eq 0) 'verified evidence under elevated CPU is kept'
Confirm-Api ($kept.Suggestions[0].Command -match 'Add-MpPreference' -and @($kept.ExtensionHotspots).Count -eq 1) 'kept candidate retains its command and context'

$small=New-Capture 1500
foreach ($weak in @(
    [pscustomobject]@{Status='Elevated';MinimumTargetMs=0;MinimumTargetShare=0}
    [pscustomobject]@{Status='Elevated'}
    @{Status='Elevated';MinimumTargetMs=[double]::NaN;MinimumTargetShare=-5}
)) {
    $result=Get-Review $small $weak
    Confirm-Api (@($result.Suggestions).Count -eq 0 -and $result.WithheldEvidence[0].Reason -match '2000 ms') 'caller cannot lower the review floor'
}
Confirm-Api ((Get-Review $verified ([pscustomobject]@{MinimumTargetMs=2000})).ResourcePressure.Status -eq 'Unknown') 'missing status is unknown'

$saved=New-Capture 4000
$saved.ResourcePressure=$elevated
$fromReport=Get-Review $saved $null
Confirm-Api (@($fromReport.Suggestions).Count -eq 1) 'saved report pressure applies when none is passed'
$override=Get-Review $saved ([pscustomobject]@{Status='Below threshold'})
Confirm-Api (@($override.Suggestions).Count -eq 0 -and $override.WithheldEvidence[0].Reason -match 'Below threshold') 'explicit pressure replaces the saved value'

$param=(Get-Command Get-MsDefenderRecommendationResult).Parameters['ResourcePressure']
Confirm-Api ($null -ne $param) 'ResourcePressure parameter exposed'
Write-Host "[PASS] $checks recommendation API checks."
