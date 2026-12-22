#Requires -Version 5.1
# The exported recommendation command must keep the per-core reason for an
# Elevated verdict. Synthetic data only. No Defender commands are issued.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=0
function Confirm-Cores([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Pressure core check failed: $Case"}
    $script:checks++
}
function Get-Names($Value) { @($Value.PSObject.Properties.Name) -join '|' }
function Get-Review($Pressure,[switch]$Saved) {
    $scan=[pscustomobject]@{Path='D:\Review\obj\a.pdb';ProcessPath='D:\Tools\builder.exe';Duration=4000.0;ScanType='RealTimeScan';SkipReason='Not skipped'}
    $report=@{TopExtensions=@(@{Extension='pdb';TotalDuration=6000.0;Count=2;Scans=@($scan)})}
    $call=@{PerfReport=$report;DiscoveredExclusions=@{Paths=@();Processes=@();Extensions=@()};ContextualExclusionsSupported=$true}
    if ($Saved) { $report.ResourcePressure=$Pressure } else { $call.ResourcePressure=$Pressure }
    Get-MsDefenderRecommendationResult @call
}
$old='Status|CoveragePct|CoverageMet|MeanThreshold|PeakThreshold|MinimumTargetShare|MinimumTargetMs'
$new=$old+'|Cores|MeanThresholdCores|PeakThresholdCores|DefenderCpuMeanCores|DefenderCpuPeakCores'

# A 4% mean and a 9% peak on 32 logical processors is elevated only by cores.
$summary=[pscustomobject]@{DefenderCpuSamples=30;DefenderCpuMean=4.0;DefenderCpuPeak=9.0}
$measured=& (Get-Module MSDefender) { param($s) Get-DefenderPressure $s 60 2 -Cores 32 } $summary
Confirm-Cores ($measured.Status -eq 'Elevated' -and (Get-Names $measured) -eq $new) 'audit precondition'

foreach ($saved in $false,$true) {
    $result=Get-Review $measured -Saved:$saved
    $p=$result.ResourcePressure
    Confirm-Cores ((Get-Names $p) -eq $new) "core fields kept, saved=$saved"
    Confirm-Cores ($p.Status -eq 'Elevated' -and $p.Cores -eq 32 -and $p.MeanThresholdCores -eq 1 -and $p.PeakThresholdCores -eq 2) "core thresholds kept, saved=$saved"
    Confirm-Cores ($p.DefenderCpuMeanCores -eq 1.28 -and $p.DefenderCpuPeakCores -eq 2.88) "core use kept, saved=$saved"
    Confirm-Cores ($p.MeanThreshold -eq 15 -and $p.PeakThreshold -eq 30 -and @($result.Suggestions).Count -eq 1) "review floor unchanged, saved=$saved"
}

# The same values after a JSON round trip, as a saved report supplies them.
$json=$measured | ConvertTo-Json -Depth 5 | ConvertFrom-Json
$p=(Get-Review $json -Saved).ResourcePressure
Confirm-Cores ((Get-Names $p) -eq $new -and $p.Cores -eq 32 -and $p.DefenderCpuPeakCores -eq 2.88) 'core fields survive JSON'
$custom=& (Get-Module MSDefender) { param($s) Get-DefenderPressure $s 60 2 -Cores 32 -MeanCores 1.25 -PeakCores 2.5 } $summary
$p=(Get-Review $custom).ResourcePressure
Confirm-Cores ($p.MeanThresholdCores -eq 1.25 -and $p.PeakThresholdCores -eq 2.5) 'reported core thresholds kept'

# Reports saved before the core fields existed give the answer they gave before.
$legacy=[pscustomobject]@{Status='Elevated';CoveragePct=100;CoverageMet=$true;MeanThreshold=15;PeakThreshold=30;MinimumTargetShare=20;MinimumTargetMs=2000}
foreach ($saved in $false,$true) {
    $result=Get-Review $legacy -Saved:$saved
    $p=$result.ResourcePressure
    Confirm-Cores ((Get-Names $p) -eq $old) "older report shape unchanged, saved=$saved"
    Confirm-Cores ($p.Status -eq 'Elevated' -and $p.CoveragePct -eq 100 -and $p.CoverageMet -eq $true -and $p.MinimumTargetMs -eq 2000 -and @($result.Suggestions).Count -eq 1) "older report answer unchanged, saved=$saved"
}
$none=Get-Review $null
Confirm-Cores ((Get-Names $none.ResourcePressure) -eq $old -and $none.ResourcePressure.Status -eq 'Unknown') 'no pressure keeps the old shape'

# A count that is not a positive whole number is not a core count.
foreach ($bad in 0,-4,2.5,'32',[double]::NaN,$null) {
    $p=(Get-Review ([pscustomobject]@{Status='Elevated';Cores=$bad;MeanThresholdCores=1;PeakThresholdCores=2;DefenderCpuMeanCores=1.28;DefenderCpuPeakCores=2.88})).ResourcePressure
    Confirm-Cores ((Get-Names $p) -eq $old) "invalid core count dropped: $bad"
}
# Unusable companion values are blank, and never become a number.
$p=(Get-Review ([pscustomobject]@{Status='Elevated';Cores=32;MeanThresholdCores=-1;PeakThresholdCores='x';DefenderCpuMeanCores=[double]::NaN})).ResourcePressure
Confirm-Cores ((Get-Names $p) -eq $new -and $p.Cores -eq 32) 'partial core fields keep the count'
Confirm-Cores ($null -eq $p.MeanThresholdCores -and $null -eq $p.PeakThresholdCores -and $null -eq $p.DefenderCpuMeanCores -and $null -eq $p.DefenderCpuPeakCores) 'unusable core values are blank'
Write-Host "[PASS] $checks pressure core checks."
