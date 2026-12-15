#Requires -Version 5.1
# Run from either Windows PowerShell or pwsh without elevation.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    Get-ChildItem -Recurse -File -Include *.ps1,*.psm1,*.psd1 | ForEach-Object {
      $errors = $null
      $null = [Management.Automation.Language.Parser]::ParseFile($_.FullName,[ref]$null,[ref]$errors)
      if ($errors) { throw "$($_.Name) $errors" }
    }
    $LASTEXITCODE = 0
    .\defender-offline-fixture-tests.ps1 -OutputRoot .\tests\results\ci
    if ($LASTEXITCODE -ne 0 -and $null -ne $LASTEXITCODE) { exit 1 }
    .\tests\Test-WorkloadIsolation.ps1
    .\tests\Test-DashboardAssembly.ps1
    .\tests\Test-Insights.ps1
    .\tests\Test-Measurement.ps1
    .\tests\Test-ProtectionVersions.ps1
    .\tests\Test-VersionReference.ps1
    .\tests\Test-HostComparison.ps1
    .\tests\Test-MacCounters.ps1
    .\tests\Test-ProcessTotals.ps1
    .\tests\Test-WindowsIntervals.ps1
    .\tests\Test-FleetCapacity.ps1
    .\tests\Test-NativeReport.ps1
    .\tests\Test-SupportBundle.ps1
    .\tests\Test-AnalyzerEvidence.ps1
    .\tests\Test-AnalyzerComponents.ps1
    .\tests\Test-AnalyzerOptions.ps1
    .\tests\Test-SensorIdentity.ps1
    .\tests\Test-AnalyzerConnectivity.ps1
    .\tests\Test-TraceIndex.ps1
    .\tests\Test-ArchiveInspection.ps1
    .\tests\Test-ArchiveJournals.ps1
    .\tests\Test-CabFindings.ps1
    .\tests\Test-SettingOrigins.ps1
    .\tests\Test-ExclusionTrail.ps1
    .\tests\Test-ChangeHistory.ps1
    .\tests\Test-DashboardReplace.ps1
    .\tests\Test-ScanProfile.ps1
    .\tests\Test-RankEvidence.ps1
    .\tests\Test-BuildProfile.ps1
    .\tests\Test-ScanStream.ps1
    .\tests\Test-ScanBatch.ps1
    .\tests\Test-RecordingPicker.ps1
    .\tests\Test-ScanBreakdown.ps1
    .\tests\Test-TrialTrace.ps1
    .\tests\Test-TrialCapture.ps1
    .\tests\Test-BuildTimings.ps1
    .\tests\Test-DeveloperBaseline.ps1
    .\tests\Test-ProviderDetails.ps1
    .\tests\Test-ReplayProjection.ps1
    .\tests\Test-PlatformReplay.ps1
    .\tests\Test-ReplayCommand.ps1
    .\tests\Test-Workstation.ps1
    .\tests\Test-WorkstationCapture.ps1
    .\tests\Test-FileIo.ps1
    .\tests\Test-NativeFileIo.ps1
    .\tests\Test-WatchHistory.ps1
    .\tests\Test-WatchRecording.ps1
    .\tests\Test-Mdatp.ps1
    .\tests\Test-LinuxStatistics.ps1
    .\tests\Test-LinuxSession.ps1
    .\tests\Test-FirewallLog.ps1
    .\tests\Test-FirewallRules.ps1
    .\tests\Test-PreferenceHistory.ps1
    .\tests\Test-PreferenceEvents.ps1
    .\tests\Test-TraceLink.ps1
    .\tests\Test-ValidationEvidence.ps1
    .\tests\Test-WindowsEvidence.ps1
    .\tests\Test-WorkloadReplay.ps1
    .\tests\Test-EventAnalysis.ps1
    .\tests\Test-MitigationActivity.ps1
    .\tests\Test-UpdateHistory.ps1
    .\tests\Test-OperationalHistory.ps1
    .\tests\Test-EndpointReview.ps1
    .\tests\Test-ProtectionPolicy.ps1
    .\tests\Test-Configuration.ps1
    .\tests\Test-EvidenceSets.ps1
    .\tests\Test-ImpactLog.ps1
    .\tests\Test-ScanSkips.ps1
    .\tests\Test-DetectionLogs.ps1
    .\tests\Test-SignatureHistory.ps1
    .\tests\Test-CommandLog.ps1
    .\tests\Test-OperationalLog.ps1
    .\tests\Test-Registry.ps1
    .\tests\Test-ServiceLogs.ps1
    .\tests\Test-CommandHistory.ps1
    .\tests\Test-CacheReferences.ps1
    .\tests\Test-DeviceControl.ps1
    .\tests\Test-Workbook.ps1
    .\tests\Test-ExposureReview.ps1
    .\tests\Test-Remediation.ps1
    .\tests\Test-SavedHunting.ps1
    .\tests\Test-Response.ps1
    .\tests\Test-Nvd.ps1
    .\tests\Test-ResourceActivity.ps1
    .\tests\Test-EvidenceScope.ps1
    .\tests\Test-RecommendationSafety.ps1
    .\tests\Test-CabExclusions.ps1
    .\tests\Test-ValidationScoring.ps1
    .\tests\Test-Elevation.ps1
    .\defender-monitor.ps1 -SelfTest
    .\examples\New-SampleDashboard.ps1
}
finally { Pop-Location }
