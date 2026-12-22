#Requires -Version 5.1
# Run from either Windows PowerShell or pwsh without elevation.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location -LiteralPath $root
try {
    # Skip git metadata, other worktrees, generated results and linked folders.
    $folders = New-Object System.Collections.Generic.Queue[string]
    $folders.Enqueue($root)
    while ($folders.Count) {
      foreach ($item in Get-ChildItem -LiteralPath $folders.Dequeue()) {
        $relative = $item.FullName.Substring($root.Length).TrimStart('\','/').Replace('/','\')
        if ($item.PSIsContainer) {
          if ($item.Name -ne '.git' -and $relative -notin '.claude\worktrees','tests\results' -and
              -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $folders.Enqueue($item.FullName) }
          continue
        }
        if ($item.Extension -notin '.ps1','.psm1','.psd1') { continue }
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($item.FullName,[ref]$null,[ref]$errors)
        if ($errors) { throw ("Parse error in $relative " + (($errors | ForEach-Object { "line $($_.Extent.StartLineNumber): $($_.Message)" }) -join '; ')) }
      }
    }
    # The fixture script reports failure with exit 1, which only sets the global
    # value. A script-scope copy would hide it when the gate runs in a session.
    $global:LASTEXITCODE = 0
    & .\defender-offline-fixture-tests.ps1 -OutputRoot .\tests\results\ci
    if ($global:LASTEXITCODE) { throw "Offline fixture tests failed (exit $global:LASTEXITCODE)." }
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
    .\tests\Test-OfflineGate.ps1
    .\tests\Test-FixtureCleanup.ps1
    .\tests\Test-ModuleParity.ps1
    .\tests\Test-PrivateOutput.ps1
    .\tests\Test-RecommendationApi.ps1
    .\tests\Test-CpuGate.ps1
    .\tests\Test-InvariantCulture.ps1
    .\tests\Test-ValidationSafety.ps1
    .\tests\Test-LabCommandGuards.ps1
    .\tests\Test-ElevationFlow.ps1
    .\tests\Test-AiExport.ps1
    .\tests\Test-RegistryExclusions.ps1
    .\tests\Test-LiteralReportText.ps1
    .\tests\Test-ReaderRefresh.ps1
    .\tests\Test-RefusalReasons.ps1
    .\tests\Test-PressureCores.ps1
    .\defender-monitor.ps1 -SelfTest
    .\examples\New-SampleDashboard.ps1
    # Tests start children that fail on purpose. Report success to a session.
    $global:LASTEXITCODE = 0
}
finally { Pop-Location }
