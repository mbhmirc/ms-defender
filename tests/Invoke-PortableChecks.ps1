#Requires -Version 5.1
# The offline checks that pass off Windows, verified under pwsh on Ubuntu.
# No elevation or Defender agent is needed. macOS has not run this list yet.
# Windows runs every test through Invoke-OfflineChecks.ps1 instead.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Offline tests that pass off Windows and run their checks there, in gate order.
$portable = @(
    'Test-DashboardAssembly'
    'Test-Insights'
    'Test-Measurement'
    'Test-ProtectionVersions'
    'Test-VersionReference'
    'Test-HostComparison'
    'Test-MacCounters'
    'Test-ProcessTotals'
    'Test-WindowsIntervals'
    'Test-FleetCapacity'
    'Test-SupportBundle'
    'Test-AnalyzerEvidence'
    'Test-AnalyzerComponents'
    'Test-AnalyzerOptions'
    'Test-SensorIdentity'
    'Test-AnalyzerConnectivity'
    'Test-TraceIndex'
    'Test-ArchiveInspection'
    'Test-ArchiveJournals'
    'Test-CabFindings'
    'Test-SettingOrigins'
    'Test-ExclusionTrail'
    'Test-ChangeHistory'
    'Test-ScanProfile'
    'Test-RankEvidence'
    'Test-BuildProfile'
    'Test-ScanStream'
    'Test-ScanBatch'
    'Test-RecordingPicker'
    'Test-ScanBreakdown'
    'Test-TrialTrace'
    'Test-TrialCapture'
    'Test-BuildTimings'
    'Test-DeveloperBaseline'
    'Test-ProviderDetails'
    'Test-PlatformReplay'
    'Test-ReplayCommand'
    'Test-Workstation'
    'Test-WorkstationCapture'
    'Test-FileIo'
    'Test-NativeFileIo'
    'Test-WatchHistory'
    'Test-WatchRecording'
    'Test-Mdatp'
    'Test-LinuxStatistics'
    'Test-LinuxSession'
    'Test-FirewallLog'
    'Test-PreferenceEvents'
    'Test-TraceLink'
    'Test-ValidationEvidence'
    'Test-WindowsEvidence'
    'Test-WorkloadReplay'
    'Test-EventAnalysis'
    'Test-MitigationActivity'
    'Test-UpdateHistory'
    'Test-OperationalHistory'
    'Test-EndpointReview'
    'Test-ProtectionPolicy'
    'Test-Configuration'
    'Test-EvidenceSets'
    'Test-ImpactLog'
    'Test-ScanSkips'
    'Test-DetectionLogs'
    'Test-SignatureHistory'
    'Test-CommandLog'
    'Test-OperationalLog'
    'Test-Registry'
    'Test-ServiceLogs'
    'Test-CommandHistory'
    'Test-CacheReferences'
    'Test-DeviceControl'
    'Test-Workbook'
    'Test-ExposureReview'
    'Test-Remediation'
    'Test-SavedHunting'
    'Test-Response'
    'Test-Nvd'
    'Test-ResourceActivity'
    'Test-EvidenceScope'
    'Test-RecommendationSafety'
    'Test-CabExclusions'
    'Test-ValidationScoring'
    'Test-OfflineGate'
    'Test-ModuleParity'
    'Test-PrivateOutput'
    'Test-RecommendationApi'
    'Test-InvariantCulture'
    'Test-LabCommandGuards'
    'Test-RegistryExclusions'
    'Test-LiteralReportText'
    'Test-ReaderRefresh'
    'Test-RefusalReasons'
    'Test-PressureCores'
)

# Offline tests that are not run off Windows, with the Windows facility each needs.
$windowsOnly = @(
    'Test-WorkloadIsolation'   # csc.exe builds the helper for the Mixed and NativeExe modes
    'Test-NativeReport'        # the single-run wrapper relaunches through UAC and checks a DACL
    'Test-DashboardReplace'    # Windows file sharing locks; the test returns at once elsewhere
    'Test-ReplayProjection'    # the Windows platform reader; the test skips elsewhere
    'Test-FirewallRules'       # live firewall collection behind the Windows output guard
    'Test-PreferenceHistory'   # live preference snapshot behind the Windows output guard
    'Test-Elevation'           # UAC relaunch of powershell.exe or pwsh.exe
    'Test-FixtureCleanup'      # an open file must block deletion of its folder
    'Test-CpuGate'             # processor groups read from Win32_ComputerSystem
    'Test-ValidationSafety'    # WindowsIdentity and the temporary Defender exclusion
    'Test-ElevationFlow'       # WindowsIdentity for the current user's SID and the elevation check
    'Test-AiExport'            # the audit's AI export splits the profile folder with Windows path rules
)

# A test added to the offline gate must be sorted into one of the lists above.
$gate = [Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Invoke-OfflineChecks.ps1'), [ref]$null, [ref]$null)
$unsorted = @($gate.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true) |
    ForEach-Object { if ($_.GetCommandName() -match '[\\/](Test-[A-Za-z0-9]+)\.ps1\z') { $Matches[1] } } |
    Where-Object { $portable -notcontains $_ -and $windowsOnly -notcontains $_ })
if ($unsorted.Count) {
    throw "Add to `$portable or `$windowsOnly in tests/Invoke-PortableChecks.ps1: $($unsorted -join ', ')"
}

Push-Location -LiteralPath $root
try {
    # The fixture script reports failure with exit 1, which only sets the global
    # value. A script-scope copy would hide it when the checks run in a session.
    $global:LASTEXITCODE = 0
    & ./defender-offline-fixture-tests.ps1 -OutputRoot ./tests/results/ci
    if ($global:LASTEXITCODE) { throw "Offline fixture tests failed (exit $global:LASTEXITCODE)." }
    foreach ($name in $portable) { & (Join-Path $PSScriptRoot "$name.ps1") }
    ./examples/New-SampleDashboard.ps1
    # Tests start children that fail on purpose. Report success to a session.
    $global:LASTEXITCODE = 0
    Write-Host "[PASS] Offline fixtures, $($portable.Count) portable test scripts and the sample dashboard."
}
finally { Pop-Location }
