@{
    RootModule        = 'MSDefender.psm1'
    ModuleVersion     = '0.3.0'
    GUID              = '7d7b8e47-d5d0-4fa8-a7cb-dcd0e6d2c52b'
    Author            = 'MS Defender contributors'
    CompanyName       = 'Open source'
    Copyright         = '(c) 2026 MS Defender contributors. Released under the MIT License.'
    Description       = 'Windows Defender performance analysis, exclusion discovery, recommendation ranking, report comparison, and validation tooling.'
    PowerShellVersion = '5.1'

    FunctionsToExport = @(
        'Get-MsDefenderResourceSample'
        'ConvertFrom-MsDefenderMacSample'
        'ConvertFrom-MsDefenderWindowsSample'
        'Watch-MsDefenderPerformance'
        'Watch-MsDefenderScan'
        'Watch-MsDefenderScanHistory'
        'Import-MsDefenderWatchHistory'
        'Import-MsDefenderFileIo'
        'Watch-MsDefenderFileIo'
        'Measure-MsDefenderFileBaseline'
        'Watch-MsDefenderEngineTime'
        'Export-MsDefenderHistory'
        'Measure-MsDefenderWorkload'
        'Export-MsDefenderDiagnostics'
        'Import-MsDefenderFirewallLog'
        'Get-MsDefenderFirewallEvent'
        'Get-MsDefenderFirewallRule'
        'Export-MsDefenderPreferenceSnapshot'
        'Compare-MsDefenderPreference'
        'Get-MsDefenderPreferenceChange'
        'Get-MsDefenderPreferenceEvent'
        'Invoke-MsDefenderFleet'
        'Import-MsDefenderRecording'
        'Import-MsDefenderPerformanceReport'
        'Import-MsDefenderPolicy'
        'Join-MsDefenderTrace'
        'Test-MsDefenderTrace'
        'Import-MsDefenderExposure'
        'Import-MsDefenderRemediation'
        'Get-MsDefenderResponseReview'
        'Export-MsDefenderScanBatch'
        'Import-MsDefenderScanBreakdown'
        'Import-MsDefenderTrialTrace'
        'Measure-MsDefenderBuildTimings'
        'Import-MsDefenderBuildTimings'
        'Import-MsDefenderWorkstation'
        'Measure-MsDefenderWorkstation'
        'Measure-MsDefenderDeveloperBaseline'
        'Get-MsDefenderBuildProfile'
        'Get-MsDefenderVersionReference'
        'Compare-MsDefenderVersion'
        'Export-MsDefenderWorkbook'
        'New-MsDefenderReview'
        'Import-MsDefenderSupportBundle'
        'Invoke-MsDefenderPerformanceAudit',
        'Invoke-MsDefenderSingleRun',
        'Invoke-MsDefenderValidationLoop',
        'Invoke-MsDefenderSyntheticWorkload',
        'Test-MsDefenderPerformanceAudit',
        'Compare-MsDefenderPerformanceReport',
        'Export-MsDefenderDashboard',
        'Test-MsDefenderOfflineFixtures',
        'Get-MsDefenderRecommendationResult',
        'Get-MsDefenderCabIntelligence'
    )

    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData = @{
        PSData = @{
            Tags       = @('Defender', 'WindowsDefender', 'Antivirus', 'Performance', 'Exclusions', 'Troubleshooting')
            ProjectUri = 'https://github.com/mbhmirc/ms-defender'
            LicenseUri = 'https://github.com/mbhmirc/ms-defender/blob/main/LICENSE'
        }
    }
}
