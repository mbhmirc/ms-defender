#Requires -Version 5.1
# Synthetic Analyzer result. A test double accepts just the selected fixture.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Analyzer([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Analyzer evidence failed for $Test"}
        $checks.Add($Test)
    }
    $dir=[IO.Directory]::CreateDirectory((Join-Path $Root ('analyzer-'+[guid]::NewGuid().ToString('N')))).FullName
    $source=[IO.Directory]::CreateDirectory((Join-Path $dir 'input')).FullName
    function Fixture([string]$Name,[string]$Value) {
        $path=Join-Path $source $Name
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        [IO.File]::WriteAllText($path,$Value,[Text.UTF8Encoding]::new($true))
    }
    Fixture 'SystemInfoLogs/MDEClientAnalyzer.xml' @'
<MDEResults>
 <general><scriptVersion displayName="Analyzer version">1.2.3</scriptVersion></general>
 <devInfo><deviceName displayName="Device Host Name"><value>personal-machine</value></deviceName><CurlProxy displayName="Proxy"><value>do-not-copy</value></CurlProxy></devInfo>
 <AVCompInfo><AVPlatformVersion displayName="Platform"><value>4.18.25010.1</value></AVPlatformVersion></AVCompInfo>
 <EDRCompInfo>
  <OrgId displayName="Organisation"><value>do-not-copy</value></OrgId>
  <SenseVersion displayName="Sensor"><value>10.9.8.7</value><alert>None</alert></SenseVersion>
  <Service displayName="Sensor service"><value>Stopped</value><alert>High</alert></Service>
 </EDRCompInfo>
 <events>
  <event id="11"><severity>Error</severity><category>Connectivity</category><check>Connectivity check</check><checkresult>Example failure</checkresult><guidance>Review proxy settings.</guidance></event>
 </events>
</MDEResults>
'@
    Fixture 'SystemInfoLogs/InstalledPackages.csv' @'
Name,PackageFullName,Publisher,Version,Architecture,Status,SignatureKind,InstallLocation
Example.Editor,do-not-copy,do-not-copy,8.0.4.0,X64,Ok,Store,C:\do-not-copy
Example.Shell,do-not-copy,do-not-copy,1.0.0.0,ARM64,NeedsRemediation,System,C:\do-not-copy
'@
    Fixture 'SystemInfoLogs/InstalledUpdates.txt' @'
Source        Description      HotFixID     InstalledBy
do-not-copy   Security Update  KB5061234    do-not-copy
do-not-copy   Update           KB5061234    do-not-copy
do-not-copy   Update           KB5012345    do-not-copy
A note mentioning KB5000000 and KB1111111
'@
    $nl=[environment]::NewLine
    Fixture 'SystemInfoLogs/MDEClientAnalyzer.txt' (@('### MDE CommandLine usage information ###','-a','-h','-o','do-not-copy','-r','-n','### END ###') -join $nl)
    Fixture 'DefenderAV/PerfReport.txt' @'
TopFiles
========
Count TotalDuration MinDuration AverageDuration MaxDuration MedianDuration Path
----- ------------- ----------- --------------- ----------- -------------- ----
    2    100.0020ms    2.0010ms       50.0010ms   98.0010ms      50.0010ms D:\private-file

    Count TotalDuration MinDuration AverageDuration MaxDuration MedianDuration ProcessPath
        2    100.0020ms    2.0010ms       50.0010ms   98.0010ms      50.0010ms D:\nested-secret.exe
    ScanType Duration Reason SkipReason Comments Process Path
    RealTimeScan 98.0010ms    Open    Not skipped 0 nested-secret

TopProcesses
============
Count TotalDuration MinDuration AverageDuration MaxDuration MedianDuration ProcessPath
    3  120,0330ms   0,0010ms    40,0110ms   120,0010ms    0,0310ms private-file
    1  1003  1  2  3  4 no-units
    2  30.0000ms 25.0000ms 15.0000ms 5.0000ms 15.0000ms contradictory
TopScans
========
ScanType Duration Reason SkipReason Comments Process Path
RealTimeScan 32.6501ms Open Not skipped 0 private-file
FileScan 0.0000ms Open Optimization 0 private-file
'@
    Fixture 'Network/NotNetTrace.etl' 'random bytes'
    Fixture 'FullSenseClient.etl' 'unreadable'
    Fixture 'merged.etl' 'fake sample'
    $invocations=[Collections.Generic.List[string]]::new()
    function Get-MpPerformanceReport {
        [CmdletBinding()]
        param($Path,$TopFiles,$TopProcesses,$TopExtensions,$TopScans,$TopScansPerFile,$TopScansPerProcess,$TopScansPerExtension,$TopPaths,$MinDuration,[switch]$Raw,[switch]$Overview)
        $invocations.Add($Path)
        if (-not $Overview -or -not $Raw -or $TopScans -ne 100 -or $TopPaths -ne 5 -or $MinDuration -ne '0ms' -or
            (Get-Content -LiteralPath $Path -Raw -Encoding utf8) -ne 'fake sample') {throw 'Expected only a bounded ETL replay.'}
        $warning=[Management.Automation.RemoteException]::new('warning: duplicate start event with same key dropped')
        [Management.Automation.ErrorRecord]::new($warning,'NativeCommandError','NotSpecified',$null)
        $stamp=[datetimeoffset]::Parse('2026-03-15T12:00:00Z').ToFileTime()
        [pscustomobject]@{
            Overview=@{StartTime=$stamp;EndTime=$stamp+300000;RealTimeScans=1;FileScans=0;OnDemandScans=0;ProcessScans=0;SkipScanCount=0}
            TopFiles=@(@{Path='D:\Demo\example.xml';Count=1;TotalDuration=220000})
            TopScans=@([pscustomobject]@{Path='D:\Demo\example.xml';Duration=220000;StartTime=$stamp;ProcessPath='D:\Tool.exe';SkipReason='Not skipped'})
        }
    }
    $out=Import-MsDefenderSupportBundle -Path $source -OutputPath $dir
    $plain=Read-DefenderReport $out.JsonReport
    $s=$plain.SupportBundle
    Confirm-Analyzer ($invocations.Count -eq 0) 'no implicit replay'
    Confirm-Analyzer ($s.Packages.Count -eq 2 -and $s.Packages[1].Status -eq 'NeedsRemediation') 'Appx status without full publisher or install path'
    Confirm-Analyzer ($s.PerformanceRows.Count -eq 4 -and $s.PerformanceRows[0].DurationMs -eq 100.002 -and $s.PerformanceRows[0].Count -eq 2) 'Microsoft text report values and units'
    Confirm-Analyzer ($s.PerformanceRows[1].Category -eq 'Process' -and $s.PerformanceRows[1].MedianMs -eq 0.031 -and $s.PerformanceRows[1].DurationMs -eq 120.033) 'decimal comma does not become a thousands separator'
    Confirm-Analyzer ($s.PerformanceRows[2].ScanType -eq 'RealTimeScan' -and $s.PerformanceRows[2].DurationMs -eq 32.6501 -and $s.PerformanceRows[3].Rank -eq 2) 'ignore nested scan contexts, preserve zero'
    Confirm-Analyzer ($s.PerformanceRows[0].SourceFile -eq 'DefenderAV/PerfReport.txt' -and $s.PerformanceRows[0].SourceHash.Length -eq 64) 'trace summary links to text'
    Confirm-Analyzer ([IO.File]::ReadAllText($out.JsonReport) -notmatch 'nested-secret|no-units|contradictory') 'text metadata never promotes wrapped rows, malformed rows or targets'
    Confirm-Analyzer ($s.UpdateReferences.Count -eq 4 -and ($s.UpdateReferences | Where-Object KB -eq 'KB5061234').Mentions -eq 2) 'deduplicated update references, no unsupported installation claim'
    Confirm-Analyzer ($s.Components.Count -eq 7 -and @($s.Components | Where-Object Withheld).Count -eq 3) 'known device, proxy and organisation values omitted'
    Confirm-Analyzer ($s.Components[0].SourceFile -eq 'SystemInfoLogs/MDEClientAnalyzer.xml' -and $s.Findings[0].SourceHash.Length -eq 64) 'client XML provenance'
    Confirm-Analyzer ($s.Options.Count -eq 5 -and ($s.Options | Where-Object Option -eq '-a').Members.Count -eq 2) 'option links to member records'
    Confirm-Analyzer (($s.Options | Where-Object Option -eq '-n').Coverage -eq 'Missing') 'does not match a lookalike trace suffix'
    Confirm-Analyzer (($s.Options | Where-Object Option -eq '-r').Coverage -eq 'Context only') 'flags without outputs'
    Confirm-Analyzer (($s.Options | Where-Object Option -eq '-h').Coverage -eq 'Unavailable') 'unreadable trace is not success'
    Confirm-Analyzer (($s.Options | Where-Object Option -eq '-a').Coverage -eq 'Partial') 'limited evidence is explicit'
    Confirm-Analyzer (($s.Options | Where-Object Option -eq '-o').Coverage -eq 'Processed') 'XML was processed'
    Confirm-Analyzer ([IO.File]::ReadAllText($out.JsonReport) -notmatch 'personal-machine|do-not-copy|private-file') 'avoid unrelated values from inventory and arguments'
    foreach ($target in 'missing.etl','..\merged.etl','*etl','SystemInfoLogs/MDEClientAnalyzer.xml','NotNetTrace.etl') {
        $caught=$false
        try {Import-MsDefenderSupportBundle -Path $source -OutputPath $dir -RecordingMember $target | Out-Null}
        catch {$caught=$_.Exception.Message -like '*recording member*'}
        Confirm-Analyzer $caught "reject wrong recording member"
    }
    Confirm-Analyzer ($invocations.Count -eq 0) 'no substitute or path traversal'
    $out=Import-MsDefenderSupportBundle -Path $source -OutputPath $dir -RecordingMember 'merged.etl' -TopN 5 -ScanLimit 100
    $record=Read-DefenderReport $out.JsonReport
    Confirm-Analyzer ($invocations.Count -eq 1 -and -not (Test-Path -LiteralPath $invocations[0])) 'staged file only, cleaned up'
    Confirm-Analyzer ($record.ScanProfile.Measured -eq 1 -and $record.ScanProfile.BusyMs -eq 22 -and $record.PerformanceImpactTable.Count -eq 2) 'ranked and timeline analysis'
    Confirm-Analyzer ($record.ReportMetadata.Kind -eq 'Support' -and $record.SourceInfo.Sha256 -eq (Get-FileHash -LiteralPath (Join-Path $source 'merged.etl')).Hash) 'retain archive and member digests'
    Confirm-Analyzer ($record.ReportMetadata.DuplicateStartWarnings -eq 1) 'selected trace reader limitations follow the support report'
    $files=$record.SupportBundle.Files
    Confirm-Analyzer (($files | Where-Object File -eq 'merged.etl').Status -eq 'Replayed' -and $record.SourceInfo.Member -eq 'merged.etl') 'member status'
    Confirm-Analyzer (($record.SupportBundle.Options | Where-Object Option -eq '-a').Coverage -eq 'Processed') 'explicit replay supersedes trace sample state'
    Confirm-Analyzer ($record.ExclusionSuggestions.Count -eq 0) 'no live recommendations'
    Copy-Item -LiteralPath $out.HtmlReport -Destination (Join-Path $Root 'analyzer-trace.html') -Force
    Write-Host "[PASS] $($checks.Count) Client Analyzer package evidence, coverage and ETL selection checks."
} $OutputRoot
