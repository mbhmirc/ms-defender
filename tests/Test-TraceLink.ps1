#Requires -Version 5.1
# Only join reports when both refer to the same trace. Never follow a path in JSON.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('link-'+[guid]::NewGuid().ToString('N')))).FullName
$checks=0
function Confirm-Link([bool]$Pass,[string]$Behavior) {
    if (-not $Pass) {throw "Trace link failed for $Behavior"}
    $script:checks++
}
$epoch=[datetimeoffset]::Parse('2026-02-01T00:00:00Z')
$start=$epoch.ToFileTime()
$origin=$epoch.ToUnixTimeMilliseconds()
$raw=[pscustomobject]@{
    Overview=@{StartTime=$start;EndTime=$start+30000000;RealTimeScans=4;FileScans=0;OnDemandScans=0;ProcessScans=0;SkipScanCount=0}
    TopProcesses=@(@{ProcessPath='C:\Tools\fixture-private-test.exe';TotalDuration=15000000;Count=4})
    TopScans=@(foreach ($i in 0,1,2,3) {
        [pscustomobject]@{
            Path="D:\Demo\$i.bin";ProcessPath='C:\Tools\fixture-private-test.exe';ScanType='RealTimeScan'
            StartTime=$start+$i*7000000;Duration=5000000;SkipReason='Not skipped';ProcessId=17
        }
    })
}
$replay=& $module { param($r) ConvertFrom-DefenderTrace $r 'Laboratory' 2 4 0 'saved.etl' 50000 } $raw
$replay.SourceInfo | Add-Member NoteProperty Format 'ETL'
$replay.ReportMetadata | Add-Member NoteProperty DuplicateStartWarnings 1
$replay.SourceInfo | Add-Member NoteProperty Sha256 ('a'*64)
$audit=[pscustomobject]@{
    ReportMetadata=[pscustomobject]@{Kind='Audit';ComputerName='Laboratory';Demo=$true;SyntheticWorkload=$true;RealTimeProtection=$true
        RecordingFile='Z:\inaccessible\saved.etl';RecordingSha256=('A'*64);RecordDuration=2;RecordingStartUnixMs=$origin-100;SampleIntervalSeconds=1
        GeneratedAt='2026-02-01 00:01:00';TopN=4;MinDurationMs=0}
    TopScanContexts=$replay.TopScanContexts;PerformanceImpactTable=$replay.PerformanceImpactTable
    ResourceSamples=@(
        @{AtMs=$origin-80;DefenderCpu=11;HostCpu=19}
        @{AtMs=$origin+250;DefenderCpu=16;HostCpu=21}
        @{AtMs=$origin+900;DefenderCpu=20;HostCpu=75}
        @{AtMs=$origin+1200;DefenderCpu=8;HostCpu=45}
        @{AtMs=$origin+1700;DefenderCpu=$null;HostCpu=51}
    )
    LoadEvidence=@{StartMs=$origin+600;EndMs=$origin+1600;Mode='Mixed';MatchedCount=0;Matches=@();Files=4}
    ExclusionSuggestions=@();WithheldEvidence=@()
}
$a=Join-Path $dir 'audit.json'
$b=Join-Path $dir 'replay.json'
function Save-Inputs {
    $audit | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $a -Encoding UTF8
    $replay | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $b -Encoding UTF8
}
function Reject-Link([string]$ErrorText,[switch]$Legacy) {
    $caught=$false
    try { Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir -MatchLegacyScans:$Legacy | Out-Null }
    catch { $caught=$_.Exception.Message -like "*$ErrorText*" }
    Confirm-Link $caught "reject $ErrorText"
}
Save-Inputs
$hash=(Get-FileHash -LiteralPath $a).Hash
$result=Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir
$paired=Get-Content -Raw -LiteralPath $result.JsonReport -Encoding UTF8 | ConvertFrom-Json
$link=$paired.TraceLink
Confirm-Link ($paired.ReportMetadata.ReplayDuplicateStartWarnings -eq 1) 'do not hide a reader warning on join'
Confirm-Link ($link.Method -eq 'Recording SHA-256' -and $link.AuditSha256 -eq $hash -and $link.ReplaySha256 -eq (Get-FileHash -LiteralPath $b).Hash) 'identity by digest on both inputs'
Confirm-Link ($link.RequestedStartMs -eq -100 -and $link.RequestedEndMs -eq 1900 -and $link.TraceSpanMs -eq 3000) 'distinct trace and requested windows'
Confirm-Link ($link.SamplesInTrace -eq 4 -and $link.SamplesOutside -eq 1 -and $link.WorkloadStartMs -eq 600 -and $link.WorkloadEndMs -eq 1600) 'generator and counter clocks'
Confirm-Link ($paired.ReportMetadata.Kind -eq 'Investigation' -and $paired.ReportMetadata.SyntheticWorkload -and $paired.ScanProfile.SourceRows -eq 4) 'retain classification and replay coverage'
Confirm-Link ($paired.ResourceActivity.CpuReadings -eq 4 -and $paired.ResourceActivity.MissingCpu -eq 1 -and $paired.ResourceActivity.CpuP95 -eq 20) 'backfill original audit activity without touching counters'
Confirm-Link ($paired.TopScanContexts.Count -eq 4 -and $paired.ResourceSamples.Count -eq 5 -and $paired.PerformanceImpactTable.Count -eq $audit.PerformanceImpactTable.Count) 'retain ranked evidence and original counters'
Confirm-Link ((Get-FileHash -LiteralPath $a).Hash -eq $hash) 'immutable input'
$checked=Test-MsDefenderTrace -AuditPath $a -ReplayPath $b -ReportPath $result.JsonReport
Confirm-Link ($checked.Verified -and -not $checked.InventoryChecked -and $null -eq $checked.RankedMatches -and $null -eq $checked.ReplayMatches) 'digest link without private inventory has no generated counts'
$denied=$false
try { Test-MsDefenderTrace -AuditPath $a -ReplayPath $b -ReportPath $result.JsonReport -RequireInventory | Out-Null }
catch { $denied=$_.Exception.Message -like '*Trace verification*' }
Confirm-Link $denied 'require the original inventory when checking generated scans'
Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot 'linked.html') -Force
Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot 'linked.json') -Force
$native=[IO.File]::ReadAllText($result.JsonReport)
$changedLink=Join-Path $dir 'changed.json'
foreach ($altered in @(
    $native.Replace('"Recording SHA-256"','"Some method"')
    $native.Replace('"Recording SHA-256"','"recording sha-256"')
    $native.Replace('"Recording SHA-256"','"Ranked scan match"')
    $native.Replace('"P95Ms":','"P95Ms":1,"P95Ms":')
)) {
    [IO.File]::WriteAllText($changedLink,$altered)
    $caught=$false
    try { Export-MsDefenderDashboard -ReportPath $changedLink -OutputPath (Join-Path $dir 'changed.html') | Out-Null }
    catch { $caught=$_.Exception.Message -like '*native profile*' }
    Confirm-Link ($native -cne $altered -and $caught) 'reject relabeled digest links or duplicate profile fields'
}
$shared=Join-Path $dir 'shared.html'
Confirm-Link ([IO.File]::ReadAllText($result.JsonReport) -match 'fixture-private-test\.exe') 'linked evidence contains the private process marker'
Export-MsDefenderDashboard -ReportPath $result.JsonReport -OutputPath $shared -Redact | Out-Null
Confirm-Link ([IO.File]::ReadAllText($shared) -notmatch "$hash|inaccessible|Laboratory|0\.bin|fixture-private-test\.exe") 'redaction removes linkage'
$replay.ScanProfile.Measured=0
$replay.ScanProfile.Skipped=4
Save-Inputs
Reject-Link 'native profile'
$replay.ScanProfile.Measured=4
$replay.ScanProfile.Skipped=0
$replay.ScanProfile.P95Ms=1
Save-Inputs
Reject-Link 'native profile'
$replay.ScanProfile.P95Ms=500
$replay.ScanProfile.PSObject.Properties.Remove('StartRemainderTicks')
Save-Inputs
$compatible=Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir
Confirm-Link (Test-MsDefenderTrace -AuditPath $a -ReplayPath $b -ReportPath $compatible.JsonReport).Verified 'whole millisecond legacy trace origin'
$replay.ScanProfile | Add-Member NoteProperty StartRemainderTicks 0L
$replay.SourceInfo.Sha256='b'*64
Save-Inputs
Reject-Link 'digest' -Legacy
$replay.SourceInfo.Sha256='a'*64
$replay.SourceInfo.Format='DefenderRaw'
Save-Inputs
Reject-Link 'ETL replay'
$replay.SourceInfo.Format='ETL'
$replay.ReportMetadata.ComputerName='Other'
Save-Inputs
Reject-Link 'host'
$replay.ReportMetadata.ComputerName='Laboratory'
$replay.ScanProfile.StartUnixMs=$origin+30000
Save-Inputs
Reject-Link 'overlap'
$replay.ScanProfile.StartUnixMs=$origin
$replay.ScanProfile.SourceRows=10
Save-Inputs
Reject-Link 'row count'
$replay.ScanProfile.SourceRows=4
$audit.ReportMetadata.PSObject.Properties.Remove('RecordingSha256')
Save-Inputs
Reject-Link 'MatchLegacyScans'
$result=Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir -MatchLegacyScans
$link=(Get-Content -Raw -LiteralPath $result.JsonReport -Encoding UTF8 | ConvertFrom-Json).TraceLink
Confirm-Link ($link.Method -eq 'Ranked scan match' -and $link.MatchedRanks -eq 4) 'legacy evidence is labelled distinctly'
$denied=$false
try { Test-MsDefenderTrace -AuditPath $a -ReplayPath $b -ReportPath $result.JsonReport | Out-Null }
catch { $denied=$_.Exception.Message -like '*Trace verification*' }
Confirm-Link $denied 'legacy matches cannot establish a digest link'
# Separate the historical audit from the current replay before changing precision.
$audit.TopScanContexts=@($replay.TopScanContexts | ForEach-Object { $_.PSObject.Copy() })
$replay.TopScanContexts[0].DurationMs=500.0012
Save-Inputs
$legacy=Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir -MatchLegacyScans
Confirm-Link ([IO.File]::Exists($legacy.JsonReport)) 'legacy 0.01 ms duration rounded from a precise trace'
$audit.ReportMetadata | Add-Member NoteProperty RankedDurationDecimals 4
Save-Inputs
Reject-Link 'rank' -Legacy
$audit.ReportMetadata.PSObject.Properties.Remove('RankedDurationDecimals')
$replay.TopScanContexts[0].DurationMs=500
$audit.ReportMetadata.RecordingFile='old.etl'
Save-Inputs
Reject-Link 'file name' -Legacy
$audit.ReportMetadata.RecordingFile='saved.etl'
$audit.TopScanContexts=@($replay.TopScanContexts[0],$replay.TopScanContexts[1])
Save-Inputs
Reject-Link 'three' -Legacy
$audit.TopScanContexts=@($replay.TopScanContexts[1],$replay.TopScanContexts[0],$replay.TopScanContexts[2],$replay.TopScanContexts[3])
Save-Inputs
Reject-Link 'rank' -Legacy
# The origin is 0.9 ms past its displayed millisecond. The third start
# floors to 10 ms after the displayed origin, while still in the trace.
$edgeTrace=[pscustomobject]@{
    Overview=[pscustomobject]@{StartTime=$start+9000;EndTime=$start+109000}
    TopScans=@(foreach($i in 0,1,2) {
        [pscustomobject]@{Path="D:\Demo\$i.bin";ProcessPath='C:\Tools\fixture.exe';ScanType='RealTimeScan'
            StartTime=$start+9000+@(0,3000,93000)[$i];Duration=2001;SkipReason='Not skipped';ProcessId=17}
    })
}
$replay=& $module { param($r) ConvertFrom-DefenderTrace $r 'Laboratory' 2 4 0 'saved.etl' 50000 } $edgeTrace
$replay.SourceInfo | Add-Member NoteProperty Format 'ETL'
$replay.SourceInfo | Add-Member NoteProperty Sha256 ('a'*64)
$audit.TopScanContexts=@($replay.TopScanContexts)
Save-Inputs
$legacy=Join-MsDefenderTrace -AuditPath $a -ReplayPath $b -OutputPath $dir -MatchLegacyScans
Confirm-Link ([IO.File]::Exists($legacy.JsonReport)) 'match in the last fractional millisecond'
$replay.ScanProfile.Rows[2].OffsetMs=10
Save-Inputs
Reject-Link 'three' -Legacy
$replay.ScanProfile.Rows[2].OffsetMs=9
Save-Inputs
Reject-Link 'three' -Legacy
Write-Host "[PASS] $checks trace linkage, clock alignment and incompatible input checks."
