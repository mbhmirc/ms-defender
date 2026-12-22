#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'scan-skips')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Skips([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Scan-skip evidence failed for $Name"}
    $checks.Add($Name)
}
$entries=@(
    'Reason[Not Supported]'
    '2026-03-05T05:30:25.123 Engine skipped a requested scan for [pid:7]. Reason [Scan Error]. Error Code [800007FF].'
    '2026-03-05T07:31:25.123 Engine skipped a requested scan for [pid:9,tid:2]. Reason [Scan Error]. Error Code [800007ff].'
    '2026-03-05T07:32:25.123 Engine skipped a requested scan for [D:\Private\Report [final].zip]. Reason [Password protected]. Error Code [0].'
    '2026-03-05T07:32:25.123 Engine skipped a requested scan for [D:\Private\Reason[Test]]. Reason [Scan Error]. Error Code [800007FF].'
    '2026-03-06T00:00:25.123Z Engine skipped a requested scan for [pid:7]. Reason[Scan Error]'
    'Message mentions Reason[Unknown]'
    '2026-03-06T00:00:25.123Z path Reason [Fake].'
    'Reason [Test]. Error Code [not-a-number].'
    'Reason[private\secret]'
    'Reason [=FORMULA]'
    'Reason[__proto__]'
)
$path=Join-Path $dir 'MPScanSkip-Sample.log'
[IO.File]::WriteAllLines($path,$entries,[Text.UnicodeEncoding]::new($false,$false))
[IO.File]::WriteAllText((Join-Path $dir 'MPScanSkip-Other.log'),'Reason [Scan Error]')
$cab=Get-MsDefenderCabIntelligence -ExtractedDirectory $dir
$skips=$cab.ScanSkips
Check-Skips ($skips.TotalSkipped -eq 7) 'spaced, compact and timestamped formats only'
Check-Skips ($skips.ByReason.'Scan Error' -eq 5 -and $skips.ByReason.'Password protected' -eq 1 -and $skips.ByReason.'Not Supported' -eq 1) 'reason totals'
Check-Skips ($skips.Sources.Count -eq 2 -and $skips.Groups.Count -eq 6 -and $skips.Ungrouped -eq 0) 'file, day, reason, target kind and error code grouping'
Check-Skips (($skips.Groups|Measure-Object Count -Sum).Sum -eq 7) 'all accepted rows accounted for once'
$group=$skips.Groups|Where-Object Count -eq 2
Check-Skips ($group.FirstLine -eq 2 -and $group.LastLine -eq 3 -and $group.TargetType -eq 'Process reference' -and
    $group.ErrorCode -ceq '800007FF' -and $group.Date -eq '2026-03-05') 'typed code, target and location'
Check-Skips ($group.FirstRecorded -eq '2026-03-05T05:30:25.123' -and $group.LastRecorded -eq '2026-03-05T07:31:25.123') 'retain both source clock labels'
Check-Skips (($skips|ConvertTo-Json -Depth 10) -notmatch 'private|secret|Fake|FORMULA|pid:|tid:|proto__') 'raw targets, unsupported fields and embedded reasons omitted'
$source=$skips.Sources|Where-Object File -eq 'MPScanSkip-Sample.log'
Check-Skips ($source.Count -eq 6 -and $source.Sha256 -eq (Get-FileHash -LiteralPath $path).Hash) 'source digest and count'
$findings=@($cab.Findings|Where-Object FindingId -eq 'ScanSkips.Present')
Check-Skips (($findings|Measure-Object Count -Sum).Sum -eq 7) 'same counts in findings and log review'
$codes=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'scan-skip-codes')).FullName
[IO.File]::WriteAllLines((Join-Path $codes 'MPScanSkip-Codes.log'),[string[]]@(
    'Reason [Scan Error]. Error Code [0x8007000a].'
    'Reason [Scan Error]. Error Code [0X8007000A].'
    'Reason [Scan Error]. Error Code [8007000a].'
))
$spelled=(Get-MsDefenderCabIntelligence -ExtractedDirectory $codes).ScanSkips
Check-Skips ((@($spelled.Groups.ErrorCode|Sort-Object) -join ',') -ceq '0x8007000A,8007000A' -and
    ($spelled.Groups|Where-Object ErrorCode -ceq '0x8007000A').Count -eq 2) 'lower-case prefix and upper-case hex digits'
$example=[pscustomobject]@{
    ReportMetadata=@{Kind='Audit';ComputerName='Sample';Demo=$true;GeneratedAt='2026-03-06'}
    PerformanceImpactTable=@()
    CABIntelligence=$cab
}
$inputPath=Join-Path $OutputRoot 'scan-skips.json'
$example|ConvertTo-Json -Depth 15|Set-Content -LiteralPath $inputPath -Encoding UTF8
Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath (Join-Path $OutputRoot 'scan-skips.html') -Force|Out-Null
Write-Host "[PASS] $($checks.Count) scan skip projection, source locations and filter checks."
