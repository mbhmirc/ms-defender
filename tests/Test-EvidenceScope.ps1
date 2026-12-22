#Requires -Version 5.1
# Challenge attribution without issuing any Defender commands.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Check-Scope([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Attribution failed for $Test"}
        $checks.Add($Test)
    }
    function New-Reading([double]$Ms,[string]$File='D:\Review\obj\a.pdb',[string]$Image='D:\Tools\builder.exe',[string]$Type='RealTimeScan',[string]$Why='Not skipped') {
        [pscustomobject]@{Path=$File;ProcessPath=$Image;Duration=$Ms;ScanType=$Type;SkipReason=$Why}
    }
    $empty=@{Paths=@();Extensions=@();Processes=@()}
    $pressure=[pscustomobject]@{Status='Elevated';MinimumTargetMs=2000;MinimumTargetShare=20}
    $repeated=@{TopExtensions=@(
        $null
        @{Extension='PDB';TotalDuration=3000;Count=1;Scans=@(New-Reading 3000 'D:\Review\one\a.pdb')}
        @{Extension='.pdb';TotalDuration=6000;Count=1;Scans=@(New-Reading 6000 'D:\Review\two\b.pdb')}
    )}
    $review=Get-DefenderRecommendationResult $repeated $empty $true $false
    $rankings=@(Get-DefenderImpactTable $repeated)
    $small=@($review.Suggestions|Where-Object CategoryMs -eq 3000)
    $large=@($review.Suggestions|Where-Object CategoryMs -eq 6000)
    Check-Scope ($small.Count -eq 1 -and $large.Count -eq 1 -and $small[0].EvidenceMs -eq 3000 -and
        $large[0].EvidenceMs -eq 6000 -and $small[0].Value -match '\\one$' -and $large[0].Value -match '\\two$') 'keep duplicate normalized suffixes tied to their measured folders'
    Check-Scope ($rankings.Count -eq 2 -and $review.ExtensionHotspots[0].SourceOrdinal -eq $rankings[1].SourceOrdinal -and
        $review.ExtensionHotspots[1].SourceOrdinal -eq $rankings[0].SourceOrdinal) 'ordinals refer to non-null source rows'
    $repeated.TopScans=@(New-Reading 2500 'D:\Review\one\a.pdb')
    $repeated.TopExtensions[2].Scans=@()
    $oneNested=Get-DefenderRecommendationResult $repeated $empty $true $false
    Check-Scope ($oneNested.ExtensionHotspots[0].ObservedDurationMs -eq 0 -and
        $null -eq $oneNested.ExtensionHotspots[0].ObservedCoveragePercent -and
        $oneNested.ExtensionHotspots[0].AttributionSource -eq 'Ambiguous extension' -and
        $oneNested.ExtensionHotspots[1].ObservedDurationMs -eq 3000 -and
        $oneNested.Suggestions.Count -eq 1) 'nested evidence retained while an ambiguous fallback is withheld'
    $repeated.TopExtensions[1].Scans=@()
    $neither=Get-DefenderRecommendationResult $repeated $empty $true $false
    Check-Scope ($neither.Suggestions.Count -eq 1 -and $neither.Suggestions[0].Type -eq 'ContextualPath' -and
        @($neither.ExtensionHotspots|Where-Object ObservedDurationMs -gt 0).Count -eq 0) 'a global context cannot support duplicate extension entries'
    $ext=[pscustomobject]@{Extension='pdb';TotalDuration=10000;Count=12;Scans=@(
        New-Reading 1500
        New-Reading 1400 'D:\Review\obj\b.pdb' 'D:\Tools\other.exe'
        New-Reading 900 'D:\Review\obj\c.pdb' 'D:\Tools\builder.exe' 'OnDemandScan'
        New-Reading 3200 'D:\Review\obj\d.pdb' 'D:\Tools\builder.exe' 'RealTimeScan' 'Optimization'
        New-Reading 300 'D:\Review\obj\e.pdb' 'D:\Tools\other.exe' 'RealTimeScan' 'New status'
        New-Reading 1200 'D:\Review\obj\f.obj'
    )}
    $raw=@{TopExtensions=@($ext);TopScans=@();TopProcesses=@()}
    $result=Get-DefenderRecommendationResult $raw $empty $true $false
    $hot=$result.ExtensionHotspots[0]
    Check-Scope ($hot.ObservedDurationMs -eq 3800 -and $hot.ObservedCoveragePercent -eq 38) 'ignore skipped, undocumented and mismatched extension rows'
    $folder=$hot.HotspotFolders[0]
    Check-Scope ($folder.TopProcessDurationMs -eq 2400 -and $folder.TopProcessOnAccessMs -eq 1500 -and $folder.VerifiedDurationMs -eq 3800) 'only timed and measured rows in the selected scope'
    $row=$result.Suggestions[0]
    Check-Scope ($row.EvidenceMs -eq 1500 -and $row.CategoryMs -eq 10000 -and $row.RelativeSharePercent -eq 15 -and $row.Impact -eq 'MEDIUM') 'process intersection rather than extension total'
    Check-Scope ($row.EvidenceSource -eq 'Observed' -and $row.EvidenceBasis -match 'process') 'plain-language scope and origin'
    $screen=Select-DefenderReviewCandidates $result $pressure
    Check-Scope ($screen.Candidates.Count -eq 0 -and $screen.Held.Count -eq 1 -and $screen.Held[0].DurationMs -eq 1500 -and $screen.Held[0].CategoryMs -eq 10000) 'candidate cannot borrow evidence'
    $broad=Get-DefenderRecommendationResult $raw $empty $false $false
    Check-Scope ($broad.Suggestions[0].EvidenceMs -eq 3800 -and $broad.Suggestions[0].RelativeSharePercent -eq 38) 'folder-scoped evidence separate from process subset'
    $test=Get-DefenderRecommendationResult $raw $empty $true $true
    Check-Scope ($test.Suggestions.Count -eq 0) 'a validation capture never promotes unrelated activity'
    $ext.Scans=@(New-Reading 5000 'D:\Review\obj\a.pdb' 'D:\Tools\builder.exe' 'RealTimeScan' '')
    $legacy=Get-DefenderRecommendationResult $raw $empty $true $false
    Check-Scope ($legacy.ExtensionHotspots[0].ObservedDurationMs -eq 5000 -and $legacy.Suggestions[0].EvidenceMs -eq 0 -and (Select-DefenderReviewCandidates $legacy $pressure).Held.Count -eq 1) 'legacy observations remain visible without certifying a missing status'
    $builder='D:\Tools\builder.exe'
    $process=@{ProcessPath=$builder;TotalDuration=20000;Scans=@(
        New-Reading 2700
        New-Reading 1100 'D:\Review\obj\b.pdb' $builder 'OnDemandScan'
        New-Reading 4000 'D:\Review\obj\c.pdb' 'D:\Tools\other.exe'
    )}
    $proc=Get-DefenderRecommendationResult @{TopProcesses=@($process)} $empty $true $false
    Check-Scope ($proc.Suggestions[0].EvidenceMs -eq 2700 -and $proc.Suggestions[0].CategoryMs -eq 20000 -and $proc.Suggestions[0].RelativeSharePercent -eq 13.5) 'process rollup constrained to matching on-access evidence'
    Check-Scope ((Select-DefenderReviewCandidates $proc $pressure).Held.Count -eq 1) 'relative share uses the same scope as duration'
    $boundary=@{Suggestions=@(@{Value='borderline';EvidenceMs=2000;RelativeSharePercent=20;TotalRankedMs=10010;EvidenceSource='Observed'})}
    Check-Scope ((Select-DefenderReviewCandidates $boundary $pressure).Held.Count -eq 1) 'rounding must not cross a threshold'
    foreach ($bad in @([double]::NaN,[double]::PositiveInfinity,'4000',-1)) {
        $boundary.Suggestions[0].EvidenceMs=$bad
        Check-Scope ((Select-DefenderReviewCandidates $boundary $pressure).Held.Count -eq 1) 'non-finite, negative and string durations are not evidence'
    }
    $paths=@('D:\Review\Packages\OpenAI.Codex_demo\local\example.pdb','D:\Review\Codex\Network\cache.pdb')
    foreach ($path in $paths) {
        $row=New-Reading 7000 $path
        $probe=Get-DefenderRecommendationResult @{TopScans=@($row);TopExtensions=@(@{Extension='pdb';TotalDuration=7100;Scans=@($row)})} $empty $true $false
        Check-Scope ($probe.TopScanContexts[0].EvidenceSource -eq 'ToolingNoise' -and $probe.Suggestions.Count -eq 0) 'observer paths never become recommendations'
    }
    $tool='D:\Tools\OpenAI.Codex_demo\app\Codex.exe'
    $probe=Get-DefenderRecommendationResult @{TopScans=@((New-Reading 7100 'D:\Review\obj\a.pdb' $tool));TopProcesses=@(@{ProcessPath=$tool;TotalDuration=7100})} $empty $true $false
    Check-Scope ($probe.Suggestions.Count -eq 0) 'observer process suppressed'
    $skipped=Get-DefenderRecommendationResult @{TopScans=@(
        New-Reading 5500 'D:\Review\obj\sample.pdb' $builder 'RealTimeScan' 'Excluded'
        New-Reading 3000 'D:\Review\obj\sample.pdb' $builder 'OnDemandScan'
    )} $empty $true $false
    Check-Scope ($skipped.Suggestions.Count -eq 0 -and $skipped.TopScanContexts[0].ScanState -eq 'Skipped') 'no contextual suggestion from skipped or on-demand records'
    $testPath='D:\Review\DefenderWorkload_example\project\obj\generated.pdb'
    $helper='D:\Review\DefenderWorkload_example\defender-workload-helper.exe'
    $example=New-Reading 6400 $testPath $helper
    $demo=Get-DefenderRecommendationResult @{TopProcesses=@(@{ProcessPath=$helper;TotalDuration=6400});TopScans=@($example)} $empty $true $true
    Check-Scope ($demo.Suggestions.Count -eq 0 -and $demo.SuppressedCandidates[0].EvidenceSource -eq 'Synthetic' -and $demo.SuppressedCandidates[0].EvidenceMs -eq 6400) 'recovered native helper proof and stable origin'
    foreach ($case in @(@('D:\Data\MyDefenderWorkload_Archive',$false),@('D:\Data\DefenderWorkload_demo\obj',$true),@('D:/Data/DefenderWorkload_demo',$true))) {
        $map=@{}
        Add-FolderAggregateObservation -Map $map -FolderPath $case[0] -DurationMs 5 -ExamplePath ($case[0]+'\a.pdb')
        Check-Scope ($map[$case[0]].SyntheticOnly -eq $case[1]) 'synthetic folders need the workload name at the start of a path segment'
    }
    Check-Scope ((Test-SafeSuggestedFolderPath 'D:\Data\MyDefenderWorkload_Archive' @()) -and
        -not (Test-SafeSuggestedFolderPath 'D:\Data\DefenderWorkload_demo' @())) 'only workload folders are unsafe suggestions'
    $report=[pscustomobject]@{ReportMetadata=@{Kind='Audit';ComputerName='Example';Demo=$true;SyntheticWorkload=$true;GeneratedAt='2026-03-01 10:00:00'}
        PerformanceImpactTable=@();TopScanContexts=$demo.TopScanContexts;SuppressedCandidates=$demo.SuppressedCandidates;WithheldEvidence=$screen.Held
        ExclusionDiscovery=@{Paths=@();Processes=@();Extensions=@();Source='Sample'}}
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'scoped-evidence.html') -Force | Out-Null
    Write-Host "[PASS] $($checks.Count) evidence provenance, scope, threshold and observer isolation checks."
} $OutputRoot
