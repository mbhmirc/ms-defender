#Requires -Version 5.1
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot 'records')).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-Count([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Saved records failed for $Name"}
    $checks.Add($Name)
}
$files=@(foreach($i in 0,1) {
    $clock='2026-03-05T05:30:25.123Z'
    $entry=@{Timestamp=$clock;Setting='test';Field='New';Source='Local';File="part$i"}
    $group=@{Count=3;FindingId='Observation';Severity='High';SourceHash="digest$i";RawExcerpt='omitted-raw-sample'}
    $r=@{
        ReportMetadata=@{ComputerName='Sample';Kind='Support';Demo=$true;GeneratedAt='2026-03-05'}
        PerformanceImpactTable=@()
        CABIntelligence=@{
            Findings=@($group)
            ChangeHistory=@($entry,$entry)
            RecentDetections=@('omitted-raw-sample','value0')
            MPLogHighlights=@{
                ImpactRecords=@(@{Timestamp=$clock;ProcessImageName='example.exe';Count=22;TotalTimeMs=152;EstimatedImpact='15%'})
            }
        }
    }
    if ($i) {
        $r.CABIntelligence.ChangeHistory=@(@{Timestamp=$clock;Setting='test';Field='Old';Source='Local'},$entry)
        $r.CABIntelligence.RecentDetections=@('value0','value1','omitted-raw-sample')
        $r.CABIntelligence.MPLogHighlights.ImpactRecords[0].Count=23
        $r.CABIntelligence.CloudOperationalEvents=@{RecentCloudEvents=@(@{Timestamp=$clock})}
    }
    $p=Join-Path $dir "input-$i.json"
    $r|ConvertTo-Json -Depth 15|Set-Content -LiteralPath $p -Encoding UTF8
    $p
})
$out=[IO.Directory]::CreateDirectory((Join-Path $dir ([guid]::NewGuid().ToString('N')))).FullName
& (Join-Path $PSScriptRoot '../defender-compare.ps1') -BaselineReport $files[0] -CurrentReport $files[1] -OutputPath $out -NoOpenReport 6>$null
$f=(Get-ChildItem -LiteralPath $out -Filter '*.json').FullName
$text=Get-Content -LiteralPath $f -Raw -Encoding UTF8
$r=$text|ConvertFrom-Json
Check-Count ($null -ne $r.PSObject.Properties['EvidenceSets']) 'record group review'
Check-Count ($r.EvidenceSets.Count -eq 5 -and $r.CABIntelligenceChanges.Count -eq 0) 'separate scalar and record comparisons'
Check-Count ($text -notmatch 'omitted-raw-sample|digest0|example.exe') 'no raw observations copied into comparison JSON'
$events=$r.EvidenceSets|Where-Object Path -eq ChangeHistory
Check-Count ($events.Shared -eq 1 -and $events.BaselineOnly -eq 1 -and $events.CurrentOnly -eq 1) 'multiset difference preserves duplicates'
Check-Count (($r.EvidenceSets|Where-Object Path -eq Findings).Shared -eq 1) 'source digest is not a finding change'
Check-Count (($r.EvidenceSets|Where-Object Path -eq MPLogHighlights.ImpactRecords).Shared -eq 0) 'different count at same clock'
Check-Count (($r.EvidenceSets|Where-Object Path -eq RecentDetections).Shared -eq 2) 'scalar matching and ordering'
$cloud=$r.EvidenceSets|Where-Object Path -eq CloudOperationalEvents.RecentCloudEvents
Check-Count ($cloud.Status -eq 'Current only' -and $null -eq $cloud.Shared -and $null -eq $cloud.CurrentOnly) 'missing section does not imply a new event'
[IO.File]::Copy([IO.Path]::ChangeExtension($f,'html'),(Join-Path $OutputRoot 'records-saved.html'),$true)
Export-MsDefenderDashboard -ReportPath $files -OutputPath (Join-Path $OutputRoot 'records-pair.html') -Force|Out-Null
Write-Host "[PASS] $($checks.Count) evidence record overlap, coverage and bounded comparison checks."
