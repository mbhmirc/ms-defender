# Project the ranked lists independently. Never infer a process/file join.
$script:BuildPatterns=$null
function Get-DefenderBuildCosts($Report) {
    if (Get-Prop (Get-Prop $Report ReportMetadata) Redacted) { return }
    $rows=Get-MeasurementField $Report PerformanceImpactTable
    if ($rows -isnot [array]) { $rows=@() }
    Initialize-DefenderCounterReader BuildCosts
    if (-not $script:BuildPatterns) {
        $json=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'BuildPatterns.json'))|ConvertFrom-Json
        $rules=@{}
        foreach ($kind in 'Folders','Tools') {
            $entries=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
            foreach ($pair in $json.$kind.PSObject.Properties) {
                if ($pair.Name.Split('/').Length -gt 3) { throw 'Markers may contain up to three components.' }
                $entries.Add($pair.Name,$pair.Value)
            }
            $rules[$kind]=$entries
        }
        $script:BuildPatterns=$rules
    }
    $paths=Get-ComparableExclusions $Report Paths
    $apps=Get-ComparableExclusions $Report Processes
    [DefenderEvidence.BuildCosts]::Measure($rows,$script:BuildPatterns.Folders,$script:BuildPatterns.Tools,
        $paths,$apps,(Get-ExclusionListSource $Report Paths),(Get-ExclusionListSource $Report Processes))
}

function Get-MsDefenderBuildProfile {
    <#
    .SYNOPSIS
        Group listed file costs by parent folder and process costs by image.
    .DESCRIPTION
        Reads one full, local DefenderPerf report. Returns separate totals,
        folder and process groups, their source row numbers and omissions.
        Labels and literal list comparisons are clues for investigation.
        The function never opens recorded targets or modifies configuration.
    .EXAMPLE
        (Get-MsDefenderBuildProfile -ReportPath .\report.json).Folders
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ReportPath)
    $ErrorActionPreference='Stop'
    $file=Resolve-LocalEvidencePath -Path $ReportPath -InputFile
    Get-DefenderBuildCosts (Read-DefenderReport $file)
}
