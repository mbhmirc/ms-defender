function Import-MsDefenderWorkstation {
    <#
    .SYNOPSIS
        Review saved workstation memory, processor, foreground, desktop, pool,
        process and event CSVs. No collector, service or Defender command runs.
    .DESCRIPTION
        Use original column order and local wall labels. Files remain separate.
        Review flags are screening thresholds, not a diagnosis of a slowdown.
        Keep input and output local. Reports contain original text and identifiers.
    .PARAMETER LogicalProcessors
        Logical processor count on the recorded machine. Leave unspecified
        for unknown capacity. Never inferred from the machine doing the import.
    .PARAMETER AvailableWarningMiB
        Flag samples with fewer than this many available MiB.
    .PARAMETER CommitWarningPercent
        Flag commit charge at or above this percentage of the commit limit.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateCount(1,32)][string[]]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,4096)][int]$LogicalProcessors,
        [ValidateRange(1,16777216)][int]$AvailableWarningMiB=1024,
        [ValidateRange(1,100)][int]$CommitWarningPercent=90
    )
    $ErrorActionPreference='Stop'
    $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $sources=@(foreach ($inputName in $Path) {
        $file=Resolve-LocalEvidencePath -Path $inputName -InputFile
        if ([IO.Path]::GetExtension($file) -ine '.csv') {throw 'Expected a local workstation CSV file.'}
        $file
    })
    Initialize-DefenderJsonReader
    try {
        $table=[DefenderEvidence.WorkstationStudy]::Import([string[]]$sources,$LogicalProcessors,
            $AvailableWarningMiB,$CommitWarningPercent)
    } catch {
        $problem=$_.Exception.GetBaseException()
        if ($problem -is [IO.InvalidDataException]) {throw $problem.Message}
        throw 'Cannot read workstation data. Check UTF-8 or BOM-marked UTF-16LE encoding and file size.'
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            Kind='Workstation';SchemaVersion=3;ComputerName='Saved workstation readings';PrivateOutput=$true
            GeneratedAt=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        Workstation=$table
    }
    Save-DefenderReport $report $folder 'DefenderPerf_Workstation' -Compact -PrivateOutput
}
