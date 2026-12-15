function Import-MsDefenderBuildTimings {
    <#
    .SYNOPSIS
        Compare saved timings for the ordered steps of a local build.
    .DESCRIPTION
        Reads headerless UTF-8 CSV files in source order. The first run is
        the reference. Each row has an ordinal, single-quoted command,
        start, end and elapsed seconds. Use Unix seconds or round-trip
        timestamps with an explicit UTC offset. A return to step 1 starts
        another run. All times and submitted durations must agree.
        The report compares identical command labels at the same ordinal.
        It does not execute the labels or infer protection state.
    .PARAMETER Path
        One to 32 private local CSV paths in reference order.
    .PARAMETER OutputPath
        A private local folder for the JSON and offline HTML reports.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateCount(1,32)][string[]]$Path,
        [Parameter(Mandatory)][string]$OutputPath
    )
    $ErrorActionPreference='Stop'
    $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $sources=@(foreach ($inputName in $Path) {
        $file=Resolve-LocalEvidencePath -Path $inputName -InputFile
        if ([IO.Path]::GetExtension($file) -ine '.csv') {throw 'Expected a local timing CSV file.'}
        $file
    })
    Initialize-DefenderJsonReader
    try { $table=[DefenderEvidence.BuildTimings]::Import([string[]]$sources) }
    catch {
        $problem=$_.Exception.GetBaseException()
        if ($problem -is [IO.InvalidDataException]) {throw $problem.Message}
        throw 'Cannot read build timing data. Check UTF-8 encoding, file size and timestamp range.'
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            Kind='BuildTimings';SchemaVersion=3;ComputerName='Saved build timings'
            GeneratedAt=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC')
        }
        PerformanceImpactTable=@()
        BuildTimings=$table
    }
    Save-DefenderReport $report $folder 'DefenderPerf_BuildTimings' -Compact -PrivateOutput
}
