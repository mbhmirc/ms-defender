# Saved file-operation captures contain identifiers and private paths.
# Imported labels never become commands, filenames or links.
function New-FileIoTrace {
    param([int]$TopN,[hashtable]$BaselineUs)
    Initialize-DefenderJsonReader
    $values=$null
    if ($null -ne $BaselineUs) {
        if ($BaselineUs.psbase.Count -ne 4) { throw 'Supply Create, Read, Write and Delete baselines in microseconds.' }
        $values=[int[]]@(foreach ($key in 'Create','Read','Write','Delete') {
            $value=$BaselineUs[$key]
            if (($value -isnot [int] -and $value -isnot [long]) -or $value -lt 0 -or $value -gt [int]::MaxValue) {
                throw "Invalid $key baseline. Use a nonnegative integer in microseconds."
            }
            $value
        })
    }
    [DefenderEvidence.FileIoTrace]::new($TopN,$values)
}

function Write-FileIoReport {
    param($Trace,[string]$Destination,[int]$TopN,[string]$SourceHost,$Seconds,$Capture,$Reference,$ScanCoverage,[switch]$PrivateOutput)
    $info=[pscustomobject]@{
        Kind='FileIo';SchemaVersion=3;TopN=$TopN;ComputerName=$SourceHost
        GeneratedAt=[datetime]::UtcNow.ToString('u');RecordDuration=$Seconds
    }
    $section=[ordered]@{
        Summary=$Trace.Summary;Filters=$Trace.Filters.ToArray();Rows=$Trace.Rows;Groups=$Trace.Groups.ToArray()
    }
    if ($Capture) { $info.SchemaVersion=4; $section.Capture=$Capture }
    if ($ScanCoverage) {
        $section.ScanCoverage=$ScanCoverage
        $section.Scans=$Trace.Scans
        $section.Overlap=$Trace.Overlap
    }
    if ($Reference) {
        $section.Summary.BaselineSource='Local probe'
        $section.Calibration=$Reference.Samples
    }
    $report=[pscustomobject]@{
        ReportMetadata=$info;PerformanceImpactTable=@();IoTrace=[pscustomobject]$section
    }
    Save-DefenderReport $report $Destination 'DefenderPerf_FileIO' -Compact -ValidateFileIo:([bool]$Capture) -PrivateOutput:$PrivateOutput
}

function Import-MsDefenderFileIo {
    <#
    .SYNOPSIS
        Validate an AvProfiler v1 JSON file and recompute its I/O latency tables locally.
    .DESCRIPTION
        This reader compares file operation times, including unsuccessful
        operations. It cannot determine which driver contributed a delay.
        The source clock is an observation timestamp and cannot time a scan.
    .PARAMETER BaselineUs
        Optional reference microseconds per Create, Read, Write and Delete.
        The export omits these values. The reported ratios remain separate.
    .PARAMETER IncludeSourceContext
        Include the original process filter and description. File paths and
        process names are already part of the private event records.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,10000)][int]$TopN=100,
        [hashtable]$BaselineUs,
        [switch]$IncludeSourceContext,
        [string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $dest=Resolve-LocalEvidencePath -Path $OutputPath
    if ([IO.Path]::GetExtension($file) -ne '.json') { throw 'Expected an AvProfiler JSON file.' }
    $trace=New-FileIoTrace $TopN $BaselineUs
    $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 256MB) { throw 'Use a nonempty file of at most 256 MiB.' }
        $sha=[Security.Cryptography.SHA256]::Create()
        try { $trace.Summary.SourceHash=[BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','') }
        finally { $sha.Dispose() }
        $stream.Position=0
        $trace.Read($stream,$IncludeSourceContext.IsPresent)
    } finally { $stream.Dispose() }
    Write-FileIoReport $trace $dest $TopN $SourceHost
}
