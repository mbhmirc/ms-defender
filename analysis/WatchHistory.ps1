# Saved Defender Watch v1 windows and processor samples. Explicit inputs
# and directory imports share the same local-only file and evidence checks.
function Import-MsDefenderWatchHistory {
    <#
    .SYNOPSIS
        Combine Defender Watch v1 windows and optional CPU journals offline.
    .DESCRIPTION
        Accepts a single machine's saved window JSON files and optional UTF-8
        CPU JSONL files. Directory mode looks in windows and cpu only. It
        ignores collector settings, status and exclusions. No collection,
        change, alert notification, service or persistent task is started.
    .PARAMETER DataDirectory
        Local data folder containing windows/*.json and optionally cpu/*.jsonl.
    .PARAMETER SourceHost
        Optional label. Files have no trustworthy machine identity. Supply only
        windows and CPU journals belonging to the same machine and clock.
    .PARAMETER CadenceSeconds
        Expected interval between CPU samples. Used to detect gaps.
    #>
    [CmdletBinding(DefaultParameterSetName='Files')]
    param(
        [Parameter(Mandatory,ParameterSetName='Files')][ValidateCount(1,13000)][string[]]$WindowPath,
        [Parameter(ParameterSetName='Files')][ValidateCount(1,13000)][string[]]$CpuPath,
        [Parameter(Mandatory,ParameterSetName='Directory')][string]$DataDirectory,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,120)][int]$AverageMinutes=5,
        [ValidateRange(1,100)][int]$ThresholdPct=5,
        [ValidateRange(1,300)][int]$CadenceSeconds=5,
        [string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    $dest=Resolve-LocalEvidencePath -Path $OutputPath
    Initialize-DefenderJsonReader
    $builder=[DefenderEvidence.WatchHistory+Builder]::new()
    foreach ($journal in $false,$true) {
        $suffix=if ($journal) { '.jsonl' } else { '.json' }
        if ($PSCmdlet.ParameterSetName -eq 'Directory') {
            $child=if ($journal) { 'cpu' } else { 'windows' }
            $base=Resolve-LocalEvidencePath -Path $DataDirectory
            $dir=Resolve-LocalEvidencePath -Path ([IO.Path]::Combine($base,$child))
            if ($journal -and -not [IO.Directory]::Exists($dir)) { continue }
            $paths=[IO.Directory]::EnumerateFiles($dir,"*$suffix")
        } elseif ($journal) { $paths=$CpuPath }
        else { $paths=$WindowPath }
        foreach ($path in $paths) {
            $file=Resolve-LocalEvidencePath -Path $path -InputFile
            if ([IO.Path]::GetExtension($file) -ne $suffix) { throw "Expected a $suffix source." }
            $builder.Read($file,$journal)
        }
    }
    $history=$builder.Finish($AverageMinutes,$ThresholdPct,$CadenceSeconds)
    $info=[pscustomobject]@{
        Kind='WatchHistory';SchemaVersion=1;ComputerName=$SourceHost
        GeneratedAt=[datetime]::UtcNow.ToString('u');RecordDuration=$history.Summary.RecordSeconds
    }
    $report=[pscustomobject]@{
        ReportMetadata=$info;PerformanceImpactTable=@();WatchHistory=$history
    }
    $dest=Resolve-LocalEvidencePath -Path $dest
    Save-DefenderReport $report $dest 'DefenderPerf_Watch' -Compact
}
