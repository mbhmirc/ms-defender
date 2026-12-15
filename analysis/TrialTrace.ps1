function Read-LocalTrialInput([IO.Stream]$Stream,[int]$Limit) {
    $bounded=[DefenderEvidence.FeedStream]::new($Stream,$Limit)
    $reader=[IO.StreamReader]::new($bounded,[Text.UTF8Encoding]::new($false,$true),$false,65536)
    try { $reader.ReadToEnd() }
    catch { throw 'Expected bounded UTF-8 trial JSON.' }
    finally { $reader.Dispose() }
}

function Import-MsDefenderTrialTrace {
    <#
    .SYNOPSIS
        Link timed operations to native Windows scan requests by path and time.
    .DESCRIPTION
        Reads an existing ETL, or a saved raw TopScans and Overview JSON
        file. Checks the ordered trial log and clips intervals to each trial.
        Links exact target or caller matches and strict descendants of the
        declared workload folder. That folder can be separate from the
        executable, for example an archive unpack directory. Keeps
        measured, skipped and unknown intervals separate. Never runs the
        application, opens embedded paths or changes protection settings.
    .PARAMETER TrialPath
        A local JSON file with series identities, Windows UTC FILETIME
        boundaries, counter frequency and elapsed performance-counter ticks.
    .PARAMETER ScanLimit
        Maximum ranked requests for an ETL. A truncated ranking gives lower
        bounds. One native top list avoids double counting nested rankings.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$TrialPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,50000)][int]$ScanLimit=50000
    )
    $ErrorActionPreference='Stop'
    $source=Resolve-LocalEvidencePath -Path $Path -InputFile
    $log=Resolve-LocalEvidencePath -Path $TrialPath -InputFile
    $dest=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $type=[IO.Path]::GetExtension($source)
    if ($type -notin '.etl','.json' -or [IO.Path]::GetExtension($log) -ne '.json' -or $source -eq $log) {
        throw 'Use an ETL or native scan JSON and a separate trial JSON file.'
    }
    $native=$type -eq '.etl'
    if (-not $native -and $PSBoundParameters.ContainsKey('ScanLimit')) { throw 'ScanLimit applies to ETL only.' }
    Initialize-DefenderJsonReader
    $scope=[DefenderEvidence.BreakdownScope]::new()
    $scope.FileName=[IO.Path]::GetFileName($source)
    $inputLog=[IO.File]::Open($log,'Open','Read','Read')
    try {
        $length=$inputLog.Length
        if (-not $length -or $length -gt 1MB) {throw 'Expected a nonempty trial log up to 1 MiB.'}
        $hash=(Get-FileHash -InputStream $inputLog -Algorithm SHA256).Hash
        $inputLog.Position=0
        $stream=[IO.File]::Open($source,'Open','Read','Read')
        try {
            $scope.Bytes=$stream.Length
            if (-not $stream.Length -or $stream.Length -gt 2GB -or (-not $native -and $stream.Length -gt 32MB)) {
                throw 'Expected a nonempty trial recording up to 2 GiB or a raw scan list up to 32 MiB.'
            }
            $scope.Sha256=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
            $stream.Position=0
            $ledger=Read-LocalTrialInput $inputLog 1MB
            if ($native) {
                $scope.Format='TrialETL'
                $scope.TopN=$ScanLimit
                $scope.MinDurationMs=0
                $part=Read-ScanBreakdownPart @{Path=$source;TopScans=$ScanLimit;Raw=$true;Overview=$true;MinDuration='0ms'}
                $document=ConvertTo-Json -InputObject $part -Compress -Depth 20 -WarningAction Stop
            } else {
                $scope.Format='TrialRaw'
                $document=Read-LocalTrialInput $stream 32MB
            }
        } finally { $stream.Dispose() }
    } finally { $inputLog.Dispose() }
    try {
        $result=[DefenderEvidence.ScanBreakdown]::ImportTrials($scope,$document,$ledger,[IO.Path]::GetFileName($log),$length,$hash)
    } catch { throw 'Invalid trial input. Check timing boundaries, series, coverage and a single native TopScans list with Overview.' }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='ScanBreakdown';ComputerName='Timed operations'
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        ScanBreakdown=$result
    }
    Save-DefenderReport $report $dest 'DefenderPerf_Trials' -Compact -PrivateOutput
}
