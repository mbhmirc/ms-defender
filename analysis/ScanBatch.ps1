function Test-ScanBatchPlatform {
    $env:OS -eq 'Windows_NT' -and [IntPtr]::Size -eq 8
}

function Read-ScanBatchSource($File,$Record,$Drives,$Top) {
    $collector=[DefenderEvidence.ScanBatchCollector]::new($Drives)
    # Keep one detail row only. Each completed pair also contributes to
    # the full distribution before an older row can roll out of the window.
    $reader=[DefenderEvidence.ScanReader]::new(1)
    try {
        $reader.Replay($File.FullName,$collector.Observer())
        if ($collector.InvalidData) { throw 'Malformed scan data.' }
        if ($collector.LimitReached) { return }
        $snapshot=$reader.Snapshot(1)
        if ($reader.Records -lt 0 -or $snapshot.Pairs -gt 2000000) { throw 'Invalid replay counts.' }
        $Record.Records=$reader.Records
        $Record.LostEvents=$reader.LostEvents
        $Record.LostBuffers=$reader.LostBuffers
        foreach ($name in 'Pairs','Starts','Stops','MissingActivity','OrphanStops','IdConflicts','InvalidTimes',
            'DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','Pending') {
            $Record.$name=$snapshot.$name
        }
        $data=$collector.Complete($Record,$Top)
        if ($data.Recording.Ticks -cne [string]$snapshot.TotalTicks) {throw 'Inconsistent request distribution.'}
        $data
    } finally { $reader.Dispose() }
}

function Save-ScanBatchCsv($Report,[string]$Path,[switch]$Rounded) {
    $destination=Resolve-PrivateEvidenceFile $Path
    $temp=Resolve-PrivateEvidenceFile ($destination+'.'+[guid]::NewGuid().ToString('N')+'.part')
    $stream=[IO.File]::Open($temp,'CreateNew','Write','None')
    try {
        try {
            $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($true,$true),65536)
            try {
                $writer.NewLine=[string][char]13+[char]10
                [DefenderEvidence.ScanBatchCsv]::Write($writer,$Report.Recordings,$Report.Rankings,$Rounded.IsPresent)
            } finally { $writer.Dispose() }
        } finally { $stream.Dispose() }
        $digest=(Get-FileHash -LiteralPath $temp -Algorithm SHA256).Hash
        $null=Resolve-PrivateEvidenceFile $destination
        [IO.File]::Move($temp,$destination)
        $digest
    } catch {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
        throw
    }
}

function Export-MsDefenderScanBatch {
    <#
    .SYNOPSIS
        Compare complete stream-request distributions across local ETL files.
    .DESCRIPTION
        Reads recorded ETW data. Does not start a session, access targets from
        the recording, change protection or combine unrelated recording clocks.
        File names, process names and paths in all outputs are private.
    .PARAMETER Path
        One to 128 local ETLs. Use 64-bit Windows. Each input must be nonempty
        and at most 2 GiB. Input order is retained, including repeated files.
    .PARAMETER Top
        Maximum entries per dimension per source. Complete totals include the
        remainder. Native filenames and process names are case-sensitive.
    .PARAMETER UseLocalVolumes
        Display unambiguous hard disk volume paths using current local drive
        letters. Only choose this for a matching device and volume layout.
    .PARAMETER CsvOnly
        Write only the summary CSV and any requested rounded copy. No JSON or
        HTML files are created. All input, coverage and output checks apply.
    .PARAMETER IncludeRoundedCsv
        Also write a seven-column, semicolon-delimited CSV with times rounded
        to two decimal places. Use the main summary for full precision.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateCount(1,128)][string[]]$Path,
        [Parameter(Mandatory)][string]$OutputPath,[ValidateRange(1,100)][int]$Top=20,
        [switch]$UseLocalVolumes,[switch]$IncludeRoundedCsv,[switch]$CsvOnly)
    $ErrorActionPreference='Stop'
    $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $paths=@(foreach ($p in $Path) {
        $source=Resolve-LocalEvidencePath -Path $p -InputFile
        if ([IO.Path]::GetExtension($source) -ine '.etl') { throw 'Expected a local ETL file.' }
        $file=[IO.FileInfo]::new($source)
        if (-not $file.Exists -or $file.Length -le 0 -or $file.Length -gt 2GB) {throw 'Provide a nonempty ETL of up to 2 GiB.'}
        $source
    })
    if (-not (Test-ScanBatchPlatform)) {throw 'Replaying ETL requires a 64-bit Windows host.'}
    Initialize-DefenderJsonReader
    Initialize-ScanReader
    $drives=$null
    if ($UseLocalVolumes) { $drives=[DefenderEvidence.ScanBatchCollector]::LocalDrives() }
    $recordings=[Collections.Generic.List[object]]::new()
    $groups=[Collections.Generic.List[object]]::new()
    $rankings=[Collections.Generic.List[object]]::new()
    $volumes=[Collections.Generic.List[object]]::new()
    $index=0
    $chars=0L
    foreach ($pathItem in $paths) {
        $index++
        $source=Resolve-LocalEvidencePath -Path $pathItem -InputFile
        $file=[IO.FileInfo]::new($source)
        $inputStream=[IO.File]::Open($source,'Open','Read','Read')
        try {
            $length=$inputStream.Length
            if ($length -le 0 -or $length -gt 2GB) {throw 'Invalid ETL size.'}
            $digest=(Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash
            $record=[DefenderEvidence.BatchRecording]@{InputIndex=$index;FileName=$file.Name;Sha256=$digest;Bytes=$length}
            $failure='Limit exceeded'
            try { $item=Read-ScanBatchSource $file $record $drives $Top }
            catch {
                $item=$null
                $failure='Unreadable'
            }
            if ($null -eq $item) {
                $recordings.Add([DefenderEvidence.BatchRecording]@{
                    InputIndex=$index;FileName=$file.Name;Sha256=$digest;Bytes=$length;State=$failure
                })
                continue
            }
            $recordings.Add($item.Recording)
            foreach ($volume in $item.Volumes) { $volumes.Add($volume) }
            foreach ($group in $item.Groups) { $groups.Add($group) }
            foreach ($entry in $item.Rankings) {
                $chars+=$entry.Key.Length
                if ($chars -gt 12000000) {throw 'Too much ranking text. Use a smaller Top value or split the batch.'}
                $rankings.Add($entry)
            }
        } finally { $inputStream.Dispose() }
    }
    $batch=[DefenderEvidence.ScanBatchReport]@{
        Top=$Top;LocalDrives=$UseLocalVolumes.IsPresent;Recordings=$recordings.ToArray()
        Groups=$groups.ToArray();Rankings=$rankings.ToArray();Volumes=$volumes.ToArray()
    }
    $batch.CheckEvidence()
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='ScanBatch';ComputerName='Recorded scans';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        }
        PerformanceImpactTable=@()
        ScanBatch=$batch
    }
    if ($CsvOnly) {
        $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
        $null=[IO.Directory]::CreateDirectory($folder)
        $folder=Resolve-ValidationOutput $folder $script:RepositoryRoot
        $saved=[pscustomobject]@{JsonReport=$null;HtmlReport=$null}
        $summary=Join-Path $folder ('DefenderPerf_ScanBatch_'+(Get-Date -Format 'yyyyMMdd_HHmmss_fff')+'_'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.csv')
    } else {
        $saved=Save-DefenderReport $report $OutputPath 'DefenderPerf_ScanBatch' -Compact -PrivateOutput
        $summary=[IO.Path]::ChangeExtension($saved.JsonReport,'csv')
    }
    $hash=Save-ScanBatchCsv $batch $summary
    $saved|Add-Member NoteProperty SummaryCsv $summary
    $saved|Add-Member NoteProperty SummarySha256 $hash
    if ($IncludeRoundedCsv) {
        $other=[IO.Path]::ChangeExtension($summary,'rounded.csv')
        $rounded=Save-ScanBatchCsv $batch $other -Rounded
        $saved|Add-Member NoteProperty RoundedCsv $other
        $saved|Add-Member NoteProperty RoundedSha256 $rounded
    }
    $saved
}
