function Test-ScanBatchPlatform {
    $env:OS -eq 'Windows_NT' -and [IntPtr]::Size -eq 8
}

function Invoke-ScanBatchReplays($Items) {
    $readers=[DefenderEvidence.ScanReplay[]]@(foreach ($item in $Items) { $item.Reader })
    [DefenderEvidence.ScanReplay]::ReadGroup($readers)
}

function Read-ScanBatchSource($Work,$Top) {
    $collector=$Work.Collector
    $reader=$Work.Reader
    $record=$Work.Record
    $snapshot=$reader.Counts
    if ($null -eq $snapshot -or $collector.InvalidData) { throw 'Malformed scan data.' }
    if ($collector.LimitReached) { return }
    if ($reader.Records -lt 0 -or $snapshot.Pairs -gt 2000000) { throw 'Invalid replay counts.' }
    $record.Records=$reader.Records
    $record.LostEvents=$reader.LostEvents
    $record.LostBuffers=$reader.LostBuffers
    foreach ($name in 'Pairs','Starts','Stops','MissingActivity','OrphanStops','IdConflicts','InvalidTimes',
        'DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','Pending') {
        $record.$name=$snapshot.$name
    }
    $data=$collector.Complete($record,$Top)
    if ($data.Recording.Ticks -cne [string]$snapshot.TotalTicks) {throw 'Inconsistent request distribution.'}
    $data
}

function Save-ScanBatchCsv($Report,[string]$Path,[switch]$Rounded) {
    # Reuse the loaded local path guard and block the checkout at each
    # file boundary, even if a different caller bypassed the outer guard.
    $guard=@{OutputFile=$true;Blocked=@($script:RepositoryRoot,$env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer)}
    $destination=Resolve-LocalEvidencePath -Path $Path @guard
    $temp=Resolve-LocalEvidencePath -Path ($destination+'.'+[guid]::NewGuid().ToString('N')+'.part') @guard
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
        $null=Resolve-LocalEvidencePath -Path $destination @guard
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
    .PARAMETER Pick
        Select local ETLs in an interactive Windows STA session. Files are
        checked when added and again when the selection is submitted.
    .PARAMETER Top
        Maximum entries per dimension per source. Complete totals include the
        remainder. Native filenames and process names are case-sensitive.
    .PARAMETER UseLocalVolumes
        Display unambiguous hard disk volume paths using current local drive
        letters. Only choose this for a matching device and volume layout.
    .PARAMETER MaxReaders
        Replay up to four small files together, three by default. Larger
        files run alone. Select one for sequential reads on a busy machine.
    .PARAMETER CsvOnly
        Write only the summary CSV and any requested rounded copy. No JSON or
        HTML files are created. All input, coverage and output checks apply.
    .PARAMETER IncludeRoundedCsv
        Also write a seven-column, semicolon-delimited CSV with times rounded
        to two decimal places. Use the main summary for full precision.
    #>
    [CmdletBinding(DefaultParameterSetName='Paths')]
    param([Parameter(Mandatory,ParameterSetName='Paths')][ValidateCount(1,128)][string[]]$Path,
        [Parameter(Mandatory,ParameterSetName='Picker')][switch]$Pick,
        [Parameter(Mandatory)][string]$OutputPath,[ValidateRange(1,100)][int]$Top=20,
        [switch]$UseLocalVolumes,[switch]$IncludeRoundedCsv,[switch]$CsvOnly,
        [ValidateRange(1,4)][int]$MaxReaders=3)
    $ErrorActionPreference='Stop'
    $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    if ($PSCmdlet.ParameterSetName -eq 'Picker') {
        if (-not $Pick -or -not (Test-ScanBatchPlatform)) {throw 'Use -Pick in a 64-bit Windows desktop session.'}
        $selected=@(Select-ScanBatchFiles -CsvOnly $CsvOnly.IsPresent)
        if (-not $selected.Count) {return}
        if ($selected.Count -gt 128) {throw 'Select up to 128 ETL files.'}
        $Path=$selected
    }
    $paths=@(foreach ($p in $Path) { (Resolve-ScanBatchSource $p).FullName })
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
    while ($index -lt $paths.Count) {
        $items=[Collections.Generic.List[object]]::new()
        $locks=[Collections.Generic.List[IO.Stream]]::new()
        try {
            # Parallelism only applies to small recordings. Preflight again
            # while holding each lock, including the actual file length.
            while ($index -lt $paths.Count -and $items.Count -lt $MaxReaders) {
                $source=Resolve-LocalEvidencePath -Path $paths[$index] -InputFile
                $file=[IO.FileInfo]::new($source)
                if ($items.Count -and $file.Length -gt 16MB) {break}
                $inputStream=[IO.File]::Open($source,'Open','Read','Read')
                $locks.Add($inputStream)
                $length=$inputStream.Length
                if ($length -le 0 -or $length -gt 2GB) {throw 'Invalid ETL size.'}
                if ($items.Count -and $length -gt 16MB) {break}
                $index++
                $digest=(Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash
                $record=[DefenderEvidence.BatchRecording]@{InputIndex=$index;FileName=$file.Name;Sha256=$digest;Bytes=$length}
                $collector=[DefenderEvidence.ScanBatchCollector]::new($drives)
                $items.Add([pscustomobject]@{
                    File=$file;Record=$record;Collector=$collector
                    Reader=[DefenderEvidence.ScanReplay]::new($source,$collector.Observer())
                })
                if ($length -gt 16MB) { break }
            }
            Invoke-ScanBatchReplays $items
            foreach ($work in $items) {
                $failure='Limit exceeded'
                try { $item=Read-ScanBatchSource $work $Top }
                catch {
                    $item=$null
                    $failure='Unreadable'
                }
                if ($null -eq $item) {
                    $record=$work.Record
                    $recordings.Add([DefenderEvidence.BatchRecording]@{
                        InputIndex=$record.InputIndex;FileName=$record.FileName;Sha256=$record.Sha256;Bytes=$record.Bytes;State=$failure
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
            }
        } finally {
            foreach ($stream in $locks) { $stream.Dispose() }
            $work=$null
            $collector=$null
            $items.Clear()
        }
    }
    $batch=[DefenderEvidence.ScanBatchReport]@{
        Top=$Top;LocalDrives=$UseLocalVolumes.IsPresent;Recordings=$recordings.ToArray()
        Groups=$groups.ToArray();Rankings=$rankings.ToArray();Volumes=$volumes.ToArray()
    }
    $batch.CheckEvidence()
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{
            SchemaVersion=3;Kind='ScanBatch';ComputerName='Recorded scans';GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        ScanBatch=$batch
    }
    if ($CsvOnly) {
        $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
        $null=[IO.Directory]::CreateDirectory($folder)
        $folder=Resolve-ValidationOutput $folder $script:RepositoryRoot
        $saved=[pscustomobject]@{JsonReport=$null;HtmlReport=$null}
        $summary=Join-Path $folder ('DefenderPerf_ScanBatch_'+((Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture))+'_'+[guid]::NewGuid().ToString('N').Substring(0,8)+'.csv')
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
