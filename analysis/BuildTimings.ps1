function Read-BuildTimingClock {
    if ($env:OS -eq 'Windows_NT') {return Read-TrialSystemClock}
    [DateTime]::UtcNow.ToFileTimeUtc()
}

function Measure-MsDefenderBuildTimings {
    <#
    .SYNOPSIS
        Record an ordered sequence of trusted local operations as step timings.
    .DESCRIPTION
        Runs the supplied script blocks in order and writes a private timing
        CSV, JSON and offline HTML. The CSV identifies each step by its label.
        Nothing read from a timing file or step label is executed. Review
        the script blocks yourself before running them at your privilege level.
    .PARAMETER Step
        An [ordered] dictionary from single-line labels to script blocks.
        Labels and code are checked before the first operation runs.
    .PARAMETER Repeat
        Number of complete passes. Each pass starts at step 1.
    .PARAMETER TrialTarget
        Optional Windows path for exact file and caller matching. Adds a
        private trial log with a separate series for each named operation.
    .PARAMETER TrialFolder
        Optional Windows output folder to match. Defaults to the target parent.
    .PARAMETER RecordTrials
        On elevated Windows, record one Defender performance trace for all
        steps and link the requests to the saved UTC and counter intervals.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][Collections.IDictionary]$Step,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,64)][int]$Repeat=1,
        [ValidateNotNullOrEmpty()][string]$TrialTarget,
        [ValidateNotNullOrEmpty()][string]$TrialFolder,
        [switch]$RecordTrials
    )
    $ErrorActionPreference='Stop'
    if ($Step -isnot [Collections.Specialized.OrderedDictionary]) {throw 'Use an [ordered] dictionary of step labels and script blocks.'}
    if ($Step.get_Count() -lt 1 -or $Step.get_Count() -gt 512 -or ($Step.get_Count()*$Repeat) -gt 4096) {
        throw 'Use 1 to 512 ordered operations and no more than 4096 steps in total.'
    }
    if ($TrialTarget) {
        if ($Step.get_Count() -gt 32 -or ($Step.get_Count()*$Repeat) -gt 2000) {
            throw 'Trial logging allows up to 32 operations and 2000 steps in total.'
        }
    } elseif ($TrialFolder -or $RecordTrials) {throw 'TrialFolder and RecordTrials require TrialTarget.'}
    $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    $log=$capture=$recording=$null
    $steps=[Collections.Generic.List[object]]::new()
    $series=[Collections.Generic.List[object]]::new()
    $reserved=0
    foreach ($entry in $Step.GetEnumerator()) {
        if ($entry.Value -isnot [scriptblock]) {throw 'Each operation must be a script block.'}
        if ($entry.Key -isnot [string]) {throw 'Step labels must be strings.'}
        try { [DefenderEvidence.BuildTimings]::ValidateLabel($entry.Key) }
        catch {throw 'Use a nonempty single-line step label of up to 512 characters.'}
        $escaped=$entry.Key.Replace("'","''")
        $reserved+=([Text.Encoding]::UTF8.GetByteCount($escaped)+96)*$Repeat
        $steps.Add([pscustomobject]@{Id=$steps.Count+1;Quoted=$escaped;Operation=$entry.Value})
        if ($TrialTarget) {
            $part=New-DefenderTrialLog $entry.Key $TrialTarget $TrialFolder
            $part.Series[0].Id=$steps.Count
            $series.Add($part.Series[0])
            if (-not $log) {$log=$part}
        }
    }
    if ($reserved -gt 4MB) {throw 'Shorten the step labels to keep the timing file within 4 MiB.'}
    if ($log) {
        $log.Series=$series.ToArray()
        $header=ConvertTo-Json -InputObject $log -Compress -Depth 6
        if ([Text.Encoding]::UTF8.GetByteCount($header)+192*$steps.Count*$Repeat -gt 1MB-4) {
            throw 'Shorten the trial paths or reduce the step count to keep the log within 1 MiB.'
        }
    }
    $null=[IO.Directory]::CreateDirectory($folder)
    $name=Join-Path $folder ('BuildTimings-'+[guid]::NewGuid().ToString('N')+'.csv')
    Assert-MeasurementDestination $name
    $culture=[cultureinfo]::InvariantCulture
    $lines=[Collections.Generic.List[string]]::new()
    $previous=Get-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $old=if ($previous) {$previous.Value}
    $last=0L
    $logging=[bool]$log
    try {
        if ($RecordTrials) { $capture=Start-DefenderTrialRecording $folder }
        for ($pass=1;$pass -le $Repeat;$pass++) {
            foreach ($item in $steps) {
                $global:LASTEXITCODE=0
                $action=$item.Operation
                $first=Read-BuildTimingClock
                if ($first -lt $last) {throw 'Build clock moved backwards between steps.'}
                if ($item.Id -eq 1) { $origin=$first }
                $watch=[Diagnostics.Stopwatch]::StartNew()
                try {
                    Invoke-MeasuredOperation $action
                } catch {
                    throw "Build pass $pass step $($item.Id) failed."
                }
                $watch.Stop()
                $last=Read-BuildTimingClock
                if ($global:LASTEXITCODE -ne 0) {
                    throw "Build pass $pass step $($item.Id) failed with exit code $global:LASTEXITCODE."
                }
                if ($last -le $first -or $last-$origin -gt 7L*[timespan]::TicksPerDay) {
                    throw 'Build clock did not advance or the pass exceeded seven days.'
                }
                if ($logging) { $logging=Add-DefenderTrial $log $first $last $watch.ElapsedTicks $false $item.Id $pass }
                $start=[datetime]::FromFileTimeUtc($first).ToString('o',$culture)
                $end=[datetime]::FromFileTimeUtc($last).ToString('o',$culture)
                $elapsed=([decimal]($last-$first)/10000000).ToString('0.#######',$culture)
                $lines.Add(("{0}, '{1}', {2}, {3}, {4}" -f $item.Id,$item.Quoted,$start,$end,$elapsed))
            }
        }
    } finally {
        try {
            if ($capture) { $recording=Stop-DefenderTrialRecording $capture }
        } finally {
            if ($previous) {$global:LASTEXITCODE=$old}
            else {Remove-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue}
        }
    }
    if ($lines.Count -ne $steps.Count*$Repeat -or ($logging -and $log.Trials.Count -ne $lines.Count)) {
        throw 'Incomplete build sequence. No timing report was produced.'
    }
    $null=Resolve-ValidationOutput $folder $script:RepositoryRoot
    $csv=Resolve-PrivateEvidenceFile $name
    $stream=[IO.File]::Open($csv,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false,$true))
        try {foreach ($line in $lines) {$writer.WriteLine($line)}} finally {$writer.Dispose()}
    } finally {$stream.Dispose()}
    $saved=Import-MsDefenderBuildTimings -Path $csv -OutputPath $folder
    $saved | Add-Member NoteProperty TimingCsv $csv
    if ($log) {
        if (-not $logging) {$log=Limit-DefenderTrialLog $log}
        Save-DefenderTrialLog $log $saved $recording
    }
    $saved
}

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
            GeneratedAt=[datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss UTC',[Globalization.CultureInfo]::InvariantCulture)
        }
        PerformanceImpactTable=@()
        BuildTimings=$table
    }
    Save-DefenderReport $report $folder 'DefenderPerf_BuildTimings' -Compact -PrivateOutput
}
