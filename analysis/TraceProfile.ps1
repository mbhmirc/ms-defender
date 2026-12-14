# Windows raw durations and FILETIME values use 100 ns ticks. Remove the epoch
# in integer space. Summed scan time, union time, and time with at least two
# scans in progress answer different questions. None measures application delay.
function Get-DefenderScanProfile {
    param([object[]]$Scans,$Overview,[int]$Limit=0,[int]$MinDurationMs=0)
    $durations=[Collections.Generic.List[long]]::new()
    $events=[Collections.Generic.Dictionary[long,int]]::new()
    $rows=[Collections.Generic.List[object]]::new()
    $reported=$null
    $reportedSkipped=$null
    if ($Overview) {
        $skipCount=Get-Prop $Overview SkipScanCount
        if ($null -ne $skipCount -and [string]$skipCount -match '^\d{1,10}$') { $reportedSkipped=[long]$skipCount }
        $sum=0L
        $counts=0
        foreach ($field in 'RealTimeScans','OnDemandScans','FileScans','ProcessScans') {
            $count=Get-Prop $Overview $field
            if ($null -ne $count -and [string]$count -match '^\d{1,10}$') { $sum+=[long]$count; $counts++ }
        }
        if ($counts -eq 4) { $reported=$sum }
    }
    $origin=Get-Prop $Overview StartTime
    $finish=Get-Prop $Overview EndTime
    $window=$null
    if ($origin -and $finish -and [long]$finish -gt [long]$origin) {
        $origin=[long]$origin
        $window=([long]$finish-$origin)/10000.0
    } else { $origin=$null }
    $first=$null
    $last=$null
    $timed=0
    $skipped=0
    $unknown=0
    $total=0L
    $disposition=$null
    $previousType=$null
    $previousReason=$null
    foreach ($scan in $Scans) {
        if ($null -eq $scan) { continue }
        # A native report or JSON import can contain 100,000 rows. Read its
        # common fields directly, keeping optional properties safe in strict mode.
        $fields=$scan.PSObject.Properties
        if ($scan -is [Collections.IDictionary]) {
            $ticks=$scan['Duration']
            $start=$scan['StartTime']
            $type=[string]$scan['ScanType']
            $reason=[string]$scan['SkipReason']
            $process=$scan['ProcessPath']
            $target=$scan['Path']
            $processId=$scan['ProcessId']
        } else {
            $ticks=if ($fields['Duration']) { $scan.Duration } else { $null }
            $start=if ($fields['StartTime']) { $scan.StartTime } else { $null }
            $type=if ($fields['ScanType']) { [string]$scan.ScanType } else { '' }
            $reason=if ($fields['SkipReason']) { [string]$scan.SkipReason } else { '' }
            $process=if ($fields['ProcessPath']) { $scan.ProcessPath } else { $null }
            $target=if ($fields['Path']) { $scan.Path } else { $null }
            $processId=if ($fields['ProcessId']) { $scan.ProcessId } else { $null }
        }
        $valid=$null -ne $ticks -and [string]$ticks -match '^\d{1,18}$'
        # Only the immediately preceding type and skip reason can reuse a classification.
        if (-not $disposition -or $type -cne $previousType -or $reason -cne $previousReason) {
            $disposition=Get-DefenderScanState $type $reason
            $previousType=$type
            $previousReason=$reason
        }
        $state=if ($disposition -eq 'Skipped') {
            $skipped++;'Skipped'
        } elseif (-not $valid -or $disposition -ne 'Measured') {
            $unknown++;'Unknown'
        } else { 'Measured' }
        $duration=if ($valid) { [long]$ticks / 10000.0 } else { $null }
        $at=if ($start -and [string]$start -match '^\d{1,18}$') { [long]$start } else { $null }
        if ($null -ne $at -and $valid) {
            $stop=$at+[long]$ticks
            if ($null -eq $first -or $at -lt $first) { $first=$at }
            if ($null -eq $last -or $stop -gt $last) { $last=$stop }
        }
        if ($state -eq 'Measured') {
            $durations.Add([long]$ticks)
            $total+=[long]$ticks
            if ($null -ne $at) {
                $timed++
                if (-not $events.ContainsKey($at)) { $events[$at]=0 }
                if (-not $events.ContainsKey($stop)) { $events[$stop]=0 }
                $events[$at]++
                $events[$stop]--
            }
        }
        if (-not $process) { $process=Get-Prop $scan Process }
        if (-not $process) { $process=Get-Prop $scan Image }
        if (-not $process) { $process=Get-Prop $scan ProcessName }
        if (-not $target) { $target=Get-Prop $scan File }
        $rows.Add([pscustomobject]@{
            OffsetMs=$at;DurationMs=$duration;State=$state;Type=$type;Skip=$reason
            Target=$target;Process=$process;Pid=$processId
        })
    }

    $clock=if ($null -ne $origin) { 'Trace start' } elseif ($null -ne $first) { 'First observed scan' } else { 'Unavailable' }
    if ($null -eq $origin -and $null -ne $first) { $origin=$first;$window=($last-$first)/10000.0 }
    foreach ($row in $rows) {
        if ($null -ne $row.OffsetMs) { $row.OffsetMs=([long]$row.OffsetMs-$origin)/10000.0 }
    }
    $busy=0L
    $concurrent=0L
    $active=0
    $peak=0
    $previous=0L
    $times=[long[]]@($events.Keys)
    [array]::Sort($times)
    foreach ($t in $times) {
        if ($active -gt 0) { $busy+=$t-$previous }
        if ($active -gt 1) { $concurrent+=$t-$previous }
        $active+=$events[$t]
        if ($peak -lt $active) { $peak=$active }
        $previous=$t
    }
    $durations.Sort()
    $n=$durations.Count
    $coverage=if ($null -eq $reported) {
        if ($Limit -gt 0 -and $rows.Count -ge $Limit) { 'Limit reached' } else { 'Ranked sample' }
    } elseif ($reported -lt $rows.Count -or ($null -ne $reportedSkipped -and
        ($reportedSkipped -gt $reported -or $skipped -gt $reportedSkipped -or
        ($reported -eq $rows.Count -and ($skipped+$unknown) -lt $reportedSkipped)))) { 'Count mismatch' }
      elseif ($reported -ne $rows.Count -or $MinDurationMs) { 'Partial' }
      else { 'All reported rows' }
    [pscustomobject]@{
        Rows=$rows.ToArray();SourceRows=$rows.Count;ReportedTotal=$reported;ReportedSkipped=$reportedSkipped;Coverage=$coverage
        Measured=$n;Timed=$timed;Untimed=$n-$timed;Unknown=$unknown;Skipped=$skipped
        Clock=$clock;SpanMs=$window;RequestedLimit=$(if ($Limit) { $Limit } else { $null })
        StartUnixMs=$(if ($null -ne $origin) { try { [datetimeoffset]::FromFileTime($origin).ToUnixTimeMilliseconds() } catch { $null } } else { $null })
        StartRemainderTicks=$(if ($null -ne $origin) { [long]$origin % 10000L } else { $null })
        TotalMs=$(if ($n) { $total/10000.0 } else { $null })
        BusyMs=$(if ($timed) { $busy/10000.0 } else { $null })
        OverlapMs=$(if ($timed) { $concurrent/10000.0 } else { $null })
        PeakParallel=$(if ($timed) { $peak } else { $null })
        P50Ms=$(if ($n) { $durations[[int][math]::Ceiling($n*0.50)-1]/10000.0 } else { $null })
        P95Ms=$(if ($n) { $durations[[int][math]::Ceiling($n*0.95)-1]/10000.0 } else { $null })
        P99Ms=$(if ($n) { $durations[[int][math]::Ceiling($n*0.99)-1]/10000.0 } else { $null })
    }
}

# External formats have different duration units. Require an explicit format,
# whitelist fields, never execute embedded text, and never infer host-local dates.
function Import-MsDefenderPerformanceReport {
    <#
    .SYNOPSIS
        Convert a saved Get-MpPerformanceReport -Raw object, DefenderLens
        1.0 export, mdatp statistics or hot event sources into an offline report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('DefenderRaw','DefenderLens','MdatpStatistics','MdatpHotFiles','MdatpHotExecutables')][string]$Format,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,1000)][int]$TopN=100,
        [ValidateRange(0,86400)][int]$RecordingSeconds=0,
        [string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    $activity=$Format -like 'Mdatp*'
    $formatted=$activity -and $file.Extension -eq '.txt'
    if ($file.PSIsContainer -or $file.Length -gt 64MB -or ($file.Extension -ne '.json' -and -not $formatted)) {
        throw 'Expected a JSON file or a formatted mdatp text export up to 64 MiB.'
    }
    # Hash the bytes read from the same open stream. A renamed or rewritten
    # source must not attach an unrelated digest to the report.
    $stream=[IO.File]::OpenRead($file.FullName)
    try {
        if ($stream.Length -gt 64MB) {throw 'Input exceeds 64 MiB.'}
        $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $stream.Position=0
        $reader=[IO.StreamReader]::new($stream,(Get-DefenderTextEncoding $stream -Strict),$true)
        try { $text=$reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    if ($activity) {
        if ($RecordingSeconds) { throw 'Saved mdatp activity does not establish a recording duration.' }
        $profile=ConvertFrom-MdatpStatistics $text $Format $formatted $TopN
        $report=[pscustomobject]@{
            ReportMetadata=[pscustomobject]@{
                SchemaVersion=3;Kind='Mdatp';GeneratedAt=[datetime]::UtcNow.ToString('u')
                ComputerName=$SourceHost;TopN=$TopN
            }
            PerformanceImpactTable=@()
            SourceInfo=[pscustomobject]@{File=$file.Name;Format=$Format;Sha256=$hash}
            Mdatp=$profile
        }
        return Save-DefenderReport $report $OutputPath 'DefenderPerf_Mdatp'
    }
    if (-not $text.TrimStart().StartsWith('{')) { throw 'Expected one report object.' }
    $source=ConvertFrom-Json -InputObject $text -ErrorAction Stop
    $lens=$Format -eq 'DefenderLens'
    $meta=Get-Prop $source meta
    if ($lens) {
        if ((Get-Prop $meta tool) -ne 'DefenderLens' -or (Get-Prop $meta version) -ne '1.0') { throw 'Expected a DefenderLens 1.0 export.' }
        if (-not $SourceHost) { $SourceHost=[string](Get-Prop $meta hostname) }
    } elseif ($meta -or (Get-Prop $source ReportMetadata)) { throw 'Use an unmodified Microsoft -Raw report without collector metadata.' }
    $raw=[ordered]@{}
    if (-not $lens -and (Get-Prop $source 'Overview')) {
        $raw.Overview=Select-DefenderFields $source.Overview @('StartTime','EndTime','RealTimeScans','OnDemandScans','FileScans','ProcessScans','SkipScanCount')
        foreach ($k in 'StartTime','EndTime') {
            $v=Get-Prop $raw.Overview $k
            if ($null -ne $v -and ($v -isnot [long] -or $v -lt 1 -or $v -gt 999999999999999999L)) {
                throw "Expected a FILETIME for Overview.$k."
            }
        }
        if ($raw.Overview.EndTime -and $raw.Overview.StartTime) {
            $span=$raw.Overview.EndTime-$raw.Overview.StartTime
            if ($span -lt 0 -or $span -gt 8640000000000L) {throw 'Expected an ordered trace window up to ten days.'}
        }
        foreach ($k in 'RealTimeScans','OnDemandScans','FileScans','ProcessScans','SkipScanCount') {
            $v=Get-Prop $raw.Overview $k
            if ($null -ne $v -and ($v -is [array] -or [string]$v -notmatch '^\d{1,10}$')) { throw "Invalid Overview.$k." }
        }
    }
    $entries=0
    foreach ($key in 'TopFiles','TopProcesses','TopExtensions','TopPaths','TopScans') {
        $isScan=$key -eq 'TopScans'
        $durationKey=if ($isScan) { 'Duration' } else { 'TotalDuration' }
        $raw[$key]=@(foreach ($item in (Get-Prop $source $key)) {
            if ($null -eq $item) { continue }
            if (++$entries -gt 110000) {throw 'Too many input rows.'}
            $d=Get-Prop $item $durationKey
            if ($null -eq $d -or $d -is [bool] -or $d -is [string] -or $d -is [array] -or
                $d -lt 0 -or $d -gt 8640000000000L -or ($lens -and $d -gt 864000000) -or [double]::IsNaN([double]$d) -or
                (-not $lens -and ($d -isnot [long] -and $d -isnot [int]))) { throw "Invalid $durationKey for $Format." }
            $row=[ordered]@{}
            $row[$durationKey]=if ($lens) { [long][math]::Round([double]$d*10000.0) } else { [long]$d }
            foreach ($k in 'Path','File','Process','ProcessPath','ProcessName','Image','Extension','ScanType','Reason','SkipReason') {
                $value=Get-Prop $item $k
                if ($null -eq $value) { continue }
                if ($value -isnot [string] -or $value.Length -gt 32768) { throw "Invalid $k field." }
                $row[$k]=$value
            }
            foreach ($k in 'Count','ProcessId') {
                $value=Get-Prop $item $k
                if ($null -ne $value -and [string]$value -match '^\d{1,10}$') { $row[$k]=[long]$value }
            }
            if ($isScan -and -not $lens) {
                foreach ($k in 'StartTime','EndTime') {
                    $value=Get-Prop $item $k
                    if ($null -ne $value) {
                        if ($value -isnot [long] -or $value -lt 1 -or $value -gt 999999999999999999L) { throw "Expected a raw FILETIME for $k." }
                        $row[$k]=$value
                    }
                }
                if ($row.StartTime -and $row.EndTime -and ($row.EndTime-$row.StartTime) -ne $row.Duration) {
                    throw 'Scan timestamps do not match the reported duration.'
                }
            }
            [pscustomobject]$row
        })
    }
    if (-not $entries -or $raw.TopScans.Count -gt 100000) {throw 'Expected ranked performance data with at most 100,000 scan rows.'}
    $report=ConvertFrom-DefenderTrace $raw $SourceHost $RecordingSeconds $TopN 0 $file.Name
    $report.SourceInfo | Add-Member NoteProperty Format $Format
    $report.SourceInfo | Add-Member NoteProperty Sha256 $hash
    $report.ReportMetadata | Add-Member NoteProperty SourceDurationUnit $(if ($lens) {'milliseconds'} else {'ticks'})
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Imported'
}
