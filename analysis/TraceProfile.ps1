. (Join-Path $PSScriptRoot 'RankEvidence.ps1')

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
            $scanReason=$scan['Reason']
            $process=$scan['ProcessPath']
            $target=$scan['Path']
            $processId=$scan['ProcessId']
        } else {
            $scanReason=if ($fields['Reason']) { $scan.Reason } else { $null }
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
            Target=$target;Process=$process;Pid=$processId;Reason=$scanReason
        })
    }

    $clock=if ($null -ne $origin) { 'Trace start' } elseif ($null -ne $first) { 'First observed scan' } else { 'Unavailable' }
    if ($null -eq $origin -and $null -ne $first) { $origin=$first;$window=($last-$first)/10000.0 }
    foreach ($row in $rows) {
        if ($null -eq $origin) { $row.OffsetMs=$null }
        elseif ($null -ne $row.OffsetMs) { $row.OffsetMs=([long]$row.OffsetMs-$origin)/10000.0 }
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
    # Even an incomplete overview can contradict observed skips. With a
    # known total, every measured row also removes one possible skip.
    $mismatch=($null -ne $reported -and $reported -lt $rows.Count) -or
        ($null -ne $reportedSkipped -and ($skipped -gt $reportedSkipped -or
            ($null -ne $reported -and $reportedSkipped -gt ($reported-$n))))
    $coverage=if ($mismatch) { 'Count mismatch' }
      elseif ($null -eq $reported) {
        if ($Limit -gt 0 -and $rows.Count -ge $Limit) { 'Limit reached' } else { 'Ranked sample' }
      } elseif ($reported -ne $rows.Count -or $MinDurationMs -or
            ($null -ne $reportedSkipped -and $skipped -ne $reportedSkipped)) { 'Partial' }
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

function ConvertTo-DefenderTraceCount($Value,[string]$Field) {
    # The same JSON number can be a Decimal on 5.1 and a Double on 7.
    if ($Value -is [string] -and $Value -cmatch '\A[0-9]{1,10}\z') { return [long]$Value }
    if (($Value -is [int] -or $Value -is [long] -or $Value -is [decimal] -or $Value -is [double]) -and
        $Value -ge 0 -and $Value -le 9999999999L -and $Value -eq [long]$Value) { return [long]$Value }
    throw "Invalid $Field field."
}

# External formats have different duration units. Require an explicit format,
# whitelist fields, never execute embedded text, and never infer host-local dates.
function Import-MsDefenderPerformanceReport {
    <#
    .SYNOPSIS
        Convert a saved Get-MpPerformanceReport -Raw object, DefenderLens
        1.0 export, mdatp statistics, Linux Troubleshooter session, hot event sources or eBPF tables into an offline report.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('DefenderRaw','DefenderLens','MdatpStatistics','MdatpHotFiles','MdatpHotExecutables','MdatpEbpf','MdatpSession')][string]$Format,
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,1000)][int]$TopN=100,
        [ValidateRange(0,86400)][int]$RecordingSeconds=0,
        [string]$SourceHost,
        [switch]$IncludeSourceContext
    )
    $ErrorActionPreference='Stop'
    if ($IncludeSourceContext -and $Format -ne 'DefenderLens') { throw 'IncludeSourceContext is for DefenderLens exports.' }
    $activity=$Format -like 'Mdatp*'
    if ($activity) {
        $Path=Resolve-LocalEvidencePath -Path $Path -InputFile
        $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath
    }
    $file=Get-Item -LiteralPath $Path -ErrorAction Stop
    $formatted=$activity -and $file.Extension -in '.txt','.log'
    $session=$Format -eq 'MdatpSession'
    if ($session) {
        if ($file.PSIsContainer -or $file.Extension -ne '.html' -or $file.Length -gt 16MB) {
            throw 'Expected a saved Linux Troubleshooter HTML report up to 16 MiB.'
        }
    } elseif ($file.PSIsContainer -or $file.Length -gt 64MB -or ($file.Extension -ne '.json' -and -not $formatted)) {
        throw 'Expected a JSON file or a formatted mdatp text export up to 64 MiB.'
    }
    # Hash the bytes read from the same open stream. A renamed or rewritten
    # source must not attach an unrelated digest to the report.
    $stream=[IO.File]::OpenRead($file.FullName)
    try {
        $limit=if ($session) {16MB} else {64MB}
        if ($stream.Length -gt $limit) {throw 'Input exceeds the supported size.'}
        $hash=(Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
        $stream.Position=0
        $text=Read-DefenderBoundedText $stream $limit
    } finally { $stream.Dispose() }
    if ($activity) {
        if ($RecordingSeconds) { throw 'Saved mdatp activity does not establish a recording duration.' }
        if ($session) { $profile=ConvertFrom-MdatpSession $text $TopN }
        else { $profile=ConvertFrom-MdatpStatistics $text $Format $formatted $TopN }
        $report=[pscustomobject]@{
            ReportMetadata=[pscustomobject]@{
                SchemaVersion=3;Kind='Mdatp';GeneratedAt=[datetime]::UtcNow.ToString('u')
                ComputerName=$SourceHost;TopN=$TopN
            }
            PerformanceImpactTable=@()
            SourceInfo=[pscustomobject]@{File=$file.Name;Format=$Format;Sha256=$hash}
            Mdatp=$profile
        }
        $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath
        return Save-DefenderReport $report $OutputPath 'DefenderPerf_Mdatp' -Compact:$session
    }
    if (-not $text.TrimStart().StartsWith('{')) { throw 'Expected one report object.' }
    $options=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $options.DateKind='String' }
    $source=ConvertFrom-Json -InputObject $text -ErrorAction Stop @options
    $text=$null
    $lens=$Format -eq 'DefenderLens'
    $sourceLabels=$null
    if ($IncludeSourceContext) { $sourceLabels=[Collections.Generic.List[object]]::new() }
    $properties=$source.PSObject.Properties
    if ($lens) {
        if (-not $properties['meta'] -or $source.meta -isnot [pscustomobject] -or $source.meta -is [array]) {
            throw 'Expected a DefenderLens 1.0 export.'
        }
        $meta=$source.meta
        if ($meta.tool -isnot [string] -or $meta.tool -ne 'DefenderLens' -or
            $meta.version -isnot [string] -or $meta.version -ne '1.0') { throw 'Expected a DefenderLens 1.0 export.' }
        if (-not $SourceHost -and $meta.PSObject.Properties['hostname']) {
            if ($null -ne $meta.hostname -and $meta.hostname -isnot [string]) { throw 'Invalid hostname field.' }
            $SourceHost=[string]$meta.hostname
        }
    } elseif ($properties['meta'] -or $properties['ReportMetadata']) { throw 'Use an unmodified Microsoft -Raw report without collector metadata.' }
    $raw=[ordered]@{}
    $overview=[ordered]@{}
    $span=$null
    if (-not $lens -and $properties['Overview'] -and $null -ne $source.Overview) {
        $summary=$source.Overview
        if ($summary -isnot [pscustomobject] -or $summary -is [array]) { throw 'Expected one overview object.' }
        foreach ($k in 'StartTime','EndTime','RealTimeScans','OnDemandScans','FileScans','ProcessScans','SkipScanCount') {
            $property=$summary.PSObject.Properties[$k]
            if (-not $property -or $null -eq $property.Value) { continue }
            $v=$property.Value
            if ($k -in 'StartTime','EndTime') {
                if ($v -isnot [long] -or $v -lt 1 -or $v -gt 999999999999999999L) { throw "Expected a FILETIME for Overview.$k." }
            } else { $v=ConvertTo-DefenderTraceCount $v "Overview.$k" }
            $overview[$k]=$v
        }
        if ($overview['EndTime'] -and $overview['StartTime']) {
            $span=$overview['EndTime']-$overview['StartTime']
            if ($span -lt 0 -or $span -gt 8640000000000L) {throw 'Expected an ordered trace window up to ten days.'}
        }
        $raw.Overview=[pscustomobject]$overview
    }
    $sections='TopFiles','TopProcesses','TopExtensions','TopPaths','TopScans'
    # Count supplied slots before creating rows. Null entries consume input
    # capacity even though they cannot establish a usable observation.
    $supplied=0
    foreach ($key in $sections) {
        $section=$properties[$key]
        if (-not $section -or $null -eq $section.Value) { continue }
        $size=if ($section.Value -is [array]) { $section.Value.Length } else { 1 }
        if ($key -eq 'TopScans' -and $size -gt 100000) {
            throw 'Expected ranked performance data with at most 100,000 scan rows.'
        }
        $supplied+=$size
        if ($supplied -gt 110000) {throw 'Too many input rows.'}
    }
    $earliest=$overview['StartTime']
    $latest=$overview['EndTime']
    $entries=0
    foreach ($key in $sections) {
        $isScan=$key -eq 'TopScans'
        $durationKey=if ($isScan) { 'Duration' } else { 'TotalDuration' }
        $section=$properties[$key]
        if (-not $section -or $null -eq $section.Value) { $raw[$key]=@();continue }
        $raw[$key]=@(foreach ($item in $section.Value) {
            if ($null -eq $item) { continue }
            $entries++
            if ($item -is [array] -or $item -isnot [pscustomobject]) { throw "Invalid $key row." }
            # Read raw property values without pipeline enumeration. This preserves
            # arrays for rejection and avoids a function call per field per row.
            $fields=$item.PSObject.Properties
            $durationField=$fields[$durationKey]
            if (-not $durationField) { throw "Missing $durationKey for $Format." }
            $d=$durationField.Value
            if (($d -isnot [long] -and $d -isnot [int] -and -not ($lens -and ($d -is [double] -or $d -is [decimal]))) -or
                $d -lt 0 -or $d -gt 8640000000000L -or ($lens -and $d -gt 864000000) -or [double]::IsNaN([double]$d)) {
                throw "Invalid $durationKey for $Format."
            }
            $row=[ordered]@{}
            $row[$durationKey]=if ($lens) { [long][math]::Round([double]$d*10000.0) } else { [long]$d }
            if (-not $isScan) { Read-DefenderRankStatistics $fields $row $lens }
            elseif ($IncludeSourceContext) {
                $sourceLabels.Add(@((Get-DefenderSourceLabel $item StartTime 128),(Get-DefenderSourceLabel $item EndTime 128)))
            }
            foreach ($k in 'Path','File','Folder','Process','ProcessPath','ProcessName','Image','Extension','ScanType','Reason','SkipReason') {
                $property=$fields[$k]
                if (-not $property -or $null -eq $property.Value) { continue }
                $value=$property.Value
                if ($value -isnot [string] -or $value.Length -gt 32768) { throw "Invalid $k field." }
                $row[$k]=$value
            }
            foreach ($k in 'Count','ProcessId') {
                $property=$fields[$k]
                if (-not $property -or $null -eq $property.Value) { continue }
                $value=$property.Value
                if (($value -is [int] -or $value -is [long]) -and $value -ge 0 -and $value -le 9999999999L) {
                    $row[$k]=[long]$value
                } else { $row[$k]=ConvertTo-DefenderTraceCount $value $k }
            }
            if ($isScan -and -not $lens) {
                # Individual scans must fit. Concurrent scans may sum to more than the span.
                if ($null -ne $span -and $row.Duration -gt $span) {
                    throw 'Scan duration exceeds the declared recording window.'
                }
                foreach ($k in 'StartTime','EndTime') {
                    $property=$fields[$k]
                    if (-not $property -or $null -eq $property.Value) { continue }
                    $value=$property.Value
                    if ($value -isnot [long] -or $value -lt 1 -or $value -gt 999999999999999999L) { throw "Expected a raw FILETIME for $k." }
                    $row[$k]=$value
                }
                # Bound the union of supplied and observed windows. A lone end
                # is useful for validation but cannot supply an observed start.
                if ($row['StartTime'] -or $row['EndTime']) {
                    $from=$row['StartTime']
                    if ($null -eq $from) { $from=$row['EndTime']-$row.Duration }
                    $to=$from+$row.Duration
                    if ($row['EndTime'] -and $row['EndTime'] -ne $to) {
                        throw 'Scan timestamps do not match the reported duration.'
                    }
                    if ($from -lt 1 -or $to -gt 999999999999999999L -or
                        ($overview['StartTime'] -and $from -lt $overview['StartTime']) -or
                        ($overview['EndTime'] -and $to -gt $overview['EndTime'])) {
                        throw 'Scan timing falls outside the declared recording window.'
                    }
                    if ($null -eq $earliest -or $from -lt $earliest) { $earliest=$from }
                    if ($null -eq $latest -or $to -gt $latest) { $latest=$to }
                    if ($latest-$earliest -gt 8640000000000L) {throw 'Observed scan span exceeds ten days.'}
                }
            }
            [pscustomobject]$row
        })
    }
    if (-not $entries) { throw 'Expected ranked performance data with at most 100,000 scan rows.' }
    $source=$properties=$section=$fields=$item=$null
    $report=ConvertFrom-DefenderTrace $raw $SourceHost $RecordingSeconds $TopN 0 $file.Name
    if ($IncludeSourceContext) {
        $context=[pscustomobject]@{
            Application=Get-DefenderSourceLabel $meta appName
            Description=Get-DefenderSourceLabel $meta description 4096
            OS=Get-DefenderSourceLabel $meta osVersion
            Version=Get-DefenderSourceLabel $meta mdeVersion
            ReportedAt=Get-DefenderSourceLabel $meta recordedAt 128
        }
        $report.SourceInfo | Add-Member NoteProperty Context $context
        for ($i=0;$i -lt $sourceLabels.Count;$i++) {
            $fields=$report.ScanProfile.Rows[$i].PSObject.Properties
            $fields.Add([Management.Automation.PSNoteProperty]::new('ReportedStart',$sourceLabels[$i][0]))
            $fields.Add([Management.Automation.PSNoteProperty]::new('ReportedEnd',$sourceLabels[$i][1]))
        }
    }
    $report.SourceInfo | Add-Member NoteProperty Format $Format
    $report.SourceInfo | Add-Member NoteProperty Sha256 $hash
    $report.ReportMetadata | Add-Member NoteProperty SourceDurationUnit $(if ($lens) {'milliseconds'} else {'ticks'})
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Imported'
}
