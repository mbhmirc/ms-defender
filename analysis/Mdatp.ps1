# Saved Defender for Endpoint statistics. This path does not invoke mdatp.
. (Join-Path $PSScriptRoot 'LinuxStatistics.ps1')
. (Join-Path $PSScriptRoot 'LinuxSession.ps1')
function Get-ActivityInteger($Value,[long]$Maximum=9007199254740991L) {
    if (($Value -isnot [long] -and $Value -isnot [int] -and $Value -isnot [string]) -or
        [string]$Value -notmatch '\A[0-9]{1,18}\z' -or [long]$Value -gt $Maximum) {
        throw 'Expected a non-negative integer within the supported range.'
    }
    return [long]$Value
}

# The CLI displays nanoseconds in its English text view. Unknown JSON timing
# fields have no reliable unit and stay out of any timing calculations.
function Read-MdatpText([string]$Text) {
    $record=@{}
    $n=0
    foreach ($raw in ($Text -split '\r?\n')) {
        $line=$raw.Trim()
        if (-not $line -or $line -match '^=+$') {continue}
        if ($line -notmatch '^(Process id|Name|Path|Total files scanned|Scan time \(ns\)|Status):\s*(.*)$') {
            throw 'Unexpected line in saved mdatp statistics. Use complete process blocks.'
        }
        $key=$Matches[1];$value=$Matches[2]
        if ($key -eq 'Process id') { $n++ }
        if ($n -gt 50000 -or $record.ContainsKey($key) -or (-not $record.Count -and $key -ne 'Process id')) {
            throw 'Invalid, oversized or incomplete process block.'
        }
        if ($value -match '^"(.*)"$') { $value=$Matches[1] }
        $record[$key]=$value
        if ($key -eq 'Status') {
            if ($record.Count -ne 6) {throw 'Expected six fields per process block.'}
            [pscustomobject]@{
                id=$record['Process id'];name=$record.Name;path=$record.Path
                totalFilesScanned=$record['Total files scanned'];TimeNs=$record['Scan time (ns)']
            }
            $record=@{}
        }
    }
    if ($record.Count) { throw 'Incomplete final process block.' }
}

function ConvertFrom-MdatpStatistics {
    param([string]$Text,[string]$Format,[bool]$Formatted,[int]$TopN)
    $scans=$Format -eq 'MdatpStatistics'
    $ebpf=$Format -eq 'MdatpEbpf'
    $reported=$consoleData=$null
    if ($Formatted) {
        if ($scans) { $inputRows=@(Read-MdatpText $Text) }
        else {
            $consoleData=Read-MdatpConsole $Text $Format $TopN
            $inputRows=$consoleData.Rows
            $reported=$consoleData.Reported
        }
    } else {
        if ($ebpf) { throw 'eBPF statistics require an English text export.' }
        if (-not $Text.TrimStart().StartsWith('{')) { throw 'Expected one mdatp JSON object.' }
        $opts=@{}
        if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $opts.DateKind='String' }
        $object=ConvertFrom-Json -InputObject $Text -ErrorAction Stop @opts
        $list=if ($scans) {'counters'} else {'eventSource'}
        $property=$object.PSObject.Properties[$list]
        if (-not $property -or $property.Value -isnot [array]) { throw "Expected an array in $list." }
        $inputRows=$property.Value
        if (-not $scans) { $reported=Get-ActivityInteger $object.totalEvent }
    }
    if (-not $inputRows.Count -or $inputRows.Count -gt 50000) {throw 'Expected between 1 and 50,000 rows.'}
    $groups=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $items=[Collections.Generic.List[object]]::new()
    $sum=0L;$ns=0D;$timed=0
    foreach ($item in $inputRows) {
        if ($item -isnot [pscustomobject] -or $item -is [array]) { throw 'Expected a statistics record.' }
        $fields=$item.PSObject.Properties
        $target=$null;$name=$null;$processId=$null
        $time=$null;$duration=$null;$auth=$null;$notify=$null;$processCount=$null
        if ($fields['path']) {
            $target=$item.path
            if ($null -ne $target -and ($target -isnot [string] -or $target.Length -gt 32768 -or $target -match '[\x00-\x1f]')) {
                throw 'Expected a single-line source path.'
            }
        }
        if ($scans) {
            $processId=Get-ActivityInteger $item.id 4294967295L
            $name=$item.name
            if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 4096 -or $name -match '[\x00-\x1f]') {
                throw 'Invalid process name.'
            }
            if ($fields['totalFilesScanned']) {
                $count=Get-ActivityInteger $item.totalFilesScanned
                if ($fields['total_files_scanned'] -and $count -ne (Get-ActivityInteger $item.total_files_scanned)) {
                    throw 'Conflicting file counts.'
                }
            } else { $count=Get-ActivityInteger $item.total_files_scanned }
            if ($Formatted) {
                $time=Get-ActivityInteger $item.TimeNs 999999999999999999L
                $duration=[decimal]$time/1000000D
                $ns+=$time
                $timed++
            }
        } elseif ($Formatted) {
            $count=$item.Events
        } else {
            if ([string]::IsNullOrWhiteSpace($target)) {throw 'A hot event source requires a path.'}
            $auth=Get-ActivityInteger $item.authCount
            $notify=Get-ActivityInteger $item.notifyCount
            $processCount=Get-ActivityInteger $item.pidCount
            $count=$auth+$notify
        }
        if ([string]::IsNullOrWhiteSpace($target)) { $identity='Name only'; $target=$name } else { $identity='Path' }
        $sum+=$count
        if ($sum -gt 9007199254740991L) {throw 'Activity counts exceed the dashboard integer range.'}
        $key=$identity+'|'+$target
        if (-not $groups.ContainsKey($key)) {
            $groups.Add($key,[pscustomobject]@{Source=$target;Identity=$identity;Rows=0;Count=0L;DurationMs=$null;SharePct=$null})
        }
        $group=$groups[$key]
        $group.Rows++
        $group.Count+=$count
        if ($null -ne $time) { $group.DurationMs=[decimal]$group.DurationMs+$duration }
        $items.Add([pscustomobject]@{
            Row=$items.Count+1;Source=$target;Identity=$identity;Name=$name;Pid=$processId;Count=$count;DurationMs=$duration
            Auth=$auth;Notify=$notify;PidCount=$processCount;Line=if ($consoleData) { $item.Line } else { $null }
        })
    }
    if ($null -ne $reported -and $sum -gt $reported) { throw 'Listed events exceed the reported total.' }
    $ranked=@($groups.Values | Sort-Object -Property @{Expression='Count';Descending=$true},Source -CaseSensitive | Select-Object -First $TopN)
    if ($sum) {foreach ($g in $ranked) { $g.SharePct=[math]::Round($g.Count*100.0/$sum,6) }}
    $result=[ordered]@{
        InputKind=if ($scans) { if ($Formatted) {'RTP text'} else {'RTP JSON'} }
            elseif ($ebpf) {'eBPF text'} elseif ($Formatted) {'Hot text'} else {'Hot JSON'}
        Metric=if ($scans) {'Real-time scans'} elseif ($ebpf) {'eBPF initiators'} elseif ($Format -eq 'MdatpHotFiles') {'File events'} else {'Executable events'}
        Count=$sum;ReportedEvents=$reported;TimedRows=$timed;SourceCount=$groups.Count;RowCount=$items.Count
        DurationMs=if ($timed) { $ns/1000000D } else { $null }
        Groups=$ranked;Rows=$items.ToArray()
    }
    if ($ebpf) {
        foreach ($name in 'SyscallCount','SyscallIdCount','SyscallRowCount','SyscallRows','SyscallGroups') {
            $result[$name]=$consoleData.$name
        }
    } elseif (-not $scans) {
        $result.RemainingEvents=if ($null -ne $reported) { $reported-$sum } else { $null }
        $result.ListedPct=if ($reported) { [math]::Round($sum*100.0/$reported,6) } else { $null }
        if ($consoleData) {
            $result.DeclaredSources=$consoleData.Declared
            $result.ReportedSeconds=$consoleData.Seconds
            $result.ReportedRate=$consoleData.Rate
        }
    }
    [pscustomobject]$result
}

function ConvertTo-RedactedMdatp($Data,[hashtable]$Aliases) {
    if ($Data.Metric -ceq 'Session') {
        # The input validator has checked the enumerated labels and outcomes.
        # Omit timestamps and logging settings in the shareable view.
        $steps=@(foreach ($step in $Data.Steps) {
            $profile=if ($null -ne $step.Data) { ConvertTo-RedactedMdatp $step.Data $Aliases }
            [pscustomobject]@{Step=$step.Step;Check=$step.Check;Status=$step.Status;Data=$profile}
        })
        return [pscustomobject]@{
            Metric='Session';Imported=$Data.Imported;RowCount=$Data.RowCount;Steps=$steps;Rows=@();Groups=@()
        }
    }
    if ($Data.Metric -isnot [string] -or [array]::IndexOf(@('Real-time scans','File events','Executable events','eBPF initiators'),$Data.Metric) -lt 0) {
        throw 'Unknown mdatp data type.'
    }
    # Case-sensitive aliases preserve the original UNIX grouping.
    if (-not $Aliases.ContainsKey('Origin')) { $Aliases.Origin=[hashtable]::new([StringComparer]::Ordinal) }
    $safe=[ordered]@{Metric=$Data.Metric;Rows=@()}
    $kind=Get-Prop $Data InputKind
    if ($kind -is [string] -and [array]::IndexOf(@('Hot JSON','Hot text','RTP JSON','RTP text','eBPF text'),$kind) -ge 0) {
        $safe.InputKind=$kind
    }
    foreach ($k in 'Count','ReportedEvents','TimedRows','SourceCount','RowCount','DurationMs','DeclaredSources',
        'ReportedRate','ReportedSeconds','ListedPct','RemainingEvents','SyscallCount','SyscallRowCount','SyscallIdCount') {
        $safe[$k]=Get-ReportNumber (Get-Prop $Data $k)
    }
    $safe.Groups=@(foreach ($group in (Get-Prop $Data Groups)) {
        $key=[string](Get-Prop $group Identity)+'|'+[string](Get-Prop $group Source)
        $entry=[ordered]@{Source=Get-ReportAlias $Aliases 'Origin' $key;Identity='Alias'}
        foreach ($k in 'Rows','Count','SharePct','DurationMs') {
            $entry[$k]=Get-ReportNumber (Get-Prop $group $k)
        }
        [pscustomobject]$entry
    })
    if ($Data.Metric -ceq 'eBPF initiators') {
        $safe.SyscallRows=@()
        $safe.SyscallGroups=@(foreach ($group in (Get-Prop $Data SyscallGroups)) {
            $entry=[ordered]@{}
            foreach ($k in 'Id','Rows','Count','SharePct') { $entry[$k]=Get-ReportNumber (Get-Prop $group $k) }
            [pscustomobject]$entry
        })
    }
    [pscustomobject]$safe
}
