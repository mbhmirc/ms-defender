# Rebuild the totals from the original rows when opening a saved full report.
# Ranked rows may be truncated at TopN. Ties can appear in either order.
function Test-MdatpAmount($Actual,$Expected,[double]$Tolerance=0.00000051) {
    if ($null -eq $Expected) { return $null -eq $Actual }
    $n=Get-ReportNumber $Actual
    return $null -ne $n -and $n -ge 0 -and [math]::Abs([double]$n-[double]$Expected) -le $Tolerance
}

function Assert-MdatpShape($Object,[string[]]$Fields) {
    if ($Object -isnot [Management.Automation.PSCustomObject]) { throw 'Invalid mdatp record.' }
    $actual=@($Object.PSObject.Properties.Name)
    if ($actual.Count -ne $Fields.Count) { throw 'Invalid mdatp fields.' }
    foreach ($name in $actual) {
        if ([array]::IndexOf($Fields,$name) -lt 0) { throw 'Invalid mdatp field name.' }
    }
}

function Assert-MdatpRanking($Data,[int]$TopN,[bool]$Syscalls,[long]$LastLine,[string]$Kind,[bool]$Legacy) {
    $fail='Invalid mdatp ranking.'
    $prefix=if ($Syscalls) { 'Syscall' } else { '' }
    $rows=Get-ConfigurationSection $Data ($prefix+'Rows')
    $groups=Get-ConfigurationSection $Data ($prefix+'Groups')
    $sum=Get-ConfigurationSection $Data ($prefix+'Count')
    $rowCount=Get-ConfigurationSection $Data ($prefix+'RowCount')
    if ($Syscalls) {
        $distinct=$Data.SyscallIdCount
        $rowFields=@('Row','Line','Id','Count')
        $groupFields=@('Id','Rows','Count','SharePct')
    } else {
        $distinct=$Data.SourceCount
        $rowFields=@('Row','Source','Identity','Name','Pid','Count','DurationMs','Auth','Notify','PidCount')
        if (-not $Legacy) { $rowFields+='Line' }
        $groupFields=@('Source','Identity','Rows','Count','DurationMs','SharePct')
    }
    $canonical=[string]::Join('|',$rowFields)
    if ($rows -isnot [array] -or $groups -isnot [array] -or $rows.Count -lt 1 -or $rows.Count -gt 50000 -or
        -not (Test-MeasurementInteger $sum 0) -or -not (Test-MeasurementInteger $rowCount $rows.Count $rows.Count) -or
        -not (Test-MeasurementInteger $distinct 1 $rows.Count) -or $groups.Count -ne [math]::Min($TopN,[int]$distinct)) {throw $fail}
    $timed=$Kind -ceq 'RTP text'
    $scan=$Data.Metric -ceq 'Real-time scans'
    $textTable=$Kind -cin 'eBPF text','Hot text'
    $minimumLine=if ($Syscalls) { $LastLine+2 } elseif ($Kind -ceq 'Hot text') {
        if ($null -eq $Data.ReportedEvents) {3} else {4}
    } else {2}
    $seen=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $number=0
    $total=0L
    $ms=0D
    foreach ($row in $rows) {
        $number++
        if ($row -isnot [Management.Automation.PSCustomObject]) {throw $fail}
        # Normal JSON counters are integers. Check that common case in the
        # loop to avoid several PowerShell pipeline calls per field per row.
        # Keep the numeric validator for integer-valued doubles and decimals.
        $names=@($row.PSObject.Properties.Name)
        if ($names.Count -ne $rowFields.Count -or -not ([string]::Join('|',$names)).Equals($canonical,[StringComparison]::Ordinal)) {
            Assert-MdatpShape $row $rowFields
        }
        if (-not $Legacy -and -not $textTable -and $null -ne $row.Line) {throw $fail}
        $index=$row.Row
        $events=$row.Count
        if ($index -is [int] -or $index -is [long]) {
            if ($index -ne $number) {throw $fail}
        } elseif (-not (Test-MeasurementInteger $index $number $number)) {throw $fail}
        if ($events -is [int] -or $events -is [long]) {
            if ($events -lt 0 -or $events -gt 9007199254740991L) {throw $fail}
        } elseif (-not (Test-MeasurementInteger $events 0)) {throw $fail}
        if ($textTable) {
            $line=$row.Line
            if ($line -is [int] -or $line -is [long]) {
                if ($line -lt $minimumLine -or $line -gt 110000) {throw $fail}
            } elseif (-not (Test-MeasurementInteger $line $minimumLine 110000)) {throw $fail}
            $minimumLine=$line+1
        }
        if ($Syscalls) {
            $id=$row.Id
            if ($id -is [int] -or $id -is [long]) {
                if ($id -lt 0 -or $id -gt 4294967295L) {throw $fail}
            } elseif (-not (Test-MeasurementInteger $id 0 4294967295L)) {throw $fail}
            $key=[string][long]$id
        } else {
            if ($row.Source -isnot [string] -or [string]::IsNullOrWhiteSpace($row.Source) -or
                $row.Source.Length -gt 32768 -or $row.Source -match '[\x00-\x1f]' -or $row.Identity -isnot [string] -or
                $row.Identity -cnotin 'Path','Name only' -or ($row.Identity -ceq 'Name only' -and -not $scan) -or
                ($textTable -and -not $row.Source.StartsWith('/'))) {throw $fail}
            $key=$row.Identity+'|'+$row.Source
            if ($Kind -ceq 'Hot JSON') {
                if (-not (Test-MeasurementInteger $row.Auth 0) -or -not (Test-MeasurementInteger $row.Notify 0) -or
                    -not (Test-MeasurementInteger $row.PidCount 0) -or $row.Count -ne $row.Auth+$row.Notify) {throw $fail}
            } elseif ($null -ne $row.Auth -or $null -ne $row.Notify -or $null -ne $row.PidCount) { throw $fail }
            if ($scan) {
                if ($row.Name -isnot [string] -or [string]::IsNullOrWhiteSpace($row.Name) -or
                    $row.Name.Length -gt 4096 -or $row.Name -match '[\x00-\x1f]' -or
                    -not (Test-MeasurementInteger $row.Pid 0 4294967295L) -or
                    ($row.Identity -ceq 'Name only' -and $row.Source -cne $row.Name)) {throw $fail}
            } elseif ($null -ne $row.Name -or $null -ne $row.Pid) { throw $fail }
            if ($timed) {
                $duration=Get-ReportNumber $row.DurationMs
                if ($null -eq $duration -or $duration -lt 0 -or $duration -gt 1000000000000L) {throw $fail}
                $ms+=[decimal]$duration
            } elseif ($null -ne $row.DurationMs) {throw $fail}
        }
        if (-not $seen.ContainsKey($key)) { $seen.Add($key,@{Events=0L;N=0;Ms=0D}) }
        $entry=$seen[$key]
        $entry.N++
        $entry.Events+=[long]$events
        $total+=[long]$events
        if ($total -gt $sum) { throw $fail }
        if ($timed) { $entry.Ms+=[decimal]$duration }
    }
    if ($total -ne $sum -or $seen.Count -ne $distinct) {throw $fail}
    if ($timed -and -not (Test-MdatpAmount $Data.DurationMs $ms ([math]::Max(0.00000051,0.000000000001*[double]$ms)))) {throw $fail}
    $previous=$total
    foreach ($group in $groups) {
        Assert-MdatpShape $group $groupFields
        if ($Syscalls) {
            if (-not (Test-MeasurementInteger $group.Id 0 4294967295L)) {throw $fail}
            $key=[string][long]$group.Id
        } else {
            if ($group.Identity -isnot [string] -or $group.Source -isnot [string] -or $group.Identity -cnotin 'Path','Name only') {throw $fail}
            $key=$group.Identity+'|'+$group.Source
        }
        if (-not $seen.ContainsKey($key)) {throw $fail}
        $entry=$seen[$key]
        $pct=if ($total) { $entry.Events*100.0/$total }
        if ($entry.Events -gt $previous -or -not (Test-MeasurementInteger $group.Rows $entry.N $entry.N) -or
            -not (Test-MeasurementInteger (Get-ConfigurationSection $group Count) $entry.Events $entry.Events) -or
            -not (Test-MdatpAmount $group.SharePct $pct)) {throw $fail}
        if (-not $Syscalls) {
            $expected=if ($timed) { $entry.Ms }
            if (-not (Test-MdatpAmount $group.DurationMs $expected ([math]::Max(0.00000051,0.000000000001*[double]$entry.Ms)))) {throw $fail}
        }
        $previous=$entry.Events
        [void]$seen.Remove($key)
    }
    foreach ($entry in $seen.Values) {if ($entry.Events -gt $previous) {throw $fail}}
    if ($textTable) { return $minimumLine-1 }
    return 0
}

function Assert-MdatpProfile($Data,[int]$TopN,[string]$Format,[bool]$Text) {
    $fail='Invalid mdatp profile.'
    if ($Data -isnot [Management.Automation.PSCustomObject] -or $Data.Metric -isnot [string]) { throw $fail }
    $metric=switch ($Format.ToLowerInvariant()) {
        'mdatpstatistics'     {'Real-time scans'}
        'mdatphotfiles'       {'File events'}
        'mdatphotexecutables' {'Executable events'}
        'mdatpebpf'           {'eBPF initiators'}
        default { throw $fail }
    }
    if (-not $Data.Metric.Equals($metric,[StringComparison]::Ordinal)) {throw $fail}
    $ebpf=$metric -ceq 'eBPF initiators'
    $hot=$metric -cin 'File events','Executable events'
    $timed=$metric -ceq 'Real-time scans' -and $Text
    $kind=if ($ebpf) {'eBPF text'} elseif ($hot) { if ($Text) {'Hot text'} else {'Hot JSON'} }
        elseif ($timed) {'RTP text'} else {'RTP JSON'}
    # Legacy reports have no InputKind, Line or coverage fields. Derive their
    # mode from the same source metadata and validate all counts and groups.
    $legacy=-not (Test-VersionField $Data InputKind)
    $keys=@('Metric','Count','ReportedEvents','TimedRows','SourceCount','RowCount','DurationMs','Groups','Rows')
    if ($legacy) {
        if ($ebpf -or ($Text -and $hot)) {throw $fail}
    } else {
        if ($Data.InputKind -isnot [string] -or -not $Data.InputKind.Equals($kind,[StringComparison]::Ordinal)) {throw $fail}
        $keys+='InputKind'
        if ($ebpf) {
            if (-not $Text) {throw $fail}
            $keys+=@('SyscallCount','SyscallIdCount','SyscallRowCount','SyscallRows','SyscallGroups')
        } elseif ($hot) {
            $keys+=@('ListedPct','RemainingEvents')
            if ($Text) { $keys+=@('ReportedSeconds','ReportedRate','DeclaredSources') }
        }
    }
    Assert-MdatpShape $Data $keys
    if ($Data.Rows -isnot [array]) {throw $fail}
    if ($hot) {
        $reported=$Data.ReportedEvents
        if ($null -ne $reported) {
            if (-not (Test-MeasurementInteger $reported 0) -or -not (Test-MeasurementInteger $Data.Count 0 $reported)) {throw $fail}
            if (-not $legacy) {
                $rest=$reported-$Data.Count
                $pct=if ($reported) { $Data.Count*100.0/$reported }
                if (-not (Test-MeasurementInteger $Data.RemainingEvents $rest $rest) -or -not (Test-MdatpAmount $Data.ListedPct $pct)) {throw $fail}
            }
        } elseif (-not $Text -or $null -ne $Data.ListedPct -or $null -ne $Data.RemainingEvents) {throw $fail}
        if ($Text) {
            if (-not (Test-MeasurementInteger $Data.DeclaredSources $Data.Rows.Count)) {throw $fail}
            if ($null -ne $reported) {
                $rate=Get-ReportNumber $Data.ReportedRate
                if ($null -eq $rate -or $rate -lt 0 -or $rate -gt 1000000000000000L -or
                    -not (Test-MeasurementInteger $Data.ReportedSeconds 0 9999999999L)) {throw $fail}
            } elseif ($null -ne $Data.ReportedRate -or $null -ne $Data.ReportedSeconds) {throw $fail}
        }
    } elseif ($null -ne $Data.ReportedEvents) {throw $fail}
    $expected=if ($timed) { $Data.Rows.Count } else { 0 }
    if (-not (Test-MeasurementInteger $Data.TimedRows $expected $expected) -or (-not $timed -and $null -ne $Data.DurationMs)) {throw $fail}
    $line=Assert-MdatpRanking $Data $TopN $false 0 $kind $legacy
    if ($ebpf) { $null=Assert-MdatpRanking $Data $TopN $true $line $kind $legacy }
}

function Assert-MdatpSession($Data,[int]$TopN) {
    $fail='Invalid mdatp session.'
    Assert-MdatpShape $Data @('Metric','Imported','RowCount','Steps','Rows','Groups')
    if ($Data.Metric -isnot [string] -or $Data.Metric -cne 'Session' -or
        $Data.Rows -isnot [array] -or $Data.Rows.Count -or $Data.Groups -isnot [array] -or $Data.Groups.Count -or
        $Data.Steps -isnot [array] -or $Data.Steps.Count -lt 1 -or $Data.Steps.Count -gt 64) {throw $fail}
    $modes=@{
        'RTP JSON'='MdatpStatistics'
        'RTP text'='MdatpStatistics'
        'Hot files'='MdatpHotFiles'
        'Hot executables'='MdatpHotExecutables'
        'eBPF'='MdatpEbpf'
    }
    $checks=@('RTP JSON','RTP text','Hot files','Hot executables','eBPF','Log level','Other')
    $statuses=@('Imported','Unsupported','Failed','Empty','Invalid')
    $levels=@('default','debug','info','verbose','warning','error')
    $n=$imported=$rows=0
    foreach ($step in $Data.Steps) {
        $n++
        Assert-MdatpShape $step @('Step','Check','Captured','Status','Level','Data')
        $date=[datetime]::MinValue
        if (-not (Test-MeasurementInteger $step.Step $n $n) -or $step.Captured -isnot [string] -or
            -not [datetime]::TryParseExact($step.Captured,'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,
                [Globalization.DateTimeStyles]::None,[ref]$date) -or
            $step.Check -isnot [string] -or [array]::IndexOf($checks,$step.Check) -lt 0 -or
            $step.Status -isnot [string] -or [array]::IndexOf($statuses,$step.Status) -lt 0 -or
            ($step.Check -ceq 'Other' -and $step.Status -cnotin 'Unsupported','Failed','Empty') -or
            ($step.Check -cne 'Other' -and $step.Status -ceq 'Unsupported')) {throw $fail}
        if ($step.Status -cne 'Imported') {
            if ($null -ne $step.Data -or $null -ne $step.Level) {throw $fail}
            continue
        }
        $imported++
        if ($step.Check -ceq 'Log level') {
            if ($null -ne $step.Data -or $step.Level -isnot [string] -or [array]::IndexOf($levels,$step.Level) -lt 0) {throw $fail}
            continue
        }
        if ($null -ne $step.Level -or -not (Test-VersionField $step.Data InputKind)) {throw $fail}
        Assert-MdatpProfile $step.Data $TopN $modes[$step.Check] ($step.Check -cne 'RTP JSON')
        $rows+=$step.Data.RowCount
        if ($step.Check -ceq 'eBPF') { $rows+=$step.Data.SyscallRowCount }
        if ($rows -gt 100000) {throw $fail}
    }
    if (-not (Test-MeasurementInteger $Data.Imported $imported $imported) -or
        -not (Test-MeasurementInteger $Data.RowCount $rows $rows)) {throw $fail}
}

function Assert-MdatpReport($Report) {
    $n=Get-ConfigurationSection $Report 'ReportMetadata.TopN'
    $source=Get-ConfigurationSection $Report SourceInfo
    if (-not (Test-MeasurementInteger $n 1 1000) -or $Report.ReportMetadata.Kind -isnot [string] -or $Report.ReportMetadata.Kind -cne 'Mdatp' -or
        (Test-VersionAlias $Report @('Mdatp','SourceInfo')) -or (Test-VersionAlias $Report.ReportMetadata @('TopN','Kind'))) {
        throw 'Invalid mdatp header.'
    }
    Assert-MdatpShape $source @('Format','File','Sha256')
    if ($source.Format -isnot [string] -or $source.Format -cnotmatch '\A[a-zA-Z]+\z' -or
        $source.Sha256 -isnot [string] -or $source.Sha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z' -or
        $source.File -isnot [string] -or $source.File -cnotmatch '\A[^/\x00-\x1f]+\.[A-Za-z]+\z') {throw 'Invalid mdatp source.'}
    $extension=[IO.Path]::GetExtension($source.File).ToLowerInvariant()
    if ($source.Format -ieq 'MdatpSession') {
        if ($extension -ne '.html') {throw 'Invalid mdatp session source.'}
        Assert-MdatpSession (Get-ConfigurationSection $Report Mdatp) $n
        return
    }
    if ($extension -notin '.txt','.log','.json') {throw 'Invalid mdatp source format.'}
    Assert-MdatpProfile (Get-ConfigurationSection $Report Mdatp) $n $source.Format ($extension -ne '.json')
}
