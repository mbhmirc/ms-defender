# Rebuild the totals from the original rows when opening a saved full report.
# Ranked rows may be truncated at TopN. Ties can appear in either order.
function Test-MdatpAmount($Actual,$Expected,[double]$Tolerance=0.00000051) {
    if ($null -eq $Expected) { return $null -eq $Actual }
    $n=Get-ReportNumber $Actual
    return $null -ne $n -and $n -ge 0 -and [math]::Abs([double]$n-[double]$Expected) -le $Tolerance
}

function Assert-MdatpRanking($Data,[int]$TopN,[bool]$Syscalls,[long]$LastLine) {
    $fail='Invalid mdatp ranking.'
    $prefix=if ($Syscalls) { 'Syscall' } else { '' }
    $rows=Get-ConfigurationSection $Data ($prefix+'Rows')
    $groups=Get-ConfigurationSection $Data ($prefix+'Groups')
    $sum=Get-ConfigurationSection $Data ($prefix+'Count')
    $rowCount=Get-ConfigurationSection $Data ($prefix+'RowCount')
    $distinct=if ($Syscalls) { $Data.SyscallIdCount } else { $Data.SourceCount }
    if ($rows -isnot [array] -or $groups -isnot [array] -or $rows.Count -lt 1 -or $rows.Count -gt 50000 -or
        -not (Test-MeasurementInteger $sum 0) -or -not (Test-MeasurementInteger $rowCount $rows.Count $rows.Count) -or
        -not (Test-MeasurementInteger $distinct 1 $rows.Count) -or $groups.Count -ne [math]::Min($TopN,[int]$distinct)) {throw $fail}
    $timed=$Data.InputKind -ceq 'RTP text'
    $scan=$Data.Metric -ceq 'Real-time scans'
    $textTable=$Data.InputKind -cin 'eBPF text','Hot text'
    $minimumLine=if ($Syscalls) { $LastLine+2 } elseif ($Data.InputKind -ceq 'Hot text') {
        if ($null -eq $Data.ReportedEvents) {3} else {4}
    } else {2}
    $seen=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $number=0
    $total=0L
    $ms=0D
    foreach ($row in $rows) {
        $number++
        if ($row -isnot [Management.Automation.PSCustomObject] -or
            -not (Test-MeasurementInteger (Get-ConfigurationSection $row Row) $number $number) -or
            -not (Test-MeasurementInteger (Get-ConfigurationSection $row Count) 0)) {throw $fail}
        if ($textTable) {
            if (-not (Test-MeasurementInteger (Get-ConfigurationSection $row Line) $minimumLine 110000)) {throw $fail}
            $minimumLine=$row.Line+1
        }
        if ($Syscalls) {
            if (-not (Test-MeasurementInteger (Get-ConfigurationSection $row Id) 0 4294967295L)) {throw $fail}
            $key=[string]$row.Id
        } else {
            if ($row.Source -isnot [string] -or [string]::IsNullOrWhiteSpace($row.Source) -or
                $row.Source.Length -gt 32768 -or $row.Source -match '[\x00-\x1f]' -or $row.Identity -isnot [string] -or
                $row.Identity -cnotin 'Path','Name only' -or ($row.Identity -ceq 'Name only' -and -not $scan) -or
                ($textTable -and -not $row.Source.StartsWith('/'))) {throw $fail}
            $key=$row.Identity+'|'+$row.Source
            if ($Data.InputKind -ceq 'Hot JSON') {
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
        $entry.Events+=[long]$row.Count
        $total+=[long]$row.Count
        if ($total -gt $sum) { throw $fail }
        if ($timed) { $entry.Ms+=[decimal]$duration }
    }
    if ($total -ne $sum -or $seen.Count -ne $distinct) {throw $fail}
    if ($timed -and -not (Test-MdatpAmount $Data.DurationMs $ms ([math]::Max(0.00000051,0.000000000001*[double]$ms)))) {throw $fail}
    $previous=$total
    foreach ($group in $groups) {
        if ($group -isnot [Management.Automation.PSCustomObject]) {throw $fail}
        if ($Syscalls) {
            if (-not (Test-MeasurementInteger $group.Id 0 4294967295L)) {throw $fail}
            $key=[string]$group.Id
        } else {
            if ($group.Identity -isnot [string] -or $group.Source -isnot [string]) {throw $fail}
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

function Assert-MdatpProfile($Data,[int]$TopN) {
    $fail='Invalid mdatp profile.'
    if ($Data -isnot [Management.Automation.PSCustomObject] -or $Data.Metric -isnot [string]) { throw $fail }
    if (-not (Test-VersionField $Data InputKind)) {
        # The original schema has no console coverage or syscall fields.
        if ($Data.Metric -cnotin 'Real-time scans','File events','Executable events' -or
            $Data.Rows -isnot [array] -or $Data.Groups -isnot [array] -or
            $Data.PSObject.Properties.Name -match '^(Syscall|DeclaredSources|ReportedRate|ReportedSeconds|ListedPct|RemainingEvents|Steps)') {throw $fail}
        return
    }
    $kind=$Data.InputKind
    if ($kind -isnot [string] -or $kind -cnotin 'Hot JSON','Hot text','RTP JSON','RTP text','eBPF text') {throw $fail}
    $hot=$kind -cin 'Hot JSON','Hot text'
    $ebpf=$kind -ceq 'eBPF text'
    $timed=$kind -ceq 'RTP text'
    if ($hot) {
        if ($Data.Metric -cnotin 'File events','Executable events') {throw $fail}
        $reported=$Data.ReportedEvents
        if ($null -ne $reported) {
            if (-not (Test-MeasurementInteger $reported 0) -or -not (Test-MeasurementInteger (Get-ConfigurationSection $Data Count) 0 $reported)) {throw $fail}
            $rest=$reported-$Data.Count
            $pct=if ($reported) { $Data.Count*100.0/$reported }
            if (-not (Test-MeasurementInteger $Data.RemainingEvents $rest $rest) -or -not (Test-MdatpAmount $Data.ListedPct $pct)) {throw $fail}
        } elseif ($kind -ceq 'Hot JSON' -or $null -ne $Data.ListedPct -or $null -ne $Data.RemainingEvents) {throw $fail}
        if ($kind -ceq 'Hot text') {
            if ($Data.Rows -isnot [array] -or -not (Test-MeasurementInteger $Data.DeclaredSources $Data.Rows.Count)) {throw $fail}
            if ($null -ne $reported) {
                $rate=Get-ReportNumber $Data.ReportedRate
                if ($null -eq $rate -or $rate -lt 0 -or $rate -gt 1000000000000000L -or
                    -not (Test-MeasurementInteger $Data.ReportedSeconds 0 9999999999L)) {throw $fail}
            } elseif ($null -ne $Data.ReportedRate -or $null -ne $Data.ReportedSeconds) {throw $fail}
        }
    } elseif ($null -ne $Data.ReportedEvents -or ($ebpf -and $Data.Metric -cne 'eBPF initiators') -or
        (-not $ebpf -and $Data.Metric -cne 'Real-time scans')) {throw $fail}
    if (-not $ebpf -and $Data.PSObject.Properties.Name -match '^Syscall') {throw $fail}
    if (-not $hot -and $Data.PSObject.Properties.Name -match '^(ListedPct|RemainingEvents)$') {throw $fail}
    if ($kind -cne 'Hot text' -and $Data.PSObject.Properties.Name -match '^(DeclaredSources|ReportedSeconds|ReportedRate)$') {throw $fail}
    $expected=if ($timed) { $Data.Rows.Count } else { 0 }
    if (-not (Test-MeasurementInteger $Data.TimedRows $expected $expected) -or (-not $timed -and $null -ne $Data.DurationMs)) {throw $fail}
    $line=Assert-MdatpRanking $Data $TopN $false 0
    if ($ebpf) { $null=Assert-MdatpRanking $Data $TopN $true $line }
}

function Assert-MdatpReport($Report) {
    $n=Get-ConfigurationSection $Report 'ReportMetadata.TopN'
    if (-not (Test-MeasurementInteger $n 1 1000) -or $Report.ReportMetadata.Kind -cne 'Mdatp' -or
        (Test-VersionAlias $Report @('Mdatp'))) {throw 'Invalid mdatp header.'}
    Assert-MdatpProfile (Get-ConfigurationSection $Report Mdatp) $n
}
