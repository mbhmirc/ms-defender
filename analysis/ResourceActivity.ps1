# Summarise each valid observation once, before reducing a long history to
# chart points. Keep fixed-size statistics, a CPU histogram and bounded detail.
function New-ResourceActivityState {
    param([int]$AlertCpu=30,[switch]$IncludeGroups)
    @{
        Threshold=$AlertCpu;IncludeGroups=[bool]$IncludeGroups;Groups=@{};Totals=@{}
        Fields=@('DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','HostCpu','HostRam')
        Count=0;First=$null;Last=$null;PeakAt=$null;Above=0;UnknownCadence=0;Gaps=0;OutOfOrder=0
        Previous=$null;Interval=$null;Session=$null;Sessions=0;Windows=0;Repeated=0
        Histogram=@{};Open=$null;Details=[Collections.Generic.List[object]]::new()
    }
}

function Get-ValidCounter($Value,[switch]$Percent) {
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal] -or
        $Value -is [single] -or $Value -is [uint32] -or $Value -is [uint64]) {
        $num=[double]$Value
        if ($num -ge 0 -and $num -lt [double]::PositiveInfinity -and (-not $Percent -or $num -le 100)) { return $num }
    }
    return $null
}

function Close-ResourceWindow($State) {
    $w=$State.Open
    if (-not $w) { return }
    $State.Open=$null
    $State.Windows++
    if ($w.N -gt 1) { $State.Repeated++ }
    $State.Details.Add([pscustomobject]@{
        StartMs=$w.Start;EndMs=$w.End;SpanMs=($w.End-$w.Start);Readings=$w.N
        MeanCpu=[math]::Round($w.Sum/$w.N,3);PeakCpu=$w.Max;PeakAtMs=$w.PeakAt
        HostAtPeak=$w.HostCpu;EngineAtPeak=$w.EngineCpu;MiBAtPeak=$w.MiB;IoAtPeak=$w.Io
    })
    if ($State.Details.Count -ge 500) {
        $retained=@($State.Details | Sort-Object @{Expression='PeakCpu';Descending=$true},StartMs | Select-Object -First 250)
        $State.Details.Clear()
        foreach ($row in $retained) { $State.Details.Add($row) }
    }
}

function Add-ResourceObservation {
    param($State,$Sample,[long]$AtMs,[int]$IntervalSeconds,[string]$Session='Current')
    $State.Count++
    if ($null -eq $State.First -or $AtMs -lt $State.First) { $State.First=$AtMs }
    if ($null -eq $State.Last -or $AtMs -gt $State.Last) { $State.Last=$AtMs }
    if ($State.Session -ne $Session) {
        Close-ResourceWindow $State
        $State.Sessions++
        $State.Session=$Session
        $State.Previous=$null
    }
    if ($IntervalSeconds -lt 1) { $State.UnknownCadence++ }
    if ($null -ne $State.Previous) {
        $difference=$AtMs-$State.Previous
        if ($difference -le 0) { $State.OutOfOrder++; Close-ResourceWindow $State }
        elseif ($IntervalSeconds -lt 1 -or $IntervalSeconds -ne $State.Interval) { Close-ResourceWindow $State }
        elseif ($difference -gt 1.5*$IntervalSeconds*1000) { $State.Gaps++; Close-ResourceWindow $State }
    }
    $State.Previous=$AtMs
    $State.Interval=$IntervalSeconds
    $values=@{}
    $total=$State.Totals
    foreach ($k in $State.Fields) {
        $v=Get-ValidCounter (Get-Prop $Sample $k) -Percent:($k -in 'DefenderCpu','HostCpu','EngineCpu','HostRam')
        if ($null -eq $v) { continue }
        $values[$k]=$v
        $total[$k]+=$v
        $total[$k+'N']+=1
        if ($null -eq $total[$k+'Peak'] -or $v -gt $total[$k+'Peak']) {
            $total[$k+'Peak']=$v
            if ($k -eq 'DefenderCpu') { $State.PeakAt=$AtMs }
        }
    }
    if ($State.IncludeGroups) {
        foreach ($group in (Get-Prop $Sample Groups)) {
            $name=Get-Prop $group Group
            if ($name -isnot [string] -or $name -notin 'Defender','FSLogix','Citrix','Office','Browsers','Windows','Other') { continue }
            if (-not $State.Groups.ContainsKey($name)) { $State.Groups[$name]=@{} }
            $g=$State.Groups[$name]
            foreach ($k in 'Cpu','MiB','IoMiBs') {
                $v=Get-ValidCounter (Get-Prop $group $k) -Percent:($k -eq 'Cpu')
                if ($null -eq $v) { continue }
                $g[$k]+=$v
                $g[$k+'N']+=1
                if ($null -eq $g[$k+'Peak'] -or $v -gt $g[$k+'Peak']) { $g[$k+'Peak']=$v }
            }
        }
    }
    $cpu=$values['DefenderCpu']
    if ($null -ne $cpu) { $State.Histogram[[int][math]::Round(1000*$cpu)]+=1 }
    if ($null -eq $cpu -or $cpu -lt $State.Threshold) { Close-ResourceWindow $State }
    else {
        $State.Above++
        if (-not $State.Open) { $State.Open=@{Start=$AtMs;N=0;Sum=0.0;Max=$null} }
        $w=$State.Open
        $w.End=$AtMs
        $w.N++
        $w.Sum+=$cpu
        if ($null -eq $w.Max -or $cpu -gt $w.Max) {
            $w.Max=$cpu
            $w.PeakAt=$AtMs
            $w.HostCpu=$values['HostCpu']
            $w.EngineCpu=$values['EngineCpu']
            $w.MiB=$values['DefenderMiB']
            $w.Io=$values['DefenderIoMiBs']
        }
    }
    # Reuse the validated values for the chart reducer.
    $values
}

function Complete-ResourceActivity($State,[int]$Malformed=0) {
    Close-ResourceWindow $State
    function Add-MetricSummary($Destination,$Total,[string[]]$Fields) {
        foreach ($k in $Fields) {
            $n=[int]$Total[$k+'N']
            $Destination[$k+'Samples']=$n
            $Destination[$k+'Mean']=if ($n) { [math]::Round($Total[$k]/$n,3) }
            $Destination[$k+'Peak']=if ($n) { [math]::Round([double]$Total[$k+'Peak'],3) }
        }
    }
    $summary=[ordered]@{Count=$State.Count}
    Add-MetricSummary $summary $State.Totals $State.Fields
    $groups=@(foreach ($name in ($State.Groups.Keys | Sort-Object)) {
        $row=[ordered]@{Group=$name}
        Add-MetricSummary $row $State.Groups[$name] @('Cpu','MiB','IoMiBs')
        [pscustomobject]$row
    })
    $cpuN=$summary.DefenderCpuSamples
    $p50=$p95=$null
    $n=0
    foreach ($key in ($State.Histogram.Keys | Sort-Object)) {
        $n+=$State.Histogram[$key]
        if ($null -eq $p50 -and $n -ge [math]::Ceiling($cpuN*0.50)) { $p50=$key/1000.0 }
        if ($n -ge [math]::Ceiling($cpuN*0.95)) { $p95=$key/1000.0;break }
    }
    $detail=@($State.Details | Sort-Object @{Expression='PeakCpu';Descending=$true},StartMs | Select-Object -First 250)
    $activity=[pscustomobject]@{
        FirstMs=$State.First;LastMs=$State.Last;PeakAtMs=$State.PeakAt;Threshold=$State.Threshold
        Readings=$State.Count;CpuReadings=$cpuN;AboveCount=$State.Above;CpuP50=$p50;CpuP95=$p95
        Sessions=$State.Sessions;Gaps=$State.Gaps;OutOfOrder=$State.OutOfOrder;MissingCpu=($State.Count-$cpuN)
        Malformed=$Malformed;UnknownCadence=$State.UnknownCadence
        WindowCount=$State.Windows;RepeatedWindows=$State.Repeated;OmittedWindows=($State.Windows-$detail.Count)
        Windows=$detail;Groups=$groups
    }
    [pscustomobject]@{Summary=[pscustomobject]$summary;Activity=$activity}
}

function Get-DefenderResourceReview {
    param([array]$Samples,[int]$IntervalSeconds,[ValidateRange(1,100)][int]$AlertCpu=30,[switch]$IncludeGroups)
    $state=New-ResourceActivityState $AlertCpu -IncludeGroups:$IncludeGroups
    $skipped=0
    foreach ($point in $Samples) {
        $at=Get-ValidCounter (Get-Prop $point AtMs)
        if ($null -eq $at -or $at -gt 253402300799999 -or [math]::Truncate($at) -ne $at) { $skipped++;Close-ResourceWindow $state;continue }
        [void](Add-ResourceObservation $state $point $at $IntervalSeconds)
    }
    Complete-ResourceActivity $state $skipped
}
