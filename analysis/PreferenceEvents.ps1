# Explicit local-only context for adjacent preference observations.
function Get-DefenderPreferenceMachine { [Environment]::MachineName }
function New-DefenderPreferenceReader([string]$Log,[string]$XPath) {
    $q=[Diagnostics.Eventing.Reader.EventLogQuery]::new($Log,[Diagnostics.Eventing.Reader.PathType]::LogName,$XPath)
    [Diagnostics.Eventing.Reader.EventLogReader]::new($q)
}

function Read-DefenderPreferenceWindow {
    param($Previous,$Next,[int]$Index,[bool]$System,[hashtable]$Budget)
    $window=[pscustomobject]@{
        From=$Index;To=$Index+1;Channel=if ($System) {'Windows Update'} else {'Defender'}
        State='Unavailable';Examined=$null;Events=@()
    }
    $start=[datetimeoffset]::FromUnixTimeMilliseconds($Previous.StartedMs).UtcDateTime
    $finish=[datetimeoffset]::FromUnixTimeMilliseconds($Next.StartedMs).UtcDateTime
    if (($finish-$start).TotalDays -gt 31) { $window.State='Interval too long';return $window }
    $culture=[Globalization.CultureInfo]::InvariantCulture
    $typed=$null -ne $Previous.MarkerTicks
    if ($System) {
        # The hashtable filter can interpret UTC DateTime as a local wall
        # clock. Give the Windows event service explicit UTC instants.
        $log='System'
        $provider='Microsoft-Windows-WindowsUpdateClient'
        $from=$start.ToString("yyyy-MM-ddTHH:mm:ss.fffZ",$culture)
        $until=$finish.ToString("yyyy-MM-ddTHH:mm:ss.fffZ",$culture)
        $query="*[System[Provider[@Name='$provider'] and (EventID=19 or EventID=43 or EventID=20) and TimeCreated[@SystemTime >= '$from' and @SystemTime < '$until']]]"
    } else {
        $log='Microsoft-Windows-Windows Defender/Operational'
        $provider='Microsoft-Windows-Windows Defender'
        $a=[long]$Previous.MarkerId
        $b=[long]$Next.MarkerId
        if (-not $a -or -not $b) { $window.State='Missing bookmark';return $window }
        if ($a -gt $b -or ($a -eq $b -and $Previous.MarkerTicks -cne $Next.MarkerTicks)) {
            $window.State='Discontinuous';return $window
        }
        if ($b-$a -ge 32768 -or $b-$a -ge $Budget.Reads) { $window.State='Limit reached';return $window }
        $query="*[System[EventRecordID >= $a and EventRecordID <= $b]]"
    }
    if ($Budget.Reads -le 0) { $window.State='Limit reached';return $window }
    $list=[Collections.Generic.List[object]]::new()
    $reader=$null
    $prior=[long]0
    $read=0
    $fields='updateTitle','ProductVersion','CurrentSecurityIntelligenceVersion','PreviousSecurityIntelligenceVersion',
        'CurrentEngineVersion','PreviousEngineVersion','OldValue','NewValue'
    try {
        $reader=New-DefenderPreferenceReader -Log $log -XPath $query
        while ($evt=$reader.ReadEvent()) {
            try {
                if ($read -ge 32768 -or $Budget.Reads -le 0) { $window.State='Limit reached';return $window }
                $Budget.Reads--
                $record=[long]$evt.RecordId
                if ($null -eq $evt.TimeCreated -or $evt.LogName -ine $log -or $record -le $prior) {
                    $window.State='Discontinuous';return $window
                }
                $ticks=$evt.TimeCreated.ToUniversalTime().Ticks
                $prior=$record
                $id=[int]$evt.Id
                if ($System) {
                    if ($evt.ProviderName -ine $provider -or $id -notin 19,20,43 -or $ticks -lt $start.Ticks -or $ticks -ge $finish.Ticks) {
                        $window.State='Discontinuous';return $window
                    }
                } elseif ($record -ne $a+$read -or $record -gt $b -or
                    ($record -eq $a -and $typed -and $ticks -ne [long]$Previous.MarkerTicks) -or
                    ($record -eq $b -and $typed -and $ticks -ne [long]$Next.MarkerTicks)) {
                    $window.State='Discontinuous';return $window
                }
                $read++
                # Check both boundary records. The earlier bookmark is an
                # anchor, never a new configuration or protection event.
                if ((-not $System -and $record -eq $a) -or $evt.ProviderName -ine $provider -or
                    -not [DefenderEvidence.PreferenceEvent]::Label($System,$id)) {continue}
                $data=Read-DefenderEventFields $evt $fields
                $row=[DefenderEvidence.PreferenceEvent]::Project($System,$id,$record,$ticks,$data)
                if ($null -eq $row) {continue}
                if ($list.Count -ge 512 -or $list.Count -ge $Budget.Rows) { $window.State='Limit reached';return $window }
                $list.Add($row)
            } finally { $evt.Dispose() }
        }
        foreach ($status in $reader.LogStatus) { if ($status.StatusCode) {return $window} }
        if (-not $System -and $prior -ne $b) { $window.State='Discontinuous';return $window }
    } catch { return $window }
    finally { if ($null -ne $reader) { $reader.Dispose() } }
    $window.Examined=$read
    $window.Events=$list.ToArray()
    $Budget.Rows-=$list.Count
    $window.State=if ($System) {'Read'} elseif ($typed) {'Bookmarks matched'} else {'IDs only'}
    $window
}

function Get-DefenderPreferenceWindows([object[]]$Samples) {
    $budget=@{Rows=4096;Reads=65536}
    for ($i=1;$i -lt $Samples.Length;$i++) {
        Read-DefenderPreferenceWindow $Samples[$i-1] $Samples[$i] $i $false $budget
        Read-DefenderPreferenceWindow $Samples[$i-1] $Samples[$i] $i $true $budget
    }
}

function Get-MsDefenderPreferenceEvent {
    <#
    .SYNOPSIS
        Query selected records or coverage in a saved local preference comparison.
    .DESCRIPTION
        Use Compare-MsDefenderPreference -IncludeLocalEvents when creating the
        comparison. This query only reads that JSON file. Defender records
        use record IDs. Windows Update uses UTC start times. No actor is inferred.
    .EXAMPLE
        Get-MsDefenderPreferenceEvent -ReportPath $comparison.JsonReport -Id 5007,5013
    #>
    [CmdletBinding(DefaultParameterSetName='Events')]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [Parameter(ParameterSetName='Events')][int[]]$Id,
        [Parameter(ParameterSetName='Coverage',Mandatory)][switch]$Coverage
    )
    $file=Resolve-LocalEvidencePath -Path $ReportPath -InputFile
    $report=Read-DefenderReport $file
    if (-not (Get-Prop (Get-Prop $report PreferenceHistory) LocalEvents)) {
        throw 'Use a comparison saved with IncludeLocalEvents.'
    }
    $views=[DefenderEvidence.Preferences]::Read($report)
    if (-not $Coverage) {
        if (@($views.Windows |Where-Object State -notin 'Bookmarks matched','Read','IDs only').Count) {
            Write-Warning 'Incomplete event ranges. Use -Coverage to inspect each interval.'
        }
        if ($report.PreferenceHistory.Identity -ceq 'Supplied') {
            Write-Warning 'Legacy guards do not verify device identity or event bookmark times.'
        }
    }
    $rows=if ($Coverage) { $views.Windows } else { $views.Events }
    foreach ($r in $rows) {
        if ($PSBoundParameters.ContainsKey('Id') -and $r.Id -notin $Id) {continue}
        $row=[ordered]@{}
        foreach ($k in $r.Keys) { $row[$k]=$r[$k] }
        [pscustomobject]$row
    }
}
