# Project selected Defender records to bounded, language-independent fields.
# Stream aliases are allocated in memory. Machine names, account names, paths,
# raw configuration changes and original XML are excluded from this projection.
function ConvertFrom-DefenderActivity {
    param($Event,[hashtable]$Streams,[string]$Log='Operational')
    if ($Event.ProviderName -ne 'Microsoft-Windows-Windows Defender' -or
        $Event.LogName -notin 'Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Windows Defender/WHC') { return }
    $id=[int]$Event.Id
    $label=switch ($id) {
        1000 {'Scan|Started'} 1001 {'Scan|Completed'} 1002 {'Scan|Stopped'}
        1116 {'Detection|Detected'} 1117 {'Detection|Response'} 1118 {'Detection|Action error'} 1119 {'Detection|Critical action error'}
        1121 {'ASR|Blocked'} 1122 {'ASR|Audited'} 1129 {'ASR|Warning overridden'}
        1123 {'Controlled folder access|Blocked'} 1124 {'Controlled folder access|Audited'}
        1127 {'Controlled folder access|Disk write blocked'} 1128 {'Controlled folder access|Disk write audited'}
        1125 {'Network protection|Audited'} 1126 {'Network protection|Blocked'}
        2000 {'Intelligence|Updated'} 2001 {'Intelligence|Update failed'} 2004 {'Intelligence|Reverted'}
        2002 {'Engine|Updated'} 2003 {'Engine|Update failed'}
        5000 {'Real-time protection|Enabled'} 5001 {'Real-time protection|Disabled'}
        5004 {'Real-time protection|Feature configuration'}
        5007 {'Configuration|Changed'} 5008 {'Engine|Failure'}
        5013 {'Configuration|Change blocked'}
        default { return }
    }
    $area,$state=$label -split '\|'
    $machine=[string]$Event.MachineName
    $stream=$null
    if (-not [string]::IsNullOrWhiteSpace($machine)) {
        $key=$machine+[char]0+$Event.LogName
        if (-not $Streams.ContainsKey($key)) { $Streams[$key]='Source '+($Streams.Count+1) }
        $stream=$Streams[$key]
    }
    if ($null -eq $Event.TimeCreated -or $Event.RecordId -le 0) { throw 'Missing event time or record ID.' }
    if ($area -eq 'Detection') {
        $eventRow=ConvertFrom-DefenderDetection $Event
        $eventRow | Add-Member NoteProperty Area $area
        $eventRow | Add-Member NoteProperty Log $Log
        $eventRow | Add-Member NoteProperty Stream $stream
        return $eventRow
    }
    $data=Read-DefenderEventFields $Event @('ScanID','ID','RuleID','CurrentSecurityIntelligenceVersion',
        'PreviousSecurityIntelligenceVersion','CurrentEngineVersion','PreviousEngineVersion','ErrorCode')
    $link=$null
    $rule=$null
    $code=$null
    $guid=[guid]::Empty
    if ($area -eq 'Scan' -and [guid]::TryParse([string]$data['ScanID'],[ref]$guid) -and $guid -ne [guid]::Empty) {
        $link=$guid.ToString('D')
    }
    if ($area -eq 'ASR') {
        $ruleKey=if ($data['RuleID']) { 'RuleID' } else { 'ID' }
        if ([guid]::TryParse([string]$data[$ruleKey],[ref]$guid) -and $guid -ne [guid]::Empty) { $rule=$guid.ToString('D') }
    }
    $version=$null
    $previous=$null
    if ($area -in 'Engine','Intelligence') {
        $kind=if ($area -eq 'Engine') { 'EngineVersion' } else { 'SecurityIntelligenceVersion' }
        if ($data["Current$kind"] -match '^\d{1,8}(\.\d{1,8}){1,4}$') { $version=$data["Current$kind"] }
        if ($data["Previous$kind"] -match '^\d{1,8}(\.\d{1,8}){1,4}$') { $previous=$data["Previous$kind"] }
        if ($data['ErrorCode'] -match '^(0x[a-f0-9]{1,8}|\d{1,10})$') { $code=$data['ErrorCode'] }
    }
    [pscustomobject]@{
        Id=$id;Record=[long]$Event.RecordId;Timestamp=$Event.TimeCreated.ToUniversalTime().ToString('o')
        Area=$area;Outcome=$state;ScanId=$link;RuleId=$rule;ErrorCode=$code;Version=$version;PreviousVersion=$previous
        Log=$Log;Stream=$stream
    }
}

# Link only within a single source file, machine, channel, record family and
# nonempty GUID. Sorting by record number does not waive the timestamp check.
function Get-DefenderEventAnalysis {
    param([object[]]$Rows,[switch]$Truncated,[int]$Rejected=0)
    $sets=@{}
    $operational=[Collections.Generic.List[object]]::new()
    $incidents=[Collections.Generic.List[object]]::new()
    $latencies=[Collections.Generic.List[double]]::new()
    $unpaired=0
    $protective=0
    $scans=0
    $detections=0
    $updates=0
    $i=0
    foreach ($row in $Rows) {
        if (-not $row) { continue }
        ++$i
        if ($row.Area -ne 'Detection') {
            $operational.Add($row)
            if ($row.Id -in 2001,2003) { $updates++ }
        }
        if ($row.Area -notin 'Detection','Scan') { continue }
        if ($row.Id -eq 1116) { $detections++ }
        $link=if ($row.Area -eq 'Detection') { $row.DetectionId } else { $row.ScanId }
        $key=if ($link -and $row.Stream -and $row.Log) { @($row.Area,$row.Stream,$row.Log,$link) -join [char]0 } else { "Unidentified$i" }
        if (-not $sets.ContainsKey($key)) { $sets[$key]=[Collections.Generic.List[object]]::new() }
        $sets[$key].Add($row)
    }
    foreach ($set in $sets.Values) {
        $ordered=@($set | Sort-Object Record)
        $first=$ordered[0]
        $threat=$first.Area -eq 'Detection'
        $link=if ($threat) { $first.DetectionId } else { $first.ScanId }
        $starts=@($ordered | Where-Object Id -In 1000,1116)
        $ends=@($ordered | Where-Object Id -NotIn 1000,1116)
        $begin=if ($starts.Count) { $starts[0] } else { $null }
        $end=if ($ends.Count) { $ends[-1] } else { $null }
        $elapsed=$null
        $prior=0
        $valid=$true
        for ($j=1;$j -lt $ordered.Count;$j++) {
            $previous=$ordered[$j-1]
            $current=$ordered[$j]
            if ($current.Record -le $previous.Record -or [datetimeoffset]$current.Timestamp -lt [datetimeoffset]$previous.Timestamp) {
                $valid=$false
            }
            if ($previous.Outcome -eq 'Action error') { $prior++ }
        }
        $state=if (-not $link) { 'Missing identifier' }
            elseif (-not $first.Stream -or -not $first.Log) { 'Unverified source' }
            elseif ($starts.Count -gt 1 -or (-not $threat -and $ends.Count -gt 1)) { 'Ambiguous' }
            elseif (-not $begin) { if ($threat) { 'Response only' } else { 'Missing scan start' } }
            elseif (-not $end) { if ($threat) { 'Detection only' } else { 'Missing scan end' } }
            elseif (-not $valid -or $begin.Record -ne $first.Record) { 'Inconsistent order' }
            else {
                $elapsed=([datetimeoffset]$end.Timestamp-[datetimeoffset]$begin.Timestamp).TotalMilliseconds
                if ($threat) {
                    $latencies.Add($elapsed)
                    if ($end.Outcome -eq 'Protective action recorded') { $protective++ }
                } elseif ($end.Id -eq 1001) { $scans++ }
                $end.Outcome
            }
        if ($null -eq $elapsed) { $unpaired++ }
        $incidents.Add([pscustomobject][ordered]@{
            Kind=$first.Area;Outcome=$state;Link=$link;Stream=$first.Stream;Log=$first.Log;ElapsedMs=$elapsed
            StartRecord=Get-Prop $begin Record;StartId=Get-Prop $begin Id;StartUtc=Get-Prop $begin Timestamp
            EndRecord=Get-Prop $end Record;EndId=Get-Prop $end Id;EndUtc=Get-Prop $end Timestamp
            Threat=Get-Prop $first Threat;Action=Get-Prop $end Action;ErrorCode=Get-Prop $end ErrorCode
            Responses=$ends.Count;PriorErrors=$prior;FirstUtc=$first.Timestamp
        })
    }
    $latencies.Sort()
    [pscustomobject]@{
        Incidents=@($incidents | Sort-Object FirstUtc -Descending)
        Events=@($operational | Sort-Object Timestamp -Descending)
        Detections=$detections;ProtectiveResponses=$protective;LinkedResponses=$latencies.Count
        CompletedScans=$scans;Unpaired=$unpaired;UpdateErrors=$updates
        P95ResponseMs=if ($latencies.Count) { $latencies[[int][math]::Ceiling($latencies.Count*0.95)-1] } else { $null }
        Limited=([bool]$Truncated -or $Rejected -gt 0);Rejected=$Rejected
    }
}

# Threat events are queried independently of operational events so a burst
# of policy changes cannot hide them. Read one extra record to flag truncation.
function Read-DefenderActivity {
    param([string]$FilePath,[string]$Log='Operational',
        [ValidateRange(0,500)][int]$ThreatLimit=100,[ValidateRange(0,500)][int]$EventLimit=100)
    $name='Microsoft-Windows-Windows Defender/Operational'
    $kind=[Diagnostics.Eventing.Reader.PathType]::LogName
    if ($FilePath) {
        $name=$FilePath
        $kind=[Diagnostics.Eventing.Reader.PathType]::FilePath
    }
    $streams=@{}
    $rows=[Collections.Generic.List[object]]::new()
    $threats=[Collections.Generic.List[object]]::new()
    $limited=$false
    $rejected=0
    $groups=@(
        @{Max=$ThreatLimit;Where='(EventID>=1116 and EventID<=1119)'}
        @{Max=$EventLimit;Where='((EventID>=1000 and EventID<=1002) or (EventID>=1121 and EventID<=1129) or (EventID>=2000 and EventID<=2004) or EventID=5000 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5008 or EventID=5013)'}
    )
    foreach ($group in $groups) {
        if (-not $group.Max) { $limited=$true;continue }
        $filter="*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and $($group.Where)]]"
        $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,$kind,$filter)
        $query.ReverseDirection=$true
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {
            for ($n=0;$n -le $group.Max;$n++) {
                $event=$reader.ReadEvent()
                if (-not $event) { break }
                try {
                    if ($n -eq $group.Max) { $limited=$true; break }
                    $item=ConvertFrom-DefenderActivity $event $streams $Log
                    if (-not $item) { $rejected++; continue }
                    $rows.Add($item)
                    if ($item.Area -eq 'Detection') { $threats.Add($item) }
                } catch { $rejected++ }
                finally { $event.Dispose() }
            }
        } finally { $reader.Dispose() }
    }
    [pscustomobject]@{Rows=$rows.ToArray();Detections=$threats.ToArray();Limited=$limited;Rejected=$rejected}
}
