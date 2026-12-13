. (Join-Path $PSScriptRoot 'UpdateHistory.ps1')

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
        2000 {'Intelligence|Updated'} 2001 {'Intelligence|Update failed'} 2004 {'Intelligence|Fallback attempted'}
        2002 {'Engine|Updated'} 2003 {'Engine|Update failed'}
        2005 {'Engine|Platform too old'} 2006 {'Platform|Update failed'} 2007 {'Platform|Approaching end of support'}
        2008 {'Platform|Paused'} 2009 {'Platform|Resumed'}
        2010 {'Cloud intelligence|Updated'} 2011 {'Cloud intelligence|Expired data removed'}
        2012 {'Cloud intelligence|Update failed'} 2013 {'Cloud intelligence|Dynamic data cleared'}
        2014 {'Platform|Updated'}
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
        'PreviousSecurityIntelligenceVersion','CurrentEngineVersion','PreviousEngineVersion','ErrorCode',
        'LoadingSecurityIntelligenceVersion','CloudProtectionIntelligenceVersion','NewPlatformVersion','ProductVersion',
        'SecurityIntelligenceTypeIndex','CloudProtectionIntelligenceTypeIndex','UpdateSourceIndex','UpdateStateIndex','UpdateTypeIndex')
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
    $values=@{}
    if ($id -ge 2000 -and $id -le 2014) {
        $kind=switch ($area) {
            'Intelligence' { if ($id -eq 2004) { 'LoadingSecurityIntelligenceVersion' } else { 'CurrentSecurityIntelligenceVersion' } }
            'Engine' { 'CurrentEngineVersion' }
            'Platform' { if ($id -in 2008,2009) { 'NewPlatformVersion' } else { 'ProductVersion' } }
            'Cloud intelligence' { 'CloudProtectionIntelligenceVersion' }
        }
        if ($data[$kind] -match '^\d{1,8}(\.\d{1,8}){1,4}$') { $version=$data[$kind] }
        $prior=$kind.Replace('Current','Previous')
        if ($prior -ne $kind -and $data[$prior] -match '^\d{1,8}(\.\d{1,8}){1,4}$') { $previous=$data[$prior] }
        if ($id -in 2001,2003,2004,2006,2012 -and $data['ErrorCode'] -match '^(0x[a-f0-9]{1,8}|\d{1,10})$') { $code=$data['ErrorCode'] }
        foreach ($field in 'UpdateSourceIndex','UpdateStateIndex','UpdateTypeIndex','SecurityIntelligenceTypeIndex','CloudProtectionIntelligenceTypeIndex') {
            if ($data[$field] -match '^\d{1,5}$') { $values[$field]=[int]$data[$field] }
        }
    }
    [pscustomobject]@{
        Id=$id;Record=[long]$Event.RecordId;Timestamp=$Event.TimeCreated.ToUniversalTime().ToString('o')
        Area=$area;Outcome=$state;ScanId=$link;RuleId=$rule;ErrorCode=$code;Version=$version;PreviousVersion=$previous
        Log=$Log;Stream=$stream
        IntelligenceIndex=if ($area -eq 'Intelligence') { $values['SecurityIntelligenceTypeIndex'] }
            elseif ($area -eq 'Cloud intelligence') { $values['CloudProtectionIntelligenceTypeIndex'] } else { $null }
        SourceIndex=$values['UpdateSourceIndex'];StateIndex=$values['UpdateStateIndex'];UpdateTypeIndex=$values['UpdateTypeIndex']
    }
}

# Link only within a single source file, machine, channel, record family and
# nonempty GUID. Sorting by record number does not waive the timestamp check.
function Get-DefenderEventAnalysis {
    param([object[]]$Rows,[switch]$Truncated,[int]$Rejected=0,[object[]]$Selections=@())
    $sets=@{}
    $operational=[Collections.Generic.List[object]]::new()
    $incidents=[Collections.Generic.List[object]]::new()
    $latencies=[Collections.Generic.List[double]]::new()
    $unpaired=0
    $protective=0
    $scans=0
    $detections=0
    $i=0
    foreach ($row in $Rows) {
        if (-not $row) { continue }
        ++$i
        if ($row.Area -ne 'Detection') {
            $operational.Add($row)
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
    $updates=Get-DefenderUpdateReview $operational.ToArray()
    [pscustomobject]@{
        Incidents=@($incidents | Sort-Object FirstUtc -Descending)
        Events=@($operational | Sort-Object Timestamp -Descending)
        Detections=$detections;ProtectiveResponses=$protective;LinkedResponses=$latencies.Count
        CompletedScans=$scans;Unpaired=$unpaired;UpdateErrors=$updates.Failures.Count
        Selections=$Selections;Updates=$updates
        P95ResponseMs=if ($latencies.Count) { $latencies[[int][math]::Ceiling($latencies.Count*0.95)-1] } else { $null }
        Limited=([bool]$Truncated -or $Rejected -gt 0);Rejected=$Rejected
    }
}

# Keep rare failures independent of frequent configuration and cloud events.
# The archive importer also imposes a shared operational budget across files.
function Read-DefenderActivity {
    param([string]$FilePath,[string]$Log='Operational',
        [ValidateRange(0,500)][int]$ThreatLimit=100,[ValidateRange(0,500)][int]$EventLimit=100,
        [ValidateRange(0,5000)][int]$OperationalBudget=5000)
    $name='Microsoft-Windows-Windows Defender/Operational'
    $kind=[Diagnostics.Eventing.Reader.PathType]::LogName
    if ($FilePath) {
        $name=$FilePath
        $kind=[Diagnostics.Eventing.Reader.PathType]::FilePath
    }
    $streams=@{}
    $rows=[Collections.Generic.List[object]]::new()
    $threats=[Collections.Generic.List[object]]::new()
    $coverage=[Collections.Generic.List[object]]::new()
    $limited=$false
    $rejected=0
    $groups=@(
        @{Name='Detections';Where='(EventID>=1116 and EventID<=1119)'}
        @{Name='Scans';Where='(EventID>=1000 and EventID<=1002)'}
        @{Name='Protection';Where='((EventID>=1121 and EventID<=1129) or EventID=5000 or EventID=5001 or EventID=5008 or EventID=5013)'}
        @{Name='Update errors';Where='(EventID=2001 or EventID=2003 or EventID=2004 or EventID=2005 or EventID=2006 or EventID=2012)'}
        @{Name='Platform and engine';Where='(EventID=2002 or (EventID>=2007 and EventID<=2009) or EventID=2014)'}
        @{Name='Intelligence updates';Where='EventID=2000'}
        @{Name='Configuration';Where='(EventID=5004 or EventID=5007)'}
        @{Name='Cloud intelligence';Where='(EventID=2010 or EventID=2011 or EventID=2013)'}
    )
    foreach ($group in $groups) {
        $max=if ($group.Name -eq 'Detections') { $ThreatLimit } else { [math]::Min($EventLimit,$OperationalBudget) }
        $slice=[pscustomobject]@{Log=$Log;Category=$group.Name;Limit=$max;Returned=0;Rejected=0;Limited=$false}
        $coverage.Add($slice)
        if (-not $max) { $limited=$true;$slice.Limited=$true;continue }
        $filter="*[System[Provider[@Name='Microsoft-Windows-Windows Defender'] and $($group.Where)]]"
        $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,$kind,$filter)
        $query.ReverseDirection=$true
        $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
        try {
            for ($n=0;$n -le $max;$n++) {
                $event=$reader.ReadEvent()
                if (-not $event) { break }
                try {
                    if ($n -eq $max) { $limited=$true;$slice.Limited=$true;break }
                    $item=ConvertFrom-DefenderActivity $event $streams $Log
                    if (-not $item) { $rejected++;$slice.Rejected++;continue }
                    $rows.Add($item)
                    $slice.Returned++
                    if ($item.Area -eq 'Detection') { $threats.Add($item) }
                } catch { $rejected++;$slice.Rejected++ }
                finally { $event.Dispose() }
            }
        } finally { $reader.Dispose() }
        if ($group.Name -ne 'Detections') { $OperationalBudget-=$slice.Returned }
    }
    [pscustomobject]@{Rows=$rows.ToArray();Detections=$threats.ToArray();Limited=$limited;Rejected=$rejected;Selections=$coverage.ToArray()}
}
