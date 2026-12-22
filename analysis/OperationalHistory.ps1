function Get-DefenderEventLabel([int]$Id) {
    switch ($id) {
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
}

# Summarise the tab-separated Defender event export in support cabinets.
# This format has no reliable native record number or detection identifier.
# Keep the recorded clock unchanged and never join it to the EVTX event stream.
function Get-DefenderOperationalHistory {
    param([object[]]$Logs,[ValidateRange(1,2000)][int]$Limit=1000)
    $sources=[Collections.Generic.List[object]]::new()
    $summary=[Collections.Generic.List[object]]::new()
    $rows=[Collections.Generic.List[object]]::new()
    $scans=[Collections.Generic.List[object]]::new()
    $labels=@{}
    $totals=@{}
    $conflicts=0
    $headers=0
    $limited=$false
    $header='^(?<stamp>[0-9]{1,4}([-/.])[0-9]{1,2}\1[0-9]{1,4}[ T][0-9]{1,2}([:.])[0-9]{2}\2[0-9]{2}(?:\.[0-9]{1,7})?(?: [AP]M|Z)?)\tMicrosoft-Windows-Windows Defender\t[^\t]*\t[^\t]*\t[^\t]*\t(?<id>[0-9]{1,5})\t'
    foreach ($log in $Logs) {
        $counter=@{}
        $line=0
        $event=$null
        $origin=[pscustomobject]@{
            File=$log.SourceMember;SourceHash=$log.MemberHash
            Copy=if ($log.Name -match '\.bak$') {'Backup'} else {'Text'}
            Headers=0;Selected=0;Limited=$false
        }
        $sources.Add($origin)
        $logReader=Open-DefenderText $log.FullName
        try {
            while ($null -ne ($raw=$logReader.ReadLine())) {
                $line++
                $s=$raw.Replace([string][char]0,'').Trim()
                if ($s.StartsWith('************')) { $event=$null;continue }
                if ($s -match '^\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}[ T]') {
                    $event=$null
                    if ($s -notmatch $header) { continue }
                    $id=[int]$Matches['id']
                    if ($id -gt 65535) {continue}
                    $stamp=$Matches['stamp']
                    if (-not $labels.ContainsKey($id)) {
                        $label=Get-DefenderEventLabel $id
                        $area,$outcome=if ($label) { $label -split '\|' } else { 'Other','Header only' }
                        $category=if ($area -in 'Configuration','Other' -or $id -in 5004,2010,2011,2013) { $null }
                            elseif ($area -in 'Detection','Scan') { $area }
                            elseif ($id -in 2000,2002,2014) { 'Update successes' }
                            elseif ($id -ge 2001 -and $id -le 2014) { 'Update issues' }
                            else { 'Protection' }
                        $labels[$id]=@{Area=$area;Outcome=$outcome;Category=$category}
                    }
                    $info=$labels[$id]
                    if (-not $counter.ContainsKey($id)) {
                        $counter[$id]=[pscustomobject]@{File=$origin.File;Copy=$origin.Copy;Id=$id;Area=$info.Area;Outcome=$info.Outcome
                            Headers=0;Selected=0;Limited=$false}
                        $summary.Add($counter[$id])
                    }
                    $counter[$id].Headers++
                    $origin.Headers++
                    $headers++
                    if (-not $info.Category) { continue }
                    if ($totals[$info.Category] -ge $Limit) {
                        $origin.Limited=$true
                        $counter[$id].Limited=$true
                        $limited=$true
                        continue
                    }
                    $totals[$info.Category]++
                    $origin.Selected++
                    $counter[$id].Selected++
                    $event=[pscustomobject]@{
                        File=$origin.File;Copy=$origin.Copy;Line=$line;Timestamp=$stamp;Id=$id;Area=$info.Area;Outcome=$info.Outcome
                        ScanId=$null;ThreatId=$null;TestLabel=$null;ErrorCode=$null;Version=$null;Conflicts=0
                    }
                    $rows.Add($event)
                    $seen=@{}
                    continue
                }
                if (-not $event -or $s.Length -gt 512 -or
                    $s -notmatch '^(Scan ID|Name|ID|Error Code|Current security intelligence Version|Current engine Version|Product Version)\s*:\s*(.+)$') {continue}
                $field=$Matches[1]
                $v=$Matches[2].Trim()
                $key=$null
                $value=$null
                if ($field -eq 'Scan ID' -and $event.Area -eq 'Scan') {
                    $key='ScanId'
                    $g=[guid]::Empty
                    if ([guid]::TryParse($v,[ref]$g) -and $g -ne [guid]::Empty) { $value=$g.ToString('D') }
                } elseif ($field -eq 'Name' -and $event.Area -eq 'Detection') {
                    $key='TestLabel'
                    if ($v -match '^(?:[a-z0-9._-]{1,32}:[a-z0-9._-]{1,32}/)?EICAR(?:[._!:/-][a-z0-9.!:_/-]{1,60})?$') { $value='EICAR' }
                } elseif ($field -eq 'ID' -and $event.Area -eq 'Detection') {
                    $key='ThreatId'
                    if ($v -match '^[0-9]{1,10}$') { $value=[long]$v }
                } elseif ($field -eq 'Error Code') {
                    $key='ErrorCode'
                    if ($v -match '^(0x[a-f0-9]{1,8}|[0-9]{1,10})$') { $value=$v }
                } elseif (($field -eq 'Current security intelligence Version' -and $event.Area -eq 'Intelligence') -or
                    ($field -eq 'Current engine Version' -and $event.Area -eq 'Engine') -or
                    ($field -eq 'Product Version' -and $event.Area -eq 'Platform')) {
                    $key='Version'
                    if ($v -match '^[0-9]{1,10}(?:\.[0-9]{1,10}){1,4}$') { $value=$v }
                }
                if (-not $key) { continue }
                if ($seen.ContainsKey($key)) {
                    $event.$key=$null
                    $event.Conflicts++
                    $conflicts++
                } else {
                    $event.$key=$value
                    $seen[$key]=$true
                }
            }
        } finally { $logReader.Dispose() }
    }
    $byId=@{}
    foreach ($r in $rows) {
        if (-not $r.ScanId) {continue}
        $key=$r.File+[char]0+$r.ScanId
        if (-not $byId.ContainsKey($key)) { $byId[$key]=[Collections.Generic.List[object]]::new() }
        $byId[$key].Add($r)
    }
    foreach ($set in $byId.Values) {
        $starts=@($set|Where-Object Id -eq 1000)
        $ends=@($set|Where-Object Id -in 1001,1002)
        $state=if ($starts.Count -gt 1 -or $ends.Count -gt 1) {'Ambiguous'}
            elseif (-not $starts.Count) {'End only'}
            elseif (-not $ends.Count) {'Start only'}
            else {'Both records'}
        $scans.Add([pscustomobject]@{
            File=$set[0].File;ScanId=$set[0].ScanId;State=$state
            StartLine=if ($starts.Count -eq 1) {$starts[0].Line} else {$null}
            EndLine=if ($ends.Count -eq 1) {$ends[0].Line} else {$null}
            EndId=if ($ends.Count -eq 1) {$ends[0].Id} else {$null}
        })
    }
    [pscustomobject]@{
        Headers=$headers;Selected=$rows.Count;Conflicts=$conflicts;Limited=$limited;Limit=$Limit
        Sources=$sources.ToArray();Rows=$rows.ToArray();Summary=@($summary|Sort-Object File,Id);Scans=@($scans|Sort-Object File,StartLine,EndLine)
    }
}
