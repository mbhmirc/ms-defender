# MPLog uses both single-line counts and older name/impact blocks. These
# estimates are independent observations. They are never added to ETL time.
function New-ImpactBuffer([int]$Limit=25000,[int]$CharacterLimit=8000000) {
    $pattern='^ProcessImageName\s*[:=]\s*(?<image>.*?),\s*(?:Pid\s*:\s*(?<pid>[0-9]{1,10}),\s*)?'+
        'TotalTime\s*:\s*(?<total>[0-9]{1,16}),\s*Count\s*:\s*(?<count>[0-9]{1,16}),\s*MaxTime\s*:\s*(?<max>[0-9]{1,16}),\s*'+
        'MaxTimeFile\s*:\s*(?<target>.*),\s*Estimated\s*Impact\s*:\s*(?<percent>[0-9]{1,3})\s*%$'
    [pscustomobject]@{
        Rows=[Collections.Generic.List[object]]::new()
        Remaining=$CharacterLimit
        Pending=$null
        Pattern=[regex]::new($pattern,[Text.RegularExpressions.RegexOptions]'IgnoreCase,CultureInvariant',[timespan]::FromMilliseconds(150))
        Coverage=[pscustomobject]@{
            Inline=0;Block=0;Rejected=0;Unnamed=0;Retained=0;Omitted=0;Limit=$Limit;CharacterLimit=$CharacterLimit
        }
    }
}

function Add-ImpactObservation($Buffer,[string]$Text,[string]$Stamp,[string]$File,[int]$Line) {
    $obs=$null
    $stats=$Buffer.Coverage
    $text=$Text -replace '^Per-process counts:\s*',''
    if ($Text.Length -gt 32768) {
        $Buffer.Pending=$null
        $stats.Rejected++
        return
    }
    if ($Text -match '^ProcessImageName\s*[:=]' -and $Text -match ',\s*(Pid|TotalTime|Count|MaxTime|MaxTimeFile|Estimated\s*Impact)\s*:') {
        $Buffer.Pending=$null
        try { $m=$Buffer.Pattern.Match($Text) } catch [Text.RegularExpressions.RegexMatchTimeoutException] { $stats.Rejected++;return }
        if (-not $m.Success) { $stats.Rejected++;return }
        $parts=$m.Groups
        $image=$parts['image'].Value.Trim()
        $target=$parts['target'].Value.Trim()
        $processId=if ($parts['pid'].Success) {[long]$parts['pid'].Value} else {$null}
        $total=[long]$parts['total'].Value
        $n=[long]$parts['count'].Value
        $max=[long]$parts['max'].Value
        $percent=[int]$parts['percent'].Value
        # The HTML and XLSX paths must be able to represent the same integers.
        if ($n -lt 1 -or $n -gt 9007199254740991L -or $max -gt $total -or $total -gt 9007199254740991L -or
            $processId -gt 4294967295L -or $percent -gt 100 -or
            $image -match ',\s*(Pid|TotalTime|Count|MaxTime|MaxTimeFile|Estimated\s*Impact)\s*:') {
            $stats.Rejected++
            return
        }
        $stats.Inline++
        if (-not $image) { $stats.Unnamed++ }
        $obs=[pscustomobject]@{
            Timestamp=$Stamp;SourceLog=$File;Line=$Line;Format='Inline'
            ProcessImageName=if ($image) {$image} else {$null}
            Pid=$processId;TotalTimeMs=$total;Count=$n;MaxTimeMs=$max;MaxTimeFile=$target
            EstimatedImpact="$percent%";ImpactPercent=$percent
        }
    } elseif ($Text -match '^(ProcessImageName|ProcessPath|ProcessName|ImageName)\s*[:=]\s*(.+)$') {
        $key=$Matches[1]
        $value=$Matches[2].Trim()
        if (-not $Buffer.Pending -or $Buffer.Pending.Contains($key)) {
            $Buffer.Pending=[ordered]@{Timestamp=$Stamp;SourceLog=$File;Line=$Line;Format='Block'}
        }
        $Buffer.Pending[$key]=$value
        return
    } elseif ($Text -match '^Estimated\s*Impact\s*[:=]\s*(.+)$') {
        $value=$Matches[1].Trim()
        $entry=$Buffer.Pending
        $Buffer.Pending=$null
        if (-not $entry) {return}
        $percent=$null
        if ($value -match '^([0-9]{1,3})\s*%$' -and [int]$Matches[1] -le 100) { $percent=[int]$Matches[1] }
        elseif ($value -notin 'High','Medium','Low') { $stats.Rejected++;return }
        $entry['EstimatedImpact']=$value
        $entry['ImpactPercent']=$percent
        $stats.Block++
        $obs=[pscustomobject]$entry
    }
    if (-not $obs) {return}
    $characters=$Text.Length+$File.Length+$Stamp.Length
    if ($obs.Format -eq 'Block') {
        foreach ($prop in $obs.PSObject.Properties) { $characters+=([string]$prop.Value).Length }
    }
    if ($stats.Retained -ge $stats.Limit -or $characters -gt $Buffer.Remaining) {
        $stats.Omitted++
        return
    }
    $Buffer.Remaining-=$characters
    $Buffer.Rows.Add($obs)
    $stats.Retained++
}
