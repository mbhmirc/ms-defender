function Read-ClientAnalyzerXml([string]$Path) {
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=16MB
    $file=[IO.File]::OpenRead($Path)
    try {
        $reader=[Xml.XmlReader]::Create($file,$settings)
        try {
            $doc=[Xml.XmlDocument]::new()
            $doc.XmlResolver=$null
            $doc.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $file.Dispose() }
    if ($doc.DocumentElement.LocalName -ne 'MDEResults') { throw 'Unknown Client Analyzer format.' }
    $facts=@(foreach ($node in $doc.DocumentElement.ChildNodes) {
        if ($node.LocalName -notin 'general','devInfo','AVCompInfo','EDRCompInfo','MDEDevConfig') { continue }
        foreach ($item in $node.ChildNodes) {
            if ($item.NodeType -ne [Xml.XmlNodeType]::Element) { continue }
            $name=$item.GetAttribute('displayName')
            if (-not $name) { $name=$item.LocalName }
            $value=$item.SelectSingleNode('./*[local-name()="value"]')
            $alert=$item.SelectSingleNode('./*[local-name()="alert"]')
            [pscustomobject]@{Section=$node.LocalName;Setting=$name
                Value=if ($value) { $value.InnerText } else { $item.InnerText }
                Alert=if ($alert) { $alert.InnerText } else { $null }}
        }
    })
    $checks=@(foreach ($node in $doc.SelectNodes('/*/*[local-name()="events"]/*[local-name()="event"]')) {
        $r=[ordered]@{Id=$node.GetAttribute('id')}
        foreach ($key in 'severity','category','check','checkresult','guidance') {
            $field=$node.SelectSingleNode('./*[local-name()="'+$key+'"]')
            $r[$key]=if ($field) { $field.InnerText.Trim() } else { $null }
        }
        [pscustomobject]$r
    })
    [pscustomobject]@{Findings=$checks;Components=$facts}
}

function Get-SupportBundleDetails {
    param($Inventory)
    $findings=[Collections.Generic.List[object]]::new()
    $facts=[Collections.Generic.List[object]]::new()
    $software=[Collections.Generic.List[object]]::new()
    $events=[Collections.Generic.List[object]]::new()
    $detections=[Collections.Generic.List[object]]::new()
    $activity=[Collections.Generic.List[object]]::new()
    $rejected=0
    $limited=$false
    $hasLogs=$false
    $diagnostics=[Collections.Generic.List[object]]::new()
    $policies=[Collections.Generic.List[object]]::new()
    $options=[Collections.Generic.List[object]]::new()
    $onboard=@{}
    $ambiguous=$false
    foreach ($row in $Inventory) {
        if ($row.Status -ne 'Selected') { continue }
        $file=$row.Location
        $name=[IO.Path]::GetFileName($file)
        try {
            $row.Status='Analysed'
            switch ($row.Parser) {
                'Client Analyzer' {
                    $data=Read-ClientAnalyzerXml $file
                    foreach ($x in $data.Findings) { $findings.Add($x) }
                    foreach ($x in $data.Components) { $facts.Add($x) }
                }
                'Device registration' {
                    foreach ($line in [IO.File]::ReadLines($file)) {
                        if ($line -match '^\s*(AzureAdJoined|EnterpriseJoined|DomainJoined|WorkplaceJoined|DeviceAuthStatus|AzureAdPrt|WamDefaultSet|NgcSet|TpmProtected)\s*:\s*([A-Za-z0-9_-]+)') {
                            $facts.Add([pscustomobject]@{Section='Registration';Setting=$Matches[1];Value=$Matches[2];Alert=$null})
                        }
                    }
                }
                'Software inventory' {
                    foreach ($x in (Import-Csv -LiteralPath $file -Encoding UTF8 -ErrorAction Stop)) {
                        if ($software.Count -ge 5000) { $row.Status='Truncated';break }
                        $product=Get-Prop $x DisplayName
                        if (-not $product) { $product=Get-Prop $x Name }
                        if (-not $product) { $row.Status='Unrecognised columns';continue }
                        $software.Add([pscustomobject]@{Product=$product;Version=Get-Prop $x DisplayVersion
                            Publisher=Get-Prop $x Publisher;Installed=Get-Prop $x InstallDate;Source=$name})
                    }
                }
                'Event log' {
                    $hasLogs=$true
                    if ($env:OS -ne 'Windows_NT') { $row.Status='Requires Windows'; break }
                    $log=[Diagnostics.Eventing.Reader.EventLogReader]::new($file,[Diagnostics.Eventing.Reader.PathType]::FilePath)
                    try {
                        $n=0
                        while ($event=$log.ReadEvent()) {
                            try {
                                if (++$n -gt 500 -or $events.Count -ge 3000) { $row.Status='Truncated';break }
                                $events.Add([pscustomobject]@{Log=$row.File;Provider=$event.ProviderName;Id=$event.Id
                                    Timestamp=if ($event.TimeCreated) { $event.TimeCreated.ToUniversalTime().ToString('u') } else { $null }
                                    Level=$event.Level;Record=$event.RecordId})
                            } finally { $event.Dispose() }
                        }
                    } finally { $log.Dispose() }
                    $threatLimit=[math]::Min(500,1000-$detections.Count)
                    $opLimit=[math]::Min(500,3000-($activity.Count-$detections.Count))
                    $selection=Read-DefenderActivity -FilePath $file -Log $row.File -ThreatLimit $threatLimit -EventLimit $opLimit
                    foreach ($hit in $selection.Detections) { $detections.Add($hit) }
                    foreach ($v in $selection.Rows) { $activity.Add($v) }
                    $rejected+=$selection.Rejected
                    if ($selection.Limited) { $limited=$true; $row.Status='Truncated' }
                    if ($selection.Rejected) { $row.Status='Partial event data' }
                }
                'Diagnostics' {
                    if ($name -eq 'MDEClientAnalyzer.txt') {
                        foreach ($option in (Get-AnalyzerOptions $file)) { $options.Add($option) }
                    }
                    $errors=0;$warnings=0;$codes=@{}
                    foreach ($line in [IO.File]::ReadLines($file)) {
                        if ($line -match '(?i)\b(error|failed|failure)\b') { $errors++ }
                        if ($line -match '(?i)\bwarn(ing)?\b') { $warnings++ }
                        if ($line -match '\b0x[89a-fA-F][a-fA-F0-9]{7}\b' -and $codes.Count -lt 100) { $codes[$Matches[0]]+=1 }
                    }
                    $diagnostics.Add([pscustomobject]@{File=$name;ErrorLines=$errors;WarningLines=$warnings;Codes=($codes.Keys -join ', ')})
                }
                'Onboarding' {
                    $object=ConvertFrom-Json -InputObject (Read-NormalizedTextFile $file) -ErrorAction Stop
                    $body=Get-Prop $object body
                    if ($body -is [string]) { $object=ConvertFrom-Json -InputObject $body -ErrorAction Stop }
                    elseif ($body) { $object=$body }
                    $org=Get-Prop $object orgId
                    if ($org -isnot [string] -or [string]::IsNullOrWhiteSpace($org)) { $row.Status='Unknown schema' }
                    elseif ($onboard.ContainsKey($name) -and $onboard[$name] -ne $org) {
                        $ambiguous=$true
                        $row.Status='Conflicting snapshots'
                    } else { $onboard[$name]=$org }
                }
                'Policy' {
                    $obj=ConvertFrom-Json -InputObject (Read-NormalizedTextFile $file) -ErrorAction Stop
                    $list=Get-Prop $obj policies
                    if (-not $list) { $list=$obj }
                    foreach ($p in $list) {
                        $fields=Select-DefenderFields $p @('PolicyId','PolicyName','Name','Id','State','Status','Result','ErrorCode','Version','LastUpdated')
                        if (-not @($fields.PSObject.Properties).Count) { $row.Status='Unknown schema';continue }
                        $policies.Add([pscustomobject]@{Source=$name;Fields=$fields})
                    }
                }
                default {
                    if ($row.Parser -in 'Defender state','Defender log') { $row.Status='CAB parser';break }
                    if ($row.Parser -in 'Trace index','Counter log' -and $env:OS -ne 'Windows_NT') { $row.Status='Requires Windows';break }
                    if ($row.Parser -eq 'Counter log' -and $PSVersionTable.PSEdition -eq 'Desktop' -and -not (Get-Command Import-Counter -ErrorAction SilentlyContinue)) {
                        $row.Status='Requires Import-Counter'
                        break
                    }
                    $row.Signals=Get-FileSignals -Path $file -Parser $row.Parser
                    if ($row.Parser -eq 'Binary metadata') { $row.Status='Header only' }
                    elseif ($row.Parser -eq 'File metadata') { $row.Status='Metadata only' }
                    elseif ($row.Parser -in 'Trace index','Counter log') { $row.Status='Sampled' }
                    elseif ($row.Parser -eq 'Text signals' -and $row.Signals -match '^Lines \d+$') { $row.Status='Line count only' }
                }
            }
        } catch {
            $row.Status='Unreadable or malformed'
            if ($row.Parser -eq 'Event log') { $limited=$true }
            # Avoid returning exception messages or paths from untrusted files.
            $errorType=$_.Exception.GetBaseException().GetType().Name
            if ($errorType -eq 'XmlException' -and $row.Parser -eq 'Structured XML' -and
                    $name -in 'diagerr.xml','diagwrn.xml','wfpstate.xml') {
                try {
                    $row.Signals=Get-PartialXmlSignals $file
                    if ($row.Signals) { $row.Status='XML text only'; continue }
                } catch { $row.Signals=$null }
            }
            if ($errorType -in 'XmlException','InvalidDataException','DecoderFallbackException','EndOfStreamException','ArgumentException','IOException','FormatException','FileNotFoundException') {
                $row.Signals="Reader stopped ($errorType)"
            }
        }
    }
    foreach ($option in $options) {
        $pattern=switch ($option.Option) {
            '-h' { 'FullSenseClient\.etl$' }
            '-l' { '\.blg$' }
            '-c' { '\.pml$|Procmon.*\.csv$' }
            '-b' { '\.pml$|Procmon.*\.csv$' }
            '-n' { 'NetTrace\.etl$|\.pcap(ng)?$' }
            '-w' { 'WfpDiag\.cab$|wfpstate\.xml$' }
            '-i' { 'NetTraces/|NetTrace\.etl$|\.pcap(ng)?$|pfirewall\.log$' }
            '-a' { 'merged\.etl$|PerfReport\.txt$' }
            '-e' { 'merged\.etl$|MP.*\.etl$' }
            '-v' { 'MP.*\.etl$|MpSupportFiles\.cab$' }
            '-t' { 'DLP.*\.(etl|log|txt)$' }
            '-q' { 'DLPDiagnosing\.log$|dlppol.*\.txt$' }
            '-cfa' { 'CfaDiags\.txt$' }
            '-d' { '\.m?dmp$' }
            '-k' { '\.m?dmp$' }
            '-z' { 'WerRegBackup\.reg$' }
            '-o' { 'URLCheckLog\.txt$|MDEClientAnalyzer\.xml$' }
            '-g' { 'URLCheckLog\.txt$|MDEClientAnalyzer\.xml$' }
            default { $null }
        }
        $option.Evidence=if (-not $pattern) { 'Context only' } else {
            $related=@($Inventory | Where-Object File -Match $pattern)
            $parsed=@($related | Where-Object Status -In 'Analysed','Sampled','Expanded','CAB parser')
            if (-not $related.Count) { 'No corresponding file found' }
            else { "$($related.Count) related, $($parsed.Count) processed" }
        }
    }
    $match=$null
    if (-not $ambiguous -and $onboard.Count -eq 2) { $match=(@($onboard.Values | Sort-Object -Unique).Count -eq 1) }
    [pscustomobject]@{
        Options=$options.ToArray()
        Files=@($Inventory | Select-Object File,Bytes,ModifiedUtc,Sha256,Scenario,Parser,Status,Signals)
        Findings=$findings.ToArray(); Components=$facts.ToArray(); Software=$software.ToArray()
        Detections=$detections.ToArray()
        Activity=if ($hasLogs -and $env:OS -eq 'Windows_NT') {
            Get-DefenderEventAnalysis -Rows $activity.ToArray() -Truncated:$limited -Rejected $rejected
        } else { $null }
        Events=$events.ToArray(); Diagnostics=$diagnostics.ToArray(); Policies=$policies.ToArray()
        OnboardingOrgMatches=$match
    }
}
