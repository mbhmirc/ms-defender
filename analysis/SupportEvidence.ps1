. (Join-Path $PSScriptRoot 'AnalyzerConnectivity.ps1')

function ConvertTo-DefenderEventHeader($Event,[string]$Log) {
    # The archive name can differ from the original channel. Retain the
    # supported Defender channel names only, without private channel labels.
    $source=$Event.LogName
    [pscustomobject]@{
        Log=$Log
        Channel=if ([string]::Equals($source,'Microsoft-Windows-Windows Defender/Operational',[StringComparison]::OrdinalIgnoreCase)) { 'Microsoft-Windows-Windows Defender/Operational' }
            elseif ([string]::Equals($source,'Microsoft-Windows-Windows Defender/WHC',[StringComparison]::OrdinalIgnoreCase)) { 'Microsoft-Windows-Windows Defender/WHC' }
            else { $null }
        Provider=$Event.ProviderName;Id=$Event.Id
        Timestamp=if ($Event.TimeCreated) { $Event.TimeCreated.ToUniversalTime().ToString('u') } else { $null }
        Level=$Event.Level;Record=$Event.RecordId
    }
}

function Read-ClientAnalyzerXml([string]$Path,$Components,[int]$Offset,$Sensor,[string]$Hash,[int]$FindingLimit) {
    $settings=[Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=16MB
    $file=Open-DefenderAnalyzerMember $Path $Hash
    try {
        $reader=[Xml.XmlReader]::Create($file,$settings)
        try {
            $doc=[Xml.XmlDocument]::new()
            $doc.XmlResolver=$null
            $doc.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $file.Dispose() }
    $root=$doc.psbase.DocumentElement
    if ($root.psbase.Name -cne 'MDEResults' -or $root.psbase.NamespaceURI) { throw 'Unknown Client Analyzer format.' }
    $facts=$Components.Read($root,(5001-$Offset),$Sensor,$Offset)
    $checks=@(foreach ($node in $doc.SelectNodes('/*/*[local-name()="events"]/*[local-name()="event"]')) {
        if ($FindingLimit-- -le 0) {break}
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
    $packages=[Collections.Generic.List[object]]::new()
    $traceIndex=[Collections.Generic.List[object]]::new()
    $formatted=[Collections.Generic.List[object]]::new()
    $kb=[Collections.Generic.List[object]]::new()
    $events=[Collections.Generic.List[object]]::new()
    $detections=[Collections.Generic.List[object]]::new()
    $activity=[Collections.Generic.List[object]]::new()
    $selections=[Collections.Generic.List[object]]::new()
    $rejected=0
    $limited=$false
    $hasLogs=$false
    $mitigations=[Collections.Generic.List[object]]::new()
    $mitigationBudget=5000
    $connectivity=New-AnalyzerConnectivity
    $connectivitySources=@{}
    $diagnostics=[Collections.Generic.List[object]]::new()
    $policies=[Collections.Generic.List[object]]::new()
    $options=[Collections.Generic.List[object]]::new()
    $components=$null
    $identity=$null
    $limits=@{}
    foreach ($row in $Inventory) {
        $track=$false
        $componentLimit=$false
        $prior=$facts.Count
        if (($row.Parser -in 'Client Analyzer','Onboarding' -or ($row.Parser -eq 'Defender state' -and
                [IO.Path]::GetFileName($row.File) -eq 'MdeAadTenantIdMapping.json')) -and !$row.Nested) {
            if (!$identity) { $identity=New-DefenderSensorIdentity }
            $track=$identity.Begin($row.File,$row.Parser,$row.Sha256)
        }
        if ($row.Status -ne 'Selected') {
            if ($track) { $identity.Finish($row.Status,$false) }
            continue
        }
        $file=$row.Location
        $name=[IO.Path]::GetFileName($file)
        try {
            $row.Status='Analysed'
            switch ($row.Parser) {
                'Client Analyzer' {
                    if ($null -eq $components) { $components=New-DefenderAnalyzerComponents }
                    $data=Read-ClientAnalyzerXml $file $components $facts.Count $identity $row.Sha256 (5001-$findings.Count)
                    foreach ($x in $data.Findings) {
                        if ($x.category -match '^(Network )?Connectivity$' -and ($x.check -or $x.checkresult)) {
                            $connectivitySources[$row.File]=$true
                        }
                        if ($findings.Count -ge 5000) { $row.Status='Truncated';break }
                        $x | Add-Member NoteProperty SourceFile $row.File
                        $x | Add-Member NoteProperty SourceHash $row.Sha256
                        $findings.Add($x)
                    }
                    foreach ($x in $data.Components) {
                        if ($facts.Count -ge 5000) { $row.Status='Truncated';$componentLimit=$true;break }
                        $x.SourceFile=$row.File
                        $x.SourceHash=$row.Sha256
                        $x.Observation=$facts.Count+1
                        $facts.Add($x)
                    }
                }
                'Device registration' {
                    if ($null -eq $components) { $components=New-DefenderAnalyzerComponents }
                    $stream=Open-DefenderAnalyzerMember $file $row.Sha256
                    # Decode the entire bounded file before trusting any prefix.
                    try { $logReader=[IO.StringReader]::new((Read-DefenderBoundedText $stream 16MB)) }
                    finally { $stream.Dispose() }
                    try {
                        while ($null -ne ($line=$logReader.ReadLine())) {
                            $x=$components.Registration($line)
                            if ($null -eq $x) {continue}
                            if ($facts.Count -ge 5000) { $row.Status='Truncated';break }
                            $x.SourceFile=$row.File
                            $x.SourceHash=$row.Sha256
                            $x.Observation=$facts.Count+1
                            $facts.Add($x)
                        }
                    } finally { $logReader.Dispose() }
                }
                'App packages' {
                    Import-Csv -LiteralPath $file -Encoding UTF8 -ErrorAction Stop | ForEach-Object {
                        if ($packages.Count -ge 5000) { $row.Status='Truncated' }
                        elseif (-not (Get-Prop $_ Name) -or -not (Get-Prop $_ Version)) { $row.Status='Unrecognised columns' }
                        else {
                            $package=Select-DefenderFields $_ @('Name','Version','Architecture','Status','SignatureKind','IsFramework','IsResourcePackage','IsBundle')
                            $package | Add-Member NoteProperty SourceFile $row.File
                            $packages.Add($package)
                        }
                    }
                    $row.Signals="Package records $($packages.Count) across files"
                }
                'Update references' {
                    $refs=@{}
                    $reader=Open-DefenderText $file
                    try {
                        while ($null -ne ($line=$reader.ReadLine())) {
                            foreach ($ref in [regex]::Matches($line.Replace([string][char]0,''),'(?i)\bKB\d{6,8}\b')) {
                                $key=$ref.Value.ToUpperInvariant()
                                if ($kb.Count+$refs.Count -ge 5000 -and -not $refs.ContainsKey($key)) { $row.Status='Truncated';break }
                                $refs[$key]+=1
                            }
                            if ($row.Status -eq 'Truncated') { break }
                        }
                    } finally { $reader.Dispose() }
                    foreach ($key in ($refs.Keys | Sort-Object)) {
                        $kb.Add([pscustomobject]@{KB=$key;Mentions=$refs[$key];SourceFile=$row.File})
                    }
                    $row.Signals="Distinct KB references $($refs.Count)"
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
                'Trace index' {
                    if ($env:OS -ne 'Windows_NT') { $row.Status='Requires Windows';break }
                    $log=[Diagnostics.Eventing.Reader.EventLogReader]::new($file,[Diagnostics.Eventing.Reader.PathType]::FilePath)
                    try { $index=Read-SupportTraceIndex $log $row } finally { $log.Dispose() }
                    $traceIndex.Add($index)
                    $row.Status=if ($index.Sampled) { 'Sampled' } else { 'No events' }
                    $row.Signals="Providers in sample $($index.ProviderCount), records $($index.Sampled)"
                    if ($index.Limited) { $row.Signals+=' (more available)' }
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
                                $events.Add((ConvertTo-DefenderEventHeader $event $row.File))
                            } finally { $event.Dispose() }
                        }
                    } finally { $log.Dispose() }
                    $slice=Read-MitigationEvents -Log $row.File -FilePath $file -Limit ([math]::Min(1000,$mitigationBudget))
                    $mitigations.Add($slice)
                    $mitigationBudget-=($slice.Selection.Returned+$slice.Selection.Rejected)
                    if ($slice.Selection.Limited) { $row.Status='Truncated' }
                    if ($slice.Selection.Rejected -or $slice.Selection.Unavailable) { $row.Status='Partial event data' }
                    $threatLimit=[math]::Min(500,1000-$detections.Count)
                    $opLimit=3000-($activity.Count-$detections.Count)
                    $selection=Read-DefenderActivity -FilePath $file -Log $row.File -ThreatLimit $threatLimit -EventLimit 500 -OperationalBudget $opLimit
                    foreach ($slice in $selection.Selections) { $selections.Add($slice) }
                    foreach ($hit in $selection.Detections) { $detections.Add($hit) }
                    foreach ($v in $selection.Rows) { $activity.Add($v) }
                    $rejected+=$selection.Rejected
                    if ($selection.Limited) { $limited=$true; $row.Status='Truncated' }
                    if ($selection.Rejected) { $row.Status='Partial event data' }
                }
                'Diagnostics' {
                    if ($name -in 'MDEClientAnalyzer.txt','MDEClientAnalyzer_User.txt','MDEClientAnalyzerResult.txt','URLCheckLog.txt') {
                        $methodCount=$connectivity.Attempts.Count
                        $certCount=$connectivity.Certificates.Count
                        $left=$connectivity.Remaining
                        $rejectedBefore=$connectivity.Rejected
                        $complete=Read-AnalyzerConnectivity $connectivity $file $row.File $row.Sha256
                        $added=$left-$connectivity.Remaining
                        if ($connectivity.Attempts.Count -gt $methodCount -or $connectivity.Certificates.Count -gt $certCount) {
                            $connectivitySources[$row.File]=$true
                        }
                        if ($added -or $connectivity.Rejected -gt $rejectedBefore -or -not $complete) {
                            $row.Signals="Analyzer observations $added, ignored $($connectivity.Rejected-$rejectedBefore)"
                        }
                        if (-not $complete) { $row.Status='Truncated' }
                    }
                    if ($name -in 'MDEClientAnalyzer.txt','MDEClientAnalyzerResult.txt') {
                        foreach ($option in (Get-AnalyzerOptions $file)) {
                            if ($options.Count -ge 100) { $row.Status='Truncated';break }
                            $option | Add-Member NoteProperty SourceFile $row.File
                            $options.Add($option)
                        }
                    }
                    $errors=0;$warnings=0;$codes=@{}
                    if ($name -in 'MDEClientAnalyzer.txt','MDEClientAnalyzer_User.txt','MDEClientAnalyzerResult.txt','URLCheckLog.txt') {
                        # Never scan URL text, issuer names, arguments or free text for
                        # codes. An address or query can contain a hex identifier.
                        for ($i=$methodCount;$i -lt $connectivity.Attempts.Count;$i++) {
                            $method=$connectivity.Attempts[$i]
                            if ($method.Outcome -ne 'Failed') {continue}
                            $errors++
                            if ($method.Code -match '^0x[0-9a-f]{1,8}$' -and $codes.Count -lt 100) { $codes[$method.Code]=$true }
                        }
                        for ($i=$certCount;$i -lt $connectivity.Certificates.Count;$i++) {
                            $status=$connectivity.Certificates[$i].Observation
                            if ($status -in 'Chain fetch failed','Issuer check failed') { $errors++ }
                            elseif ($status -in 'Root missing','Unexpected issuer') { $warnings++ }
                        }
                    } else {
                        $logReader=Open-DefenderText $file
                        try {
                            while ($null -ne ($line=$logReader.ReadLine())) {
                                if ($line -notmatch '^\s*(error|failed|failure|warning|warn)\b\s*[:=-]?\s*(0x[0-9a-f]{1,8})?\s*$') { continue }
                                if ($Matches[1] -in 'warn','warning') { $warnings++ } else { $errors++ }
                                if ($Matches[2] -and $codes.Count -lt 100) { $codes[$Matches[2]]=$true }
                            }
                        } finally { $logReader.Dispose() }
                    }
                    $diagnostics.Add([pscustomobject]@{File=$name;ErrorLines=$errors;WarningLines=$warnings;Codes=($codes.Keys -join ', ')})
                }
                'Onboarding' {
                    $valid=$identity.Document((Read-DefenderSensorDocument $file $row.Sha256))
                    if (!$valid) { $row.Status='Unknown schema' }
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
                    if ($row.Parser -in 'Defender state','Defender log') {
                        if ($track) { $null=$identity.Document((Read-DefenderSensorDocument $file $row.Sha256 -Mapping)) }
                        $row.Status='CAB parser';break
                    }
                    if ($row.Parser -eq 'Counter log' -and $env:OS -ne 'Windows_NT') { $row.Status='Requires Windows';break }
                    if ($row.Parser -eq 'Counter log' -and $PSVersionTable.PSEdition -eq 'Desktop' -and -not (Get-Command Import-Counter -ErrorAction SilentlyContinue)) {
                        $row.Status='Requires Import-Counter'
                        break
                    }
                    $row.Signals=Get-FileSignals -Path $file -Parser $row.Parser -Digest $row.Sha256
                    if ($row.Parser -eq 'Text signals' -and $name -eq 'PerfReport.txt' -and -not $row.Nested) {
                        $parts=@(Read-AnalyzerPerformanceText $file $row.File $row.Sha256 (5001-$formatted.Count))
                        foreach ($part in $parts) {
                            if ($formatted.Count -ge 5000) { $row.Status='Truncated';break }
                            $formatted.Add($part)
                        }
                        if ($parts.Count) { $row.Signals+=", recognised ranking rows $($parts.Count)" }
                    }
                    if ($row.Parser -eq 'Binary metadata') { $row.Status='Header only' }
                    elseif ($row.Parser -eq 'File metadata') { $row.Status='Metadata only' }
                    elseif ($row.Parser -eq 'Counter log') { $row.Status='Sampled' }
                    elseif ($row.Parser -eq 'Text signals' -and $row.Signals -match '^Lines \d+$') { $row.Status='Line count only' }
                }
            }
        } catch {
            $row.Status='Unreadable or malformed'
            if ($facts.Count -gt $prior) { $facts.RemoveRange($prior,($facts.Count-$prior)) }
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
        } finally {
            if ($track) {
                if ($row.Parser -eq 'Client Analyzer' -and $row.Status -eq 'Truncated') {
                    $limits[$row.File]=$componentLimit
                }
                $identity.Finish($row.Status,$componentLimit)
            }
        }
    }
    # Coverage must include logs we could not open, including those omitted
    # before staging. A readable sibling cannot stand in for the missing log.
    if ($env:OS -eq 'Windows_NT') {
        $operationalSources=@{}
        $mitigationSources=@{}
        foreach ($s in $selections) { $operationalSources[$s.Log]=$true }
        foreach ($s in $mitigations) { $mitigationSources[$s.Selection.Log]=$true }
        foreach ($member in $Inventory) {
            if ($member.Parser -ne 'Event log') {continue}
            $hasLogs=$true
            if (-not $operationalSources[$member.File]) {
                $limited=$true
                $selections.Add([pscustomobject]@{
                    Log=$member.File;Category='Event log';Limit=0;Returned=0;Rejected=0
                    Limited=$true;Unavailable=$true;Status=$member.Status
                })
            }
            if (-not $mitigationSources[$member.File]) {
                $mitigations.Add([pscustomobject]@{Rows=@();Selection=[pscustomobject]@{
                    Log=$member.File;Limit=0;Returned=0;Rejected=0
                    Limited=$true;Unavailable=$true;Status=$member.Status
                }})
            }
        }
    }
    # A recorded option is evidence of a request only. Match full member
    # names, never a lookalike suffix or a nested support archive.
    $outputs=@{
        '-h'='FullSenseClient\.etl';'-l'='[^/]+\.blg';'-c'='[^/]+\.pml|Procmon[^/]*\.csv';'-b'='[^/]+\.pml|Procmon[^/]*\.csv'
        '-n'='NetTrace\.etl|[^/]+\.pcap(ng)?';'-w'='WfpDiag\.cab|wfpstate\.xml'
        '-i'='NetTraces/.+|NetTrace\.etl|[^/]+\.pcap(ng)?|pfirewall\.log'
        '-a'='merged\.etl|PerfReport\.txt';'-e'='merged\.etl|MP[^/]*\.etl';'-v'='MP[^/]*\.etl|MpSupportFiles\.cab'
        '-t'='DLP.*\.(etl|log|txt)';'-q'='DLPDiagnosing\.log|dlppol[^/]*\.txt'
        '-cfa'='CfaDiags\.txt';'-d'='[^/]+\.m?dmp';'-k'='[^/]+\.m?dmp';'-z'='WerRegBackup\.reg'
        '-o'='Connectivity';'-g'='Connectivity'
    }
    foreach ($option in $options) {
        $pattern=$outputs[$option.Option]
        $related=@(if ($pattern) {
            if ($pattern -eq 'Connectivity') {
                $Inventory | Where-Object { -not $_.Nested -and $connectivitySources.ContainsKey($_.File) }
            } else {
                $Inventory | Where-Object { -not $_.Nested -and $_.File -match "(?:^|/)(?:$pattern)$" }
            }
        })
        $parsed=@($related | Where-Object Status -In 'Analysed','Sampled','Expanded','CAB parser','Replayed')
        $full=@($related | Where-Object Status -In 'Analysed','Expanded','CAB parser','Replayed')
        $partialMembers=@($related | Where-Object Status -In 'Sampled','Metadata only','Header only','Truncated','Partial event data','Line count only','XML text only')
        $state=if (-not $pattern) { 'Context only' } elseif (-not $related.Count) { 'Missing' }
            elseif ($full.Count -eq $related.Count) { 'Processed' }
            elseif ($parsed.Count -or $partialMembers.Count) { 'Partial' } else { 'Unavailable' }
        $option.Evidence=if (-not $pattern) { 'Context only' }
            elseif (-not $related.Count) { 'No corresponding file found' }
            else { "$($related.Count) related, $($parsed.Count) processed" }
        $option | Add-Member NoteProperty Coverage $state
        $option | Add-Member NoteProperty Members @($related | Select-Object -First 100 -ExpandProperty File)
        $option | Add-Member NoteProperty RelatedCount $related.Count
    }
    $comparison=if ($identity) { $identity.Export() }
    $result=[pscustomobject]@{
        Options=$options.ToArray()
        Connectivity=Complete-AnalyzerConnectivity $connectivity
        Files=@($Inventory | Select-Object File,Bytes,ModifiedUtc,Sha256,Scenario,Parser,Status,Signals)
        Findings=$findings.ToArray(); Components=$facts.ToArray(); Software=$software.ToArray()
        Packages=$packages.ToArray();UpdateReferences=$kb.ToArray()
        PerformanceRows=$formatted.ToArray()
        TraceIndex=$traceIndex.ToArray()
        Detections=$detections.ToArray()
        MitigationActivity=if ($mitigations.Count) { Get-MitigationEventReview $mitigations.ToArray() } else { $null }
        Activity=if ($hasLogs -and $env:OS -eq 'Windows_NT') {
            Get-DefenderEventAnalysis -Rows $activity.ToArray() -Truncated:$limited -Rejected $rejected -Selections $selections.ToArray()
        } else { $null }
        Events=$events.ToArray(); Diagnostics=$diagnostics.ToArray(); Policies=$policies.ToArray()
        OnboardingOrgMatches=if ($comparison) { $identity.CurrentMatchesPolicy } else { $null }
    }
    if ($comparison) {
        $byFile=@{}
        foreach ($member in $result.Files) { $byFile[$member.File]=$member }
        foreach ($source in $comparison.Sources) {
            $byFile[$source.File] | Add-Member NoteProperty SensorSourceId $source.Id
            if ($limits.ContainsKey($source.File)) {
                $byFile[$source.File] | Add-Member NoteProperty ComponentLimited $limits[$source.File]
            }
        }
        $result | Add-Member NoteProperty SensorIdentity $comparison
    }
    if ($facts.Count) {
        $totals=@{}
        foreach ($fact in $facts) { $totals[$fact.SourceFile]++ }
        foreach ($member in $result.Files) {
            if ($totals[$member.File]) { $member | Add-Member NoteProperty ComponentCount $totals[$member.File] }
        }
        $result | Add-Member NoteProperty ComponentSchema 'AnalyzerComponents/2'
    }
    $result
}
