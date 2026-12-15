# Recheck only saved inputs. Use exact scalar types and compare elapsed
# times at the original 100 ns precision, including a floating-point
# round trip through Windows PowerShell.
function Get-ValidationTicks($Value) {
    if ($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [decimal] -and $Value -isnot [double]) {
        throw 'Missing numeric replay time.'
    }
    $ms=[double]$Value
    $ticks=[math]::Round($ms*10000.0)
    if ([double]::IsNaN($ms) -or $ms -lt 0 -or $ticks -gt 9007199254740991L -or
        [math]::Abs($ms-$ticks/10000.0) -gt [math]::Min(0.00001,[math]::Max(1e-12,$ms*1e-15))) {
        throw 'Invalid replay time precision.'
    }
    [long]$ticks
}

function Assert-ValidationSummary($Saved,$Actual) {
    if (!$Saved -or $Saved -is [array] -or !$Actual) {throw 'Expected a saved summary row.'}
    foreach ($field in $Actual.PSObject.Properties) {
        $key=$field.Name
        $candidate=$Saved.PSObject.Properties[$key]
        if ($null -eq $candidate -or $candidate.Name -cne $key) {throw "Missing summary field $key."}
        $value=$candidate.Value
        $expected=$field.Value
        $ok=if ($null -eq $expected) { $null -eq $value }
            elseif ($key -in 'ScanElapsedMs','ElapsedMs','BusyMs','TotalMs','P95Ms') {
                (Get-ValidationTicks $value) -eq (Get-ValidationTicks $expected)
            } elseif ($expected -is [int] -or $expected -is [long]) {
                ($value -is [int] -or $value -is [long]) -and $value -eq $expected
            } else { [object]::Equals($value,$expected) }
        if (!$ok) {throw "Saved summary field $key differs from the original evidence."}
    }
}

function Get-ValidationControl($Records,$Scan,$Load,[string]$Computer,[string]$Parent) {
    if ($Records.Count -ne 2 -or $Scan.Kind -cne 'Scan' -or $Scan.Outcome -cne 'Completed' -or
        $Scan.StartId -ne 1000 -or $Scan.EndId -ne 1001 -or $Scan.StartRecord -le 0 -or $Scan.EndRecord -le $Scan.StartRecord -or
        $Load.CustomScan -isnot [bool] -or !$Load.CustomScan -or $Load.Folder -notmatch '\ADefenderWorkload_[A-F0-9]{32}\z') {
        throw 'Expected a completed custom scan.'
    }
    $id=[guid]::Empty
    if (![guid]::TryParse([string]$Scan.Link,[ref]$id) -or $id -eq [guid]::Empty) {throw 'Missing scan identity.'}
    $name=$Records[0].HostName
    $resource=$Records[0].Resource.Trim().TrimEnd('\') -replace '\A(?:file|folder):_', ''
    if (!$Parent -or !$Parent.EndsWith("\$($Load.Folder)",[StringComparison]::OrdinalIgnoreCase) -or
        !$resource.Equals("$Parent\project",[StringComparison]::OrdinalIgnoreCase)) {
        throw 'The scan resource differs from the original project path.'
    }
    if (!$Computer -or !$name -or ($name -ne $Computer -and $name.Split('.')[0] -ne $Computer) -or
        $Records[1].HostName -ne $name -or $Records[0].Record -ne $Scan.StartRecord -or $Records[1].Record -ne $Scan.EndRecord) {
        throw 'The scan records do not match the host or generated project.'
    }
    for ($i=0;$i -lt 2;$i++) {
        $r=$Records[$i]
        $linked=[guid]::Empty
        if ($r.Id -ne (1000+$i) -or ![guid]::TryParse([string]$r.Link,[ref]$linked) -or $linked -ne $id -or
            $r.When -isnot [datetime] -or $r.When.Kind -ne 'Utc') {throw 'Unexpected scan record.'}
        $at=[datetimeoffset]::new($r.When).ToUnixTimeMilliseconds()
        if ($at -lt $Load.StartMs -or $at -gt $Load.EndMs) {throw 'The scan falls outside the generator window.'}
    }
    $elapsed=$Records[1].When.Ticks-$Records[0].When.Ticks
    if ($elapsed -lt 0 -or (Get-ValidationTicks $Scan.ElapsedMs) -ne $elapsed) {throw 'Custom scan duration differs.'}
    $elapsed/10000.0
}

function Get-ValidationArchive([string]$Path,[string]$Digest,[switch]$Control) {
    $file=Resolve-ValidationEventInput $Path
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -cne $Digest) {throw 'Event archive changed.'}
    & (Get-Module MSDefender) {
        param($data,$sha,$readScan)
        $item=Get-Item -LiteralPath $data -ErrorAction Stop
        $source=[pscustomobject]@{
            File=$item.Name;Location=$data;Bytes=$item.Length;ModifiedUtc=$item.LastWriteTimeUtc.ToString('o')
            Scenario='Activity';Parser='Event log';Status='Selected';Signals='';Sha256=$sha
        }
        $details=Get-SupportBundleDetails @($source)
        if ($source.Status -ne 'Analysed' -or $details.Activity.Limited -or $details.Activity.Rejected -or
            $details.Events.Count -lt 1 -or $details.Events.Count -gt 2) {throw 'Expected complete selected event records.'}
        foreach ($row in $details.Events) {
            if ($row.Provider -ne 'Microsoft-Windows-Windows Defender' -or $row.Channel -ne 'Microsoft-Windows-Windows Defender/Operational' -or
                $row.Record -le 0) {throw 'Unexpected event provider, channel or record.'}
        }
        $records=@(if ($readScan) {
            $log=[Diagnostics.Eventing.Reader.EventLogReader]::new($data,[Diagnostics.Eventing.Reader.PathType]::FilePath)
            try {
                while ($event=$log.ReadEvent()) {
                    try {
                        $fields=Read-DefenderEventFields $event @('ScanID','ScanResources')
                        [pscustomobject]@{
                            Id=$event.Id;Record=$event.RecordId;When=$event.TimeCreated.ToUniversalTime()
                            HostName=$event.MachineName;Link=$fields['ScanID'];Resource=[string]$fields['ScanResources']
                        }
                    } finally { $event.Dispose() }
                }
            } finally { $log.Dispose() }
        })
        [pscustomobject]@{
            ReportMetadata=[pscustomobject]@{BundleType='EVTX';SourceSha256=$sha}
            SupportBundle=$details;Control=$records
        }
    } $file $Digest ([bool]$Control)
}

# Select only names enumerated from the chosen local directory. Never
# resolve a path from the saved manifest, report, XML or summary.
function Find-ValidationMember($Directory,$Files,[string]$Pattern,[string]$Digest) {
    $matchesFound=@(foreach ($entry in $Files) {
        if ($entry.File -cmatch $Pattern -and (!$Digest -or $entry.Sha256 -eq $Digest)) { $entry }
    })
    if ($matchesFound.Count -ne 1) {throw 'A required local source is missing or ambiguous.'}
    $name=Join-Path $Directory $matchesFound[0].File
    [pscustomobject]@{Path=Resolve-LocalEvidencePath $name -InputFile;Sha256=$matchesFound[0].Sha256;Bytes=$matchesFound[0].Bytes}
}

function Get-SavedValidationCapture($Directory,$Files,[int]$Number,$Saved) {
    $prefix='\Arun-{0:00}/' -f $Number
    $audit=Find-ValidationMember $Directory $Files ($prefix+'[^/]+/DefenderPerf_[0-9_]+\.json\z')
    $replay=Find-ValidationMember $Directory $Files ($prefix+'DefenderPerf_Replay_[a-fA-F0-9_]+\.json\z')
    $linked=Find-ValidationMember $Directory $Files ($prefix+'DefenderPerf_Investigation_[a-fA-F0-9_]+\.json\z')
    if ($Saved.RecordingSha256 -isnot [string] -or $Saved.RecordingSha256 -notmatch '\A[a-f0-9]{64}\z') {
        throw 'Missing recording identity.'
    }
    $trace=Find-ValidationMember $Directory $Files '\Atemp/DefenderPerf_[a-fA-F0-9_]+\.etl\z' $Saved.RecordingSha256
    $request=@{
        AuditPath=$audit.Path;ReplayPath=$replay.Path;ReportPath=$linked.Path;RecordingPath=$trace.Path
        RequireInventory=$true;ExpectedSha256=$linked.Sha256
    }
    $checked=Test-MsDefenderTrace @request
    $report=& (Get-Module MSDefender) {param($inputFile) Read-DefenderReport $inputFile} $linked.Path
    $load=$report.LoadEvidence
    $row=Get-ValidationCapture $report $load.Mode $load.CustomScan
    if ($load.CustomScan) {
        $control=Find-ValidationMember $Directory $Files ($prefix+'control\.evtx\z')
        $data=Get-ValidationArchive $control.Path $control.Sha256 -Control
        $activity=$data.SupportBundle.Activity
        if ($activity.Incidents.Count -ne 1) {throw 'Expected one custom scan.'}
        $target=$report.TopScanContexts[$load.Matches[0].Rank-1].TargetPath
        $parent=& (Get-Module MSDefender) {
            param($name,$leaf)
            Get-WorkloadParent (ConvertTo-WorkloadPath $name) $leaf
        } $target $load.Folder
        $row.ScanElapsedMs=Get-ValidationControl $data.Control $activity.Incidents[0] $load $report.ReportMetadata.ComputerName $parent
    }
    Assert-ValidationSummary $Saved $row
    [pscustomobject]@{
        Run=$Number;Mode=$row.Mode;Fields=$checked.Fields;SourceNumbers=$checked.SourceNumbers
        Generated=$row.Generated;Children=$row.Children;Cleaned=$row.Cleaned;Ranked=$row.Ranked;Replayed=$row.Replayed
        Distinct=$row.Distinct;HelperScans=$row.HelperScans;ReplayRows=$checked.ReplayRows
        CounterSamples=$row.CounterSamples;CustomScan=$row.CustomScan;ScanElapsedMs=$row.ScanElapsedMs;Coverage=$row.Coverage
    }
}

function Test-ValidationCount($Value) {
    ($Value -is [int] -or $Value -is [long]) -and $Value -ge 0
}

# These are archived assertions. Check internal consistency separately from
# source evidence. A saved summary cannot confirm today's protection state.
function Assert-ValidationRunLayout($Saved,$Files) {
    if (!(Test-ValidationCount $Saved.SchemaVersion) -or $Saved.SchemaVersion -ne 1 -or
        $Saved.Captures -isnot [array] -or $Saved.Captures.Count -gt 4 -or
        $Saved.Failures -isnot [array] -or $Saved.Failures.Count -or $Saved.Status -isnot [string] -or
        $Saved.Status -cnotin 'Passed','Review required' -or
        (Get-ValidationUtc $Saved.StartedUtc) -ge (Get-ValidationUtc $Saved.FinishedUtc)) {
        throw 'Expected a completed Windows validation run.'
    }
    $p=$Saved.Protection
    if (!$p -or $p -is [array] -or !(Test-ValidationCount $p.Checked) -or
        !(Test-ValidationCount $p.Differences) -or $p.Differences -gt $p.Checked -or
        !(Test-ValidationCount $p.Changes) -or $p.EventCounts -isnot [array] -or
        $p.StatusMatched -isnot [bool] -or $p.ActiveBoth -isnot [bool] -or
        $p.LogWindow -isnot [bool] -or $p.Verified -isnot [bool]) {
        throw 'Expected complete saved protection counts.'
    }
    $seen=[Collections.Generic.HashSet[int]]::new()
    $events=0L
    foreach ($group in $p.EventCounts) {
        if (!(Test-ValidationCount $group.Id) -or $group.Id -notin 5000,5001,5004,5007,5010,5012,5013 -or
            !$seen.Add($group.Id) -or !(Test-ValidationCount $group.Count) -or !$group.Count) {
            throw 'Invalid configuration event counts.'
        }
        $events+=$group.Count
    }
    $verified=$p.Checked -gt 0 -and !$p.Differences -and $p.StatusMatched -and $p.ActiveBoth -and $p.LogWindow -and !$events
    if ($events -ne $p.Changes -or $p.Verified -ne $verified -or $verified -ne ($Saved.Status -ceq 'Passed')) {
        throw 'Saved status disagrees with saved protection counts.'
    }
    $response=$null -ne $Saved.Eicar
    if ($Saved.ResponseSource -isnot [string] -or ($response -and $Saved.ResponseSource -cnotin 'Saved replay','Fresh test') -or
        (!$response -and $Saved.ResponseSource -cne 'Not requested')) {throw 'Expected a consistent response source.'}
    $archives=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [void]$archives.Add('ordinary/selected.evtx')
    if ($response) { [void]$archives.Add('eicar/pair.evtx') }
    $recordings=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $modes=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $runs=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i=0;$i -lt $Saved.Captures.Count;$i++) {
        $item=$Saved.Captures[$i]
        $run='run-{0:00}' -f ($i+1)
        if ($item.Mode -isnot [string] -or $item.Mode -notin 'Mixed','NativeExe','PowerShell' -or
            $item.CustomScan -isnot [bool] -or $item.RecordingSha256 -isnot [string] -or
            $item.RecordingSha256 -notmatch '\A[a-f0-9]{64}\z' -or !$recordings.Add($item.RecordingSha256)) {
            throw 'Unexpected workload mode or repeated recording.'
        }
        if ($item.CustomScan) {
            if (!$i -or $item.Mode -ne 'Mixed' -or $i -ne $Saved.Captures.Count-1) {throw 'Unexpected scan-control position.'}
            [void]$archives.Add("$run/control.evtx")
        } elseif (!$modes.Add($item.Mode)) {throw 'Repeated workload mode.'}
        [void]$runs.Add($run)
        foreach ($pattern in '[^/]+/DefenderPerf_[0-9_]+','DefenderPerf_Replay_[a-fA-F0-9_]+','DefenderPerf_Investigation_[a-fA-F0-9_]+') {
            if (@($Files | Where-Object { $_.File -cmatch ('\A'+$run+'/'+$pattern+'\.json\z') }).Count -ne 1) {
                throw 'Expected one source of each required report type per run.'
            }
        }
    }
    foreach ($entry in $Files) {
        $file=$entry.File
        if (($file -match '\A(run-[^/]+)/' -and !$runs.Contains($Matches[1])) -or
            ($file -match '\.evtx\z' -and !$archives.Remove($file)) -or
            ($file -match '\.etl\z' -and ($file -cnotmatch '\Atemp/DefenderPerf_[a-fA-F0-9_]+\.etl\z' -or !$recordings.Remove($entry.Sha256)))) {
            throw 'Found an unassigned run, recording or event archive.'
        }
    }
    if ($archives.Count -or $recordings.Count) {throw 'A recording or event archive is missing.'}
}

function Test-ValidationResponseWindow($Saved,$Incident) {
    $inWindow=(Get-ValidationUtc $Incident.StartUtc) -ge (Get-ValidationUtc $Saved.StartedUtc) -and
        (Get-ValidationUtc $Incident.EndUtc) -le (Get-ValidationUtc $Saved.FinishedUtc)
    if (!$inWindow -and $Saved.ResponseSource -ceq 'Fresh test') {throw 'Fresh test timestamps fall outside the run.'}
    $inWindow
}

function Get-SavedValidationEvidence($Directory,$Files) {
    if ($env:OS -ne 'Windows_NT') {throw 'Use Windows to read the saved EVTX records.'}
    $summary=Find-ValidationMember $Directory $Files '\Asummary\.json\z'
    if ($summary.Bytes -gt 4MB) {throw 'Unexpected Windows validation summary size.'}
    $content=[IO.File]::ReadAllText($summary.Path,[Text.UTF8Encoding]::new($false,$true))
    & (Get-Module MSDefender) {Initialize-DefenderJsonReader}
    [DefenderEvidence.BenchmarkJson]::CheckKeys($content)
    $saved=ConvertFrom-Json -InputObject $content -ErrorAction Stop
    Assert-ValidationRunLayout $saved $Files
    $source=Find-ValidationMember $Directory $Files '\Aordinary/selected\.evtx\z'
    $ordinary=(Get-ValidationArchive $source.Path $source.Sha256).SupportBundle
    if ($ordinary.Detections.Count -or $ordinary.Activity.ProtectiveResponses -or
        @($ordinary.Events | Where-Object {$_.Id -notin 1000,1001,1150,1151,2000,5000,5007}).Count) {
        throw 'Unexpected detection or event in the ordinary sample.'
    }
    Assert-ValidationSummary $saved ([pscustomobject]@{OrdinaryEvents=$ordinary.Events.Count})
    $pair=$null
    $inWindow=$null
    if ($null -ne $saved.Eicar) {
        $source=Find-ValidationMember $Directory $Files '\Aeicar/pair\.evtx\z'
        $recorded=Get-ValidationArchive $source.Path $source.Sha256
        $pair=Get-ValidationResponse $recorded $source.Sha256
        $inWindow=Test-ValidationResponseWindow $saved $recorded.SupportBundle.Activity.Incidents[0]
        Assert-ValidationSummary $saved.Eicar $pair
    }
    $captures=@(for ($i=0;$i -lt $saved.Captures.Count;$i++) {
        Get-SavedValidationCapture $Directory $Files ($i+1) $saved.Captures[$i]
    })
    [pscustomobject]@{
        Captures=$captures;OrdinaryEvents=$ordinary.Events.Count;CustomScans=@($captures|Where-Object CustomScan).Count
        SavedStatus=$saved.Status;SavedResponseSource=$saved.ResponseSource;EicarWithinRun=$inWindow
        EicarPair=$null -ne $pair
        EicarElapsedMs=if ($pair) { $pair.ElapsedMs } else { $null }
        EicarActionId=if ($pair) { $pair.ActionId } else { $null }
    }
}
