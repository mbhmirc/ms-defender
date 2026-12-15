# Windows validation is separate from the operational module. No setting is
# changed. Preference hashes exist only while this script is running.
. (Join-Path $PSScriptRoot 'LocalOutput.ps1')
function Compare-ValidationStates {
    param($Before,$After,[int[]]$Events,[bool]$Continuous)
    $keys=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($set in $Before.PreferenceHashes,$After.PreferenceHashes) {
        foreach ($name in $set.Keys) { [void]$keys.Add($name) }
    }
    $differences=0
    foreach ($name in $keys) {
        $prior=$Before.PreferenceHashes[$name]
        $last=$After.PreferenceHashes[$name]
        if ($prior -notmatch '\A[0-9a-f]{64}\z' -or $prior -ne $last) { $differences++ }
    }
    $first=$Before.Status
    $last=$After.Status
    $active=$first.AntivirusEnabled -eq $true -and $last.AntivirusEnabled -eq $true -and
        $first.RealTimeProtectionEnabled -eq $true -and $last.RealTimeProtectionEnabled -eq $true -and
        $first.AMRunningMode -eq 'Normal' -and $last.AMRunningMode -eq 'Normal'
    $same=($first|ConvertTo-Json -Compress) -ceq ($last|ConvertTo-Json -Compress)
    $sequence=$Continuous -and $After.LastRecord -ge $Before.LastRecord
    $eventCounts=@($Events | Group-Object | Sort-Object Name | ForEach-Object {
        [pscustomobject]@{Id=[int]$_.Name;Count=$_.Count}
    })
    [pscustomobject]@{
        Checked=$keys.Count;Differences=$differences;StatusMatched=$same;ActiveBoth=$active
        LogWindow=$sequence;Changes=$Events.Count;EventCounts=$eventCounts
        Verified=$keys.Count -gt 0 -and $differences -eq 0 -and $same -and $active -and $sequence -and $Events.Count -eq 0
    }
}

function Write-ValidationPage($Result,[string]$Path) {
    $template=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Report.html'))
    function Encode-Evidence($Value) { [Net.WebUtility]::HtmlEncode([string]$Value) }
    function Format-Evidence($Value,[int]$Digits=0) {
        if ($null -eq $Value) {return '&mdash;'}
        ([double]$Value).ToString(('N'+$Digits),[cultureinfo]::InvariantCulture)
    }
    $parts=@{
        STATUS=Encode-Evidence $Result.Status
        TONE=if ($Result.Status -eq 'Passed') {''} else {'attention'}
        WINDOW=(Encode-Evidence $Result.StartedUtc)+' &nbsp; to &nbsp; '+(Encode-Evidence $Result.FinishedUtc)
        LOAD='';FAILURES=''
        ORDINARY='<p>Ordinary event replay unavailable.</p>'
        EICAR='<div class="big">No verified pair</div><p>Only a linked 1116 and 1117 pair confirms a recorded response.</p>'
        PROTECTION='<div class="big">Incomplete</div><p>Could not verify both protection snapshots and the event window.</p>'
    }
    if ($Result.Failures.Count) {
        $parts.FAILURES='<div class="failures attention">'+(Encode-Evidence ($Result.Failures -join ' / '))+'</div>'
    }
    if ($Result.Protection) {
        $p=$Result.Protection
        $resultText=if ($p.Verified) { 'No changes observed' } else { 'Review required' }
        $active=if ($p.ActiveBoth) {'Active at both checks'} else {'Activity unconfirmed'}
        $state=if ($p.StatusMatched) {'status matched'} else {'status changed'}
        $observed=if ($p.LogWindow) { (Format-Evidence $p.Changes)+' selected configuration or protection events' } else { 'Event history incomplete' }
        $parts.PROTECTION='<div class="big">'+$resultText+'</div><p>'+(Format-Evidence $p.Checked)+' preference fields compared &middot; '+
            (Format-Evidence $p.Differences)+' differences</p><p>'+$active+' &middot; '+$state+'</p><p>'+$observed+'</p>'
    }
    if ($Result.Eicar) {
        $a=$Result.Eicar
        $outcome=if ($a.ActionId -eq '2') { 'Quarantine recorded' } else {'Protective action recorded'}
        $source=if ($Result.ResponseSource -eq 'Saved replay') { 'Saved replay &middot; No new test file created' } else {'Fresh test &middot; File absent before cleanup'}
        $parts.EICAR='<div class="big">'+$outcome+'</div><p>1116 &rarr; 1117 &middot; '+
            (Format-Evidence $a.ElapsedMs 4)+' ms between events</p><p>'+$source+'</p>'+
            '<div class="actions"><a href="eicar/report.html">Inspect the linked events</a></div>'
    }
    if ($Result.OrdinaryEvents -gt 0) {
        $parts.ORDINARY='<p>'+(Format-Evidence $Result.OrdinaryEvents)+' ordinary records verified in EVTX and ZIP. No false detection.</p>'+
            '<a href="ordinary/report.html">Open ordinary events</a>'
    }
    if ($Result.Captures.Count) {
        $rows=[Collections.Generic.List[string]]::new()
        $timing=[Collections.Generic.List[string]]::new()
        foreach ($c in $Result.Captures) {
            $folder='run-{0:00}' -f ($rows.Count+1)
            $label=Encode-Evidence $c.Mode
            $scan=if ($c.CustomScan -and $null -ne $c.ScanElapsedMs) {
                '<a href="'+$folder+'/scan.html">1000 &rarr; 1001</a><small>'+(Format-Evidence $c.ScanElapsedMs 4)+' ms</small>'
            } elseif ($c.CustomScan) { 'Unconfirmed' } else { 'Not requested' }
            $mode=if ($c.CustomScan) {'Custom scan'} else {'Background'}
            $intro='<td><strong><a href="'+$folder+'/trace.html">'+$label+'</a></strong><small>'+$mode+' &middot; '+(Format-Evidence $c.Seconds)+' s</small></td>'
            $rows.Add('<tr>'+$intro+
                '<td>'+(Format-Evidence $c.Generated)+'<small>'+(Format-Evidence $c.Children)+' children</small></td>'+
                '<td>'+(Format-Evidence ($c.OverlapMs/1000) 2)+' s</td>'+
                '<td>'+(Format-Evidence $c.Ranked)+' of '+(Format-Evidence $c.RankLimit)+'</td>'+
                '<td><strong>'+(Format-Evidence $c.Replayed)+'</strong><small>'+(Format-Evidence $c.HelperScans)+' by helper</small></td>'+
                '<td>'+(Format-Evidence $c.Distinct)+'<meter aria-label="Files observed" min="0" max="'+[long]$c.Generated+'" value="'+[long]$c.Distinct+'"></meter></td>'+
                '<td>'+$scan+'</td></tr>')
            $timing.Add('<tr>'+$intro+
                '<td>'+(Format-Evidence $c.Measurements)+'<small>'+(Encode-Evidence $c.Coverage)+'</small></td>'+
                '<td>'+(Format-Evidence $c.Skipped)+'</td><td>'+(Format-Evidence $c.Unknown)+'</td>'+
                '<td>'+(Format-Evidence $c.TotalMs 2)+'</td><td>'+(Format-Evidence $c.BusyMs 2)+'</td>'+
                '<td>'+(Format-Evidence $c.P95Ms 2)+'</td><td>'+(Format-Evidence $c.PeakParallel)+'</td></tr>')
        }
        $parts.LOAD='<section><h2>Generated workload</h2><p class="small">Each run passed cleanup. Ranked matches and deeper replay can include the same scan. Read them separately. Distinct files count only generated paths with a timed, measured scan.</p>'+
            '<div class="table" tabindex="0"><table aria-label="Generated workload"><thead><tr><th>Report</th><th>Files</th><th>Overlap</th><th>Ranked matches</th><th>Replay matches</th><th>Distinct files</th><th>Custom scan</th></tr></thead><tbody>'+
            ($rows -join '')+'</tbody></table></div></section>'+
            '<section><h2>Whole trace</h2><p class="small">Includes unrelated work on the PC. Summed scan time can exceed elapsed time when scans overlap. Busy time counts each interval once. Neither measures application delay.</p>'+
            '<div class="table" tabindex="0"><table aria-label="Trace timing"><thead><tr><th>Report</th><th>Measured</th><th>Skipped</th><th>Unknown</th><th>Sum (ms)</th><th>Busy (ms)</th><th>P95 (ms)</th><th>Peak parallel</th></tr></thead><tbody>'+
            ($timing -join '')+'</tbody></table></div></section>'
    }
    $html=[regex]::Replace($template,'@@([A-Z]+)@@',[Text.RegularExpressions.MatchEvaluator]{
        param($item)
        $parts[$item.Groups[1].Value]
    })
    $html|Out-File -LiteralPath $Path -Encoding UTF8 -NoClobber -ErrorAction Stop
}

# Walk the directory itself, never a path supplied by the manifest. Skip only
# the manifest at its root. Refuse links and case collisions on any platform.
function Get-ValidationFileList([string]$Directory) {
    $Directory=Resolve-LocalEvidencePath -Path $Directory -InputEntry
    $base=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (-not $base.PSIsContainer -or ($base.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Expected a local validation directory without links.'
    }
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $prefix=$base.FullName.TrimEnd('/','\')+[IO.Path]::DirectorySeparatorChar
    $pending=[Collections.Generic.Stack[string]]::new()
    $pending.Push($prefix)
    while ($pending.Count) {
        foreach ($f in (Get-ChildItem -LiteralPath $pending.Pop() -Force -ErrorAction Stop)) {
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Links in a validation run are not supported.'}
            if ($f.PSIsContainer) { $pending.Push($f.FullName);continue }
            $name=$f.FullName.Substring($prefix.Length).Replace('\','/')
            if (-not $names.Add($name) -or $names.Count -gt 8192) {throw 'Unexpected file count or duplicate name.'}
            if ($name -ceq 'integrity.json') {continue}
            [pscustomobject]@{
                File=$name;Bytes=$f.Length;Sha256=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            }
        }
    }
}

function Write-ValidationManifest([string]$Directory) {
    $Directory=Resolve-LocalEvidencePath -Path $Directory -InputEntry
    $path=Join-Path $Directory 'integrity.json'
    if (Test-Path -LiteralPath $path) {throw 'The evidence directory already has an integrity manifest.'}
    $list=@(Get-ValidationFileList $Directory | Sort-Object File)
    if (-not $list.Count) {throw 'The validation directory is empty.'}
    $manifest=[pscustomobject]@{Version=1;Algorithm='SHA-256';Files=$list}
    $manifest|ConvertTo-Json -Depth 6|Out-File -LiteralPath $path -Encoding UTF8 -NoClobber -ErrorAction Stop
    (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Test-ValidationManifest([string]$Directory,[string]$ExpectedSha256,[switch]$RecheckEvidence) {
    $Directory=Resolve-LocalEvidencePath -Path $Directory -InputEntry
    $files=@(Get-ValidationFileList $Directory)
    $path=Join-Path $Directory 'integrity.json'
    $receipt=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if ($receipt.PSIsContainer -or $receipt.Length -gt 16MB -or $receipt.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'Invalid integrity manifest.'
    }
    $digest=(Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($ExpectedSha256 -and $digest -ne $ExpectedSha256) {throw 'The manifest digest did not match the saved value.'}
    $manifest=Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    if (($manifest.Version -isnot [int] -and $manifest.Version -isnot [long]) -or $manifest.Version -ne 1 -or
        $manifest.Algorithm -isnot [string] -or $manifest.Algorithm -cne 'SHA-256' -or
        $manifest.Files -isnot [array] -or -not $files.Count -or $manifest.Files.Count -ne $files.Count -or
        $digest -ne (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash) {
        throw 'Invalid or changed manifest, or a different number of files.'
    }
    $lookup=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach ($f in $files) { $lookup.Add($f.File,$f) }
    foreach ($entry in $manifest.Files) {
        if ($entry.File -isnot [string] -or -not $lookup.ContainsKey($entry.File)) {throw 'An expected local member is missing or repeated.'}
        $actual=$lookup[$entry.File]
        if ($entry.Sha256 -isnot [string] -or $actual.Sha256 -ne $entry.Sha256 -or
            ($entry.Bytes -isnot [int] -and $entry.Bytes -isnot [long]) -or $actual.Bytes -ne $entry.Bytes) {
            throw 'The local evidence failed its hash or size check.'
        }
        [void]$lookup.Remove($entry.File)
    }
    $proof=[pscustomobject]@{Matched=$true;Files=$files.Count;AnchorChecked=[bool]$ExpectedSha256;ManifestSha256=$digest}
    if ($RecheckEvidence) {
        $checked=Get-SavedValidationEvidence $Directory $files
        # The source recheck can take time. Require the exact same bytes
        # and directory membership at its end as at its start.
        $null=Test-ValidationManifest $Directory $digest
        $proof | Add-Member NoteProperty Evidence $checked
    }
    $proof
}

# Match records by identity, not position. A deeper replay can reorder ties.
# Ranked starts use a whole millisecond epoch. ETL offsets and new audit
# durations retain 100 ns precision. Historical audits used two decimals.
function Get-ValidationScanKey([string]$Target,[string]$Process,[string]$Type,[string]$Skip,[long]$Started) {
    if ($Type -in 'Skipped','SkippedScan','ScanSkipped' -or $Skip -notin '0','None','Not skipped','NotSkipped') {
        throw 'A ranked workload match needs an explicit measured disposition.'
    }
    if ($Type -eq 'n/a') { $Type='' }
    @($Target,$Process,$Type,$Started) -join [char]0
}

function Assert-ValidationRankCoverage($Report) {
    $profile=$Report.ScanProfile
    $generated=$Report.LoadEvidence
    $replay=$Report.LoadReplay
    if ($profile.Rows.Count -ne $profile.SourceRows -or
        $generated.Examined -ne $Report.TopScanContexts.Count -or $generated.Examined -gt $profile.SourceRows -or
        $Report.ReportMetadata.MinDurationMs -ne 0 -or $Report.TraceLink.ReplayMinDurationMs -ne 0 -or
        $null -eq $profile.StartRemainderTicks -or $profile.StartRemainderTicks -notmatch '\A\d{1,4}\z') {
        throw 'Missing ranked or replay rows, a nonzero filter or an incomplete trace clock.'
    }
    $precise=$Report.ReportMetadata.PSObject.Properties['RankedDurationDecimals']
    if ($precise -and $precise.Value -ne 4) { throw 'Invalid precision for ranked scans.' }
    $required=@{}
    $rankedIds=[Collections.Generic.HashSet[int]]::new()
    foreach ($match in $generated.Matches) {
        if ($match.Rank -notmatch '\A[1-9]\d{0,5}\z' -or $match.Rank -gt $generated.Examined -or -not $rankedIds.Add($match.Rank)) {
            throw 'Invalid or duplicate audit rank.'
        }
        $original=$Report.TopScanContexts[$match.Rank-1]
        if (-not $original.TargetPath -or ($original.TargetPath -split '[\\/]')[-1] -ne $match.File -or
            $original.DurationMs -le 0 -or $original.DurationMs -ne $match.DurationMs -or
            [long]$original.StartUnixMs-[long]$Report.ReportMetadata.RecordingStartUnixMs -ne $match.OffsetMs) {
            throw 'A generated scan disagrees with its ranked audit row.'
        }
        if ($original.PSObject.Properties['ScanState'] -and $original.ScanState -ne 'Measured') {
            throw 'Unexpected scan state for an audit match.'
        }
        # The trace reader prefers a reported path and only then falls back
        # to an image or a process name. Never shorten an available path.
        $identity=$null
        foreach ($candidate in 'ProcessPath','ProcessImage','ProcessName') {
            if ($original.PSObject.Properties[$candidate] -and $original.$candidate) {
                $identity=$original.$candidate
                break
            }
        }
        $key=Get-ValidationScanKey $original.TargetPath $identity $original.ScanType $original.SkipReason $original.StartUnixMs
        if (-not $required.ContainsKey($key)) { $required[$key]=[Collections.Generic.List[long]]::new() }
        $required[$key].Add([long][math]::Round(10000.0*$original.DurationMs))
    }
    $seen=[Collections.Generic.HashSet[int]]::new()
    $files=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $helpers=0
    foreach ($hit in $replay.Matches) {
        if ($hit.Rank -notmatch '\A[1-9]\d{0,5}\z' -or $hit.Rank -gt $profile.SourceRows -or -not $seen.Add($hit.Rank)) {
            throw 'Invalid or duplicate replay rank.'
        }
        $row=$profile.Rows[$hit.Rank-1]
        if ($row.State -ne 'Measured' -or -not $row.Target -or ($row.Target -split '[\\/]')[-1] -ne $hit.File -or
            $row.DurationMs -le 0 -or $hit.DurationMs -ne $row.DurationMs -or
            $null -eq $row.OffsetMs -or $hit.OffsetMs -ne $row.OffsetMs -or $hit.Helper -isnot [bool]) {
            throw 'A generated replay match disagrees with the ETL row.'
        }
        [void]$files.Add(($row.Target.Replace('/','\') -replace '^\\\\\?\\',''))
        if ($hit.Helper) { $helpers++ }
        $startTicks=[long][math]::Round($row.OffsetMs*10000.0)+[long]$profile.StartRemainderTicks
        $started=[long]$profile.StartUnixMs+[long][math]::Floor($startTicks/10000.0)
        $key=Get-ValidationScanKey $row.Target $row.Process $row.Type $row.Skip $started
        if (-not $required.ContainsKey($key)) {continue}
        $durations=$required[$key]
        $ticks=[long][math]::Round(10000.0*$row.DurationMs)
        # At a legacy rounding midpoint the two .NET runtimes may disagree
        # on the last digit. Only allow half a unit for those older reports.
        for ($i=0;$i -lt $durations.Count;$i++) {
            if ($ticks -eq $durations[$i] -or (-not $precise -and ($durations[$i] % 100) -eq 0 -and
                [math]::Abs($ticks-$durations[$i]) -le 50)) {
                $durations.RemoveAt($i)
                if (-not $durations.Count) { $required.Remove($key) }
                break
            }
        }
    }
    if ($required.Count -or $helpers -ne $replay.HelperScans -or $files.Count -ne $replay.DistinctFiles) {
        throw 'The deeper replay does not account for the original matches, helper or distinct file count.'
    }
}

function Get-ValidationCapture($Report,[string]$Mode,[bool]$Custom) {
    $meta=$Report.ReportMetadata
    $generated=$Report.LoadEvidence
    $replay=$Report.LoadReplay
    $profile=$Report.ScanProfile
    $link=$Report.TraceLink
    if ($meta.SyntheticWorkload -ne $true -or $meta.RealTimeProtection -ne $true -or
        $meta.ExclusionValidation -ne $false -or $Report.ExclusionSuggestions.Count -or
        $link.Method -ne 'Recording SHA-256' -or $link.SamplesInTrace -lt 3 -or
        $link.RecordingSha256 -notmatch '\A[a-f0-9]{64}\z' -or $meta.RecordingSha256 -ne $link.RecordingSha256) {
        throw 'Missing protection state, trace digest or aligned resource samples.'
    }
    if ($generated.CustomScan -ne $Custom -or $generated.Mode -ne $Mode -or
        $generated.CleanupVerified -ne $true -or $generated.Children -lt 1 -or $generated.Files -lt 1 -or
        ($generated.Bytes -isnot [int] -and $generated.Bytes -isnot [long]) -or $generated.Bytes -lt 1 -or
        $generated.NativeHelper -isnot [bool] -or $generated.NativeHelper -ne ($Mode -ne 'PowerShell') -or
        $generated.OverlapMs -lt 1000 -or $generated.InventorySha256 -notmatch '\A[a-f0-9]{64}\z' -or
        $generated.InventorySha256 -ne $replay.InventorySha256 -or $generated.MatchedCount -lt 1 -or
        $generated.MatchedCount -ne $generated.Matches.Count -or $generated.MatchedCount -gt $generated.Examined) {
        throw 'Generator activity or matching ranked scan evidence is missing.'
    }
    if ($profile.Coverage -notin 'All reported rows','Partial','Limit reached','Ranked sample' -or
        $profile.Unknown -lt 0 -or $profile.Measured -lt 0 -or $profile.Skipped -lt 0 -or
        ($null -ne $profile.ReportedTotal -and $profile.ReportedTotal -lt $profile.SourceRows) -or
        ($null -ne $profile.ReportedSkipped -and ($profile.ReportedSkipped -lt $profile.Skipped -or
            ($null -ne $profile.ReportedTotal -and $profile.ReportedSkipped -gt ($profile.ReportedTotal-$profile.Measured)))) -or
        $replay.Examined -ne $profile.SourceRows -or $replay.MatchedCount -lt $generated.MatchedCount -or
        $replay.MatchedCount -ne $replay.Matches.Count -or $replay.MatchedCount -gt $profile.Measured -or
        $replay.DistinctFiles -lt 1 -or $replay.DistinctFiles -gt $generated.Files -or
        $replay.DistinctFiles -gt $replay.MatchedCount -or $replay.HelperScans -gt $replay.MatchedCount -or
        $profile.SourceRows -ne ($profile.Measured+$profile.Skipped+$profile.Unknown) -or
        ($profile.Coverage -eq 'All reported rows' -and ($profile.ReportedTotal -ne $profile.SourceRows -or
            ($null -ne $profile.ReportedSkipped -and $profile.ReportedSkipped -ne $profile.Skipped)))) {
        throw 'The scan sample or replay counts disagree.'
    }
    Assert-ValidationRankCoverage $Report
    $coverage=$profile.Coverage
    foreach ($field in 'DuplicateStartWarnings','ReplayDuplicateStartWarnings') {
        if ($meta.PSObject.Properties[$field] -and $meta.$field -gt 0) {
            $coverage+=' (duplicate start events dropped)'
            break
        }
    }
    [pscustomobject]@{
        Mode=$Mode;CustomScan=$Custom;ScanElapsedMs=$null;Seconds=$meta.RecordDuration
        Generated=$generated.Files;Children=$generated.Children;OverlapMs=$generated.OverlapMs;Cleaned=$generated.CleanupVerified
        Ranked=$generated.MatchedCount;RankLimit=$generated.Examined;Replayed=$replay.MatchedCount
        Distinct=$replay.DistinctFiles;HelperScans=$replay.HelperScans
        Measurements=$profile.Measured;Skipped=$profile.Skipped;Unknown=$profile.Unknown;Coverage=$coverage
        TotalMs=$profile.TotalMs;BusyMs=$profile.BusyMs;P95Ms=$profile.P95Ms;PeakParallel=$profile.PeakParallel
        CounterSamples=$link.SamplesInTrace;RecordingSha256=$link.RecordingSha256
    }
}

function Get-ValidationLogMarker {
    $channel='Microsoft-Windows-Windows Defender/Operational'
    if ((Get-WinEvent -ListLog $channel -ErrorAction Stop).IsEnabled -ne $true) {
        throw 'Defender operational logging must be enabled to verify the validation window.'
    }
    $record=Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop
    try {
        if (-not $record.RecordId -or -not $record.TimeCreated) {throw 'Operational log marker unavailable.'}
        [pscustomobject]@{Id=[long]$record.RecordId;At=$record.TimeCreated.ToUniversalTime().Ticks}
    } finally { $record.Dispose() }
}

function Get-ValidationState {
    param([switch]$Finish)
    if (-not $Finish) { $marker=Get-ValidationLogMarker }
    $state=Get-MpComputerStatus -ErrorAction Stop
    $pref=Get-MpPreference -ErrorAction Stop
    $hashes=@{}
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        foreach ($field in $pref.CimInstanceProperties) {
            $value=ConvertTo-Json -InputObject $field.Value -Compress -Depth 10
            $bytes=[text.encoding]::UTF8.GetBytes('value:'+[string]$value)
            $hashes.Add($field.Name,([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-',''))
        }
    } finally { $sha.Dispose() }
    if (-not $hashes.Count) {throw 'No Defender preferences returned.'}
    if ($Finish) { $marker=Get-ValidationLogMarker }
    [pscustomobject]@{
        PreferenceHashes=$hashes
        Status=$state|Select-Object AMRunningMode,AntivirusEnabled,AMServiceEnabled,RealTimeProtectionEnabled,
            OnAccessProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected
        LastRecord=$marker.Id;LastTicks=$marker.At
    }
}

function Get-ValidationProtection($Before,$After) {
    $channel='Microsoft-Windows-Windows Defender/Operational'
    $begin=[long]$Before.LastRecord
    $end=[long]$After.LastRecord
    $filter='EventID=5000 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or EventID=5012 or EventID=5013'
    $query="*[System[EventRecordID=$begin or (EventRecordID > $begin and EventRecordID <= $end and ($filter))]]"
    $options=[Diagnostics.Eventing.Reader.EventLogQuery]::new($channel,[Diagnostics.Eventing.Reader.PathType]::LogName,$query)
    $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($options)
    $events=[Collections.Generic.List[int]]::new()
    $continuous=$false
    try {
        while ($record=$reader.ReadEvent()) {
            try {
                if ($record.RecordId -eq $begin) {
                    $continuous=$record.TimeCreated -and $record.TimeCreated.ToUniversalTime().Ticks -eq $Before.LastTicks
                } else { $events.Add([int]$record.Id) }
            } finally { $record.Dispose() }
        }
        foreach ($status in $reader.LogStatus) { if ($status.StatusCode) { $continuous=$false } }
    } finally { $reader.Dispose() }
    Compare-ValidationStates $Before $After $events.ToArray() $continuous
}

# Accept only a deliberately filtered two-record file. Full logs and incidental
# EICAR mentions are useful to investigate but are not an isolated replay test.
function Get-ValidationUtc($Value) {
    # DateKind is unavailable before PowerShell 7.5. Preserve all seven
    # fractional digits whether the original UTC text was parsed or retained.
    if ($Value -is [datetime] -and $Value.Kind -eq [DateTimeKind]::Utc) {return $Value}
    $time=[datetime]::MinValue
    if ($Value -is [string] -and $Value.EndsWith('Z',[StringComparison]::Ordinal) -and
        [datetime]::TryParseExact($Value,'o',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$time)) {
        return $time
    }
    throw 'Expected an exact UTC event timestamp.'
}

function Get-ValidationResponse($Report,[string]$SourceHash) {
    $s=$Report.SupportBundle
    $info=$Report.ReportMetadata
    if ($SourceHash -notmatch '\A[a-f0-9]{64}\z' -or $info.SourceSha256 -ne $SourceHash -or
        $info.BundleType -ne 'EVTX' -or $s.Activity.Limited -or $s.Activity.Rejected -or
        $s.Activity.Incidents.Count -ne 1 -or $s.Detections.Count -ne 2 -or $s.Events.Count -ne 2) {
        throw 'Expected a matching two-record EVTX with complete detection data.'
    }
    $link=$s.Activity.Incidents[0]
    $rows=@($s.Detections|Sort-Object Record)
    $events=@($s.Events|Sort-Object Record)
    $id=[guid]::Empty
    if ($link.Kind -ne 'Detection' -or $link.Outcome -ne 'Protective action recorded' -or
        -not [guid]::TryParse([string]$link.Link,[ref]$id) -or $id -eq [guid]::Empty -or
        $link.StartId -ne 1116 -or $link.EndId -ne 1117 -or
        $link.StartRecord -ne $rows[0].Record -or $link.EndRecord -ne $rows[1].Record -or
        $link.StartRecord -le 0 -or $link.EndRecord -le $link.StartRecord -or
        $link.Responses -ne 1 -or $link.PriorErrors -ne 0 -or -not $link.Log -or -not $link.Stream -or
        $link.Action -cne $rows[1].Action -or $link.ErrorCode -cne $rows[1].ErrorCode) {throw 'Expected one verified sequence in record order.'}
    $started=Get-ValidationUtc $link.StartUtc
    $finished=Get-ValidationUtc $link.EndUtc
    if ((Get-ValidationUtc $link.FirstUtc).Ticks -ne $started.Ticks) {throw 'Inconsistent first detection time.'}
    $times=@($started,$finished)
    for ($i=0;$i -lt 2;$i++) {
        $r=$rows[$i]
        $event=$events[$i]
        if ($event.Channel -ne 'Microsoft-Windows-Windows Defender/Operational' -or
            $event.Provider -ne 'Microsoft-Windows-Windows Defender' -or $event.Record -ne $r.Record -or
            $event.Id -ne $r.Id -or $r.Id -ne (1116+$i) -or $r.DetectionId -ne $link.Link -or
            $r.Area -cne 'Detection' -or $event.Log -cne $link.Log -or $r.Log -cne $link.Log -or $r.Stream -cne $link.Stream -or
            $event.Timestamp -cne $times[$i].ToString('u',[cultureinfo]::InvariantCulture) -or
            (Get-ValidationUtc $r.Timestamp).Ticks -ne $times[$i].Ticks -or $r.Threat -cne $link.Threat -or
            $r.Threat -notmatch '\A(?:[\w.-]+:[\w.-]+/)?EICAR(?:[._!:/-][\w.:!/-]+)?\z') {
            throw 'The event records did not match a Defender EICAR pair.'
        }
    }
    $elapsed=($finished.Ticks-$started.Ticks)/10000.0
    if ($rows[0].Outcome -ne 'Detected' -or $rows[1].Outcome -ne 'Protective action recorded' -or
        $rows[1].ActionId -notin '1','2','3','10' -or $rows[1].ErrorCode -notmatch '\A(0x)?0+\z' -or
        ($link.ElapsedMs -isnot [double] -and $link.ElapsedMs -isnot [decimal] -and
         $link.ElapsedMs -isnot [long] -and $link.ElapsedMs -isnot [int]) -or
        [double]::IsNaN($link.ElapsedMs) -or
        $elapsed -lt 0 -or $null -eq $link.ElapsedMs -or [math]::Abs($link.ElapsedMs-$elapsed) -ge 0.00005) {
        throw 'The action code or elapsed time was not verified.'
    }
    [pscustomobject]@{
        Matched=$true;Detection=1116;Response=1117;ActionId=[string]$rows[1].ActionId
        ElapsedMs=$elapsed;SourceSha256=$SourceHash
    }
}
