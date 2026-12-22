# Join only explicit local JSON inputs. Never open a path embedded in either report.
function Join-MsDefenderTrace {
    <#
    .SYNOPSIS
        Add a deeper ETL scan profile to the original audit, preserving its ranked
        tables, settings, counter samples and workload evidence.
    .DESCRIPTION
        Checks the recording digest in both reports and records the SHA-256 of
        each input. A digest links evidence but does not authenticate the author.
        Older audits require an explicit opt-in and agreement at every ranked scan.
        No settings change and no path from the reports is opened.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$AuditPath,
        [Parameter(Mandatory)][string]$ReplayPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$MatchLegacyScans
    )
    $ErrorActionPreference='Stop'
    $original=Read-TraceLinkFile $AuditPath
    $details=Read-TraceLinkFile $ReplayPath
    $audit=New-DefenderTraceProjection $original $details -MatchLegacyScans:$MatchLegacyScans
    $platform=Test-PlatformReplaySource $audit
    Save-DefenderReport $audit $OutputPath 'DefenderPerf_Investigation' -PrivateOutput:$platform -Compact:$platform
}

function New-DefenderTraceProjection {
    param($Original,$Details,[switch]$MatchLegacyScans)
    $auditHash=$Original.Sha256
    $replayHash=$Details.Sha256
    $audit=$Original.Report
    $replay=$Details.Report
    $a=$audit.ReportMetadata
    $b=$replay.ReportMetadata
    $p=Get-Prop $replay ScanProfile
    $source=Get-Prop $replay SourceInfo
    $traceHash=Get-Prop $source Sha256
    if ((Get-Prop $a Redacted) -or (Get-Prop $b Redacted) -or (Get-Prop $a Kind) -ne 'Audit' -or (Get-Prop $b Kind) -ne 'Replay' -or
        (Get-Prop $source Format) -ne 'ETL' -or $traceHash -isnot [string] -or $traceHash -notmatch '^[0-9a-f]{64}$') {
        throw 'Expected an original audit and a full ETL replay with a recording digest.'
    }
    if ($b.ComputerName -and $a.ComputerName -and $b.ComputerName -ne $a.ComputerName) { throw 'Different source hosts.' }
    if (-not $p -or $p.Rows -isnot [array] -or $p.Rows.Count -ne $p.SourceRows -or
        $p.Measured+$p.Skipped+$p.Unknown -ne $p.SourceRows -or $p.SourceRows -gt 100000) {
        throw 'Replay profile row count mismatch.'
    }
    if ($p.Clock -ne 'Trace start' -or (Get-ReportNumber $p.StartUnixMs) -le 0 -or (Get-ReportNumber $p.SpanMs) -le 0 -or
        (Get-ReportNumber $a.RecordingStartUnixMs) -le 0 -or (Get-ReportNumber $a.RecordDuration) -le 0) {
        throw 'Trace and audit both need recorded start and end times.'
    }
    $traceStart=[long]$p.StartUnixMs
    $remainder=Get-ReportNumber (Get-Prop $p StartRemainderTicks)
    if ($null -ne $remainder -and ($remainder -lt 0 -or $remainder -ge 10000 -or $remainder -ne [long]$remainder)) {
        throw 'Invalid trace start fraction.'
    }
    $fraction=$remainder/10000.0
    $left=[long]$a.RecordingStartUnixMs-$traceStart-$fraction
    $right=$left+1000.0*$a.RecordDuration
    if ($left -ge $p.SpanMs -or $right -le 0) {throw 'Audit does not overlap this recording.'}

    $method='Recording SHA-256'
    $matches=$null
    if ($null -ne (Get-Prop $a RecordingSha256)) {
        if ($a.RecordingSha256 -isnot [string] -or $a.RecordingSha256 -ne $traceHash) {
            throw 'The audit and replay have different recording digests.'
        }
    } else {
        if (-not $MatchLegacyScans) { throw 'Audit lacks a recording digest. Use -MatchLegacyScans only for an older audit.' }
        # A saved Windows audit may be joined on a host with a different separator.
        $auditFile=[string]$a.RecordingFile
        $name=if ([IO.Path]::DirectorySeparatorChar -eq '/') { Get-ReportLeaf $auditFile } else { [IO.Path]::GetFileName($auditFile) }
        if (-not $name -or $name -ne $b.RecordingFile -or $name -ne $replay.SourceInfo.Name) { throw 'Recording file name mismatch.' }
        if ($a.MinDurationMs -ne $b.MinDurationMs) { throw 'Scan duration filters differ.' }
        $old=$audit.TopScanContexts
        $new=$replay.TopScanContexts
        if ($old.Count -lt 3) { throw 'At least three distinct timed file scans are required.' }
        if ($old.Count -gt $new.Count) { throw 'Replay has fewer ranked scans than the audit.' }
        $starts=[Collections.Generic.HashSet[long]]::new()
        for ($i=0;$i -lt $old.Count;$i++) {
            $l=$old[$i]
            $r=$new[$i]
            foreach ($key in 'StartUnixMs','DurationMs','TargetPath','ProcessPath','ScanType','SkipReason') {
                if ($key -eq 'DurationMs' -and $null -eq (Get-Prop $a RankedDurationDecimals) -and
                    $null -ne (Get-ReportNumber $r.DurationMs) -and $null -ne (Get-ReportNumber $l.DurationMs) -and
                    $l.DurationMs -eq [math]::Round([double]$l.DurationMs,2) -and
                    [math]::Abs([long][math]::Round(10000.0*$l.DurationMs)-[long][math]::Round(10000.0*$r.DurationMs)) -le 50) { continue }
                if ($l.$key -cne $r.$key) { throw "Ranked scan mismatch at rank $($i+1)." }
            }
            # A request in the final partial millisecond can have a floored
            # start equal to the displayed end. Use its precise offset for
            # membership and the coarser clock for distinct legacy starts.
            if ($i -ge $p.Rows.Count) {continue}
            $offset=Get-ReportNumber (Get-Prop $p.Rows[$i] OffsetMs)
            if ($null -eq $offset -or $offset -lt 0 -or $offset -ge $p.SpanMs -or $offset -gt 864000000) {continue}
            $relativeTicks=[long][math]::Round($offset*10000.0)
            $at=$traceStart+[long][math]::Floor(($relativeTicks+$remainder)/10000.0)
            if ($l.TargetPath -and $l.TargetPath -cne '<unresolved scan target>' -and
                (Get-ReportNumber $l.StartUnixMs) -eq $at -and (Get-ReportNumber $l.DurationMs) -gt 0) {
                [void]$starts.Add($at)
            }
        }
        if ($starts.Count -lt 3) { throw 'At least three distinct timed file scans are required.' }
        $matches=$old.Count
        $method='Ranked scan match'
    }
    $inWindow=0
    $outside=0
    foreach ($s in (Get-Prop $audit ResourceSamples)) {
        $at=Get-ReportNumber $s.AtMs
        if ($null -ne $at -and $at-$traceStart -ge $fraction -and $at-$traceStart-$fraction -lt $p.SpanMs) { $inWindow++ }
        else { $outside++ }
    }
    $load=Get-Prop $audit LoadEvidence
    $inventory=Get-Prop $audit WorkloadInventory
    $audit.PSObject.Properties.Remove('WorkloadInventory')
    $audit.PSObject.Properties.Remove('LoadReplay')
    if ($method -eq 'Recording SHA-256' -and $inventory) {
        $verified=Get-DefenderWorkloadReplay -Inventory $inventory -Load $load -Profile $p -TraceStart $a.RecordingStartUnixMs -Seconds $a.RecordDuration
        $audit | Add-Member NoteProperty LoadReplay $verified
    }
    if ($load -and (Get-Prop $load Folder)) {
        $helper=Get-WorkloadHelperEvidence -Load $load -Processes @(Get-Prop $audit TopProcesses) -Scans @(Get-Prop $audit TopScanContexts) -Inventory $inventory
        $load | Add-Member NoteProperty Helper $helper -Force
    }
    $loadFrom=Get-ReportNumber (Get-Prop $load StartMs)
    $loadTo=Get-ReportNumber (Get-Prop $load EndMs)
    $hasLoad=$null -ne $loadFrom -and $null -ne $loadTo -and $loadTo -gt $loadFrom
    $link=[pscustomobject][ordered]@{
        Method=$method;RecordingSha256=$traceHash;AuditSha256=$auditHash;ReplaySha256=$replayHash;MatchedRanks=$matches
        RequestedStartMs=$left;RequestedEndMs=$right;TraceSpanMs=$p.SpanMs;SamplesInTrace=$inWindow;SamplesOutside=$outside
        WorkloadStartMs=if ($hasLoad) { $loadFrom-$traceStart-$fraction } else { $null }
        WorkloadEndMs=if ($hasLoad) { $loadTo-$traceStart-$fraction } else { $null }
        ReplayMinDurationMs=$b.MinDurationMs;ReplayScanLimit=$p.RequestedLimit
    }
    $platform=(Get-Prop $source Reader) -eq 'Platform'
    if ($platform) {
        # The audit retains its own source, ranking scope and warning count.
        $link | Add-Member NoteProperty ReplaySource $source
        $link | Add-Member NoteProperty ReplayTopN $b.TopN
    }
    $samples=@(Get-Prop $audit ResourceSamples)
    if ($samples.Count -and -not (Get-Prop $audit ResourceActivity)) {
        $interval=Get-ReportNumber (Get-Prop $a SampleIntervalSeconds)
        if ($null -eq $interval -or $interval -lt 1 -or $interval -gt 300) { $interval=0 }
        $review=Get-DefenderResourceReview -Samples $samples -IntervalSeconds $interval -IncludeGroups
        $audit | Add-Member NoteProperty ResourceActivity $review.Activity
    }
    $a.Kind='Investigation'
    if (Get-Prop $b PrivateOutput) { $a | Add-Member NoteProperty PrivateOutput $true -Force }
    $a | Add-Member NoteProperty ReplayDuplicateStartWarnings (Get-ReportNumber (Get-Prop $b DuplicateStartWarnings)) -Force
    $audit | Add-Member NoteProperty TraceLink $link -Force
    $audit | Add-Member NoteProperty ScanProfile $p -Force
    if ($platform) {
        try { [DefenderEvidence.ScanBreakdown]::ValidateReplayReport($audit) }
        catch { throw 'Inconsistent platform replay link. Review the audit clock and original ranked requests.' }
    }
    if ($audit.PSObject.Properties['LoadReplay']) {
        Initialize-DefenderJsonReader
        try { [DefenderEvidence.ScanBreakdown]::ValidateWorkloadReport($audit,$inventory) }
        catch { throw 'Invalid workload replay. Check the original audit, inventory and recording.' }
    } elseif (!$platform -and $method -eq 'Recording SHA-256') {
        try { [DefenderEvidence.ScanBreakdown]::ValidateNativeLink($audit) }
        catch { throw 'Invalid native profile or recording clocks.' }
    }
    $audit
}

# Freeze bytes and hash in the same read. JSON names and paths in a
# report are evidence. Only the caller's explicit inputs are opened.
function Read-TraceLinkFile([string]$Path,[switch]$OriginalText,[switch]$KeepText) {
    $file=Resolve-LocalEvidencePath -Path $Path -InputFile
    $stream=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $size=$stream.Length
        if ($size -le 0 -or $size -gt 64MB) {throw 'Use a nonempty local JSON file up to 64 MiB.'}
        $reader=[IO.BinaryReader]::new($stream)
        try { $bytes=$reader.ReadBytes([int]$size) } finally { $reader.Dispose() }
        if ($bytes.Length -ne $size) {throw 'Incomplete trace input.'}
    } finally { $stream.Dispose() }
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
    finally { $sha.Dispose() }
    $offset=if ($size -ge 3 -and $bytes[0] -eq 239 -and $bytes[1] -eq 187 -and $bytes[2] -eq 191) {3} else {0}
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes,$offset,$bytes.Length-$offset)
    if ($OriginalText) { return [pscustomobject]@{Sha256=$hash;Text=$text} }
    Initialize-DefenderJsonReader
    [DefenderEvidence.BenchmarkJson]::CheckKeys($text)
    [pscustomobject]@{
        Sha256=$hash;Report=ConvertFrom-DefenderReportJson $text 'trace input'
        Text=if ($KeepText) { $text } else { $null }
    }
}

function Test-MsDefenderTrace {
    <#
    .SYNOPSIS
        Reproduce a digest-linked investigation from its original local JSON files.
    .DESCRIPTION
        Recalculate the join, inventory matches and timing. Check every
        property, array and numeric token in the reproduced investigation.
        A different exporter or PowerShell version may format numbers
        differently. Supply the original recording to compare its SHA-256,
        or a separately retained investigation digest to pin the result.
        No trace is executed or replayed. No output file is created.
        Success establishes consistency, not authenticity.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ReportPath,
        [Parameter(Mandatory)][string]$AuditPath,
        [Parameter(Mandatory)][string]$ReplayPath,
        [string]$RecordingPath,
        [ValidatePattern('\A[a-fA-F0-9]{64}\z')][string]$ExpectedSha256,
        [switch]$RequireInventory
    )
    $ErrorActionPreference='Stop'
    $stage='reading the local investigation'
    try {
        $saved=Read-TraceLinkFile $ReportPath -OriginalText
        if ($PSBoundParameters.ContainsKey('ExpectedSha256')) {
            $stage='checking the saved investigation digest'
            if ($ExpectedSha256 -ne $saved.Sha256) {throw 'Different investigation.'}
        }
        $stage='reading the original audit'
        $original=Read-TraceLinkFile $AuditPath -KeepText
        $stage='reading the original replay'
        $details=Read-TraceLinkFile $ReplayPath -KeepText
        $stage='rebuilding the digest link and workload evidence'
        $report=New-DefenderTraceProjection $original $details
        $inventory=$null -ne $report.PSObject.Properties['LoadReplay']
        if ($RequireInventory -and -not $inventory) {throw 'Missing workload inventory.'}
        $recording=$PSBoundParameters.ContainsKey('RecordingPath')
        if ($recording) {
            $stage='checking the supplied recording digest'
            $file=Resolve-ScanBatchSource $RecordingPath
            if ((Get-RecordedTraceDigest $file.FullName) -ne $report.TraceLink.RecordingSha256) {
                throw 'Different recording.'
            }
        }
        $stage='comparing the reproduced report with the saved investigation'
        $rebuilt=ConvertTo-Json -InputObject $report -Depth 30 -Compress
        $check=[DefenderEvidence.TraceVerification]::Check($rebuilt,$saved.Text,$original.Text,$details.Text)
        [pscustomobject]@{
            Verified=$true;Fields=$check.Fields;SourceNumbers=$check.SourceNumbers
            DigestPinned=$PSBoundParameters.ContainsKey('ExpectedSha256')
            RecordingChecked=$recording;InventoryChecked=$inventory;ReplayRows=$report.ScanProfile.SourceRows
            RankedMatches=if ($inventory) { $report.LoadEvidence.MatchedCount } else { $null }
            ReplayMatches=if ($inventory) { $report.LoadReplay.MatchedCount } else { $null }
        }
    } catch {throw "Trace verification failed while $stage."}
}
