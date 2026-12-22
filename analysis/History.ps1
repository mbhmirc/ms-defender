# History contains performance measurements only. No raw ETLs or security events.
# The logical processor count that every reading agrees on. Zero when a reading
# has no usable count or the count changed, so that the caller does not guess.
function Get-ResourceSampleCores {
    param([array]$Samples)
    $count=0
    foreach ($row in $Samples) {
        $value=Get-ValidCounter (Get-Prop $row Cores)
        if ($null -eq $value -or $value -lt 1 -or $value -gt 65536 -or $value -ne [math]::Floor($value)) { return 0 }
        if ($count -and $value -ne $count) { return 0 }
        $count=[int]$value
    }
    $count
}

function New-ResourceReport {
    param([array]$Samples,[string]$ComputerName,[int]$IntervalSeconds=2,[int]$RefreshSeconds=0,$Review,[int]$AlertCpu=30)
    if (-not $Review) { $Review=Get-DefenderResourceReview $Samples $IntervalSeconds -AlertCpu $AlertCpu -IncludeGroups }
    $start = [long]$Review.Activity.FirstMs
    $end = [long]$Review.Activity.LastMs
    $seconds = [math]::Max(1.0, ($end-$start)/1000.0)
    $summary = $Review.Summary
    [pscustomobject]@{
        ReportMetadata = [pscustomobject]@{
            SchemaVersion=3; ComputerName=$ComputerName; RecordDuration=$seconds
            GeneratedAt=[datetimeoffset]::FromUnixTimeMilliseconds($end).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss UTC',[cultureinfo]::InvariantCulture)
            RecordingStartUnixMs=$start; SampleIntervalSeconds=$IntervalSeconds; Kind='History'
            RefreshSeconds=$RefreshSeconds
        }
        PerformanceImpactTable=@()
        ResourceSamples=$Samples
        ResourceSummary=$summary
        ResourceActivity=$Review.Activity
        ResourcePressure=Get-DefenderPressure $summary $seconds $IntervalSeconds -Cores (Get-ResourceSampleCores $Samples)
    }
}

function Save-DefenderReport {
    param($Report,[string]$Directory,[string]$Prefix='DefenderPerf',[switch]$Compact,[switch]$ValidateFileIo,[switch]$PrivateOutput)
    $ErrorActionPreference='Stop'
    # Reviews can carry a private report through a different entry point.
    # Apply the same restrictions on the initial write and on later exports.
    $sensitive=Test-PrivateEvidenceOutput @($Report)
    if ($sensitive -and ((Test-CheckoutRestrictedEvidence @($Report)) -or (Get-Prop $Report Reviews))) { $PrivateOutput=$true }
    if ($PrivateOutput) { $Directory=Resolve-ValidationOutput $Directory $script:RepositoryRoot }
    elseif ($sensitive) { $Directory=Resolve-LocalEvidencePath -Path $Directory }
    $folder = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Directory))
    $id = ((Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)) + '_' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $json = Join-Path $folder.FullName "$($Prefix)_$id.json"
    $html = [IO.Path]::ChangeExtension($json,'html')
    $document=ConvertTo-Json -InputObject $Report -Depth 30 -Compress:$Compact
    if ((Get-Prop $Report TraceLink) -and [Text.Encoding]::UTF8.GetByteCount($document) -gt (64MB-5)) {
        if (!$Compact) { $document=ConvertTo-Json -InputObject $Report -Depth 30 -Compress }
        if ([Text.Encoding]::UTF8.GetByteCount($document) -gt (64MB-5)) {
            throw 'Investigation exceeds the 64 MiB input limit. Reduce the number of replay rows.'
        }
    }
    if (((Get-Prop $Report ScanBreakdown) -or (Get-Prop $Report ScanBatch) -or
        (Test-PlatformReplaySource $Report)) -and [Text.Encoding]::UTF8.GetByteCount($document) -gt (64MB-5)) {
        throw 'Scan report exceeds the 64 MiB input limit. Reduce the number of rankings or examples.'
    }
    if (((Get-Prop $Report Workstation) -or (Get-Prop $Report StationTiming)) -and [Text.Encoding]::UTF8.GetByteCount($document) -gt (64MB-5)) {
        throw 'Workstation report exceeds the 64 MiB input limit. Select fewer input files.'
    }
    if (Get-Prop $Report StationTiming) { [DefenderEvidence.WorkstationStudy]::CheckIntervals($document) }
    if ($ValidateFileIo) { $null=ConvertFrom-DefenderReportJson $document 'captured file operations' }
    if ($PrivateOutput) { $null=Resolve-ValidationOutput $folder.FullName $script:RepositoryRoot }
    if ($sensitive) { $null=Resolve-PrivateEvidenceFile $json }
    $document | Out-File -LiteralPath $json -NoClobber -Encoding utf8
    if ($PrivateOutput) { $null=Resolve-ValidationOutput $folder.FullName $script:RepositoryRoot }
    Write-DefenderDashboard -Reports @($Report) -OutputPath $html | Out-Null
    [pscustomobject]@{ JsonReport=$json; HtmlReport=$html }
}

# Journal names carry a Gregorian UTC day, whatever the host culture and calendar.
function Format-JournalDay([datetime]$Day) { $Day.ToString('yyyyMMdd',[Globalization.CultureInfo]::InvariantCulture) }

function ConvertFrom-JournalDay([string]$Text) {
    $day=[datetime]::MinValue
    if ([datetime]::TryParseExact($Text,'yyyyMMdd',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$day)) { return $day }
    return $null
}

function Watch-MsDefenderPerformance {
    <#
    .SYNOPSIS
        Stream local readings to the console and optionally to rolling JSONL and a live dashboard.
        Stop with Ctrl+C, or supply a duration. No persistent service is installed.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1,300)][int]$IntervalSeconds=5,
        [ValidateRange(0,31536000)][int]$DurationSeconds=0,
        [string]$HistoryDirectory,
        [ValidateRange(1,90)][int]$RetentionDays=7,
        [switch]$Detail,
        [switch]$IncludeProcesses,
        [switch]$LiveDashboard,
        [ValidateRange(1,100)][int]$AlertCpu=30
    )
    $ErrorActionPreference='Stop'
    if ($LiveDashboard -and -not $HistoryDirectory) { throw 'LiveDashboard requires HistoryDirectory.' }
    $machine=[Environment]::MachineName
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $live=[Collections.Generic.Queue[object]]::new()
    $format=[Text.UTF8Encoding]::new($false)
    $lastDay=$null
    $nextWrite=0
    $lastAlert=-300
    if ($HistoryDirectory) {
        $base=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($HistoryDirectory)
        $folder=[IO.Directory]::CreateDirectory((Join-Path $base 'DefenderHistory'))
        if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Use a local history folder without links.' }
        $page=Join-Path $folder.FullName "DefenderDashboard_Live_$machine.html"
        $sessionId=[guid]::NewGuid().ToString('N')
    }
    $intervalReader=@{}
    try {
        do {
            $next=$clock.ElapsedMilliseconds + $IntervalSeconds*1000
            $sample=if ($IncludeProcesses -and $env:OS -eq 'Windows_NT') {
                Get-WindowsIntervalSample $intervalReader $IntervalSeconds
            } elseif ($IncludeProcesses) {
                Get-MsDefenderResourceSample -IncludeProcesses
            } else { Get-MsDefenderResourceSample -Detail:$Detail }
            $sample | Add-Member NoteProperty IntervalSeconds $IntervalSeconds -Force
            if ($HistoryDirectory) {
                $day=[datetimeoffset]::FromUnixTimeMilliseconds($sample.AtMs).UtcDateTime.Date
                if ($lastDay -ne $day) {
                    $lastDay=$day
                    $prefix="DefenderResource_$($machine)_"
                    $part=Join-Path $folder.FullName ($prefix+(Format-JournalDay $day)+"_$sessionId.jsonl")
                    $pattern='^'+[regex]::Escape($prefix)+'(\d{8})_[a-f0-9]{32}\.jsonl$'
                    $cutoff=$day.AddDays(1-$RetentionDays)
                    foreach ($old in (Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.jsonl')) {
                        # Names that are not a Gregorian day are never deleted.
                        if ($old.Name -match $pattern -and ($stamp=ConvertFrom-JournalDay $Matches[1]) -and $stamp -lt $cutoff -and
                            $old.DirectoryName -eq $folder.FullName -and -not ($old.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                            Remove-Item -LiteralPath $old.FullName -ErrorAction Stop
                        }
                    }
                }
                [IO.File]::AppendAllText($part, (ConvertTo-Json -InputObject $sample -Depth 6 -Compress)+"`n", $format)
            }
            if ($LiveDashboard) {
                $live.Enqueue($sample)
                while ($live.Count -gt 720) { [void]$live.Dequeue() }
                if ($clock.ElapsedMilliseconds -ge $nextWrite) {
                    $refresh=[math]::Max(5,$IntervalSeconds)
                    $report=New-ResourceReport $live.ToArray() $machine $IntervalSeconds $refresh -AlertCpu $AlertCpu
                    Write-DefenderDashboard -Reports @($report) -OutputPath $page -LiveRefreshSeconds $refresh -Force | Out-Null
                    $nextWrite=$clock.ElapsedMilliseconds + $refresh*1000 - 150
                }
            }
            if ($sample.DefenderCpu -ge $AlertCpu -and $clock.Elapsed.TotalSeconds -ge $lastAlert+300) {
                Write-Warning "Defender CPU reached $($sample.DefenderCpu)% of host capacity."
                $lastAlert=$clock.Elapsed.TotalSeconds
            }
            $sample
            if ($DurationSeconds -gt 0 -and $next -ge $DurationSeconds*1000) { break }
            $delay=$next-$clock.ElapsedMilliseconds
            if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
        } while (-not $DurationSeconds -or $clock.Elapsed.TotalSeconds -lt $DurationSeconds)
    } finally {
        if ($LiveDashboard -and $live.Count) {
            $report=New-ResourceReport $live.ToArray() $machine $IntervalSeconds -AlertCpu $AlertCpu
            Write-DefenderDashboard -Reports @($report) -OutputPath $page -Force | Out-Null
        }
    }
}

function Export-MsDefenderHistory {
    <#
    .SYNOPSIS
        Build an offline chart from the journal for a host and time range. Bound the number
        of plotted points and preserve peaks and valid reading counts across compaction.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$HistoryDirectory,
        [string]$ComputerName=[Environment]::MachineName,
        [datetimeoffset]$Since=[datetimeoffset]::UtcNow.AddDays(-1),
        [datetimeoffset]$Until=[datetimeoffset]::UtcNow,
        [ValidateRange(120,20000)][int]$MaxPoints=3000,
        [ValidateRange(1,100)][int]$AlertCpu=30,
        [switch]$IncludeGroups,
        [string]$OutputPath
    )
    $ErrorActionPreference='Stop'
    if ($Until -le $Since) { throw 'Until must be later than Since.' }
    $dir=Join-Path $HistoryDirectory 'DefenderHistory'
    $lo=$Since.ToUnixTimeMilliseconds()
    $hi=$Until.ToUnixTimeMilliseconds()
    $step=[math]::Max(1000,[math]::Ceiling(($hi-$lo+1)/$MaxPoints))
    $state=New-ResourceActivityState $AlertCpu -IncludeGroups:$IncludeGroups
    $keys=$state.Fields
    $bins=@{}
    $skipped=0
    $pattern='^DefenderResource_'+[regex]::Escape($ComputerName)+'_(\d{8})_([a-f0-9]{32})\.jsonl$'
    $journals=@(foreach ($item in (Get-ChildItem -LiteralPath $dir -File -Filter '*.jsonl')) {
        if ($item.Name -notmatch $pattern -or -not ($stamp=ConvertFrom-JournalDay $Matches[1]) -or $stamp -lt $Since.UtcDateTime.Date -or
            $stamp -gt $Until.UtcDateTime.Date -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        [pscustomobject]@{File=$item;Day=$Matches[1];Session=$Matches[2]}
    })
    foreach ($journal in ($journals | Sort-Object Session,Day)) {
        foreach ($line in [IO.File]::ReadLines($journal.File.FullName)) {
            try {
                $row=ConvertFrom-Json -InputObject $line -ErrorAction Stop
                $clock=Get-ValidCounter (Get-Prop $row AtMs)
                if ($null -eq $clock -or $clock -gt 253402300799999 -or [math]::Truncate($clock) -ne $clock) { throw 'Invalid timestamp.' }
                $t=[long]$clock
                if ($t -lt $lo -or $t -gt $hi) { continue }
            } catch { $skipped++; Close-ResourceWindow $state;continue }
            $cadence=Get-ValidCounter (Get-Prop $row IntervalSeconds)
            if ($null -eq $cadence -or $cadence -gt 300 -or [math]::Truncate($cadence) -ne $cadence) { $cadence=0 }
            $valid=Add-ResourceObservation $state $row $t $cadence $journal.Session
            $i=[long][math]::Floor(($t-$lo)/$step)
            if (-not $bins.ContainsKey($i)) { $bins[$i]=@{ AtMs=$t; LastAtMs=$t; N=0; Peak=$null } }
            $bin=$bins[$i]
            $bin.AtMs=[math]::Min([long]$bin.AtMs,$t)
            $bin.LastAtMs=[math]::Max([long]$bin.LastAtMs,$t)
            $bin.N++
            foreach ($k in $valid.Keys) {
                $value=$valid[$k]
                $bin[$k]+=$value
                $bin[$k+'N']+=1
                if ($k -eq 'DefenderCpu' -and ($null -eq $bin.Peak -or $value -gt $bin.Peak)) { $bin.Peak=$value }
            }
        }
    }
    if ($skipped) { Write-Warning "$skipped malformed or partial journal lines omitted." }
    if (-not $bins.Count) { throw 'No journal samples for this host and time range.' }
    $samples=@(foreach ($i in ($bins.Keys | Sort-Object)) {
        $b=$bins[$i]
        $out=[ordered]@{AtMs=$b.AtMs;LastAtMs=$b.LastAtMs;Readings=$b.N;DefenderCpuPeak=$b.Peak;DefenderCpuSamples=[int]$b['DefenderCpuN']}
        foreach ($k in $keys) { $out[$k]=if ($b[$k+'N']) { [math]::Round($b[$k]/$b[$k+'N'],3) } }
        [pscustomobject]$out
    })
    $review=Complete-ResourceActivity $state $skipped
    $window=New-ResourceReport $samples $ComputerName ([int][math]::Ceiling($step/1000)) -Review $review
    $window.ResourcePressure=$null
    if (-not $OutputPath) { $OutputPath=$HistoryDirectory }
    Save-DefenderReport $window $OutputPath 'DefenderPerf_History'
}
