# History contains performance measurements only. No raw ETLs or security events.
function New-ResourceReport {
    param([array]$Samples,[string]$ComputerName,[int]$IntervalSeconds=2,[int]$RefreshSeconds=0)
    $start = [long]$Samples[0].AtMs
    $end = [long]$Samples[-1].AtMs
    $seconds = [math]::Max(1.0, ($end-$start)/1000.0)
    $summary = Get-DefenderResourceSummary $Samples
    [pscustomobject]@{
        ReportMetadata = [pscustomobject]@{
            SchemaVersion=3; ComputerName=$ComputerName; RecordDuration=$seconds
            GeneratedAt=[datetimeoffset]::FromUnixTimeMilliseconds($end).UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss UTC')
            RecordingStartUnixMs=$start; SampleIntervalSeconds=$IntervalSeconds; Kind='History'
            RefreshSeconds=$RefreshSeconds
        }
        PerformanceImpactTable=@()
        ResourceSamples=$Samples
        ResourceSummary=$summary
        ResourcePressure=Get-DefenderPressure $summary $seconds $IntervalSeconds
    }
}

function Save-DefenderReport {
    param($Report,[string]$Directory,[string]$Prefix='DefenderPerf')
    $ErrorActionPreference='Stop'
    $folder = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Directory))
    $id = (Get-Date -Format 'yyyyMMdd_HHmmss_fff') + '_' + [guid]::NewGuid().ToString('N').Substring(0,8)
    $json = Join-Path $folder.FullName "$($Prefix)_$id.json"
    $html = [IO.Path]::ChangeExtension($json,'html')
    ConvertTo-Json -InputObject $Report -Depth 30 | Out-File -LiteralPath $json -NoClobber -Encoding utf8
    Write-DefenderDashboard -Reports @($Report) -OutputPath $html | Out-Null
    [pscustomobject]@{ JsonReport=$json; HtmlReport=$html }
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
    try {
        do {
            $next=$clock.ElapsedMilliseconds + $IntervalSeconds*1000
            $sample=Get-MsDefenderResourceSample -Detail:$Detail
            if ($HistoryDirectory) {
                $day=[datetimeoffset]::FromUnixTimeMilliseconds($sample.AtMs).UtcDateTime.Date
                if ($lastDay -ne $day) {
                    $lastDay=$day
                    $prefix="DefenderResource_$($machine)_"
                    $part=Join-Path $folder.FullName ($prefix+$day.ToString('yyyyMMdd')+"_$sessionId.jsonl")
                    $pattern='^'+[regex]::Escape($prefix)+'(\d{8})_[a-f0-9]{32}\.jsonl$'
                    $cutoff=$day.AddDays(1-$RetentionDays).ToString('yyyyMMdd')
                    foreach ($old in (Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.jsonl')) {
                        if ($old.Name -match $pattern -and $Matches[1] -lt $cutoff -and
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
                    $report=New-ResourceReport $live.ToArray() $machine $IntervalSeconds $refresh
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
            $report=New-ResourceReport $live.ToArray() $machine $IntervalSeconds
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
        [string]$OutputPath
    )
    $ErrorActionPreference='Stop'
    if ($Until -le $Since) { throw 'Until must be later than Since.' }
    $dir=Join-Path $HistoryDirectory 'DefenderHistory'
    $lo=$Since.ToUnixTimeMilliseconds()
    $hi=$Until.ToUnixTimeMilliseconds()
    $step=[math]::Max(1000,[math]::Ceiling(($hi-$lo+1)/$MaxPoints))
    $keys='HostCpu','HostRam','DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs'
    $bins=@{}
    $skipped=0
    $pattern='^DefenderResource_'+[regex]::Escape($ComputerName)+'_(\d{8})_[a-f0-9]{32}\.jsonl$'
    foreach ($item in (Get-ChildItem -LiteralPath $dir -File -Filter '*.jsonl')) {
        if ($item.Name -notmatch $pattern -or $Matches[1] -lt $Since.UtcDateTime.ToString('yyyyMMdd') -or
            $Matches[1] -gt $Until.UtcDateTime.ToString('yyyyMMdd') -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        foreach ($line in [IO.File]::ReadLines($item.FullName)) {
            try {
                $row=ConvertFrom-Json -InputObject $line -ErrorAction Stop
                $t=[long]$row.AtMs
                if ($t -lt $lo -or $t -gt $hi) { continue }
            } catch { $skipped++; continue }
            $i=[long][math]::Floor(($t-$lo)/$step)
            if (-not $bins.ContainsKey($i)) { $bins[$i]=@{ AtMs=$t; N=0; Peak=$null } }
            $bin=$bins[$i]
            $bin.AtMs=[math]::Min([long]$bin.AtMs,$t)
            $bin.N++
            foreach ($k in $keys) {
                $value=Get-Prop $row $k
                if ($null -eq $value -or $value -isnot [ValueType] -or $value -is [bool] -or $value -lt 0) { continue }
                $bin[$k]+=[double]$value
                $bin[$k+'N']+=1
                if ($k -eq 'DefenderCpu' -and $value -gt $bin.Peak) { $bin.Peak=$value }
            }
        }
    }
    if ($skipped) { Write-Warning "$skipped malformed or partial journal lines omitted." }
    if (-not $bins.Count) { throw 'No journal samples for this host and time range.' }
    $samples=@(foreach ($i in ($bins.Keys | Sort-Object)) {
        $b=$bins[$i]
        $out=[ordered]@{AtMs=$b.AtMs; Readings=$b.N; DefenderCpuPeak=$b.Peak}
        foreach ($k in $keys) { $out[$k]=if ($b[$k+'N']) { [math]::Round($b[$k]/$b[$k+'N'],3) } }
        [pscustomobject]$out
    })
    $window=New-ResourceReport $samples $ComputerName ([int][math]::Ceiling($step/1000))
    $window.ResourcePressure=$null
    if (-not $OutputPath) { $OutputPath=$HistoryDirectory }
    Save-DefenderReport $window $OutputPath 'DefenderPerf_History'
}
