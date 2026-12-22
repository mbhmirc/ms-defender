# Windows performance counters and the common sample format. All reads are local.
. (Join-Path $PSScriptRoot 'ResourceActivity.ps1')
. (Join-Path $PSScriptRoot 'WindowsInterval.ps1')
function Get-DefenderProcessGroup([string]$Name) {
    switch -Regex ($Name) {
        '^(MsMpEng|MsMpEngCP|MpDefenderCoreService|NisSrv|MpCmdRun|MpCopyAccelerator|MsSense|Sense[A-Za-z]*|SenseM365|MpDlpService|MpDlpCmd|SecurityHealthService)$' { return 'Defender' }
        '^(frx|FSLogix)' { return 'FSLogix' }
        '^(Ctx|Citrix|wfica|wfshell|wfcrun|CDViewer|SelfService|BrokerAgent|Pica|CdfSvc|UpmSvc|Hdx|Receiver|Concentr|Redirector|AuthManSvr|VdaRedirector|Icast)' { return 'Citrix' }
        '^(Outlook|Olk|WinWord|Excel|PowerPnt|OneNote|MsAccess|MsPub|Visio|WinProj|Lync|Teams|ms-?teams|OfficeClickToRun|OneDrive|FileCoAuth|OfficeSvcMgr)$' { return 'Office' }
        '^(msedge|chrome|firefox|brave|opera|msedgewebview2|iexplore)$' { return 'Browsers' }
        '^(System|Registry|svchost|lsass|winlogon|csrss|services|dwm|explorer|smss|wininit|WmiPrvSE|Memory Compression|Spoolsv|SearchIndexer|SearchHost|SearchProtocolHost|SearchFilterHost|TiWorker|TrustedInstaller|RuntimeBroker|Sihost|TaskHostw|Ctfmon|ShellExperienceHost|StartMenuExperienceHost|TextInputHost|Conhost|FontdrvHost|LogonUI|AudioDg|Dllhost|Rdpclip|Wsmprovhost|Lsaiso|Vmmem|WindowsInternal\.ComposableShell\.Experiences\.TextInput\.InputApp)$' { return 'Windows' }
        default { return 'Other' }
    }
}

function ConvertTo-DefenderSample {
    param([long]$AtMs, [int]$Cores, $Cpu, $Memory, [array]$Processes, [switch]$Detail, [switch]$Mac, [switch]$IncludeProcesses, [switch]$Intervals)
    $groups = @{}
    $top = @()
    $engine = $observer = $null
    $engineGap=$enginePresent=$false
    if ($IncludeProcesses) {
        $Detail=$true
        $comparer=if ($Mac) { [StringComparer]::Ordinal } else { [StringComparer]::OrdinalIgnoreCase }
        $families=[Collections.Generic.Dictionary[string,object]]::new($comparer)
    }
    foreach ($row in $Processes) {
        if (-not $row -or (-not $Mac -and $row.Name -in '_Total','Idle')) { continue }
        $name = if ($Mac -or $Intervals) { $row.Name } else { $row.Name -replace '#\d+$','' }
        $isEngine = if ($Mac) { $name -cin 'wdavdaemon','wdavdaemon_unprivileged' } else { $name -eq 'MsMpEng' }
        $group = if ($Mac) {
            if (($row.PSObject.Properties['MacComponent'] -and $row.MacComponent) -or
                $name -cmatch '^(wdavdaemon(?:_.*)?|telemetryd_v\d+|com\.microsoft\.wdav\..+|mdatp)$') { 'Defender' } else { 'Other' }
        } else { Get-DefenderProcessGroup $name }
        if (-not $Detail -and $group -ne 'Defender') { continue }
        if (-not $groups.ContainsKey($group)) {
            $groups[$group] = [ordered]@{ Group=$group; Cpu=0.0; MiB=0.0; IoMiBs=0.0; Count=0 }
            if ($Intervals) { $groups[$group].PrivateMiB=0.0 }
        }
        $pct = if ($Cores -gt 0 -and $null -ne $row.PercentProcessorTime) { [double]$row.PercentProcessorTime / $Cores }
        $mb = if ($null -ne $row.WorkingSet -and [double]$row.WorkingSet -ge 0 -and [double]$row.WorkingSet -lt [double]::PositiveInfinity) {
            [double]$row.WorkingSet / 1MB
        }
        $io = if ($null -ne $row.IOReadBytesPersec -and $null -ne $row.IOWriteBytesPersec -and
            [double]$row.IOReadBytesPersec -ge 0 -and [double]$row.IOWriteBytesPersec -ge 0) {
            ([double]$row.IOReadBytesPersec + [double]$row.IOWriteBytesPersec) / 1MB
        }
        if ($null -ne $pct -and -not ($pct -ge 0 -and $pct -le 100)) { $pct=$null }
        if ($null -ne $io -and $io -ge [double]::PositiveInfinity) { $io=$null }
        $privateMb=if ($Intervals -and $null -ne $row.WorkingSetPrivate) { [double]$row.WorkingSetPrivate/1MB }
        $family=$null
        if ($IncludeProcesses) {
            $key=$group+'|'+$name
            if (-not $families.ContainsKey($key)) {
                $families.Add($key,[ordered]@{Name=$name;Group=$group;Cpu=0.0;MiB=0.0;IoMiBs=0.0;Count=0})
                if ($Intervals) { $families[$key].PrivateMiB=0.0 }
            }
            $family=$families[$key]
            if (-not $Mac -and $row.PSObject.Properties['IDProcess'] -and $row.IDProcess -eq $PID) { $observer=$pct }
        }
        foreach ($g in $groups[$group],$family) {
            if ($null -eq $g) {continue}
            $g.Count++
            if ($null -ne $pct -and $null -ne $g.Cpu) { $g.Cpu += $pct } else { $g.Cpu = $null }
            if ($null -ne $mb -and $null -ne $g.MiB) { $g.MiB += $mb } else { $g.MiB = $null }
            if ($Intervals) {
                if ($null -ne $privateMb -and $null -ne $g.PrivateMiB) { $g.PrivateMiB+=$privateMb } else { $g.PrivateMiB=$null }
            }
            if ($null -ne $io -and $null -ne $g.IoMiBs) { $g.IoMiBs += $io } else { $g.IoMiBs = $null }
        }
        if ($isEngine) {
            $enginePresent=$true
            if ($null -ne $pct) { $engine = [double]$engine+$pct } else { $engineGap=$true }
        }
        if ($Detail -and $null -ne $pct -and $pct -gt 0) {
            $top += [pscustomobject]@{ Name=$name; Group=$group; Cpu=[Math]::Round($pct,2); MiB=$mb; IoMiBs=$io }
        }
    }
    $members=@($groups.Values)
    if ($IncludeProcesses) { $members+=@($families.Values) }
    foreach ($g in $members) {
        foreach ($k in 'Cpu','MiB','IoMiBs') {
            if ($null -ne $g[$k]) { $g[$k] = [Math]::Round($g[$k],3) }
        }
        if ($Intervals -and $null -ne $g.PrivateMiB) { $g.PrivateMiB=[Math]::Round($g.PrivateMiB,3) }
        if ($g.Cpu -gt 100) { $g.Cpu = $null }
    }
    if ($engineGap) { $engine=$null }
    $av = $groups['Defender']
    $totalRam=$freeRam=$null
    if ($Memory -is [Collections.IDictionary]) {
        $totalRam=Get-ValidCounter $Memory['TotalVisibleMemorySize']
        $freeRam=Get-ValidCounter $Memory['FreePhysicalMemory']
    } elseif ($null -ne $Memory -and $Memory.PSObject.Properties['TotalVisibleMemorySize'] -and $Memory.PSObject.Properties['FreePhysicalMemory']) {
        $totalRam=Get-ValidCounter $Memory.TotalVisibleMemorySize
        $freeRam=Get-ValidCounter $Memory.FreePhysicalMemory
    }
    $sample = [ordered]@{
        AtMs = $AtMs
        Cores = $Cores
        HostCpu = if ($null -ne $Cpu -and $Cpu -ge 0 -and $Cpu -le 100) { [double]$Cpu } else { $null }
        HostRam = if ($totalRam -gt 0 -and $null -ne $freeRam -and $freeRam -le $totalRam) {
            [Math]::Round(100.0 * (1 - $freeRam/$totalRam),2)
        } else { $null }
        EngineCpu = if ($null -ne $engine -and $engine -le 100) { [Math]::Round($engine,3) } else { $null }
        DefenderCpu = if ($av -and $null -ne $engine) { $av.Cpu } else { $null }
        DefenderMiB = if ($av -and $enginePresent) { $av.MiB } else { $null }
        DefenderIoMiBs = if ($av -and $enginePresent) { $av.IoMiBs } else { $null }
    }
    if ($Intervals) { $sample.DefenderPrivateMiB=if ($av -and $enginePresent) { $av.PrivateMiB } }
    if ($Detail) {
        $sample.Groups = @($groups.Values | ForEach-Object { [pscustomobject]$_ } | Sort-Object Group)
        $sample.Top = @($top | Sort-Object Cpu -Descending | Select-Object -First 5)
    }
    if ($IncludeProcesses) {
        $sample.Processes=@($families.Values | ForEach-Object { [pscustomobject]$_ } | Sort-Object Group,Name -CaseSensitive)
        $sample.ObserverCpu=if ($null -ne $observer) { [math]::Round($observer,3) } else { $null }
    }
    [pscustomobject]$sample
}

function Get-MsDefenderResourceSample {
    <#
    .SYNOPSIS
        Read host CPU, memory and Defender process counters. Missing readings stay null.
    #>
    [CmdletBinding()]
    param([switch]$Detail,[switch]$IncludeProcesses)
    if ($IncludeProcesses) { $Detail=$true }
    if ($PSVersionTable['Platform'] -eq 'Unix' -and $IsMacOS) {
        . (Join-Path $PSScriptRoot 'Mac.ps1')
        return Get-MacDefenderSample -Detail:$Detail -IncludeProcesses:$IncludeProcesses
    }
    if ($env:OS -ne 'Windows_NT') { throw 'Resource sampling requires Windows or macOS.' }
    if ($IncludeProcesses) { return Get-WindowsIntervalSample @{} }
    $query = @{ ErrorAction='Stop'; OperationTimeoutSec=5 }
    # Stamp before the queries. Their latency varies, the schedule does not.
    $at = [datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    $cpu = $memory = $processes = $null
    try { $cpu = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -Property PercentProcessorTime @query).PercentProcessorTime } catch { Write-Verbose $_ }
    try { $memory = Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize,FreePhysicalMemory @query } catch { Write-Verbose $_ }
    try {
        $params = @{ ClassName='Win32_PerfFormattedData_PerfProc_Process'; Property=@('Name','PercentProcessorTime','WorkingSet','IOReadBytesPersec','IOWriteBytesPersec') }
        if (-not $Detail) {
            $params.Filter = "Name LIKE 'MsMpEng%' OR Name LIKE 'Mp%' OR Name LIKE 'NisSrv%' OR Name LIKE 'MsSense%' OR Name LIKE 'Sense%' OR Name LIKE 'SecurityHealthService%'"
        }
        $processes = @(Get-CimInstance @params @query)
    } catch { Write-Verbose $_ }
    ConvertTo-DefenderSample -AtMs $at -Cores (Get-DefenderLogicalProcessorCount) -Cpu $cpu -Memory $memory -Processes $processes -Detail:$Detail -IncludeProcesses:$IncludeProcesses
}

# Milliseconds to wait for the next tick on a T0+k*period schedule. After a
# slow read, start at once and return to the schedule at the first tick that
# is more than half a period away, so readings never cluster.
function Get-DefenderSamplerDelay([long]$StartedMs,[long]$ElapsedMs,[long]$PeriodMs) {
    $next=[long][math]::Ceiling($StartedMs/[double]$PeriodMs+0.6)*$PeriodMs
    [int][math]::Max(0,$next-$ElapsedMs)
}

function Start-DefenderSampler {
    param([int]$IntervalSeconds=2, [switch]$Detail, [switch]$IncludeProcesses)
    # The recording cmdlet blocks its caller. Prime the independent sampler before
    # timing and discard samples outside the final successful recording attempt.
    $job = Start-Job -ScriptBlock {
        param($Source,$Interval,$Full,$IncludeFamilies)
        $ErrorActionPreference = 'Stop'
        . $Source
        if ($IncludeFamilies -and $env:OS -eq 'Windows_NT') {
            $state=@{}
            $failures=0
            while ($true) {
                try {
                    Get-WindowsIntervalSample $state $Interval | ConvertTo-Json -Compress -Depth 6
                    $failures=0
                } catch {
                    if (++$failures -ge 3) { throw 'Unable to read three consecutive Windows process intervals.' }
                    $state=@{}
                    Start-Sleep -Milliseconds 250
                }
            }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $period = $Interval*1000L
        while ($true) {
            $started = $clock.ElapsedMilliseconds
            Get-MsDefenderResourceSample -Detail:$Full -IncludeProcesses:$IncludeFamilies | ConvertTo-Json -Compress -Depth 6
            Start-Sleep -Milliseconds (Get-DefenderSamplerDelay $started $clock.ElapsedMilliseconds $period)
        }
    } -ArgumentList (Join-Path $PSScriptRoot 'Resources.ps1'),$IntervalSeconds,([bool]$Detail),([bool]$IncludeProcesses) -ErrorAction Stop
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($job.ChildJobs[0].Output.Count -eq 0 -and $job.State -in 'NotStarted','Running' -and $clock.Elapsed.TotalSeconds -lt 8) {
        Start-Sleep -Milliseconds 100
    }
    return $job
}

function Stop-DefenderSampler {
    param($Job,[long]$StartMs,[long]$EndMs)
    if (-not $Job) { return }
    try {
        Stop-Job -Job $Job -ErrorAction SilentlyContinue
        foreach ($line in @(Receive-Job -Job $Job -ErrorAction SilentlyContinue)) {
            try {
                $sample = ConvertFrom-Json -InputObject $line -ErrorAction Stop
                if ($sample.AtMs -lt $StartMs -or $sample.AtMs -gt $EndMs) { continue }
                if ($sample.PSObject.Properties['CounterElapsedMs']) {
                    $span=$sample.CounterElapsedMs
                    if ($null -eq $span -or $span -le 0 -or $span -gt $sample.AtMs-$StartMs+1.001) { continue }
                }
                $sample
            } catch { Write-Verbose 'Incomplete resource reading omitted.' }
        }
    } finally { Remove-Job -Job $Job -Force -ErrorAction SilentlyContinue }
}

function Get-DefenderResourceSummary {
    param([array]$Samples)
    $out = [ordered]@{ Count=@($Samples | Where-Object { $_ }).Count }
    foreach ($key in 'DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','HostCpu','HostRam') {
        $values = @(foreach ($s in $Samples) {
            $v = Get-Prop $s $key
            if ($v -is [ValueType] -and $v -isnot [bool] -and $v -ge 0 -and [double]$v -lt [double]::PositiveInfinity) { [double]$v }
        })
        $out[$key+'Samples'] = $values.Count
        $stats = $values | Measure-Object -Average -Maximum
        $out[$key+'Mean'] = if ($values.Count) { [Math]::Round($stats.Average,3) }
        $out[$key+'Peak'] = if ($values.Count) { [Math]::Round($stats.Maximum,3) }
    }
    [pscustomobject]$out
}

function Get-DefenderPressure {
    param($Summary,[double]$Seconds,[double]$IntervalSeconds=2,[int]$Cores=0,[double]$MeanCores=1,[double]$PeakCores=2)
    # The first argument selects the Math overload on Windows PowerShell.
    # Preserve fractional periods and apply the gate before display rounding.
    # Defender CPU is a share of the whole machine. With a processor count, the gate
    # also accepts a mean of MeanCores or a peak of PeakCores, so that a few busy
    # cores on a many-core server are not hidden by the machine-wide percentage.
    $expected = [math]::Max(1.0,$Seconds / $IntervalSeconds)
    $ratio = [math]::Min(100.0,100.0*$Summary.DefenderCpuSamples / $expected)
    $coverage = [math]::Round($ratio,1)
    $meanUsed = $peakUsed = $null
    if ($Cores -gt 0) {
        if ($null -ne $Summary.DefenderCpuMean) { $meanUsed = [double]$Summary.DefenderCpuMean * $Cores / 100.0 }
        if ($null -ne $Summary.DefenderCpuPeak) { $peakUsed = [double]$Summary.DefenderCpuPeak * $Cores / 100.0 }
    }
    $state = if ($Summary.DefenderCpuSamples -lt 3 -or $ratio -lt 70) { 'Unknown' }
        elseif ($Summary.DefenderCpuMean -ge 15 -or $Summary.DefenderCpuPeak -ge 30) { 'Elevated' }
        elseif (($null -ne $meanUsed -and $meanUsed -ge $MeanCores) -or ($null -ne $peakUsed -and $peakUsed -ge $PeakCores)) { 'Elevated' }
        else { 'Below threshold' }
    $out = [ordered]@{ Status=$state; CoveragePct=$coverage; CoverageMet=($ratio -ge 70); MeanThreshold=15; PeakThreshold=30; MinimumTargetShare=20; MinimumTargetMs=2000 }
    if ($Cores -gt 0) {
        $out.Cores = $Cores
        $out.MeanThresholdCores = $MeanCores
        $out.PeakThresholdCores = $PeakCores
        $out.DefenderCpuMeanCores = if ($null -ne $meanUsed) { [math]::Round($meanUsed,3) } else { $null }
        $out.DefenderCpuPeakCores = if ($null -ne $peakUsed) { [math]::Round($peakUsed,3) } else { $null }
    }
    [pscustomobject]$out
}

function Test-DefenderGateBlocking {
    # True when an OK verdict would hide held candidates or an unevaluated CPU gate.
    param($Screen,$Pressure)
    $held = @(if ($Screen) { Get-Prop $Screen Held })
    $status = if ($Pressure) { [string](Get-Prop $Pressure Status) } else { 'Unknown' }
    return ($held.Count -gt 0 -or $status -eq 'Unknown')
}

function Get-DefenderGateMessages {
    # Console notes for the CPU gate. Each item has Level (Warn or Info) and Text.
    param($Screen,$Pressure,$Summary,[switch]$SamplingDisabled,[switch]$SamplerFailed,[int]$Limit=10)
    $held = @(if ($Screen) { @(Get-Prop $Screen Held) | Where-Object { $null -ne $_ } })
    $status = if ($Pressure) { [string](Get-Prop $Pressure Status) } else { 'Unknown' }
    $readings = Get-ValidCounter (Get-Prop $Summary DefenderCpuSamples)
    if ($null -eq $readings) { $readings = 0 }
    $out = [Collections.Generic.List[object]]::new()
    $add = { param($Level,$Text) $out.Add([pscustomobject]@{ Level=$Level; Text=$Text }) }
    if ($status -eq 'Unknown') {
        $why = if ($SamplingDisabled) { 'Resource sampling was disabled with -NoResourceSampling.' }
            elseif ($SamplerFailed) { 'The resource sampler could not start.' }
            elseif ($readings -lt 3) { "Only $readings usable Defender CPU reading(s) were collected; at least 3 are needed." }
            else { "Defender CPU readings covered $(Get-Prop $Pressure CoveragePct)% of the recording; at least 70% is needed." }
        & $add 'Warn' "The Defender CPU gate could not be evaluated. $why"
    }
    elseif ($status -eq 'Below threshold') {
        $mean = Get-Prop $Summary DefenderCpuMean
        $peak = Get-Prop $Summary DefenderCpuPeak
        $line = "Defender CPU was below the review threshold: mean $mean%, peak $peak% of the machine"
        $cores = Get-Prop $Pressure Cores
        if ($cores) {
            $line += " ($(Get-Prop $Pressure DefenderCpuMeanCores) core(s) mean, $(Get-Prop $Pressure DefenderCpuPeakCores) core(s) peak on $cores logical processors)"
            $line += ". The gate needs a mean of $(Get-Prop $Pressure MeanThreshold)% or $(Get-Prop $Pressure MeanThresholdCores) core(s), or a peak of $(Get-Prop $Pressure PeakThreshold)% or $(Get-Prop $Pressure PeakThresholdCores) core(s)."
        }
        else { $line += ". The gate needs a mean of $(Get-Prop $Pressure MeanThreshold)% or a peak of $(Get-Prop $Pressure PeakThreshold)%." }
        & $add 'Info' $line
    }
    if ($held.Count) {
        # Scope and measurement checks run first, so count only the items held for the CPU gate.
        $cpuHeld = @($held | Where-Object { [string](Get-Prop $_ Reason) -eq "Defender CPU evidence is $status." }).Count
        if ($status -eq 'Unknown' -and $cpuHeld -eq $held.Count) {
            & $add 'Warn' "$($held.Count) candidate(s) were withheld for lack of CPU evidence. This is not a finding that no change is warranted."
        }
        elseif ($status -eq 'Unknown' -and $cpuHeld -gt 0) {
            & $add 'Warn' "$($held.Count) candidate(s) were held back from review; $cpuHeld for lack of CPU evidence. This is not a finding that no change is warranted."
        }
        else { & $add 'Warn' "$($held.Count) candidate(s) were held back from review:" }
        foreach ($item in ($held | Select-Object -First $Limit)) {
            & $add 'Info' "  - $(Get-Prop $item Item): $(Get-Prop $item Reason)"
        }
        if ($held.Count -gt $Limit) {
            & $add 'Info' "  ... and $($held.Count - $Limit) more in WithheldEvidence in the JSON report."
        }
    }
    $out.ToArray()
}

# A caller can supply the measured status but cannot relax the review floor.
# No pressure, or no status, holds every candidate as an unmeasured run does.
function Resolve-DefenderReviewPressure {
    param($Pressure)
    $floor=Get-DefenderPressure ([pscustomobject]@{DefenderCpuSamples=0}) 0
    if ($null -eq $Pressure) { return $floor }
    $status=[string](Get-Prop $Pressure Status)
    $minimumMs=Get-ValidCounter (Get-Prop $Pressure MinimumTargetMs)
    $minimumShare=Get-ValidCounter (Get-Prop $Pressure MinimumTargetShare) -Percent
    $out=[ordered]@{
        Status=if ([string]::IsNullOrWhiteSpace($status)) { 'Unknown' } else { $status }
        CoveragePct=Get-ValidCounter (Get-Prop $Pressure CoveragePct) -Percent
        CoverageMet=(Get-Prop $Pressure CoverageMet) -eq $true
        MeanThreshold=$floor.MeanThreshold
        PeakThreshold=$floor.PeakThreshold
        MinimumTargetShare=if ($null -ne $minimumShare -and $minimumShare -gt $floor.MinimumTargetShare) { $minimumShare } else { $floor.MinimumTargetShare }
        MinimumTargetMs=if ($null -ne $minimumMs -and $minimumMs -gt $floor.MinimumTargetMs) { $minimumMs } else { $floor.MinimumTargetMs }
    }
    # Keep the per-core reason for the status. A report saved before these fields
    # existed has no processor count and keeps the shape it had.
    $cores=Get-ValidCounter (Get-Prop $Pressure Cores)
    if ($null -ne $cores -and $cores -ge 1 -and $cores -le 65536 -and $cores -eq [math]::Floor($cores)) {
        $out.Cores=[int]$cores
        foreach ($name in 'MeanThresholdCores','PeakThresholdCores') {
            $limit=Get-ValidCounter (Get-Prop $Pressure $name)
            $out[$name]=if ($null -ne $limit -and $limit -gt 0) { $limit } else { $null }
        }
        foreach ($name in 'DefenderCpuMeanCores','DefenderCpuPeakCores') { $out[$name]=Get-ValidCounter (Get-Prop $Pressure $name) }
    }
    [pscustomobject]$out
}

function Select-DefenderReviewCandidates {
    param($Analysis,$Pressure)
    $keep=[Collections.Generic.List[object]]::new()
    $held=[Collections.Generic.List[object]]::new()
    foreach ($item in $Analysis.Suggestions) {
        $basis=Get-Prop $item EvidenceBasis
        $source=Get-Prop $item EvidenceSource
        $ms=Get-ValidCounter (Get-Prop $item EvidenceMs)
        $category=Get-ValidCounter (Get-Prop $item CategoryMs)
        $total=Get-ValidCounter (Get-Prop $item TotalRankedMs)
        $share=Get-ValidCounter (Get-Prop $item RelativeSharePercent) -Percent
        if ($total -gt 0 -and $null -ne $ms) { $share=100.0*$ms/$total }
        $reason = if ($source -and $source -ne 'Observed') { 'The observation is outside the workload scope.' }
            elseif ($null -eq $ms -or $ms -le 0 -or $null -eq $share -or $share -gt 100 -or
                ($null -ne $category -and $ms -gt $category)) { 'No verified measurement for this scope.' }
            elseif ($Pressure.Status -ne 'Elevated') { "Defender CPU evidence is $($Pressure.Status)." }
            elseif ($ms -lt $Pressure.MinimumTargetMs) { "Below $($Pressure.MinimumTargetMs) ms for this scope." }
            elseif ($share -lt $Pressure.MinimumTargetShare) { "Below $($Pressure.MinimumTargetShare)% of this ranked category." }
        if ($reason) {
            $held.Add([pscustomobject]@{
                Item=$item.Value;Reason=$reason;DurationMs=$ms;SharePct=$share;CategoryMs=$category
                TotalRankedMs=$total;EvidenceSource=$source;EvidenceBasis=$basis
            })
        }
        else { $keep.Add($item) }
    }
    [pscustomobject]@{Candidates=$keep.ToArray();Held=$held.ToArray()}
}
