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
    ConvertTo-DefenderSample -AtMs ([datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()) -Cores ([Environment]::ProcessorCount) -Cpu $cpu -Memory $memory -Processes $processes -Detail:$Detail -IncludeProcesses:$IncludeProcesses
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
        while ($true) {
            $clock = [Diagnostics.Stopwatch]::StartNew()
            Get-MsDefenderResourceSample -Detail:$Full -IncludeProcesses:$IncludeFamilies | ConvertTo-Json -Compress -Depth 6
            Start-Sleep -Milliseconds ([math]::Max(50, $Interval*1000 - [int]$clock.ElapsedMilliseconds))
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
    param($Summary,[double]$Seconds,[double]$IntervalSeconds=2)
    # The first argument selects the Math overload on Windows PowerShell.
    # Preserve fractional periods and apply the gate before display rounding.
    $expected = [math]::Max(1.0,$Seconds / $IntervalSeconds)
    $ratio = [math]::Min(100.0,100.0*$Summary.DefenderCpuSamples / $expected)
    $coverage = [math]::Round($ratio,1)
    $state = if ($Summary.DefenderCpuSamples -lt 3 -or $ratio -lt 70) { 'Unknown' }
        elseif ($Summary.DefenderCpuMean -ge 15 -or $Summary.DefenderCpuPeak -ge 30) { 'Elevated' }
        else { 'Below threshold' }
    [pscustomobject]@{ Status=$state; CoveragePct=$coverage; CoverageMet=($ratio -ge 70); MeanThreshold=15; PeakThreshold=30; MinimumTargetShare=20; MinimumTargetMs=2000 }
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
    [pscustomobject]@{
        Status=if ([string]::IsNullOrWhiteSpace($status)) { 'Unknown' } else { $status }
        CoveragePct=Get-ValidCounter (Get-Prop $Pressure CoveragePct) -Percent
        CoverageMet=(Get-Prop $Pressure CoverageMet) -eq $true
        MeanThreshold=$floor.MeanThreshold
        PeakThreshold=$floor.PeakThreshold
        MinimumTargetShare=if ($null -ne $minimumShare -and $minimumShare -gt $floor.MinimumTargetShare) { $minimumShare } else { $floor.MinimumTargetShare }
        MinimumTargetMs=if ($null -ne $minimumMs -and $minimumMs -gt $floor.MinimumTargetMs) { $minimumMs } else { $floor.MinimumTargetMs }
    }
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
