. (Join-Path $PSScriptRoot 'ProcessorCount.ps1')
# Process times are CPU time, including work unrelated to stream requests.
# Keep process identity and the absolute counters inside the sampling code.
function Get-EngineClock {
    param([switch]$UseCim)
    $processes=@()
    if (-not $UseCim) {
        try {
            $processes=@([Diagnostics.Process]::GetProcessesByName('MsMpEng'))
            if ($processes.Count -ne 1) { return }
            $p=$processes[0]
            $point=[pscustomobject]@{
                Pid=$p.Id;Created=$p.StartTime.ToUniversalTime().Ticks
                Kernel=$p.PrivilegedProcessorTime.Ticks;User=$p.UserProcessorTime.Ticks
                AtMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds();Clock=[Diagnostics.Stopwatch]::GetTimestamp()
                Cores=(Get-DefenderLogicalProcessorCount);Source='Process'
            }
            if (-not $p.HasExited) { return $point }
            return
        } catch { Write-Verbose 'Process counters unavailable. Trying local CIM.' }
        finally { foreach ($p in $processes) { $p.Dispose() } }
    }
    try {
        $rows=@(Get-CimInstance Win32_Process -Filter "Name='MsMpEng.exe'" -Property ProcessId,CreationDate,KernelModeTime,UserModeTime -OperationTimeoutSec 3 -ErrorAction Stop)
        if ($rows.Count -ne 1) { return }
        $p=$rows[0]
        if ($null -eq $p.KernelModeTime -or $null -eq $p.UserModeTime -or -not $p.CreationDate -or -not $p.ProcessId) { return }
        [pscustomobject]@{
            Pid=$p.ProcessId;Created=$p.CreationDate.ToUniversalTime().Ticks
            Kernel=[long]$p.KernelModeTime;User=[long]$p.UserModeTime
            AtMs=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds();Clock=[Diagnostics.Stopwatch]::GetTimestamp()
            Cores=(Get-DefenderLogicalProcessorCount);Source='CIM'
        }
    } catch { Write-Verbose 'Local CIM process times unavailable.' }
}

function Get-EngineTimeDifference {
    param($First,$Last)
    $v=[ordered]@{
        Status='Unavailable';Source=$null;Cores=$null;SpanMs=$null
        KernelMs=$null;UserMs=$null;TotalMs=$null;HostPercent=$null
    }
    if ($null -eq $First -or $null -eq $Last) { return [pscustomobject]$v }
    $v.Status=if ($First.Source -ne $Last.Source) { 'SourceChanged' }
    elseif ($First.Pid -ne $Last.Pid -or $First.Created -ne $Last.Created) { 'ProcessChanged' }
    elseif ($First.Cores -ne $Last.Cores -or $First.Cores -lt 1) { 'CapacityChanged' }
    elseif ($Last.Clock -le $First.Clock) { 'ClockUnavailable' }
    elseif ($null -eq $First.Kernel -or $null -eq $First.User -or $null -eq $Last.Kernel -or $null -eq $Last.User) { 'Unavailable' }
    elseif ($Last.Kernel -lt $First.Kernel -or $Last.User -lt $First.User) { 'CounterReset' }
    else { 'Measured' }
    if ($v.Status -eq 'Measured') {
        $v.Source=$Last.Source
        $v.Cores=$Last.Cores
        $v.SpanMs=1000.0*($Last.Clock-$First.Clock)/[Diagnostics.Stopwatch]::Frequency
        $v.KernelMs=($Last.Kernel-$First.Kernel)/10000.0
        $v.UserMs=($Last.User-$First.User)/10000.0
        $v.TotalMs=$v.KernelMs+$v.UserMs
        $v.HostPercent=100.0*$v.TotalMs/($v.SpanMs*$v.Cores)
    }
    [pscustomobject]$v
}

function Watch-MsDefenderEngineTime {
    <#
    .SYNOPSIS
        Read Windows Defender engine process times without starting ETW.
    .DESCRIPTION
        Returns one object per interval. KernelMs and UserMs measure processor
        time for the whole engine. HostPercent divides the total by elapsed
        time and the logical processor count visible to PowerShell. A gap,
        restart or counter reset yields an explicit status and null values.
    .PARAMETER Chart
        Print a compact console meter instead of pipeline objects.
    #>
    [CmdletBinding()]
    param(
        [ValidateRange(1,86400)][int]$DurationSeconds=60,
        [ValidateRange(100,60000)][int]$IntervalMilliseconds=1000,
        [switch]$Chart
    )
    if ($env:OS -ne 'Windows_NT') {throw 'Engine process times require Windows.'}
    $prior=Get-EngineClock
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $limit=$DurationSeconds*1000
    while ($clock.ElapsedMilliseconds -lt $limit) {
        $left=$limit-$clock.ElapsedMilliseconds
        if ($left -lt 1) { break }
        Start-Sleep -Milliseconds ([int][math]::Min([long]$IntervalMilliseconds,$left))
        $last=Get-EngineClock -UseCim:($null -ne $prior -and $prior.Source -eq 'CIM')
        $delta=Get-EngineTimeDifference $prior $last
        $prior=$last
        if (-not $Chart) { $delta }
        elseif ($delta.Status -ne 'Measured') { Write-Host ('MsMpEng  '+$delta.Status) }
        else {
            $bar=('#'*[int][math]::Min(20,[math]::Round($delta.HostPercent/5))).PadRight(20)
            Write-Host ('MsMpEng [{0}] {1,6:N2}%   kernel {2,8:N2} ms   user {3,8:N2} ms   total {4,8:N2} ms' -f
                $bar,$delta.HostPercent,$delta.KernelMs,$delta.UserMs,$delta.TotalMs)
        }
    }
}
