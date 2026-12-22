. (Join-Path $PSScriptRoot 'ProcessorCount.ps1')
. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function Initialize-DefenderCounterReader {
    param([ValidateSet('FleetResources','WindowsInterval','BuildCosts')][string]$Name)
    $file=Join-Path $PSScriptRoot "$Name.cs"
    if (Test-DefenderReaderLoaded "DefenderEvidence.$Name" $Name $file) { return }
    $code=[IO.File]::ReadAllText($file)+(Get-DefenderReaderStamp $Name $file)
    if ($PSVersionTable.PSVersion.Major -ge 7) {
        Add-Type -TypeDefinition $code -CompilerOptions '/optimize+' -ErrorAction Stop
    } else {
        $parameters=[System.CodeDom.Compiler.CompilerParameters]::new()
        $parameters.GenerateInMemory=$true
        $parameters.CompilerOptions='/optimize+'
        $parameters.ReferencedAssemblies.AddRange([string[]]@('System.dll','System.Core.dll',[Management.Automation.PSObject].Assembly.Location))
        Add-Type -TypeDefinition $code -CompilerParameters $parameters -ErrorAction Stop
    }
}

# Windows raw counters share an end clock. The previous frame lives
# only in the calling sampler. Raw IDs and counters are never journaled.
function ConvertFrom-MsDefenderWindowsSample {
    <#
    .SYNOPSIS
        Derive a reading from two Win32_PerfRawData_PerfProc_Process frames.
        Supply all instances including _Total and Idle, without relabelling.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Before,
        [Parameter(Mandatory)][object[]]$After,
        [Parameter(Mandatory)][ValidateRange(1,65536)][int]$Cores,
        [ValidateRange(0,4294967295)][long]$Observer=0,
        $Memory,
        [switch]$Detail,
        [switch]$IncludeProcesses
    )
    Initialize-DefenderCounterReader WindowsInterval
    $v=[DefenderEvidence.WindowsInterval]::Measure($Before,$After,$Cores,$Observer)
    $sample=ConvertTo-DefenderSample -AtMs $v.AtMs -Cores $Cores -Cpu $v.HostCpu -Memory $Memory -Processes $v.Processes.ToArray() -IncludeProcesses:$IncludeProcesses -Detail:$Detail -Intervals
    if ($IncludeProcesses -and $null -ne $v.ObserverCpu) { $sample.ObserverCpu=[math]::Round($v.ObserverCpu,3) }
    if ($v.Departed.Count) {
        $lost=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($name in $v.Departed) {
            $null=$lost.Add((Get-DefenderProcessGroup $name))
            if ($name -eq 'MsMpEng') { $sample.EngineCpu=$null }
        }
        if ($lost.Contains('Defender')) { $sample.DefenderCpu=$null;$sample.DefenderIoMiBs=$null }
        if ($Detail -or $IncludeProcesses) {
            foreach ($group in $sample.Groups) {
                if ($lost.Contains($group.Group)) { $group.Cpu=$null;$group.IoMiBs=$null }
            }
        }
        if ($IncludeProcesses) {
            foreach ($family in $sample.Processes) {
                if ($v.Departed.Contains($family.Name)) { $family.Cpu=$null;$family.IoMiBs=$null }
            }
        }
    }
    $sample | Add-Member NoteProperty CounterSource 'Windows process deltas'
    foreach ($k in 'CounterElapsedMs','ProcessPairs','ProcessGaps','InstanceStarts','InstanceStops','ReusedIds','CpuResets','IoResets','CpuConflict','UnassignedCpu') {
        $sample.PSObject.Properties.Add([Management.Automation.PSNoteProperty]::new($k,$v.$k))
    }
    $sample
}

function Read-WindowsProcessFrame {
    $fields='Name','IDProcess','PercentProcessorTime','TimeStamp_Sys100NS','Timestamp_PerfTime','Frequency_PerfTime',
        'ElapsedTime','WorkingSet','WorkingSetPrivate','IOReadBytesPersec','IOWriteBytesPersec'
    Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property $fields -OperationTimeoutSec 5 -ErrorAction Stop
}

function Get-WindowsIntervalSample([hashtable]$State,[int]$Period=1,[int]$Cores=(Get-DefenderLogicalProcessorCount)) {
    $ErrorActionPreference='Stop'
    Initialize-DefenderCounterReader WindowsInterval
    if (-not $State.ContainsKey('Rows') -or -not $State.Rows) {
        $State.Clock=[Diagnostics.Stopwatch]::StartNew()
        $State.Rows=@(Read-WindowsProcessFrame)
        # A single second primes even a slow-cadence background watcher.
        $State.Clock.Restart()
        $Period=1
    }
    $delay=$Period*1000-$State.Clock.ElapsedMilliseconds
    if ($delay -gt 0) { Start-Sleep -Milliseconds $delay }
    $State.Clock.Restart()
    $previous=$State.Rows
    $State.Rows=@(Read-WindowsProcessFrame)
    $memory=$null
    try { $memory=Get-CimInstance Win32_OperatingSystem -Property TotalVisibleMemorySize,FreePhysicalMemory -OperationTimeoutSec 5 -ErrorAction Stop }
    catch { Write-Verbose 'The host memory counter is unavailable.' }
    ConvertFrom-MsDefenderWindowsSample -Before $previous -After $State.Rows -Cores $Cores -Observer $PID -Memory $memory -IncludeProcesses
}
