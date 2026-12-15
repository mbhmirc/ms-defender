# Windows raw counters only. No UI messages, performance sessions, kernel
# dumps, scheduled tasks or Defender commands. All identifiers stay local.
function Read-StationHost([switch]$Pagefiles) {
    if ($env:OS -ne 'Windows_NT') {throw 'Workstation sampling requires local Windows counters.'}
    $cpu=Get-CimInstance -ClassName Win32_ComputerSystem -Property NumberOfLogicalProcessors -OperationTimeoutSec 5 -ErrorAction Stop
    $os=Get-CimInstance -ClassName Win32_OperatingSystem -Property BuildNumber,LastBootUpTime,TotalVisibleMemorySize -OperationTimeoutSec 5 -ErrorAction Stop
    $cores=[int]$cpu.NumberOfLogicalProcessors
    if ($cores -lt 1 -or $cores -gt 4096 -or $os.BuildNumber -notmatch '\A[0-9]{1,9}\z' -or
        $os.LastBootUpTime -isnot [datetime] -or !$os.TotalVisibleMemorySize) {
        throw 'Missing processor count, memory size or boot information.'
    }
    $build=[string]$os.BuildNumber
    $version=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name UBR -ErrorAction SilentlyContinue
    if ($version -and $version.UBR -is [int] -and $version.UBR -ge 0) { $build+='.'+[string]$version.UBR }
    $drives='na'
    if ($Pagefiles) {
        try {
            $entries=@(Get-CimInstance -ClassName Win32_PageFileUsage -Property Name,AllocatedBaseSize -OperationTimeoutSec 5 -ErrorAction Stop)
            $parts=@(foreach ($entry in $entries) {
                if ($entry.Name -notmatch '\A[A-Za-z]:\\' -or $null -eq $entry.AllocatedBaseSize) {throw 'Missing drive or size.'}
                $entry.Name.Substring(0,1).ToUpperInvariant()+'='+[string]([uint32]$entry.AllocatedBaseSize)
            })
            $drives=if ($parts.Count) {($parts|Sort-Object) -join '+'} else {'none'}
        } catch {Write-Warning 'Page file sizes were unavailable.'}
    }
    [pscustomobject]@{
        Cores=$cores;Boot=$os.LastBootUpTime.ToUniversalTime();Build=$build
        PhysicalKiB=[uint64]$os.TotalVisibleMemorySize;Pagefiles=$drives
    }
}

function Read-StationFrame {
    $fields='Timestamp_PerfTime','Frequency_PerfTime','Timestamp_Sys100NS','PoolNonpagedBytes','PoolPagedBytes',
        'PoolPagedResidentBytes','StandbyCacheCoreBytes','StandbyCacheNormalPriorityBytes','StandbyCacheReserveBytes',
        'FreeAndZeroPageListBytes','AvailableMBytes','CommittedBytes','CommitLimit','ModifiedPageListBytes',
        'SystemCacheResidentBytes','SystemDriverResidentBytes','SystemCodeResidentBytes','PagesInputPersec','PagesOutputPersec'
    $memory=Get-CimInstance -ClassName Win32_PerfRawData_PerfOS_Memory -Property $fields -OperationTimeoutSec 5 -ErrorAction Stop
    $fields='Name','IDProcess','PercentProcessorTime','TimeStamp_Sys100NS','Timestamp_PerfTime','Frequency_PerfTime',
        'ElapsedTime','WorkingSet','WorkingSetPrivate','IOReadBytesPersec','IOWriteBytesPersec','HandleCount','ThreadCount','PrivateBytes'
    $processes=@(Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property $fields -OperationTimeoutSec 5 -ErrorAction Stop)
    [pscustomobject]@{Memory=$memory;Processes=$processes}
}

function Wait-StationInterval($Clock,$Period) {
    $delay=$Period*1000-$Clock.ElapsedMilliseconds
    if ($delay -gt 0) {Start-Sleep -Milliseconds $delay}
    $Clock.Restart()
}

function Format-StationNumber($Value,[decimal]$Scale=1) {
    if ($null -eq $Value -or $Value -lt 0) {return 'na'}
    [math]::Round(([decimal]$Value/$Scale),6,[MidpointRounding]::AwayFromZero).ToString('0.######',[cultureinfo]::InvariantCulture)
}

function Get-StationPageRate($Before,$After,[decimal]$Seconds) {
    if ($null -eq $Before -or $null -eq $After -or [decimal]$After -lt [decimal]$Before) {return 'na'}
    Format-StationNumber ([decimal]$After-[decimal]$Before) $Seconds
}

function Get-StationClock($Frame) {
    # Memory and PerfProc do not necessarily use the same wall clock. Anchor
    # to the process frame's FILETIME and use the shared performance timer
    # to place memory readings. A negative or large lead means unsound pairing.
    $m=$Frame.Memory
    $p=$Frame.Processes[0]
    $hz=[decimal]$p.Frequency_PerfTime
    if ($hz -le 0 -or $hz -ne [decimal]$m.Frequency_PerfTime -or
        $m.Timestamp_PerfTime -le 0 -or $p.Timestamp_PerfTime -le 0 -or
        $p.Timestamp_Sys100NS -lt 116444736000000000L) {throw 'Expected coherent performance clocks.'}
    $lead=([decimal]$p.Timestamp_PerfTime-[decimal]$m.Timestamp_PerfTime)/$hz
    if ($lead -lt 0 -or $lead -gt 5) {throw 'Memory and process clocks were not within five seconds.'}
    $ts=[long]$p.Timestamp_Sys100NS
    $tick=$ts-[long][math]::Round($lead*10000000)
    [pscustomobject]@{
        ProcessTime=[datetime]::FromFileTimeUtc($ts);MemoryTime=[datetime]::FromFileTimeUtc($tick)
        LeadMs=[math]::Round($lead*1000,4)
        OffsetMs=if ($m.Timestamp_Sys100NS -gt 0) {([decimal]$m.Timestamp_Sys100NS-$tick)/10000}
    }
}

function Get-StationMemoryLine($System,$Before,$After,$Stamp,[decimal]$Elapsed) {
    $m=$After.Memory
    $total=$After.Processes|Where-Object {$_.IDProcess -eq 0 -and $_.Name -eq '_Total'}|Select-Object -First 1
    $culture=[cultureinfo]::InvariantCulture
    $time=$Stamp.MemoryTime
    $values=@(
        $time.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss.fff',$culture)
        Format-StationNumber ($time-$System.Boot).TotalHours
        $System.Boot.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss',$culture)
        $System.Build
        foreach ($field in 'PoolNonpagedBytes','PoolPagedBytes','PoolPagedResidentBytes','StandbyCacheCoreBytes',
            'StandbyCacheNormalPriorityBytes','StandbyCacheReserveBytes','FreeAndZeroPageListBytes') {
            Format-StationNumber $m.$field 1MB
        }
        Format-StationNumber $m.AvailableMBytes
        foreach ($field in 'CommittedBytes','CommitLimit','ModifiedPageListBytes','SystemCacheResidentBytes',
            'SystemDriverResidentBytes','SystemCodeResidentBytes') {
            Format-StationNumber $m.$field 1MB
        }
        Format-StationNumber $total.WorkingSet 1MB
        Format-StationNumber $total.WorkingSetPrivate 1MB
        Format-StationNumber $total.HandleCount
        Format-StationNumber $total.ThreadCount
        Format-StationNumber ($After.Processes.Count-2)
        Get-StationPageRate $Before.Memory.PagesInputPersec $m.PagesInputPersec $Elapsed
        Get-StationPageRate $Before.Memory.PagesOutputPersec $m.PagesOutputPersec $Elapsed
        $System.Pagefiles
    )
    $values -join ','
}

function Get-StationDesktopRows($Rows) {
    # The reserved idle instance identifies the provider format. An underscore
    # and digits can also be part of a program name on a default provider.
    $pidLabels=$null -ne ($Rows|Where-Object {$_.IDProcess -eq 0 -and $_.Name -eq 'Idle_0'}|Select-Object -First 1)
    foreach ($row in $Rows) {
        if (!$row.IDProcess) {continue}
        if ($pidLabels) {
            if ($row.Name -eq ('dwm_'+$row.IDProcess)) {$row}
        } elseif ($row.Name -match '\Adwm(?:#[0-9]+)?\z') { $row }
    }
}

function Add-StationDesktop($Files,$Identities,$System,$Before,$After,$Stamp,$Sample) {
    $culture=[cultureinfo]::InvariantCulture
    $time=$Stamp.ProcessTime
    $previous=@{}
    foreach ($item in (Get-StationDesktopRows $Before.Processes)) { $previous[[uint32]$item.IDProcess]=$item }
    foreach ($row in (Get-StationDesktopRows $After.Processes)) {
        $id=[uint32]$row.IDProcess
        $start=[long]$row.ElapsedTime
        if ($start -le 0 -or $start -gt $time.ToFileTimeUtc()) {continue}
        $birth=[datetime]::FromFileTimeUtc($start)
        if ($birth -lt $System.Boot.AddSeconds(-1)) {continue}
        $cpu='na'
        $old=$previous[$id]
        if ($old -and $old.ElapsedTime -eq $start -and
            $null -ne $old.PercentProcessorTime -and $null -ne $row.PercentProcessorTime) {
            $delta=[decimal]$row.PercentProcessorTime-[decimal]$old.PercentProcessorTime
            $interval=[decimal]$row.Timestamp_Sys100NS-[decimal]$old.Timestamp_Sys100NS
            if ($delta -ge 0 -and $interval -gt 0 -and $delta -le $interval*$System.Cores -and $Sample.ProcessPairs -gt 0) {
                $cpu=Format-StationNumber (100*$delta) $interval
            }
        }
        $lifetime=[string]$id+'-'+[string]$start
        if (!$Identities.ContainsKey($lifetime)) {
            if ($Files.Count -ge 32) {throw 'Too many desktop process lifetimes.'}
            # Keep raw birth ticks in memory only. Rounded uptime cannot
            # distinguish quick restarts where the new uptime is greater.
            $key='desktop-'+$id+'-'+$Files.Count
            $Identities[$lifetime]=$key
            $Files[$key]=[Collections.Generic.List[string]]::new()
            $Files[$key].Add([DefenderEvidence.WorkstationStudy]::Header('Desktop'))
        }
        $key=$Identities[$lifetime]
        # The sampler reads no windows or GPU engines. Leave those cells empty.
        $values=@(
            $time.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss.fff',$culture)
            [string]$id
            Format-StationNumber ($time-$birth).TotalHours
            Format-StationNumber ($time-$System.Boot).TotalHours
            $cpu
            foreach($i in 5..11) {''}
            Format-StationNumber $row.PrivateBytes 1MB
            ''
            ''
            Format-StationNumber $row.HandleCount
            Format-StationNumber $row.ThreadCount
            foreach($i in 17..21) {''}
        )
        $Files[$key].Add(($values -join ','))
    }
}

function Write-StationText([string]$Name,[string]$Text) {
    $target=Resolve-PrivateEvidenceFile $Name -OutsideCheckout
    $stream=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        $data=[Text.UTF8Encoding]::new($false,$true).GetBytes($Text)
        $stream.Write($data,0,$data.Length)
    } finally { $stream.Dispose() }
    $target
}

function New-StationHistory([array]$Samples,[int]$Period) {
    $data=New-ResourceReport $Samples 'Local workstation' $Period
    # The first reading also covers an interval after the primer. Delays
    # reduce coverage, while a short query never cancels a missing sample.
    [decimal]$elapsed=0
    foreach ($row in $Samples) { $elapsed+=[math]::Max([decimal]$row.CounterElapsedMs,[decimal](1000*$Period)) }
    $data.ResourcePressure=Get-DefenderPressure $data.ResourceSummary ([double]($elapsed/1000)) $Period
    $data.ReportMetadata.Kind='WorkstationHistory'
    $data
}

function Get-StationReviewJson($Data) {
    $props=$Data.ReportMetadata
    $summary=[ordered]@{
        RecordDuration=$props.RecordDuration;GeneratedAt=$props.GeneratedAt
        ResourceSummary=$Data.ResourceSummary;ResourceActivity=$Data.ResourceActivity
        ResourcePressure=$Data.ResourcePressure
    }
    ConvertTo-Json -InputObject $summary -Depth 10 -Compress
}

function Measure-MsDefenderWorkstation {
    <#
    .SYNOPSIS
        Record a bounded local Windows memory series and a matching resource history.
    .DESCRIPTION
        Reads raw process and memory counters. Saves a private memory CSV, timing
        record and two offline reports. Sample count excludes one primer. No
        trace, service, task, window probe or Defender setting is requested.
    .PARAMETER IncludeProcesses
        Retain process names and family totals in the companion resource history.
        Only aggregate resource and Defender counters are retained by default.
    .PARAMETER IncludeDesktop
        Also save one sparse desktop series per observed dwm process ID.
        Fields without direct counter data, including UI probes, stay empty.
    .PARAMETER IncludeWorkbook
        Write an additional private workbook covering both reports.
    .PARAMETER IncludePagefiles
        Save the initial page file drive letters and capacities for this run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(2,600)][int]$Samples=6,
        [ValidateRange(1,300)][int]$IntervalSeconds=2,
        [ValidateRange(1,16777216)][int]$AvailableWarningMiB=1024,
        [ValidateRange(1,100)][int]$CommitWarningPercent=90,
        [switch]$IncludeDesktop,
        [switch]$IncludePagefiles,
        [switch]$IncludeProcesses,
        [switch]$IncludeWorkbook
    )
    $ErrorActionPreference='Stop'
    $folder=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    Initialize-DefenderCounterReader WindowsInterval
    $systemInfo=Read-StationHost -Pagefiles:$IncludePagefiles
    $history=[Collections.Generic.List[object]]::new()
    $frames=[Collections.Generic.List[object]]::new()
    $files=[ordered]@{memory=[Collections.Generic.List[string]]::new()}
    $files.memory.Add([DefenderEvidence.WorkstationStudy]::Header('Memory'))
    $before=Read-StationFrame
    $previousClock=Get-StationClock $before
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $detailRows=0
    $identities=@{}
    for ($i=1;$i -le $Samples;$i++) {
        Wait-StationInterval $timer $IntervalSeconds
        $after=Read-StationFrame
        $stamp=Get-StationClock $after
        $m=$after.Memory
        $hz=[decimal]$m.Frequency_PerfTime
        $elapsed=([decimal]$m.Timestamp_PerfTime-[decimal]$before.Memory.Timestamp_PerfTime)/$hz
        if ($hz -ne [decimal]$before.Memory.Frequency_PerfTime -or $elapsed -lt 0.001 -or $elapsed -gt 3600) {
            throw 'Memory clock did not advance coherently.'
        }
        if ($m.Timestamp_PerfTime -le $before.Processes[0].Timestamp_PerfTime) {
            throw 'Memory and process clock intervals did not overlap. Increase the interval.'
        }
        $memory=@{
            TotalVisibleMemorySize=$systemInfo.PhysicalKiB
            FreePhysicalMemory=if ($null -ne $m.AvailableMBytes) { [uint64]$m.AvailableMBytes*1024 }
        }
        $sample=ConvertFrom-MsDefenderWindowsSample -Before $before.Processes -After $after.Processes -Cores $systemInfo.Cores -Observer $PID -Memory $memory -IncludeProcesses:$IncludeProcesses
        if ($IncludeProcesses) {
            $detailRows+=$sample.Processes.Count
            if ($detailRows -gt 100000) {throw 'Process history exceeds 100,000 rows. Use fewer samples or omit process detail.'}
        }
        $files.memory.Add((Get-StationMemoryLine $systemInfo $before $after $stamp $elapsed))
        if ($IncludeDesktop) {Add-StationDesktop $files $identities $systemInfo $before $after $stamp $sample}
        # Use the original 100 ns ticks. Casting a binary duration to decimal
        # can retain additional digits and invalidate an otherwise exact pair.
        $sample.CounterElapsedMs=([decimal]$after.Processes[0].Timestamp_Sys100NS-
            [decimal]$before.Processes[0].Timestamp_Sys100NS)/10000
        $history.Add($sample)
        $procMs=1000*([decimal]$after.Processes[0].Timestamp_PerfTime-[decimal]$before.Processes[0].Timestamp_PerfTime)/$hz
        $procMs=[math]::Round($procMs,4)
        $frames.Add([pscustomobject]@{
            Record=$i;ProcessAtMs=$sample.AtMs;ProcessElapsedMs=$sample.CounterElapsedMs
            MemoryAtMs=([datetimeoffset]$stamp.MemoryTime).ToUnixTimeMilliseconds()
            MemoryOffsetMinutes=[int][TimeZoneInfo]::Local.GetUtcOffset($stamp.MemoryTime).TotalMinutes
            MemoryElapsedMs=[math]::Round($elapsed*1000,4)
            ProcessPerformanceMs=$procMs
            ProcessClockDriftMs=[math]::Round(([decimal]$sample.CounterElapsedMs-$procMs),4)
            MemoryLeadBeforeMs=$previousClock.LeadMs
            MemoryLeadMs=$stamp.LeadMs;MemoryClockOffsetMs=$stamp.OffsetMs
        })
        $previousClock=$stamp
        $before=$after
    }
    $end=Read-StationHost -Pagefiles:$IncludePagefiles
    if ($end.Boot -ne $systemInfo.Boot -or $end.Cores -ne $systemInfo.Cores -or $end.Build -ne $systemInfo.Build -or
        $end.PhysicalKiB -ne $systemInfo.PhysicalKiB -or $end.Pagefiles -cne $systemInfo.Pagefiles) {
        throw 'Workstation capacity, build or boot changed during capture. Record a new series.'
    }
    if ($IncludeDesktop -and $files.Count -eq 1) {Write-Warning 'No stable desktop process clock was available.'}
    $resource=New-StationHistory $history.ToArray() $IntervalSeconds
    $resource.ReportMetadata|Add-Member NoteProperty PrivateOutput $true
    $resource.ReportMetadata|Add-Member NoteProperty LogicalProcessors $systemInfo.Cores
    $output=Resolve-ValidationOutput (Join-Path $folder ('station_'+[guid]::NewGuid().ToString('N'))) $script:RepositoryRoot
    $null=[IO.Directory]::CreateDirectory($output)
    $sources=@(foreach ($key in $files.Keys) {
        $body=[string]::Join([environment]::NewLine,$files[$key].ToArray())+[environment]::NewLine
        Write-StationText (Join-Path $output ($key+'.csv')) $body
    })
    $main=Import-MsDefenderWorkstation -Path $sources -LogicalProcessors $systemInfo.Cores -OutputPath $output -AvailableWarningMiB $AvailableWarningMiB -CommitWarningPercent $CommitWarningPercent
    $memoryHash=(Get-FileHash -LiteralPath $sources[0] -Algorithm SHA256).Hash
    $workstation=Read-DefenderReport $main.JsonReport
    if ($workstation.Workstation.Sources[0].Sha256 -cne $memoryHash) {throw 'Memory CSV changed during import.'}
    $resource|Add-Member NoteProperty StationTiming ([pscustomobject]@{
        Version=1;MemorySha256=$memoryHash;ProcessDetails=[bool]$IncludeProcesses;Frames=$frames.ToArray()
    })
    $run=Save-DefenderReport $resource $output 'DefenderPerf_Resources' -Compact -PrivateOutput
    $both=@($run.JsonReport,$main.JsonReport)
    $combined=Export-MsDefenderDashboard -ReportPath $both -OutputPath (Join-Path $output 'workstation.html')
    $book=$null
    if ($IncludeWorkbook) {
        $book=Export-MsDefenderWorkbook -ReportPath $both -OutputPath (Join-Path $output 'workstation.xlsx')
    }
    $timing=[ordered]@{
        Version=1;IntervalSeconds=$IntervalSeconds;LogicalProcessors=$systemInfo.Cores;MemorySha256=$memoryHash
        WorkstationSha256=(Get-FileHash -LiteralPath $main.JsonReport -Algorithm SHA256).Hash
        HistorySha256=(Get-FileHash -LiteralPath $run.JsonReport -Algorithm SHA256).Hash
        Frames=$frames.ToArray()
    }
    $receipt=Write-StationText (Join-Path $output 'timing.json') (ConvertTo-Json -InputObject $timing -Depth 6)
    [pscustomobject]@{
        Samples=$frames.Count;Sources=$sources;JsonReport=$main.JsonReport;HtmlReport=$main.HtmlReport
        HistoryJson=$run.JsonReport;HistoryHtml=$run.HtmlReport;TimingJson=$receipt
        CombinedHtml=$combined.FullName;Workbook=if ($book) {$book.FullName}
    }
}
