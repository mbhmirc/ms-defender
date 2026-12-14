#Requires -Version 5.1
# Native macOS text, exercised without a running Defender agent.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$checks=[Collections.Generic.List[string]]::new()
function Check-MacCounters([bool]$ok,[string]$title) {
    if (-not $ok) { throw "macOS counter failure for $title" }
    $checks.Add($title)
}
$top=@(
    'Processes: 52 total, 2 running, 50 sleeping, 213 threads'
    'CPU usage: 90% user, 3% sys, 7% idle'
    'PhysMem: 10G used (2G wired, 1G compressor), 6G unused.'
    'Processes: 53 total, 3 running, 50 sleeping, 220 threads'
    'CPU usage: 15.75% user, 2.50% sys, 81.75% idle '
    'PhysMem: 12G used (2700M wired, 2G compressor), 4096M unused.'
)
$t='Mon Dec 14 12:01:02 2026'
$before=@(
    "  101 $t   8:00.01 1024 /opt/mdatp/wdavdaemon_unprivileged"
    "  103 $t  32:59.78 2048 /opt/mdatp/wdavdaemon"
    "  110 $t   0:00.01 512 /Applications/Microsoft Defender.app/Contents/MacOS/Background Worker"
    "  501 $t   2:10.00 4096 /usr/app/Other Tool"
)
$after=@(
    "  101 $t   8:00.65 1024 /opt/mdatp/wdavdaemon_unprivileged"
    "  103 $t  33:00.10 2048 /opt/mdatp/wdavdaemon"
    "  110 $t   0:00.17 512 /Applications/Microsoft Defender.app/Contents/MacOS/Background Worker"
    "  501 $t   2:10.08 4096 /usr/app/Other Tool"
)
$arg=@{TopLines=$top;Before=$before;After=$after;AtMs=1797240123456L;ElapsedMs=1000;Cores=8;Detail=$true}
$normal=ConvertFrom-MsDefenderMacSample @arg
Check-MacCounters ($normal.HostCpu -eq 18.25 -and $normal.HostRam -eq 75) 'second top snapshot for CPU and RAM'
Check-MacCounters ($normal.EngineCpu -eq 12 -and $normal.DefenderCpu -eq 14) 'normalised interval CPU and helper time'
Check-MacCounters ($normal.DefenderMiB -eq 3.5 -and $null -eq $normal.DefenderIoMiBs) 'working set stays separate from unknown I/O'
Check-MacCounters ($normal.AtMs -eq $arg.AtMs -and $normal.Cores -eq 8 -and $normal.CounterSource -ceq 'macOS top / ps') 'identity and timing'
Check-MacCounters ($normal.Top.Count -eq 4 -and $normal.Top[0].Name -eq 'wdavdaemon_unprivileged' -and $normal.Top[0].Cpu -eq 8) 'per-process detail'
Check-MacCounters ($normal.Groups.Count -eq 2 -and ($normal.Groups|Where-Object Group -eq 'Defender').Count -eq 3) 'preserve group identities'
Check-MacCounters ($normal.ProcessGaps -eq 0 -and $normal.ProcessPairs -eq 4 -and $normal.CounterElapsedMs -eq 1000) 'counter provenance'
$arg.Detail=$false
$arg.ElapsedMs=2000
$normal=ConvertFrom-MsDefenderMacSample @arg
Check-MacCounters ($normal.EngineCpu -eq 6 -and $normal.DefenderCpu -eq 7 -and -not $normal.PSObject.Properties['Top']) 'elapsed time is measured independently'
$arg.ElapsedMs=1000
foreach ($case in 'short','noMem','noCpu','oldMem','duplicateMem','duplicateCpu','badIdle','negative','badTotal','incomplete','unrelated','zeroRam','oversize','unknownUnit','noUsed','overflow') {
    $arg.TopLines=$top.Clone()
    $cpu=$ram=$true
    switch ($case) {
        short { $arg.TopLines=$top[0..2];$cpu=$ram=$false }
        noMem { $arg.TopLines=$top[0..4];$ram=$false }
        noCpu { $arg.TopLines=$top[0,1,2,3,5];$cpu=$false }
        oldMem { $arg.TopLines=$top[0,1,2,4];$cpu=$ram=$false }
        duplicateMem { $arg.TopLines+=$top[5];$ram=$false }
        duplicateCpu { $arg.TopLines+=$top[4];$cpu=$false }
        badIdle { $arg.TopLines[4]='CPU usage: 0% user, 0% sys, 105% idle';$cpu=$false }
        negative { $arg.TopLines[4]='CPU usage: 90% user, 13% sys, -3% idle';$cpu=$false }
        badTotal { $arg.TopLines[4]='CPU usage: 8% user, 0% sys, 10% idle';$cpu=$false }
        incomplete { $arg.TopLines+='Processes: 44 total';$cpu=$ram=$false }
        unrelated { $arg.TopLines=@('42% idle','Mem: 3G free');$cpu=$ram=$false }
        zeroRam { $arg.TopLines[5]='PhysMem: 0B used, 0B unused.';$ram=$false }
        oversize { $arg.TopLines[5]='PhysMem: 9000000T used, 2B unused.';$ram=$false }
        unknownUnit { $arg.TopLines[5]='PhysMem: 2Q used, 23G unused.';$ram=$false }
        noUsed { $arg.TopLines[5]='PhysMem: 8G cached, 4G unused.';$ram=$false }
        overflow { $arg.TopLines[5]='PhysMem: '+('8'*1000)+'G used, 4M unused.';$ram=$false }
    }
    $sample=ConvertFrom-MsDefenderMacSample @arg
    Check-MacCounters (($null -ne $sample.HostCpu) -eq $cpu -and ($null -ne $sample.HostRam) -eq $ram -and $sample.EngineCpu -eq 12) "invalid or partial frame $case"
}
$arg.TopLines=$top.Clone()
foreach ($sizes in '768K|262144B','0.75G|256M','3T|1024G','3072M|1G','3B|1B','3|1') {
    $used,$free=$sizes.Split('|')
    $arg.TopLines[5]="PhysMem: $used used (0B wired), $free unused."
    $sample=ConvertFrom-MsDefenderMacSample @arg
    Check-MacCounters ($sample.HostRam -eq 75) "mixed units $sizes"
}
$arg.TopLines=$top
foreach ($case in 'reuse','renamed','reset','invalidTime','zeroTime','duplicateStart','duplicateEnd','impossible','incomplete','overflow','badDate','badRss','case','nonEngine') {
    $arg.Before=$before.Clone()
    $arg.After=$after.Clone()
    $ram=$true
    switch ($case) {
        reuse { $arg.Before[0]=$before[0].Replace('12:01:02','12:00:02') }
        renamed { $arg.Before[0]=$before[0].Replace('/opt/','/bin/') }
        reset { $arg.After[0]=$after[0].Replace('8:00.65','7:59.00') }
        invalidTime { $arg.Before[0]=$before[0].Replace('8:00.01','8:60.00') }
        zeroTime { $arg.After[0]=$after[0].Replace('8:00.65','8:00.01') }
        duplicateStart { $arg.Before+=$before[0] }
        duplicateEnd { $arg.After+=$after[0];$ram=$false }
        impossible { $arg.After[0]=$after[0].Replace('8:00.65','8:09.10') }
        incomplete { $arg.After=$after[1..3] }
        overflow { $arg.Before[0]=$before[0].Replace('8:00.01','99999999999999999999:00.01') }
        badDate { $arg.Before[0]=$before[0].Replace('Dec 14','Dec 38') }
        badRss { $arg.After[0]=$after[0].Replace('1024','-100');$ram=$false }
        case { $arg.Before[0]=$before[0].Replace('/opt/','/OPT/') }
        nonEngine { $arg.After[2]=$after[2].Replace('12:01:02','12:02:02') }
    }
    $sample=ConvertFrom-MsDefenderMacSample @arg
    if ($case -eq 'zeroTime') {Check-MacCounters ($sample.EngineCpu -eq 4 -and $sample.DefenderCpu -eq 6) 'known zero CPU interval'}
    elseif ($case -eq 'nonEngine') {Check-MacCounters ($sample.EngineCpu -eq 12 -and $null -eq $sample.DefenderCpu) 'helper gap independent of engine'}
    else { Check-MacCounters ($null -eq $sample.EngineCpu -and $null -eq $sample.DefenderCpu -and $sample.ProcessGaps -gt 0) "process identity and interval $case" }
    Check-MacCounters (($null -ne $sample.DefenderMiB) -eq $ram -and $sample.HostCpu -eq 18.25) "independent RSS and host $case"
}
$arg.Before=$before[3..3]
$arg.After=$after[3..3]
$sample=ConvertFrom-MsDefenderMacSample @arg
Check-MacCounters ($null -eq $sample.DefenderCpu -and $null -eq $sample.DefenderMiB -and $null -eq $sample.EngineCpu) 'absent engine is unknown'
$arg.Before=@()
$arg.After=@()
$sample=ConvertFrom-MsDefenderMacSample @arg
Check-MacCounters ($null -eq $sample.EngineCpu -and $sample.HostRam -eq 75) 'host data remains useful without ps'
$observers=& (Get-Module MSDefender) {
    param($frame,$beforeRows,$afterRows,$t)
    $start=@($beforeRows)+@("  998 $t 0:00.01 800 /bin/ps","  9980 $t 0:00.01 800 /bin/ps")
    $end=@($afterRows)+@("  999 $t 0:00.01 800 /bin/ps","  9980 $t 0:00.01 800 /bin/ps")
    $first=@(Select-MacProcessLine $start 998)
    $last=@(Select-MacProcessLine $end 999)
    ConvertFrom-MsDefenderMacSample -Before $first -After $last -TopLines $frame -ElapsedMs 1000 -Cores 8 -AtMs 1797240123456L -Detail
} $top $before $after $t
Check-MacCounters ($observers.ProcessPairs -eq 5 -and $observers.ProcessGaps -eq 0 -and
    ($observers.Groups|Where-Object Group -eq Other).Cpu -eq 1) 'omit only the two actual collecting PIDs'
$departed=$before+@("  999 $t 0:00.01 800 /usr/bin/Finished")
$result=ConvertFrom-MsDefenderMacSample -Before $departed -After $after -TopLines $top -Cores 8 -AtMs 1797240123456L -ElapsedMs 1000 -Detail
Check-MacCounters ($result.ProcessGaps -eq 1 -and $null -eq ($result.Groups|Where-Object Group -eq Other).Cpu -and
    $result.EngineCpu -eq 12 -and $result.DefenderCpu -eq 14) 'departed unrelated app affects its own group only'
foreach ($side in 'Before','After') {
    foreach ($order in 'First','Last') {
        $mix=$arg.Clone()
        $mix.Before=$before
        $mix.After=$after
        $mix.Detail=$true
        $bad=" 101 $t   8:00.23 5512 /opt/mdatp/wdavdaemon_unprivileged"
        if ($order -eq 'First') { $mix[$side]=@($bad)+$mix[$side] } else { $mix[$side]+=$bad }
        $result=ConvertFrom-MsDefenderMacSample @mix
        Check-MacCounters ($result.ProcessPairs -eq 3 -and $result.ProcessGaps -gt 0 -and
            -not ($result.Top|Where-Object Name -eq 'wdavdaemon_unprivileged')) "quarantine ambiguous process $side $order"
    }
}
$ambiguous=$after+@("  101 $t   8:61.23 1024 /opt/mdatp/wdavdaemon_unprivileged")
$result=ConvertFrom-MsDefenderMacSample -AtMs 1797240123456L -Cores 8 -TopLines $top -Before $before -After $ambiguous -ElapsedMs 1000 -IncludeProcesses
Check-MacCounters ($result.ProcessPairs -eq 3 -and -not ($result.Processes|Where-Object Name -ceq wdavdaemon_unprivileged) -and
    -not ($result.Top|Where-Object Name -ceq wdavdaemon_unprivileged)) 'duplicate ID cannot be rescued by a malformed duration'
$over=@{
    Before=@(" 100 $t 0:00.00 400 /opt/wdavdaemon"," 101 $t 0:00.00 100 /opt/another")
    After=@(" 100 $t 0:00.90 410 /opt/wdavdaemon"," 101 $t 0:00.90 140 /opt/another")
    Detail=$true;Cores=1;TopLines=$top;AtMs=1797240123456L;ElapsedMs=1000
}
$result=ConvertFrom-MsDefenderMacSample @over
Check-MacCounters ($result.ProcessPairs -eq 0 -and $result.ProcessGaps -eq 2 -and $result.Top.Count -eq 0 -and
    $null -eq $result.EngineCpu -and $null -eq $result.DefenderCpu -and $result.DefenderMiB -gt 0 -and
    $result.HostCpu -eq 18.25) 'combined CPU cannot exceed logical capacity'
$over.After[1]=$over.After[1].Replace('0:00.90','0:00.11')
$result=ConvertFrom-MsDefenderMacSample @over
Check-MacCounters ($result.ProcessPairs -eq 2 -and $result.ProcessGaps -eq 0 -and $result.EngineCpu -eq 90) 'account for centisecond display precision'
$pipeline=& (Get-Module MSDefender) {
    param($frame,$apps)
    $log=[Collections.Generic.List[string]]::new()
    function Read-MacCounterText([string]$Path,[string]$Arguments) {
        $log.Add($Path+' '+$Arguments)
        if ($Path -ceq '/usr/sbin/sysctl') { return '8' }
        if ($Path -ceq '/bin/ps') { return $apps }
        if ($Path -ceq '/usr/bin/top') {
            # Represent elapsed time between the two process snapshots.
            [Threading.Thread]::Sleep(12)
            return $frame
        }
        throw 'Unexpected counter source.'
    }
    $result=Get-MacDefenderSample -Detail
    [pscustomobject]@{Sample=$result;Log=$log.ToArray()}
} $top $after
Check-MacCounters ($pipeline.Log.Count -eq 4 -and $pipeline.Log[0] -ceq '/usr/sbin/sysctl -n hw.logicalcpu' -and
    $pipeline.Log[1] -ceq '/bin/ps -axww -o pid=,lstart=,time=,rss=,comm=' -and $pipeline.Log[1] -ceq $pipeline.Log[3] -and
    $pipeline.Log[2] -ceq '/usr/bin/top -l 2 -n 0 -s 1') 'orchestration with injected native responses'
Check-MacCounters ($pipeline.Sample.HostCpu -eq 18.25 -and $pipeline.Sample.HostRam -eq 75 -and $pipeline.Sample.EngineCpu -eq 0 -and
    $pipeline.Sample.CounterElapsedMs -gt 1 -and $pipeline.Sample.DefenderMiB -eq 3.5) 'capture keeps a valid idle engine'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$folder=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ('mac-'+[guid]::NewGuid().ToString('N')))).FullName
$arg.Before=$before
$arg.After=$after
$arg.Detail=$true
$readings=@(foreach($i in 0..4) {
    $arg.AtMs=1797240123456L+1000L*$i
    $arg.TopLines=$top.Clone()
    if ($i -eq 1) { $arg.TopLines=$top[0..4] }
    $arg.Before=$before.Clone()
    if ($i -eq 2) { $arg.Before[0]=$before[0].Replace('12:01:02','12:00:02') }
    ConvertFrom-MsDefenderMacSample @arg
})
$saved=& (Get-Module MSDefender) {
    param($source,$out)
    $report=New-ResourceReport $source 'Mac-Sample' 1
    Save-DefenderReport $report $out 'MacTrial'
} $readings $folder
[IO.File]::Copy($saved.HtmlReport,(Join-Path $OutputRoot 'mac-counters.html'),$true)
Export-MsDefenderDashboard -ReportPath $saved.JsonReport -OutputPath (Join-Path $OutputRoot 'mac-private.html') -Redact -Force|Out-Null
$redacted=[IO.File]::ReadAllText((Join-Path $OutputRoot 'mac-private.html'))
Check-MacCounters ($redacted -notmatch 'Background Worker|wdavdaemon_unprivileged|Other Tool|Mac-Sample') 'exclude process names from shared output'
$book=Export-MsDefenderWorkbook -ReportPath $saved.JsonReport -OutputPath (Join-Path $folder 'mac.xlsx')
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
try {
    $reader=[IO.StreamReader]::new($zip.GetEntry('xl/workbook.xml').Open())
    try { $names=@(([xml]$reader.ReadToEnd()).workbook.sheets.sheet.name) } finally { $reader.Dispose() }
    $id=[array]::IndexOf($names,'ResourceSamples')+1
    $reader=[IO.StreamReader]::new($zip.GetEntry("xl/worksheets/sheet$id.xml").Open())
    try { $rows=([xml]$reader.ReadToEnd()).worksheet.sheetData.row } finally { $reader.Dispose() }
    $columns=@($rows[0].c | ForEach-Object {$_.is.t.InnerText})
    Check-MacCounters ($columns -contains 'ProcessPairs' -and $columns -contains 'ProcessGaps' -and $columns -contains 'CounterElapsedMs' -and
        $columns -contains 'CounterSource') 'workbook counter provenance'
    $gapRef=$rows[0].c[[array]::IndexOf($columns,'ProcessGaps')].r -replace '1$','4'
    $timeRef=$rows[0].c[[array]::IndexOf($columns,'CounterElapsedMs')].r -replace '1$','2'
    Check-MacCounters (($rows[3].c|Where-Object r -eq $gapRef).v -eq '1' -and
        ($rows[1].c|Where-Object r -eq $timeRef).v -eq '1000') 'workbook preserves process coverage'
} finally { $zip.Dispose() }
Write-Host "[PASS] $($checks.Count) macOS host, interval, identity and counter checks."
