# macOS ps provides CPU per logical core and RSS in KiB. No changes to mdatp.
function ConvertFrom-MacProcessSample {
    param([string[]]$Lines,[int]$Cores,[long]$AtMs,[switch]$Detail)
    $processes=@(foreach ($line in $Lines) {
        if ($line -notmatch '^\s*(\d+(?:[.,]\d+)?)\s+(\d+)\s+(.+)$') { continue }
        $cpu=[double]::Parse($Matches[1].Replace(',','.'),[cultureinfo]::InvariantCulture)
        $size=[double]$Matches[2]*1KB
        $name=($Matches[3].Trim() -split '/')[-1]
        [pscustomobject]@{Name=$name;PercentProcessorTime=$cpu;WorkingSet=$size;IOReadBytesPersec=$null;IOWriteBytesPersec=$null}
    })
    if (-not $processes.Count) { throw 'No readable macOS process statistics.' }
    $total=($processes | Measure-Object PercentProcessorTime -Sum).Sum
    $sample=ConvertTo-DefenderSample -AtMs $AtMs -Cores $Cores -Cpu ($total/$Cores) -Memory $null -Processes $processes -Detail:$Detail -Mac
    $sample
}

# macOS top reports a process-count header for each sample. Reading
# individual fields from different snapshots can create a false pair.
function ConvertFrom-MacTopFrame([string[]]$Lines) {
    $frames=$cpuRows=$memoryRows=0
    $cpu=$memory=$null
    foreach ($row in $Lines) {
        if ([string]::IsNullOrWhiteSpace($row)) {continue}
        $line=$row.Trim()
        if ($line.StartsWith('Processes:',[StringComparison]::Ordinal)) {
            $frames++
            $cpuRows=$memoryRows=0
            $cpu=$memory=$null
            $header=$line -cmatch '^Processes:\s+[0-9]{1,9} total(?:,.*)?$'
            continue
        }
        if ($frames -lt 2 -or -not $header -or $line.Length -gt 1024) {continue}
        if ($line.StartsWith('CPU usage:',[StringComparison]::Ordinal)) {
            $cpuRows++
            $p='([0-9]{1,3}(?:\.[0-9]{1,3})?)%'
            if ($line -cmatch ('^CPU usage:\s+'+$p+' user,\s+'+$p+' sys,\s+'+$p+' idle\.?$')) {
                $user=[double]$Matches[1]
                $system=[double]$Matches[2]
                $idle=[double]$Matches[3]
                if ($user -le 100 -and $system -le 100 -and $idle -le 100 -and [math]::Abs($user+$system+$idle-100) -le 1.5) {
                    $cpu=[math]::Round(100-$idle,3)
                }
            }
        } elseif ($line.StartsWith('PhysMem:',[StringComparison]::Ordinal)) {
            $memoryRows++
            $size='([0-9]{1,16}(?:\.[0-9]{1,6})?)([BKMGTP]?)'
            if ($line -cmatch ('^PhysMem:\s+'+$size+' used(?:\s+\([^()]*\))?,\s+'+$size+' unused\.?$')) {
                $scale=@{''=1.0;B=1.0;K=1KB;M=1MB;G=1GB;T=1TB;P=1125899906842624.0}
                $used=[double]$Matches[1]*$scale[$Matches[2]]
                $free=[double]$Matches[3]*$scale[$Matches[4]]
                if ($used+$free -gt 0 -and $used+$free -le 9007199254740991L) {
                    $memory=[pscustomobject]@{TotalVisibleMemorySize=$used+$free;FreePhysicalMemory=$free}
                }
            }
        }
    }
    [pscustomobject]@{
        Cpu=if ($cpuRows -eq 1) { $cpu } else { $null }
        Memory=if ($memoryRows -eq 1) { $memory } else { $null }
    }
}

# Parse English ps -axww -o pid=,lstart=,time=,rss=,comm=.
# Use the full executable for identity, retaining only its leaf for detail.
function Read-MacIntervalProcesses([string[]]$Lines) {
    $table=@{}
    $malformed=0
    $seen=[Collections.Generic.HashSet[int]]::new()
    $pattern='^\s*([0-9]{1,9})\s+([A-Za-z]{3}\s+[A-Za-z]{3}\s+[0-9]{1,2}\s+[0-9]{2}:[0-9]{2}:[0-9]{2}\s+[0-9]{4})\s+'+
        '([0-9]{1,10}):([0-5][0-9])\.([0-9]{2})\s+([0-9]{1,13})\s+([^\x00-\x1f]+)$'
    foreach ($line in $Lines) {
        if ([string]::IsNullOrWhiteSpace($line)) {continue}
        if ($line -cnotmatch '^\s*([0-9]{1,9})(?:\s|$)') { $malformed++;continue }
        $id=[int]$Matches[1]
        if (-not $seen.Add($id)) {
            $table.Remove($id)
            $malformed++
            continue
        }
        if ($line.Length -gt 32768 -or $line -cnotmatch $pattern) { $malformed++;continue }
        $stamp=$Matches[2] -replace '\s+',' '
        $date=[datetime]::MinValue
        if (-not [datetime]::TryParseExact($stamp,'ddd MMM d HH:mm:ss yyyy',[cultureinfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$date) -or
            [long]$Matches[6] -gt 8796093022207L) { $malformed++;continue }
        $exe=$Matches[7]
        $name=$exe.Substring($exe.LastIndexOf('/')+1)
        if ([string]::IsNullOrWhiteSpace($name)) { $malformed++;continue }
        $elapsed=[long]$Matches[3]*60000L+[long]$Matches[4]*1000L+[long]$Matches[5]*10L
        $ram=[long]$Matches[6]*1024L
        $engine=$name -cin 'wdavdaemon','wdavdaemon_unprivileged'
        $component=$engine -or $name -cmatch '^(?:wdavdaemon(?:_.*)?|telemetryd_v[0-9]+|com\.microsoft\.wdav(?:\..+)?|mdatp)$' -or
            $exe -cmatch '/(?:Microsoft/Defender|Microsoft Defender\.app)/'
        $table[$id]=[pscustomobject]@{Start=$date;Path=$exe;Name=$name;CpuMs=$elapsed;Bytes=$ram;Component=$component;Engine=$engine}
    }
    [pscustomobject]@{Rows=$table;Malformed=$malformed}
}

function ConvertFrom-MsDefenderMacSample {
    <#
    .SYNOPSIS
        Combine two saved macOS ps snapshots and top logging output.
    .DESCRIPTION
        Uses the final host frame and the measured interval between process
        snapshots. Process names select groups and cannot verify code identity.
        All arguments are local observations. No commands are run.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$TopLines,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Before,
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$After,
        [Parameter(Mandatory)][ValidateRange(1,65536)][int]$Cores,
        [Parameter(Mandatory)][ValidateRange(1,3600000)][double]$ElapsedMs,
        [Parameter(Mandatory)][ValidateRange(1,253402300799999L)][long]$AtMs,
        [switch]$Detail,[switch]$IncludeProcesses
    )
    if ($IncludeProcesses) { $Detail=$true }
    if ($Before.Length -gt 100000 -or $After.Length -gt 100000 -or $TopLines.Length -gt 10000) {
        throw 'Expected bounded macOS process and host samples.'
    }
    $hostFrame=ConvertFrom-MacTopFrame $TopLines
    $first=Read-MacIntervalProcesses $Before
    $last=Read-MacIntervalProcesses $After
    $pairs=0
    $gaps=$first.Malformed+$last.Malformed
    $missingAv=$missingEngine=$missingOther=$gaps -gt 0
    $engineSeen=$false
    $missingFamilies=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $avRss=0L
    $totalCpu=0.0
    $positive=0
    $processes=@(foreach ($id in $last.Rows.Keys) {
        $current=$last.Rows[$id]
        $prior=$first.Rows[$id]
        $valid=$prior -and $prior.Start -eq $current.Start -and [string]::Equals($prior.Path,$current.Path,[StringComparison]::Ordinal)
        $pct=$null
        if ($valid) {
            $delta=$current.CpuMs-$prior.CpuMs
            if ($delta -ge 0 -and $delta -le $ElapsedMs*$Cores) { $pct=100.0*$delta/$ElapsedMs }
        }
        if ($null -eq $pct) {
            $gaps++
            if ($prior) { $null=$missingFamilies.Add([string]$prior.Component+'|'+$prior.Name) }
            if (-not $current.Component -or ($prior -and -not $prior.Component)) { $missingOther=$true }
            if ($current.Component -or ($prior -and $prior.Component)) { $missingAv=$true }
            if ($current.Engine -or ($prior -and $prior.Engine)) { $missingEngine=$true }
        } else {
            $pairs++
            $totalCpu+=$delta
            if ($delta -gt 0) { $positive++ }
        }
        if ($current.Engine) { $engineSeen=$true }
        if ($current.Component) { $avRss+=$current.Bytes }
        if ($Detail -or $current.Component) {
            [pscustomobject]@{
                Name=$current.Name;PercentProcessorTime=$pct;WorkingSet=$current.Bytes
                IOReadBytesPersec=$null;IOWriteBytesPersec=$null;MacComponent=$current.Component
            }
        }
    })
    foreach ($id in $first.Rows.Keys) {
        if (-not $last.Rows.ContainsKey($id)) {
            $gaps++
            $null=$missingFamilies.Add([string]$first.Rows[$id].Component+'|'+$first.Rows[$id].Name)
            if ($first.Rows[$id].Component) { $missingAv=$true } else { $missingOther=$true }
            if ($first.Rows[$id].Engine) { $missingEngine=$true }
        }
    }
    # Each nonzero CPU delta can vary by one centisecond because ps
    # rounds both observations. Bound that allowance even on busy hosts.
    $capacity=$ElapsedMs*$Cores
    $tolerance=[math]::Min(10.0*$positive,[math]::Max(10.0,0.05*$capacity))
    if ($totalCpu -gt $capacity+$tolerance) {
        $missingAv=$missingEngine=$missingOther=$true
        $gaps+=$pairs
        $pairs=0
        foreach ($row in $processes) { $row.PercentProcessorTime=$null }
    }
    $sample=ConvertTo-DefenderSample -AtMs $AtMs -Cores $Cores -Cpu $hostFrame.Cpu -Memory $hostFrame.Memory -Processes $processes -Detail:$Detail -Mac -IncludeProcesses:$IncludeProcesses
    if ($missingAv) { $sample.DefenderCpu=$null }
    if ($missingEngine) { $sample.EngineCpu=$null }
    $sample.DefenderMiB=if ($engineSeen -and -not $last.Malformed) { [math]::Round($avRss/1MB,3) } else { $null }
    if ($Detail) {
        foreach ($group in $sample.Groups) {
            if ($group.Group -eq 'Other' -and $missingOther) { $group.Cpu=$null }
            if ($group.Group -eq 'Defender' -and $missingAv) { $group.Cpu=$null }
            if ($last.Malformed) { $group.MiB=$null }
        }
    }
    if ($IncludeProcesses) {
        foreach ($family in $sample.Processes) {
            $key=[string]($family.Group -ceq 'Defender')+'|'+$family.Name
            if ($missingFamilies.Contains($key) -or $first.Malformed -or $last.Malformed) { $family.Cpu=$null }
            if ($last.Malformed) { $family.MiB=$null }
        }
    }
    $sample | Add-Member NoteProperty CounterSource 'macOS top / ps'
    $sample | Add-Member NoteProperty CounterElapsedMs $ElapsedMs
    $sample | Add-Member NoteProperty ProcessPairs $pairs
    $sample | Add-Member NoteProperty ProcessGaps $gaps
    $sample
}

function Select-MacProcessLine([string[]]$Lines,[int]$Observer) {
    # ps reports itself. Keep unrelated ps tasks and processes whose IDs
    # merely share a prefix with the short-lived reader.
    $self='^\s*'+$Observer+'\s'
    foreach ($line in $Lines) { if ($line -notmatch $self) { $line } }
}

function Read-MacCounterText([string]$Path,[string]$Arguments) {
    $p=[Diagnostics.Process]::new()
    $p.StartInfo.FileName=$Path
    $p.StartInfo.Arguments=$Arguments
    $p.StartInfo.UseShellExecute=$false
    $p.StartInfo.RedirectStandardOutput=$true
    $p.StartInfo.RedirectStandardError=$true
    $p.StartInfo.EnvironmentVariables['LC_ALL']='C'
    try {
        if (-not $p.Start()) { return }
        $output=$p.StandardOutput.ReadToEndAsync()
        $errors=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(5000)) { $p.Kill();return }
        if ($p.ExitCode -eq 0) {
            $data=$output.GetAwaiter().GetResult()
            if (-not [string]::IsNullOrWhiteSpace($data)) {
                $lines=$data -split '\r?\n'
                if ($Path -ceq '/bin/ps') { Select-MacProcessLine $lines $p.Id }
                else { $lines }
            }
        }
    } catch { Write-Verbose 'A macOS counter source was unavailable.' }
    finally { $p.Dispose() }
}

function Get-MacDefenderSample {
    param([switch]$Detail,[switch]$IncludeProcesses)
    $cpuInfo=@(Read-MacCounterText '/usr/sbin/sysctl' '-n hw.logicalcpu' | Where-Object { $_ -match '\S' })
    if ($cpuInfo.Count -ne 1 -or $cpuInfo[0] -notmatch '^[1-9][0-9]{0,4}$') { throw 'Cannot determine physical host capacity.' }
    $cores=[int]$cpuInfo[0]
    $format='-axww -o pid=,lstart=,time=,rss=,comm='
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $before=@(Read-MacCounterText '/bin/ps' $format)
    $begin=$watch.Elapsed.TotalMilliseconds/2
    $top=@(Read-MacCounterText '/usr/bin/top' '-l 2 -n 0 -s 1')
    $end=$watch.Elapsed.TotalMilliseconds
    $after=@(Read-MacCounterText '/bin/ps' $format)
    $elapsed=($end+$watch.Elapsed.TotalMilliseconds)/2-$begin
    if (-not $top.Count -and -not $after.Count) { throw 'macOS counter sources are unavailable.' }
    if ($elapsed -lt 1) { throw 'Insufficient time between macOS process snapshots.' }
    $at=[datetimeoffset]::UtcNow.ToUnixTimeMilliseconds()
    ConvertFrom-MsDefenderMacSample -TopLines $top -Before $before -After $after -AtMs $at -Cores $cores -ElapsedMs $elapsed -Detail:$Detail -IncludeProcesses:$IncludeProcesses
}
