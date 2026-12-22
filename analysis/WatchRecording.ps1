# Windows performance recordings can be compared with saved window history.
# Labels in a native report are measurements, never filesystem arguments.
function Get-RecordedNumber($Value,[long]$Maximum=9007199254740991) {
    if (($Value -isnot [int] -and $Value -isnot [long] -and $Value -isnot [uint64] -and $Value -isnot [uint32]) -or
        $Value -lt 0 -or $Value -gt $Maximum) {throw 'Expected a nonnegative integer in a native measurement.'}
    [long]$Value
}

function Get-RecordedCost($Row) {
    $count=Get-RecordedNumber (Get-Prop $Row 'Count')
    $total=Get-RecordedNumber (Get-Prop $Row 'TotalDuration')
    $max=Get-RecordedNumber (Get-Prop $Row 'MaxDuration')
    if (-not $count -or $max -gt $total -or $total -gt ([decimal]$count*$max)) {throw 'Inconsistent native measurement.'}
    [pscustomobject]@{Count=$count;Total=$total;Max=$max}
}

function New-RecordedWatchWindow {
    param($Native,[datetime]$StartUtc,[datetime]$EndUtc,[int]$RecordSeconds,[long]$TraceBytes,[string]$TraceHash)
    if ($StartUtc.Kind -ne 'Utc' -or $EndUtc.Kind -ne 'Utc' -or $EndUtc -le $StartUtc -or
        $TraceBytes -lt 1 -or $TraceBytes -gt 2GB -or $TraceHash -cnotmatch '\A[0-9A-F]{64}\z') {
        throw 'Invalid bounds or trace identity.'
    }
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $window=[ordered]@{
        schema=1;start=$StartUtc.ToString('o');end=$EndUtc.ToString('o');recordSeconds=$RecordSeconds
        traceBytes=$TraceBytes;traceHash=$TraceHash;duplicateStartWarnings=Get-RecordedNumber (Get-Prop $Native 'DuplicateStartWarnings') ([int]::MaxValue)
    }
    foreach ($key in 'TopPaths','TopFiles','TopProcesses','TopExtensions') {
        if (-not $Native.PSObject.Properties[$key] -or $Native.$key -isnot [array]) { throw "Missing native source $key." }
    }
    $cost=0L
    $amsi=[pscustomobject]@{Count=0L;Total=0L;Max=0L}
    $list=[Collections.Generic.List[object]]::new()
    # Traverse only the native Folder tree. Root totals remain distinct
    # because TopPaths can truncate a parent's children.
    $stack=[Collections.Generic.Stack[object]]::new()
    for ($i=$Native.TopPaths.Length-1;$i -ge 0;$i--) {
        $node=$Native.TopPaths[$i]
        if ($null -ne $node) { $stack.Push(@{Row=$node;Prefix='';Level=0}) }
    }
    while ($stack.Count) {
        $entry=$stack.Pop()
        if ($entry.Level -gt 32 -or $list.Count -ge 8000) {throw 'Native path hierarchy exceeds window limits.'}
        $v=Get-RecordedCost $entry.Row
        $label=[string](Get-Prop $entry.Row 'Path')
        if (-not $entry.Level) {
            $cost+=$v.Total
            if ($label.StartsWith('MemScanVfz-AMSI-',[StringComparison]::OrdinalIgnoreCase)) {
                $amsi.Count+=$v.Count;$amsi.Total+=$v.Total;$amsi.Max=[math]::Max($amsi.Max,$v.Max)
                continue
            }
        }
        $name=$label.Trim().Replace('/','\')
        if (-not $name) { $name=$entry.Prefix }
        elseif ($entry.Prefix -and $name -notmatch '^(?:[a-z]:\\|\\\\)') {
            $name=$entry.Prefix.TrimEnd('\')+'\'+$name.Trim('\')
        }
        if ($name -cmatch '^[a-z]:') { $name=$name.Substring(0,1).ToUpperInvariant()+$name.Substring(1) }
        if ($name.Length -gt 3) { $name=$name.TrimEnd('\') }
        $children=@(Get-Prop $entry.Row 'Folder' | Where-Object { $null -ne $_ })
        if ($children.Length) {
            for ($k=$children.Length-1;$k -ge 0;$k--) { $stack.Push(@{Row=$children[$k];Prefix=$name;Level=($entry.Level+1)}) }
        } else {
            $depth=$name.Split([char[]]@('\'),[StringSplitOptions]::RemoveEmptyEntries).Length
            $list.Add([ordered]@{path=$name;depth=$depth;count=$v.Count;seconds=([decimal]$v.Total/10000000);maxSeconds=([decimal]$v.Max/10000000)})
        }
    }
    if ($amsi.Count) {
        $list.Add([ordered]@{path='AMSI memory scans';depth=1;count=$amsi.Count;seconds=([decimal]$amsi.Total/10000000);maxSeconds=([decimal]$amsi.Max/10000000)})
    }
    $window.totalScanSeconds=[decimal]$cost/10000000
    $window.paths=$list.ToArray()
    foreach ($field in 'processes','extensions','files') {
        $source='Top'+$field
        $key=if ($field -eq 'extensions') { 'extension' } else { 'path' }
        $name=if ($field -eq 'processes') { 'ProcessPath' } else { $key }
        $window[$field]=@(foreach ($row in $Native.$source) {
            if ($null -eq $row) {continue}
            $v=Get-RecordedCost $row
            $result=[ordered]@{count=$v.Count;seconds=([decimal]$v.Total/10000000);maxSeconds=([decimal]$v.Max/10000000)}
            $result[$key]=[string](Get-Prop $row $name)
            $result
        })
    }
    $window.collectorSeconds=[decimal]$timer.ElapsedMilliseconds/1000
    [pscustomobject]$window
}

function ConvertTo-RecordedCpuLine {
    param($Observation,[long]$AtMs,[int]$CadenceSeconds)
    if ($Observation.Status -ne 'Measured' -or $null -eq $Observation.SpanMs -or
        $Observation.SpanMs -lt 500*$CadenceSeconds -or $Observation.SpanMs -gt 3000*$CadenceSeconds) {return}
    $value=$Observation.HostPercent
    if ($null -eq $value -or $value -lt 0 -or $value -gt 100 -or [double]::IsNaN($value)) {return}
    $stamp=[datetimeoffset]::FromUnixTimeMilliseconds($AtMs).UtcDateTime.ToString('o')
    $number=[math]::Round([double]$value,2).ToString('0.00',[cultureinfo]::InvariantCulture)
    '{"t":"'+$stamp+'","pct":'+$number+'}'
}

function Assert-RecordedSchedule {
    param([int]$Windows,[int]$RecordSeconds,[int]$IntervalSeconds,[int]$CadenceSeconds,[switch]$NoCounters)
    $elapsed=($Windows-1)*[long]$IntervalSeconds+$RecordSeconds
    if ($IntervalSeconds -lt $RecordSeconds) {throw 'IntervalSeconds must cover the requested recording.'}
    if ($elapsed -gt 604800) {throw 'Choose a planned session of up to seven days.'}
    if (-not $NoCounters -and $elapsed/[double]$CadenceSeconds -gt 200000) {throw 'Choose a longer sampling interval or a shorter run.'}
}

function New-RecordedHistoryReport {
    param($History,[string]$Name)
    $info=[pscustomobject]@{
        Kind='WatchHistory';SchemaVersion=1;ComputerName=$Name
        GeneratedAt=[datetime]::UtcNow.ToString('u');RecordDuration=$History.Summary.RecordSeconds
    }
    [pscustomobject]@{ ReportMetadata=$info;PerformanceImpactTable=@();WatchHistory=$History }
}

# The Microsoft recorder blocks its caller. This process owns a separate
# PowerShell pipeline for CPU deltas. Only formatted clock and percentage
# observations cross back into the recorder. An empty line signals a gap.
function Start-RecordedCpuSession([int]$CadenceSeconds) {
    $cancel=[Threading.ManualResetEventSlim]::new($false)
    $ready=[Threading.ManualResetEventSlim]::new($false)
    $queue=[Collections.Concurrent.ConcurrentQueue[string]]::new()
    $state=[hashtable]::Synchronized(@{BudgetHit=$false})
    $shell=[powershell]::Create()
    $worker={
        param($EngineScript,$HistoryScript,$Queue,$Cancel,$Ready,$Cadence,$State)
        $ErrorActionPreference='Stop'
        try {
            . $EngineScript
            . $HistoryScript
            $last=Get-EngineClock
            $Ready.Set()
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $tick=$Cadence*1000L
            $next=$tick
            for ($n=0;$n -lt 200000;$n++) {
                $delay=[int][math]::Max(0L,$next-$timer.ElapsedMilliseconds)
                if ($Cancel.Wait($delay)) {break}
                $next+=$tick
                $now=Get-EngineClock -UseCim:($null -ne $last -and $last.Source -eq 'CIM')
                $point=Get-EngineTimeDifference $last $now
                $line=if ($null -ne $now) {ConvertTo-RecordedCpuLine $point $now.AtMs $Cadence}
                if ($Cancel.IsSet) {break}
                $Queue.Enqueue([string]$line)
                $last=$now
                if ($next -le $timer.ElapsedMilliseconds) { $next=$timer.ElapsedMilliseconds+$tick }
            }
            if ($n -eq 200000) { $State.BudgetHit=$true }
        } finally { $Ready.Set() }
    }
    try {
        $null=$shell.AddScript($worker.ToString()).AddArgument((Join-Path $PSScriptRoot 'EngineTime.ps1')).AddArgument(
            (Join-Path $PSScriptRoot 'WatchRecording.ps1')).AddArgument($queue).AddArgument($cancel).AddArgument($ready).AddArgument($CadenceSeconds).AddArgument($state)
        $async=$shell.BeginInvoke()
        if (-not $ready.Wait(12000) -or $async.IsCompleted) { throw 'Unable to start the local CPU sampler.' }
        [pscustomobject]@{Queue=$queue;Cancel=$cancel;Shell=$shell;Async=$async;Ready=$ready;Dropped=0;Lines=0;Closed=$false;State=$state;Warned=$false}
    } catch {
        $cancel.Set()
        try { $shell.Dispose() } finally { $cancel.Dispose();$ready.Dispose() }
        throw
    }
}

function Stop-RecordedCpuSession($Session) {
    if (-not $Session -or $Session.Closed) {return}
    $Session.Cancel.Set()
    try {
        $null=$Session.Shell.EndInvoke($Session.Async)
        if ($Session.Shell.HadErrors) { throw 'The CPU sampler encountered an error.' }
    } finally {
        $Session.Closed=$true
        $Session.Shell.Dispose();$Session.Cancel.Dispose();$Session.Ready.Dispose()
    }
}

function Write-RecordedText {
    param([string]$Folder,[string]$FileName,[string]$Text,$Builder,[switch]$Journal)
    # A crash can leave a .tmp file, never a partial .json or .jsonl input.
    # Publish a closed, checked file only by a same-directory, no-clobber move.
    $checked=Resolve-ValidationOutput $Folder $script:RepositoryRoot
    if ($FileName -cnotmatch '\A(?:[0-9]+\.jsonl?|history\.json)\z') {throw 'Expected a recording file name.'}
    $dest=Join-Path $checked $FileName
    if ([IO.File]::Exists($dest)) { throw 'Refusing to overwrite an existing observation.' }
    $stage=Join-Path $checked ([guid]::NewGuid().ToString('N')+'.tmp')
    $file=[IO.File]::Open($stage,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    $published=$false
    try {
        try {
            $bytes=[Text.UTF8Encoding]::new($false,$true).GetBytes($Text)
            $file.Write($bytes,0,$bytes.Length)
            $file.Flush($true)
        } finally { $file.Dispose() }
        $null=Resolve-LocalEvidencePath -Path $stage -InputFile
        if ($Builder) { $Builder.Read($stage,$Journal.IsPresent) }
        $null=Resolve-ValidationOutput $checked $script:RepositoryRoot
        [IO.File]::Move($stage,$dest)
        $published=$true
        $dest
    } finally {
        if (-not $published -and [IO.File]::Exists($stage)) {
            $null=Resolve-ValidationOutput $checked $script:RepositoryRoot
            $null=Resolve-LocalEvidencePath $stage -InputFile
            Remove-Item -LiteralPath $stage -ErrorAction Stop
        }
    }
}

function Add-RecordedCpuStatus($Entry,$Session,[int]$PreviousDrops) {
    $state=if (-not $Session) {'Disabled'}
        elseif ($Session.State.BudgetHit) {'Budget exhausted'}
        elseif ($Session.Closed) {'Stopped'}
        else {'Running'}
    $drops=if ($Session) { $Session.Dropped-$PreviousDrops } else {0}
    $Entry | Add-Member NoteProperty cpuStatus $state
    $Entry | Add-Member NoteProperty cpuDrops $drops
}

function Save-RecordedCpuSamples($Session,$Builder,[string]$Folder,[string]$Id) {
    if (-not $Session) {return}
    if ($Session.State.BudgetHit -and -not $Session.Warned) {
        Write-Warning 'The CPU sampler reached the observation limit. Later activity is unobserved.'
        $Session.Warned=$true
    }
    $lines=[Text.StringBuilder]::new()
    $line=$null
    while ($Session.Queue.TryDequeue([ref]$line)) {
        if (-not $line) { $Session.Dropped++;continue }
        $null=$lines.AppendLine($line)
        $Session.Lines++
    }
    if ($lines.Length) {
        $null=Write-RecordedText $Folder ($Id+'.jsonl') $lines.ToString() -Builder $Builder -Journal
    }
}

function Get-RecordedTraceDigest([string]$Path) {
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try {
        $hash=[Security.Cryptography.SHA256]::Create()
        try { [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','') }
        finally { $hash.Dispose() }
    } finally { $stream.Dispose() }
}

function Get-RecordedWatchWindow {
    param([string]$Folder,[int]$Seconds)
    $dir=Resolve-ValidationOutput $Folder $script:RepositoryRoot
    $trace=Join-Path $dir ('window-'+[guid]::NewGuid().ToString('N')+'.etl')
    if ([IO.File]::Exists($trace)) {throw 'Expected a new recording path.'}
    $digest=$null
    try {
        $started=[datetime]::UtcNow
        $null=New-MpPerformanceRecording -RecordTo $trace -Seconds $Seconds -ErrorAction Stop
        $null=Resolve-ValidationOutput $dir $script:RepositoryRoot
        $null=Resolve-LocalEvidencePath $trace -InputFile
        $bytes=[IO.FileInfo]::new($trace).Length
        if ($bytes -le 0 -or $bytes -gt 2GB) {throw 'Expected a nonempty trace up to 2 GiB.'}
        $digest=(Get-RecordedTraceDigest $trace)
        $native=Get-DefenderNativeReport @{
            Path=$trace;TopPaths=60;TopPathsDepth=6;TopProcesses=30;TopExtensions=30;TopFiles=60;TopScans=1;Raw=$true
        }
        $end=[datetime]::UtcNow
        $null=Resolve-LocalEvidencePath $trace -InputFile
        if ((Get-RecordedTraceDigest $trace) -cne $digest) {throw 'The trace changed during analysis.'}
        $entry=New-RecordedWatchWindow -Native $native -StartUtc $started -EndUtc $end -RecordSeconds $Seconds -TraceBytes $bytes -TraceHash $digest
        [pscustomobject]@{Trace=$trace;Window=$entry}
    } catch {
        Write-Warning 'Recording or conversion failed. Check the private traces directory for an incomplete ETL.'
        throw
    }
}

function Complete-RecordedTrace($Capture,[string]$Folder) {
    # Release the original only after the window has been durably published.
    $dir=Resolve-ValidationOutput $Folder $script:RepositoryRoot
    $trace=Resolve-LocalEvidencePath $Capture.Trace -InputFile
    if ([IO.Path]::GetDirectoryName($trace) -cne $dir -or
        [IO.Path]::GetFileName($trace) -cnotmatch '\Awindow-[a-f0-9]{32}\.etl\z' -or
        (Get-RecordedTraceDigest $trace) -cne $Capture.Window.traceHash) {
        throw 'Trace ownership or contents changed. The file was preserved.'
    }
    Remove-Item -LiteralPath $trace -ErrorAction Stop
}

function Publish-RecordedWindow {
    [CmdletBinding()]
    param($Capture,$Sample,$Builder,[string]$WindowDir,[string]$CpuDir,[string]$TraceDir,[string]$Id,[switch]$Final,[switch]$KeepTraces)
    try {
        $entry=$Capture.Window
        $dropped=if ($Sample) { $Sample.Dropped } else {0}
        if ($Final -or ($Sample -and $Sample.Async.IsCompleted)) {Stop-RecordedCpuSession $Sample}
        Save-RecordedCpuSamples $Sample $Builder $CpuDir $Id
        Add-RecordedCpuStatus $entry $Sample $dropped
        $null=Write-RecordedText $WindowDir ($Id+'.json') (ConvertTo-Json -InputObject $entry -Depth 16 -Compress) -Builder $Builder
    } catch {
        if (-not $KeepTraces) { Write-Warning 'Window publication failed. Check the private traces directory for the preserved ETL.' }
        throw
    }
    if (-not $KeepTraces) { Complete-RecordedTrace $Capture $TraceDir }
}

function Watch-MsDefenderScanHistory {
    <#
    .SYNOPSIS
        Record a finite series of Windows scan windows with independent engine CPU samples.
    .DESCRIPTION
        Runs in the foreground on a local Windows administrator session.
        The requested interval is start to start. An overrun delays the next
        recording. Complete v1 windows and processor journals can be reopened
        with Import-MsDefenderWatchHistory, even after an interrupted run.
        No service, scheduled task or Defender preference is changed.
    .PARAMETER KeepTraces
        Keep complete ETL files in the private session folder. By default
        each verified ETL is removed after conversion to a window.
    .PARAMETER PreviewEveryWindows
        Publish a dashboard after this many complete windows. Zero selects
        a step that limits the number of intermediate renders to 100.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [ValidateRange(1,6000)][int]$WindowCount=3,
        [ValidateRange(5,3600)][int]$RecordSeconds=30,
        [ValidateRange(5,86400)][int]$IntervalSeconds=180,
        [ValidateRange(1,300)][int]$CadenceSeconds=5,
        [ValidateRange(1,120)][int]$AverageMinutes=5,
        [ValidateRange(1,100)][int]$ThresholdPct=5,
        [ValidateRange(0,6000)][int]$PreviewEveryWindows=0,
        [switch]$NoCounters,
        [switch]$KeepTraces
    )
    $ErrorActionPreference='Stop'
    Assert-RecordedSchedule $WindowCount $RecordSeconds $IntervalSeconds $CadenceSeconds -NoCounters:$NoCounters
    if ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8) {throw 'Use 64-bit Windows PowerShell or PowerShell 7 on Windows.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal=[Security.Principal.WindowsPrincipal]::new($identity)
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Windows trace recording needs an elevated session.'}
    } finally { $identity.Dispose() }
    $null=Get-Command New-MpPerformanceRecording,Get-MpPerformanceReport -ErrorAction Stop
    $base=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    Initialize-DefenderJsonReader
    $builder=[DefenderEvidence.WatchHistory+Builder]::new()
    $null=[IO.Directory]::CreateDirectory($base)
    $folder=Join-Path $base ('ScanHistory_'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -Path $folder -ItemType Directory -ErrorAction Stop
    $windowDir=[IO.Directory]::CreateDirectory((Join-Path $folder 'windows')).FullName
    $traceDir=[IO.Directory]::CreateDirectory((Join-Path $folder 'traces')).FullName
    $cpuDir=[IO.Directory]::CreateDirectory((Join-Path $folder 'cpu')).FullName
    $html=Join-Path $folder 'index.html'
    $machine=[Environment]::MachineName
    if (-not $PreviewEveryWindows) {$PreviewEveryWindows=[int][math]::Ceiling($WindowCount/100.0)}
    $sample=$null
    $warnings=0L
    try {
        if (-not $NoCounters) { $sample=Start-RecordedCpuSession $CadenceSeconds }
        Write-Information "Window history at $html" -InformationAction Continue
        for ($i=1;$i -le $WindowCount;$i++) {
            $timer=[Diagnostics.Stopwatch]::StartNew()
            $capture=Get-RecordedWatchWindow $traceDir $RecordSeconds
            $entry=$capture.Window
            $id=$i.ToString('00000',[cultureinfo]::InvariantCulture)
            $warnings+=$entry.duplicateStartWarnings
            $final=$i -eq $WindowCount
            Publish-RecordedWindow $capture $sample $builder $windowDir $cpuDir $traceDir $id -Final:$final -KeepTraces:$KeepTraces
            if ($final -or $i % $PreviewEveryWindows -eq 0) {
                $history=$builder.Finish($AverageMinutes,$ThresholdPct,$CadenceSeconds)
                $report=New-RecordedHistoryReport $history $machine
                $refresh=0
                if ($final) {
                    $json=Write-RecordedText $folder 'history.json' (ConvertTo-Json -InputObject $report -Depth 20 -Compress)
                } else {
                    $report.ReportMetadata|Add-Member NoteProperty SnapshotMs ([datetimeoffset]::UtcNow.ToUnixTimeMilliseconds())
                    $next=[math]::Min($WindowCount-$i,$PreviewEveryWindows)*$IntervalSeconds
                    $report.ReportMetadata|Add-Member NoteProperty NextUpdateSeconds $next
                    $refresh=[math]::Min(300,[math]::Max(5,[int][math]::Ceiling($next/3.0)))
                }
                $null=Resolve-ValidationOutput $folder $script:RepositoryRoot
                Write-DefenderDashboard -Reports @($report) -OutputPath $html -LiveRefreshSeconds $refresh -Force|Out-Null
            }
            if (-not $final) {
                $wait=$IntervalSeconds*1000L-$timer.ElapsedMilliseconds
                if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]$wait) }
            }
        }
        if ($sample -and $sample.Dropped) {Write-Warning "Unavailable CPU readings omitted. Count $($sample.Dropped)."}
        [pscustomobject]@{
            DataDirectory=$folder;JsonReport=$json;HtmlReport=$html;Windows=$history.Summary.Windows;Samples=$history.Summary.Samples
            DuplicateStartWarnings=$warnings;DroppedSamples=$(if ($sample) {$sample.Dropped} else {0})
            CpuStatus=$entry.cpuStatus;TracesRetained=$KeepTraces.IsPresent;SamplerClosed=($null -eq $sample -or $sample.Closed)
        }
    } finally { Stop-RecordedCpuSession $sample }
}
