. (Join-Path $PSScriptRoot 'ReaderSource.ps1')
function Initialize-ScanReader {
    $files=@(foreach ($part in 'NativeScanReader.cs','NativeFileReader.cs','NativeIoNames.cs') { Join-Path $PSScriptRoot $part })
    if (-not (Test-DefenderReaderLoaded 'DefenderEvidence.ScanReader' ScanReader $files)) {
        $code='#define LIVE_READER'+[environment]::NewLine+
            (@(foreach ($file in $files) { [IO.File]::ReadAllText($file) }) -join [environment]::NewLine)+
            (Get-DefenderReaderStamp ScanReader $files)
        $options=@{}
        if($PSVersionTable.PSVersion.Major -lt 6) { $options.ReferencedAssemblies=@('System','System.Core') }
        Add-Type -TypeDefinition $code -ErrorAction Stop @options
    }
}

. (Join-Path $PSScriptRoot 'LocalOutput.ps1')

function Add-ScanStreamSample {
    param($Reader,$Clock,[long]$DeadlineMs,$Samples,$Status)
    # A local CIM request can return after the native timer has closed
    # the session. Do not mix those readings into the active window.
    try {
        $point=Get-MsDefenderResourceSample -Detail
        if (-not $Reader.Active -or $Clock.ElapsedMilliseconds -ge $DeadlineMs) { $Status.LateSamples++ }
        elseif ($null -eq $point) { $Status.CounterErrors++ }
        else { $Samples.Add($point) }
    } catch { $Status.CounterErrors++ }
}

function New-ScanStreamReport {
    param($Snapshot,[string]$Name,[string]$RunId,[string]$Mode,$Seconds,$Samples,
        $LostEvents,$LostBuffers,[int]$CounterErrors=0,[int]$LateSamples=0,[long]$RecordCount=0,[string]$Digest,$EngineTime)
    $Snapshot.Measure()
    $stamp=[datetimeoffset]::UtcNow
    $info=[ordered]@{
        Mode=$Mode;IsReplay=($Mode -eq 'Replay');CaptureId=$RunId;SnapshotMs=$stamp.ToUnixTimeMilliseconds();SourceHash=$Digest
        RecordCount=$RecordCount;LostEvents=$LostEvents;LostBuffers=$LostBuffers;CounterErrors=$CounterErrors;LateSamples=$LateSamples
        Retained=$Snapshot.Rows.Length;TotalMs=$Snapshot.TotalTicks/10000.0;RetainedMs=$Snapshot.RetainedTicks/10000.0
    }
    foreach ($k in 'Starts','Stops','Pairs','MissingActivity','OrphanStops','IdConflicts','InvalidTimes','DuplicateStarts',
        'AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','Pending','Omitted','P95Ms','P50Ms','Peak','BusyMs','OverlapMs','SpanMs','Rows') {
        $info[$k]=$Snapshot.$k
    }
    $resource=@{}
    if ($Samples.Count) {
        $stats=Get-DefenderResourceReview $Samples 2 -IncludeGroups
        $resource.ResourceSummary=$stats.Summary
        $resource.ResourceActivity=$stats.Activity
        $resource.ResourceSamples=$Samples
    }
    if ($null -ne $EngineTime) { $resource.EngineTime=$EngineTime }
    # Avoid AutomationNull, which Windows PowerShell serializes as {}.
    $elapsed=$null
    if ($Mode -ne 'Replay') { $elapsed=$Seconds }
    $data=[ordered]@{
        ReportMetadata=[pscustomobject]@{
            Kind='ScanStream';SchemaVersion=3;ComputerName=$Name;GeneratedAt=$stamp.UtcDateTime.ToString('u')
            RecordDuration=$elapsed;SampleIntervalSeconds=2
        }
        TraceStream=[pscustomobject]$info
        PerformanceImpactTable=@()
    }
    foreach ($key in $resource.Keys) { $data[$key]=$resource[$key] }
    [pscustomobject]$data
}

function Watch-MsDefenderScan {
    <#
    .SYNOPSIS
        Follow Defender stream requests in a temporary ETW session, or replay an existing ETL.
    .DESCRIPTION
        Live mode needs a 64-bit Windows administrator session. It requests
        only Microsoft-Antimalware-Engine events, uses a unique session name,
        and stops its own session on completion. It does not change policy.
        The report contains private paths. Use a local unsynced folder.
    .PARAMETER Limit
        Maximum recent completed requests retained. Session totals include older pairs.
    .PARAMETER ReplayPath
        Read an existing local ETL. No new session or counters are started.
    .PARAMETER RefreshSeconds
        How often to publish the live window. The final JSON and HTML reflect
        the retention limit. Live updates show at most 1,000 recent pairs.
    #>
    [CmdletBinding(DefaultParameterSetName='Live')]
    param(
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory,ParameterSetName='Replay')][string]$ReplayPath,
        [Parameter(ParameterSetName='Live')][ValidateRange(1,3600)][int]$DurationSeconds=60,
        [Parameter(ParameterSetName='Live')][ValidateRange(5,60)][int]$RefreshSeconds=5,
        [Parameter(ParameterSetName='Live')][switch]$NoCounters,
        [ValidateRange(1,100000)][int]$Limit=20000,
        [string]$SourceHost
    )
    $ErrorActionPreference='Stop'
    if ($env:OS -ne 'Windows_NT' -or [IntPtr]::Size -ne 8) { throw 'Use 64-bit Windows PowerShell or PowerShell 7 on Windows.' }
    $root=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    $replay=$PSCmdlet.ParameterSetName -eq 'Replay'
    $hash=$null
    if ($replay) {
        if ($ReplayPath -match '^[\\/]{2}|::|^(?![a-z]:[\\/])[^\\/]+:' -or
            ($ReplayPath -replace '^[a-z]:[\\/]','') -match '[:?*]' -or [IO.Path]::GetExtension($ReplayPath) -ne '.etl') { throw 'Use a local ETL.' }
        $inputFile=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReplayPath)
        $null=Resolve-ValidationOutput ([IO.Path]::GetDirectoryName($inputFile)) $script:RepositoryRoot
        $source=Get-Item -LiteralPath $inputFile -ErrorAction Stop
        if ($source.PSIsContainer -or $source.Attributes -band [IO.FileAttributes]::ReparsePoint -or
            $source.Length -eq 0 -or $source.Length -gt 2GB -or $source.Name -match ':') { throw 'Use a regular nonempty ETL of up to 2 GiB.' }
        $inputFile=$source.FullName
        $hash=(Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash
    } elseif (-not $SourceHost) { $SourceHost=[Environment]::MachineName }
    Initialize-ScanReader
    $run=[guid]::NewGuid().ToString('N')
    $null=[IO.Directory]::CreateDirectory($root)
    $folder=Join-Path $root "ScanStream_$run"
    $null=New-Item -Path $folder -ItemType Directory -ErrorAction Stop
    $html=Join-Path $folder 'index.html'
    $json=Join-Path $folder 'trace.json'
    $samples=[Collections.Generic.List[object]]::new()
    $argsReport=@{Name=$SourceHost;RunId=$run;Mode='Live';CounterErrors=0;LateSamples=0;Digest=$hash}
    $reader=[DefenderEvidence.ScanReader]::new($Limit)
    try {
        if ($replay) {
            $reader.Replay($inputFile)
            if ((Get-FileHash -LiteralPath $inputFile -Algorithm SHA256).Hash -ne $hash) {throw 'Input changed during replay.'}
            $argsReport.Mode='Replay'
        } else {
            $reader.Start($DurationSeconds)
            $clock=[Diagnostics.Stopwatch]::StartNew()
            $nextPage=0L;$nextSample=0L
            $initial=if (-not $NoCounters) { Get-EngineClock }
            Write-Information "Live scan report at $html" -InformationAction Continue
            while ($reader.Active -and $clock.ElapsedMilliseconds -lt ($DurationSeconds*1000)) {
                if ($reader.Finished) {throw 'The ETW consumer stopped before the end of the session.'}
                if ($clock.ElapsedMilliseconds -ge $nextPage) {
                    $nextPage=$clock.ElapsedMilliseconds+$RefreshSeconds*1000
                    if (-not $NoCounters -and $null -ne $initial -and $clock.ElapsedMilliseconds -ge 500) {
                        $argsReport.EngineTime=Get-EngineTimeDifference $initial (Get-EngineClock -UseCim:($initial.Source -eq 'CIM'))
                    }
                    $view=New-ScanStreamReport @argsReport -Snapshot ($reader.Snapshot([math]::Min(1000,$Limit))) -Samples $samples.ToArray() -Seconds $clock.Elapsed.TotalSeconds -RecordCount $reader.Records
                    Write-DefenderDashboard -Reports @($view) -LiveRefreshSeconds $RefreshSeconds -OutputPath $html -Force | Out-Null
                }
                if (-not $NoCounters -and $reader.Active -and $clock.ElapsedMilliseconds -ge $nextSample) {
                    $nextSample=$clock.ElapsedMilliseconds+2000
                    Add-ScanStreamSample $reader $clock ($DurationSeconds*1000L) $samples $argsReport
                }
                Start-Sleep -Milliseconds 100
            }
            $reader.Stop()
            $clock.Stop()
            if ($reader.StopStatus -ne 0) { throw 'Windows could not confirm a complete ETW session.' }
            if (-not $NoCounters) {
                $argsReport.EngineTime=Get-EngineTimeDifference $initial (Get-EngineClock -UseCim:($null -ne $initial -and $initial.Source -eq 'CIM'))
            }
            $argsReport.Mode='Recorded'
            $argsReport.Seconds=[math]::Min([double]$DurationSeconds,$clock.Elapsed.TotalSeconds)
        }
        $state=$reader.Snapshot($Limit)
        $report=New-ScanStreamReport @argsReport -Snapshot $state -Samples $samples.ToArray() -RecordCount $reader.Records -LostEvents $reader.LostEvents -LostBuffers $reader.LostBuffers
        ConvertTo-Json -InputObject $report -Depth 20 -Compress | Out-File -LiteralPath $json -Encoding UTF8 -NoClobber
        Write-DefenderDashboard -Reports @($report) -OutputPath $html -Force | Out-Null
        [pscustomobject]@{
            JsonReport=$json;HtmlReport=$html;Mode=$argsReport.Mode;Pairs=$state.Pairs
            Retained=$state.Rows.Length;LostEvents=$reader.LostEvents;LostBuffers=$reader.LostBuffers
            SessionClosed=(-not $reader.Active);SchemaErrors=$state.InvalidSchema
        }
    } finally { $reader.Dispose() }
}
