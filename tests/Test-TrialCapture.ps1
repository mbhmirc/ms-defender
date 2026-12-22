#Requires -Version 5.1
# No ETW, status calls or external workloads. A local shell supplies test stderr.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('timing-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
if (-not (Get-Command Measure-MsDefenderWorkload).Parameters.ContainsKey('TrialTarget')) {throw 'Expected optional trial target.'}
# Declare this operation outside the module. A script block can retain a
# separate caller session with Stop, even inside a Continue scope in the module.
$hostName=if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} elseif ($env:OS -eq 'Windows_NT') {'pwsh.exe'} else {'pwsh'}
$hostPath=Join-Path $PSHOME $hostName
$outerWarning={& $hostPath -NoProfile -NonInteractive -Command "[Console]::Error.WriteLine('notice'); exit 0"}
$outerFailed={& $hostPath -NoProfile -NonInteractive -Command "[Console]::Error.WriteLine('notice'); exit 9"}
$external=[Collections.Generic.List[string]]::new()
$outerEvent={$external.Add('Next'); 'output'}
$global:LASTEXITCODE=12
$result=Measure-MsDefenderBuildTimings -Step ([ordered]@{First=$outerWarning;Next=$outerEvent}) -OutputPath $dir
if ($global:LASTEXITCODE -ne 12 -or $ErrorActionPreference -ne 'Stop' -or ($external -join '') -cne 'Next' -or
    -not [IO.File]::Exists($result.JsonReport)) {throw 'Failed native warning with external caller'}
$external.Clear()
$prior=[IO.Directory]::GetFiles($dir,'BuildTimings-*.csv').Length
$problem=$null
try { Measure-MsDefenderBuildTimings -Step ([ordered]@{First=$outerFailed;Next=$outerEvent}) -OutputPath $dir }
catch {$problem=$_.Exception.Message}
if ($problem -notlike '*exit code 9*' -or $global:LASTEXITCODE -ne 12 -or $ErrorActionPreference -ne 'Stop' -or
    $external.Count -or [IO.Directory]::GetFiles($dir,'BuildTimings-*.csv').Length -ne $prior) {throw 'Failed external exit-code check'}
$global:LASTEXITCODE=0
& $module {
    param($Folder,$Checkout)
    # This block resolves preferences through the module, then the global
    # session, not this script. Pin the Stop caller that the checks expect.
    $ErrorActionPreference='Stop'
    $state=@{Calls=0;Clock=0;Mode='';Epoch=133820500000000001L;Checks=2}
    function Confirm-Recording([bool]$Pass,[string]$Case) {
        if (-not $Pass){throw "Trial capture failed for $Case"}
        $state.Checks++
    }
    # Exercise the native wrapper with an inert PowerShell process. Windows
    # PowerShell can turn a redirected stderr warning into a terminating error.
    $exe=if ($PSVersionTable.PSEdition -eq 'Desktop') {'powershell.exe'} elseif ($env:OS -eq 'Windows_NT') {'pwsh.exe'} else {'pwsh'}
    $binary=Join-Path $PSHOME $exe
    $global:LASTEXITCODE=41
    foreach ($exit in 0,9) {
        $message=$null
        try {
            $lines=@(Invoke-TrialRecorderNative $binary @('-NoProfile','-NonInteractive','-Command',"[Console]::Error.WriteLine('notice'); exit $exit"))
        } catch { $message=$_.Exception.Message }
        if ($exit) { Confirm-Recording ($message -like '*exit 9*') 'native failure despite stderr warning' }
        else { Confirm-Recording (-not $message -and -not $lines.Count) 'native success despite stderr warning' }
        Confirm-Recording ($global:LASTEXITCODE -eq 41 -and $ErrorActionPreference -eq 'Stop') 'preserve caller preferences and exit code'
    }
    $message=$null
    try {Invoke-TrialRecorderNative (Join-Path $Folder 'absent-program.exe') @()}
    catch {$message=$_.Exception.Message}
    Confirm-Recording ([bool]$message -and $global:LASTEXITCODE -eq 41) 'unavailable executable does not inherit success'
    $global:LASTEXITCODE=0
    function Assert-DeveloperWindows {}
    function Start-DefenderSampler {return}
    function Get-MeasurementProtectionPoint { [pscustomobject]@{
        AtMs=1791000000000L;RealTimeProtection=$true;DefenderEngine='4.18.11.0';DefenderCoreEngine='1.1.1.0';SignatureVersion='1.2.3.4'
    } }
    function Read-TrialSystemClock {
        $state.Clock++
        if ($state.Mode -eq 'Backwards' -and $state.Clock -eq 2) {return $state.Epoch}
        # LongN makes every reading from number N one hour and a tick later.
        if ($state.Mode -match '^Long(\d+)$' -and $state.Clock -ge [int]$Matches[1]) {
            return $state.Epoch+($state.Clock*1000L)+[timespan]::TicksPerHour
        }
        $state.Epoch+($state.Clock*1000L)
    }
    function Get-TrialRecorderTools { [pscustomobject]@{Recorder='unused';Profile='unused'} }
    function Invoke-TrialRecorder {
        param($Capture,$Action)
        if ($Capture.Token -cnotmatch '^DefenderTrials-[0-9a-f]{32}$') {throw 'Missing unique recording token'}
        $state.History.Add($Action)
        if ($Action -eq 'Start') {
            if ($state.Mode -eq 'Busy') {throw 'Recording busy'}
            $state.Token=$Capture.Token
            $state.Name=$Capture.Path
        } else {
            if ($state.Token -cne $Capture.Token -or $state.Name -cne $Capture.Path) {throw 'Different session'}
            if ($Action -eq 'Stop') {
                if ($state.Mode -eq 'StopError') {throw 'Recording failed'}
                if ($state.Mode -ne 'Empty') { [IO.File]::WriteAllBytes($Capture.Path,[byte[]]@(1,2,3,4)) }
            }
        }
    }
    function Read-ScanBreakdownPart($Options) {
        Confirm-Recording ($Options.TopScans -eq 50000 -and $Options.Overview -and $Options.Raw -and
            $Options.Path -ceq $state.Name -and $Options.MinDuration -ceq '0ms') 'single native request'
        if ($state.Mode -eq 'Replay') {throw 'No reader'}
        [pscustomobject]@{
            TopScans=@([pscustomobject]@{StartTime=$state.Epoch;EndTime=$state.Epoch+16000L;Duration=16000L;ScanType='RealTimeScan'
                SkipReason='Optimization';Path='C:\app\hello.exe';ProcessPath='C:\tools\tool.exe'})
            Overview=[pscustomobject]@{StartTime=$state.Epoch;EndTime=$state.Epoch+16000L;RealTimeScans=1;SkipScanCount=1}
            DuplicateStartWarnings=0
        }
    }
    function Invoke-LedgerCase([string]$Case,[hashtable]$Extra,[string]$Reject='') {
        $state.Mode=$Case
        $state.Calls=$state.Clock=0
        $state.History=[Collections.Generic.List[string]]::new()
        $state.Token=$state.Name=$null
        $opts=@{OutputPath=$Folder;WorkloadId='Local test';Iterations=3;Warmup=1;Workload={
            $state.Calls++
            if ($state.Mode -eq 'WorkError') {throw 'Failed operation'}
            if ($state.Mode -eq 'Exit') { $global:LASTEXITCODE=2 }
            'Private synthetic workload output'
        }}
        foreach ($k in $Extra.Keys) {$opts[$k]=$Extra[$k]}
        $problem=$null
        try { $value=Measure-MsDefenderWorkload @opts }
        catch {if (-not $Reject){throw};$problem=$_.Exception.Message}
        if ($Reject) { Confirm-Recording ($problem -like "*$Reject*") "reject $Case" }
        else { $value }
    }
    $global:LASTEXITCODE=37
    $legacy=Invoke-LedgerCase Legacy @{}
    Confirm-Recording ($global:LASTEXITCODE -eq 37) 'preserve existing exit code after standard workload'
    Remove-Variable LASTEXITCODE -Scope Global
    Invoke-LedgerCase Exit @{} 'exit code 2'
    Confirm-Recording (-not (Get-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue)) 'preserve unset exit code after failed workload'
    $global:LASTEXITCODE=0
    $legacy=Invoke-LedgerCase Legacy @{}
    Confirm-Recording ($state.History.Count -eq 0 -and $state.Clock -eq 0 -and $null -eq $legacy.PSObject.Properties['TrialPath']) 'legacy unchanged'
    $one=@{TrialTarget='C:\app\hello.exe'}
    $local=Invoke-LedgerCase Ledger $one
    Confirm-Recording ($state.History.Count -eq 0 -and $state.Calls -eq 4 -and $state.Clock -eq 8) 'log without recording'
    $text=[IO.File]::ReadAllText($local.TrialPath)
    $book=$text|ConvertFrom-Json
    Confirm-Recording ($book.SchemaVersion -eq 1 -and $book.Frequency -eq [Diagnostics.Stopwatch]::Frequency -and
        $book.Series.Count -eq 1 -and $book.Series[0].Label -ceq 'Local test' -and $book.Series[0].Folder -ceq 'C:\app') 'source and default folder'
    Confirm-Recording ($book.Trials.Count -eq 4 -and $book.Trials[0].Warmup -and -not $book.Trials[1].Warmup -and
        $book.Trials[-1].Ordinal -eq 4 -and $book.Trials[-1].ExitCode -eq 0 -and
        $book.Trials[-1].EndFileTime -ceq [string]($state.Epoch+8000L)) 'exact boundaries and chronological warmups'
    Confirm-Recording (-not $text.Contains('Private synthetic') -and -not [IO.File]::ReadAllText($local.JsonReport).Contains('hello.exe')) 'separate sensitive details'
    $times=([IO.File]::ReadAllText($local.JsonReport)|ConvertFrom-Json).WorkloadMeasurement.ElapsedMs
    for ($i=0;$i -lt 3;$i++) {
        $ms=1000.0*$book.Trials[$i+1].ElapsedQpc/$book.Frequency
        Confirm-Recording ([Math]::Abs($times[$i]-[Math]::Max(0.0001,$ms)) -lt 0.00011) "same timer $i"
    }
    $options=@{TrialTarget='C:\app\hello.exe';TrialFolder='D:\temp\out';RecordTrials=$true}
    $record=Invoke-LedgerCase Linked $options
    Confirm-Recording (($state.History -join ',') -ceq 'Start,Stop' -and $state.Name -ceq $record.TrialRecording -and
        [IO.File]::Exists($record.TrialJson) -and [IO.File]::Exists($record.TrialHtml)) 'result paths and cleanup'
    foreach ($sample in @(@($legacy,'Standard'),@($local,'Clock'),@($record,'Scans.Light'))) {
        $meta=([IO.File]::ReadAllText($sample[0].JsonReport)|ConvertFrom-Json).ReportMetadata
        Confirm-Recording ($meta.TrialCapture -ceq $sample[1]) 'benchmark retains recording mode'
    }
    $data=([IO.File]::ReadAllText($record.TrialJson)|ConvertFrom-Json).ScanBreakdown
    Confirm-Recording ($data.Scope.Format -ceq 'TrialETL' -and $data.TrialLink.Series[0].Folder -ceq 'D:\temp\out' -and
        $data.TrialLink.Source.Sha256 -ceq (Get-FileHash -LiteralPath $record.TrialPath).Hash -and
        $data.Scope.Sha256 -ceq (Get-FileHash -LiteralPath $record.TrialRecording).Hash) 'recording and log identity'
    Invoke-LedgerCase NoTarget @{RecordTrials=$true} 'TrialTarget'
    Invoke-LedgerCase NoTarget @{TrialFolder='D:\temp'} 'TrialTarget'
    foreach ($path in '..\run.exe','C:\x\..\bad.exe','C:\app\new.exe:unwanted','\\host\app','C:\app\bad*.exe') {
        Invoke-LedgerCase Unsafe @{TrialTarget=$path;RecordTrials=$true} 'trial'
        Confirm-Recording (-not $state.Calls -and -not $state.History.Count) 'reject ambiguous scope before work'
    }
    if ($env:OS -eq 'Windows_NT') {
        Invoke-LedgerCase Private @{TrialTarget='C:\app\hello.exe';OutputPath=$Checkout;RecordTrials=$true} 'blocked'
        Confirm-Recording (-not $state.Calls -and -not $state.History.Count) 'path guard first'
    }
    Invoke-LedgerCase Busy $options 'busy'
    Confirm-Recording (($state.History -join ',') -ceq 'Start' -and -not $state.Calls) 'never stop another recording'
    foreach ($bad in 'WorkError','Exit','Backwards','StopError','Empty','Replay') {
        $message=@{WorkError='Failed operation';Exit='exit code 2';Backwards='clock';StopError='Recording failed';Empty='recording';Replay='No reader'}[$bad]
        Invoke-LedgerCase $bad $options $message
        $actions=if ($bad -eq 'StopError') {'Start,Stop,Cancel'} else {'Start,Stop'}
        Confirm-Recording (($state.History -join ',') -ceq $actions) "shutdown $bad"
    }
    # A sequence of local script blocks can emit the same timing format.
    # No command is ever constructed from an imported file or label.
    function Read-BuildTimingClock { Read-TrialSystemClock }
    $state.Mode='Plan'
    $state.Events=[Collections.Generic.List[string]]::new()
    $plan=[ordered]@{
        "compile, project's tables"={ $state.Events.Add('A');'private-output' }
        'Label only'={ $state.Events.Add('B') }
    }
    function Start-PlanCase($Steps,[hashtable]$Extra,[string]$Case='Normal',[string]$Expected='') {
        $state.Events.Clear()
        $state.Clock=0
        $state.History.Clear()
        $state.Mode=$Case
        $state.Name=$state.Token=$null
        $argsPlan=@{Step=$Steps;Repeat=3;OutputPath=$Folder}
        foreach ($k in $Extra.Keys) {$argsPlan[$k]=$Extra[$k]}
        $errorText=$null
        try {$value=Measure-MsDefenderBuildTimings @argsPlan}
        catch {
            if (-not $Expected){throw}
            $errorText=$_.Exception.Message
        }
        if ($Expected) {Confirm-Recording ($errorText -like "*$Expected*") "reject plan $Case"}
        else { $value }
    }
    $global:LASTEXITCODE=25
    $normal=Start-PlanCase $plan @{}
    Confirm-Recording ($global:LASTEXITCODE -eq 25) 'build capture preserves exit code'
    $global:LASTEXITCODE=0
    Confirm-Recording (($state.Events -join '') -ceq 'ABABAB' -and !$state.History.Count -and $state.Clock -eq 12) 'ordered operation calls and measurements'
    $asCsv=[IO.File]::ReadAllText($normal.TimingCsv)
    Confirm-Recording ($asCsv.Contains("1, 'compile, project''s tables', ") -and $asCsv -notmatch 'private-output|Events\.Add') 'data labels only'
    $measured=[DefenderEvidence.BuildTimings]::Restore([IO.File]::ReadAllText($normal.JsonReport))
    Confirm-Recording ($measured.Runs.Count -eq 3 -and $measured.Runs[2].SpanNs -eq 300000 -and $measured.Runs[1].GapNs -eq 100000 -and
        $measured.Pairs.Count -eq 4 -and $measured.Pairs[1].Ratio -ceq '1.000000000' -and
        $measured.Steps[0].Command -ceq "compile, project's tables") 're-open generated timings'
    Confirm-Recording ($measured.Sources[0].Sha256 -ceq (Get-FileHash -LiteralPath $normal.TimingCsv).Hash) 'retained timing source'
    $clocked=Start-PlanCase $plan $one
    Confirm-Recording (!$state.History.Count -and [IO.File]::Exists($clocked.TrialPath)) 'clock history without recorder'
    $recorded=Start-PlanCase $plan $options
    Confirm-Recording (($state.History -join ',') -ceq 'Start,Stop' -and [IO.File]::Exists($recorded.TrialRecording)) 'one trace across passes'
    $combined=[DefenderEvidence.ScanBreakdown]::Restore([IO.File]::ReadAllText($recorded.TrialJson))
    $linked=$combined.TrialLink
    Confirm-Recording ($linked.Series.Count -eq 2 -and $linked.Trials.Count -eq 6 -and $linked.Summary[0].Count -eq 3 -and
        $linked.Summary[1].Count -eq 3 -and $linked.Series[1].Folder -ceq 'D:\temp\out') 'step by step trial series'
    $measured=[DefenderEvidence.BuildTimings]::Restore([IO.File]::ReadAllText($recorded.JsonReport))
    for ($i=0;$i -lt 6;$i++) {
        $pair=$measured.Steps[$i]
        $trial=$linked.Trials[$i]
        Confirm-Recording ($pair.RunId -eq $trial.Cycle -and $pair.Step -eq $trial.SeriesId -and
            $pair.Command -ceq $linked.Series[$trial.SeriesId-1].Label -and
            $pair.StartUnixNs -ceq [string](([long]$trial.StartFileTime-116444736000000000L)*100L) -and
            $pair.EndUnixNs -ceq [string](([long]$trial.EndFileTime-116444736000000000L)*100L)) "clock identity $i"
    }
    # A step over an hour cannot be a trial. Keep every timing and the trials
    # already logged, and stop the trial log there.
    foreach ($case in @(@('Long8',2,3),@('Long4',1,1),@('Long2',0,0))) {
        $output=@(Start-PlanCase $plan $options $case[0] 3>&1)
        $warned=@($output|Where-Object {$_ -is [Management.Automation.WarningRecord]})
        $long=@($output|Where-Object {$_ -isnot [Management.Automation.WarningRecord]})[0]
        Confirm-Recording (@($warned|Where-Object {"$_" -like '*one hour*'}).Count -eq 1) "warn once for $($case[0])"
        Confirm-Recording (($state.Events -join '') -ceq 'ABABAB' -and ($state.History -join ',') -ceq 'Start,Stop' -and
            [IO.File]::Exists($long.TrialRecording)) "finish the sequence $($case[0])"
        $measured=[DefenderEvidence.BuildTimings]::Restore([IO.File]::ReadAllText($long.JsonReport))
        Confirm-Recording ($measured.Steps.Count -eq 6 -and [IO.File]::Exists($long.TimingCsv)) "keep every timing $($case[0])"
        if ($case[2]) {
            $linked=[DefenderEvidence.ScanBreakdown]::Restore([IO.File]::ReadAllText($long.TrialJson)).TrialLink
            Confirm-Recording ($linked.Series.Count -eq $case[1] -and $linked.Trials.Count -eq $case[2]) "keep earlier trials $($case[0])"
        } else {
            Confirm-Recording ($null -eq $long.PSObject.Properties['TrialPath']) 'no empty trial log'
        }
    }
    $output=@(Invoke-LedgerCase Long6 $options 3>&1)
    $warned=@($output|Where-Object {$_ -is [Management.Automation.WarningRecord]})
    $long=@($output|Where-Object {$_ -isnot [Management.Automation.WarningRecord]})[0]
    Confirm-Recording ($state.Calls -eq 4 -and @($warned|Where-Object {"$_" -like '*one hour*'}).Count -eq 1 -and
        ([IO.File]::ReadAllText($long.TrialPath)|ConvertFrom-Json).Trials.Count -eq 2) 'long repetition keeps the benchmark'
    $tooMany=[ordered]@{}
    foreach ($n in 1..65) {$tooMany.Add('x'+$n,{$state.Events.Add('X')})}
    foreach ($case in @(
        @(@{One={}},@{},'unordered','ordered'),
        @([ordered]@{A={$state.Events.Add('A')};B='not a script'},@{},'text','script block'),
        @([ordered]@{A={$state.Events.Add('A')};' '={}},@{},'empty label','label'),
        @([ordered]@{A={$state.Events.Add('A')};"bad$([char]10)line"={}},@{},'newline','label'),
        @($tooMany,@{Repeat=64},'step count','4096'),
        @($plan,@{RecordTrials=$true},'no target','TrialTarget'),
        @($tooMany,$options,'series count','32')
    )) {
        Start-PlanCase $case[0] $case[1] $case[2] $case[3]
        Confirm-Recording (!$state.Events.Count -and !$state.History.Count -and !$state.Clock) "preflight $($case[2])"
    }
    Start-PlanCase $plan $options 'Busy' 'busy'
    Confirm-Recording (!$state.Events.Count -and ($state.History -join ',') -ceq 'Start') 'build busy protection'
    $fault=[ordered]@{First={$state.Events.Add('A')};Second={throw 'private message'};Third={$state.Events.Add('B')}}
    Start-PlanCase $fault $options 'WorkError' 'step 2'
    Confirm-Recording (($state.Events -join '') -ceq 'A' -and ($state.History -join ',') -ceq 'Start,Stop') 'failed build cleanup'
    $fault.Second={$global:LASTEXITCODE=7}
    Start-PlanCase $fault $options 'Exit' 'exit code 7'
    Confirm-Recording (!($global:LASTEXITCODE) -and ($state.History -join ',') -ceq 'Start,Stop') 'nonzero child cleanup'
    Start-PlanCase $plan $options 'Backwards' 'clock'
    Confirm-Recording (($state.Events -join '') -ceq 'A' -and ($state.History -join ',') -ceq 'Start,Stop') 'reversed clock cleanup'
    Start-PlanCase $plan $options 'StopError' 'Recording failed'
    Confirm-Recording (($state.History -join ',') -ceq 'Start,Stop,Cancel') 'recording cleanup'
    # A caller's unlabelled flow statement must not shorten a successful
    # run. Preserve native diagnostics, but never turn errors into data.
    $okChild={& $binary -NoProfile -NonInteractive -Command "[Console]::Error.WriteLine('notice'); exit 0"}
    $badChild={& $binary -NoProfile -NonInteractive -Command "[Console]::Error.WriteLine('notice'); exit 9"}
    $childSteps=[ordered]@{First=$okChild;After={$state.Events.Add('A')}}
    $childResult=Start-PlanCase $childSteps @{Repeat=1}
    Confirm-Recording (($state.Events -join '') -ceq 'A' -and [IO.File]::Exists($childResult.JsonReport)) 'step with harmless native stderr'
    foreach ($faultCase in @(
        @('Native',$badChild,'exit code 9'),
        @('Error',{Write-Error 'synthetic error'},'failed'),
        @('Nonterminating',{Write-Error 'synthetic error' -ErrorAction Continue},'failed'),
        @('Break',{break},'failed'),
        @('Continue',{continue},'failed')
    )) {
        foreach ($middle in $false,$true) {
            $cases=[ordered]@{First={$state.Events.Add('A')};Second=$faultCase[1]}
            if ($middle) {$cases.Add('Third',{$state.Events.Add('B')})}
            $original=[IO.Directory]::GetFiles($Folder,'BuildTimings-*.csv').Length
            Start-PlanCase $cases $options $faultCase[0] $faultCase[2]
            Confirm-Recording (($state.Events -join '') -ceq 'A' -and ($state.History -join ',') -ceq 'Start,Stop' -and
                [IO.Directory]::GetFiles($Folder,'BuildTimings-*.csv').Length -eq $original -and $ErrorActionPreference -eq 'Stop') "no partial evidence $($faultCase[0])"
        }
    }
    # Repetitions share the same operation runner. Otherwise a swallowed
    # continue could silently reduce five trials to four valid timings.
    foreach ($case in 'Continue','Break','ErrorStream','WarningOnly') {
        $state.Mode=$case
        $state.Calls=$state.Clock=0
        $state.History.Clear()
        $problem=$null
        $op={
            $state.Calls++
            if ($state.Calls -eq 4) {
                if ($state.Mode -eq 'Break') { break }
                if ($state.Mode -eq 'Continue') { continue }
                if ($state.Mode -eq 'ErrorStream') {Write-Error 'test fault' -ErrorAction Continue}
                if ($state.Mode -eq 'WarningOnly') {& $binary -NoProfile -NonInteractive -Command "[Console]::Error.WriteLine('notice'); exit 0"}
            }
        }
        $global:LASTEXITCODE=42
        try {
            $savedWork=Measure-MsDefenderWorkload -WorkloadId 'repetition' -Workload $op -OutputPath $Folder -Warmup 0 -Iterations 5 @options
        } catch { $problem=$_.Exception.Message }
        Confirm-Recording ($global:LASTEXITCODE -eq 42) "preserve prior code after $case"
        $global:LASTEXITCODE=0
        if ($case -eq 'WarningOnly') {
            Confirm-Recording (!$problem -and $state.Calls -eq 5 -and [IO.File]::Exists($savedWork.TrialPath)) 'workload continues after child stderr'
        } else {
            Confirm-Recording ($problem -and $state.Calls -eq 4) "failed repetition $case"
        }
        Confirm-Recording (($state.History -join ',') -ceq 'Start,Stop') "workload recorder released $case"
    }
    # Simulate a destination that passes path validation but cannot be
    # opened for writing. The probe must run before reserving any provider.
    $existing=Join-Path $Folder 'untouched.txt'
    [IO.File]::WriteAllText($existing,'keep')
    $refused=$false
    try { Assert-MeasurementDestination $existing }
    catch { $refused=$true }
    Confirm-Recording ($refused -and [IO.File]::ReadAllText($existing) -ceq 'keep') 'never truncate an existing probe'
    function Assert-MeasurementDestination {throw 'No write access'}
    Start-PlanCase $plan $options 'Denied' 'write access'
    Confirm-Recording (!$state.Events.Count -and !$state.History.Count -and !$state.Clock) 'check destination before running plan'
    Invoke-LedgerCase WorkDenied $options 'write access'
    Confirm-Recording (!$state.Calls -and !$state.History.Count -and !$state.Clock) 'workload checks destination before start'
    Write-Host "[PASS] $($state.Checks) trial capture checks."
} $dir $PSScriptRoot
