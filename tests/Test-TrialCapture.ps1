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
& $module {
    param($Folder,$Checkout)
    $state=@{Calls=0;Clock=0;Mode='';Epoch=133820500000000001L;Checks=0}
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
    Write-Host "[PASS] $($state.Checks) trial capture checks."
} $dir $PSScriptRoot
