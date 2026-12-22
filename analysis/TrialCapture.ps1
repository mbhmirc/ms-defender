# The timing log is separate from the benchmark so the latter's redaction
# rules do not inadvertently expose trial target paths. The target and
# folder are comparison strings only. Neither is used as a command.
function New-DefenderTrialLog([string]$Name,[string]$Target,[string]$Folder) {
    Assert-DeveloperWindows
    Initialize-DefenderJsonReader
    if (-not [Diagnostics.Stopwatch]::IsHighResolution) {throw 'Expected a high resolution trial clock.'}
    if (-not $Folder -and $Target.LastIndexOf('\') -gt 2) { $Folder=$Target.Substring(0,$Target.LastIndexOf('\')) }
    try { [DefenderEvidence.ScanBreakdown]::ValidateTrialScope($Name,$Target,$Folder) }
    catch { throw 'Expected a trial label and exact drive-qualified target and folder below a drive root.' }
    [pscustomobject]@{
        SchemaVersion=1;ComputerName=[Environment]::MachineName;Frequency=[Diagnostics.Stopwatch]::Frequency
        Series=@([pscustomobject]@{Id=1;Label=$Name;Target=$Target;Folder=$Folder;Sha256=$null})
        Trials=[Collections.Generic.List[object]]::new()
    }
}

function Read-TrialSystemClock { [DefenderEvidence.TrialClock]::Read() }

# True when the trial was logged. A completed operation over one hour cannot
# be a trial, so the caller stops logging but keeps its own measurements.
function Add-DefenderTrial($Log,[long]$First,[long]$Last,[long]$Ticks,[bool]$Warmup,[int]$SeriesId=1,[int]$Cycle=0) {
    $id=1+$Log.Trials.Count
    if ($Last -le $First -or $Ticks -le 0 -or ($id -gt 1 -and $First -lt [long]$Log.Trials[$id-2].EndFileTime)) {
        throw 'Trial clock moved backwards for this operation.'
    }
    if ($Last-$First -gt [timespan]::TicksPerHour -or $Ticks -gt $Log.Frequency*3600L) {
        Write-Warning "An operation took more than one hour. The trial log stops after $($Log.Trials.Count) trials. Timings are still recorded."
        return $false
    }
    $Log.Trials.Add([pscustomobject]@{
        Ordinal=$id;SeriesId=$SeriesId;Cycle=if ($Cycle) {$Cycle} else {$id};Warmup=$Warmup;StartFileTime=[string]$First;EndFileTime=[string]$Last
        ElapsedQpc=$Ticks;ExitCode=0
    })
    $true
}

# A log that stopped early keeps only the series with a timed trial. Logging
# stops in order, so those series still have consecutive IDs from 1.
function Limit-DefenderTrialLog($Log) {
    $timed=@($Log.Trials | Where-Object {-not $_.Warmup} | ForEach-Object {$_.SeriesId} | Sort-Object -Unique)
    if (-not $timed.Count) {return}
    $Log.Series=@($Log.Series | Where-Object {$timed -contains $_.Id})
    $Log
}

function Get-TrialRecorderTools {
    if ([IntPtr]::Size -ne 8) {throw 'Use 64-bit Windows for trial recording.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Trial recording requires an elevated shell.'
        }
    } finally { $identity.Dispose() }
    $system=[Environment]::SystemDirectory
    $tool=Resolve-LocalEvidencePath -Path (Join-Path $system 'wpr.exe') -InputFile
    $modules=Join-Path $system 'WindowsPowerShell\v1.0\Modules'
    foreach ($name in 'ConfigDefenderPerformance','DefenderPerformance') {
        $profilePath=Join-Path (Join-Path $modules $name) 'MSFT_MpPerformanceRecording.wprp'
        if ([IO.File]::Exists($profilePath)) {
            $profilePath=Resolve-LocalEvidencePath -Path $profilePath -InputFile
            return [pscustomobject]@{Recorder=$tool;Profile=$profilePath}
        }
    }
    throw 'The Windows Defender performance recording profile is unavailable.'
}

function Invoke-TrialRecorderNative([string]$Binary,[string[]]$Options,[string]$Action) {
    # A stderr warning from a successful start is not a failed start. Wait for
    # native exit even under a caller's Stop preference (Windows PowerShell).
    $previous=Get-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $old=if ($previous) {$previous.Value}
    $preference=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $global:LASTEXITCODE=$null
        & $Binary @Options *> $null
        $code=$global:LASTEXITCODE
    } finally {
        $ErrorActionPreference=$preference
        if ($previous) {$global:LASTEXITCODE=$old}
        else {Remove-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue}
    }
    if ($null -eq $code -or $code -ne 0) {throw "Windows Performance Recorder failed during $Action (exit $code)."}
}

function Invoke-TrialRecorder($Capture,[ValidateSet('Start','Stop','Cancel')][string]$Action) {
    $binary=$Capture.Tools.Recorder
    $id=$Capture.Token
    if ($id -cnotmatch '\ADefenderTrials-[0-9a-f]{32}\z') {throw 'Invalid local trace token.'}
    $options=switch ($Action) {
        Start { @('-start',($Capture.Tools.Profile+'!Scans.Light'),'-filemode','-instancename',$id) }
        Stop { @('-stop',$Capture.Path,'-instancename',$id) }
        Cancel { @('-cancel','-instancename',$id) }
    }
    Invoke-TrialRecorderNative $binary $options $Action
}

function Start-DefenderTrialRecording([string]$Directory) {
    $token='DefenderTrials-'+[guid]::NewGuid().ToString('N')
    $folder=Resolve-ValidationOutput $Directory $script:RepositoryRoot
    $null=[IO.Directory]::CreateDirectory($folder)
    $name=Resolve-PrivateEvidenceFile (Join-Path $folder ($token+'.etl'))
    if ([IO.File]::Exists($name)) {throw 'Trial recording already exists.'}
    $capture=[pscustomobject]@{Tools=Get-TrialRecorderTools;Path=$name;Token=$token}
    Invoke-TrialRecorder $capture Start
    $capture
}

function Stop-DefenderTrialRecording($Capture) {
    # Cancel only the unique collector whose start returned success.
    # A busy or unavailable provider never reaches this function.
    $stopped=$false
    try {
        $null=Resolve-ValidationOutput ([IO.Path]::GetDirectoryName($Capture.Path)) $script:RepositoryRoot
        $dest=Resolve-PrivateEvidenceFile $Capture.Path
        if ([IO.File]::Exists($dest)) {throw 'Trial recording destination is already occupied.'}
        Invoke-TrialRecorder $Capture Stop
        $stopped=$true
        if (-not [IO.File]::Exists($dest)) {throw 'No trial recording was saved.'}
        $file=Resolve-LocalEvidencePath -Path $dest -InputFile
        if ([IO.FileInfo]::new($file).Length -eq 0) {throw 'Empty trial recording.'}
        $file
    } finally {
        if (-not $stopped) {Invoke-TrialRecorder $Capture Cancel}
    }
}

function Save-DefenderTrialLog($Log,$Benchmark,[string]$Recording) {
    if (-not $Log) {
        Write-Warning 'No timed trial could be logged. Any recording is kept without a trial report.'
        if ($Recording) {$Benchmark | Add-Member NoteProperty TrialRecording $Recording}
        return
    }
    $folder=Resolve-ValidationOutput ([IO.Path]::GetDirectoryName($Benchmark.JsonReport)) $script:RepositoryRoot
    $path=Resolve-PrivateEvidenceFile ([IO.Path]::ChangeExtension($Benchmark.JsonReport,'.trials.json'))
    $body=ConvertTo-Json -InputObject $Log -Depth 6 -Compress
    $body | Out-File -LiteralPath $path -Encoding utf8 -NoClobber
    $Benchmark | Add-Member NoteProperty TrialPath $path
    if ($Recording) {
        $Benchmark | Add-Member NoteProperty TrialRecording $Recording
        $result=Import-MsDefenderTrialTrace -Path $Recording -TrialPath $path -OutputPath $folder
        $Benchmark | Add-Member NoteProperty TrialJson $result.JsonReport
        $Benchmark | Add-Member NoteProperty TrialHtml $result.HtmlReport
    }
}
