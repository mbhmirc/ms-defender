#Requires -Version 5.1
# Synthetic timings. No live status or CPU query, process launch or probe writes.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$null=[IO.Directory]::CreateDirectory($OutputRoot)
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('developer-'+[guid]::NewGuid().ToString('N')))).FullName
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$checks=0
function Confirm-Dev([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Developer baseline failed for $Case"}
    $script:checks++
}
function Reject-Dev([scriptblock]$Run,[string]$Token) {
    $why=$false
    try {& $Run|Out-Null} catch {$why=$_.Exception.Message -like "*$Token*"}
    Confirm-Dev $why "refuse $Token"
}
$command=Get-Command Measure-MsDefenderDeveloperBaseline -ErrorAction SilentlyContinue
Confirm-Dev ($null -ne $command) 'public command'
function Test-DevGuard([string]$Path,[int]$Iterations=3,[int]$Warmup=0) {
    & $module {
        param($Name,$Repeat,$Extra)
        function Get-DeveloperHost {throw 'Expected early argument rejection.'}
        function Get-DeveloperProcessors {throw 'Unexpected inventory request.'}
        function Get-DeveloperStatus {throw 'Unexpected status request.'}
        function Invoke-DeveloperTrials {throw 'Unexpected probe request.'}
        Measure-MsDefenderDeveloperBaseline -OutputPath $Name -Iterations $Repeat -Warmup $Extra
    } $Path $Iterations $Warmup
}
if ($env:OS -eq 'Windows_NT') {
    Reject-Dev {Test-DevGuard $PSScriptRoot} 'blocked'
    Reject-Dev {Test-DevGuard '\\server\examples'} 'local'
}
Reject-Dev {Test-DevGuard $dir -Iterations 2} 'Iterations'
Reject-Dev {Test-DevGuard $dir -Warmup 11} 'Warmup'
function Test-DevRun([string]$Case='Normal') {
    & $module {
        param($Folder,$Case)
        Initialize-DefenderJsonReader
        $originalStatus=${function:Get-DeveloperStatus}
        function Get-DeveloperStatus($Point) {
            $s=& $originalStatus $Point
            $s.AtUnixMs=1791000000000L
            if ($time.End) {
                if ($Case -eq 'Reverse') { $s.AtUnixMs-- }
                elseif ($Case -ne 'Short') { $s.AtUnixMs+=1000 }
            }
            $s
        }
        function Get-DeveloperHost {
            param($Volume)
            $plan=[DefenderEvidence.DeveloperPlan]::new()
            $plan.Machine='DEV-EXAMPLE'
            $plan.PowerShell='7.4.0'
            $plan.Runtime='8.0.0'
            $plan.Os='Windows 11'
            $plan.IsAdmin=$false
            $plan.ProcessBits=64
            $plan.Volume='C:\'
            $plan
        }
        function Get-CimInstance {
            if ($Case -eq 'Missing') {throw 'Cannot read CPU'}
            [pscustomobject]@{Name='Example A';NumberOfCores=4;NumberOfLogicalProcessors=8;ThreadCount=8;MaxClockSpeed=2300}
            [pscustomobject]@{Name='Example B';NumberOfCores=6;NumberOfLogicalProcessors=12;ThreadCount=$null;MaxClockSpeed=3000}
        }
        function Get-MpComputerStatus {
            if ($Case -eq 'Missing') {throw 'Cannot read status'}
            $rev=if ($Case -eq 'Update' -and $time.End) {'4.18.11.0'} else {'4.18.10.0'}
            [pscustomobject]@{
                AMProductVersion=$rev;AMEngineVersion='1.1.1.0';AntivirusSignatureVersion='1.8.9.1'
                RealTimeProtectionEnabled=$true;OnAccessProtectionEnabled=$true;BehaviorMonitorEnabled=$false
                AntivirusEnabled=$true;AntispywareEnabled='true';IoavProtectionEnabled=$true
            }
        }
        function Invoke-DeveloperTrials {
            param($Directory,$Plan)
            if ($Case -eq 'Failed') {throw 'Operation failed.'}
            $time.End=$true
            $run=[DefenderEvidence.DeveloperBaseline]::new()
            $run.Plan=$Plan
            $Plan.Frequency=10000000
            $run.Assemblies=@(foreach($name in 'System','System.Core','System.Data','System.Xml','System.Configuration') {
                $a=[DefenderEvidence.DeveloperAssembly]::new()
                $a.Name=$name
                $key=if ($name -eq 'System.Configuration') {'b03f5f7f11d50a3a'} else {'b77a5c561934e089'}
                $a.Identity="$name, Version=4.0.0.0, Culture=neutral, PublicKeyToken=$key"
                $a
            })
            $pos=0
            $at=0L
            $run.Samples=@(foreach($group in 'CreateWrite Read Delete','System','System.Core','System.Data','System.Xml','System.Configuration','Process') {
                for($i=1;$i -le $Plan.Iterations+$Plan.Warmups;$i++) {
                    foreach($op in $group.Split(' ')) {
                        $s=[DefenderEvidence.DeveloperSample]::new()
                        $s.Ordinal=++$pos
                        $s.Operation=$op
                        $s.Cycle=$i
                        $s.Warmup=$i -le $Plan.Warmups
                        $s.OffsetQpc=$at
                        $s.ElapsedQpc=@(120000,3000,500,700,400,0)[$i-1]
                        $at+=$s.ElapsedQpc
                        if ($op -notin 'CreateWrite','Read') { $at+=200 }
                        if ($op -eq 'Process') { $s.ExitCode=0 }
                        if ($op -like 'System*') { $s.AlreadyLoaded=$i -gt 1 }
                        $s
                    }
                }
            })
            $Plan.TotalQpc=$at
            $run
        }
        $time=@{End=$false}
        function Assert-DeveloperWindows { }
        Measure-MsDefenderDeveloperBaseline -OutputPath $Folder -Iterations 5 -Warmup 1 -NoPacing
    } $dir $Case
}
$export=Test-DevRun
$text=[IO.File]::ReadAllText($export.JsonReport)
$report=$text|ConvertFrom-Json
$b=$report.DeveloperBaseline
Confirm-Dev ($report.ReportMetadata.Kind -ceq 'DeveloperBaseline' -and $report.ReportMetadata.ComputerName -ceq $b.Plan.Machine) 'device identity'
Confirm-Dev ($b.Plan.Iterations -eq 5 -and $b.Plan.Warmups -eq 1 -and $b.Plan.Paced -eq $false -and $b.Plan.SizeBytes -eq 10240) 'plan'
Confirm-Dev ($b.Processors.Count -eq 2 -and $b.Processors[1].Socket -eq 2 -and $b.Processors[1].Model -ceq 'Example B' -and
    $null -eq $b.Processors[1].Threads -and $b.Processors[0].MaximumMHz -eq 2300) 'all sockets, no guessed threads'
Confirm-Dev ($b.Status.Count -eq 2 -and $b.Status[0].Platform -ceq '4.18.10.0' -and $b.Status[0].Point -ceq 'Before' -and
    $b.Status[1].Point -ceq 'After' -and $b.Status[0].RealTime -and $b.Status[0].Behavior -eq $false -and
    $null -eq $b.Status[1].Antispyware -and $null -eq $b.Status[0].Tamper -and $b.Status[1].IOAV) 'two typed protection reads'
Confirm-Dev ($b.Samples.Count -eq 54 -and $b.Samples[0].Warmup -and $b.Samples[0].ElapsedNs -eq 12000000 -and
    $b.Samples[18].AlreadyLoaded -eq $false -and $b.Samples[19].AlreadyLoaded -and $b.Samples[-1].ExitCode -eq 0) 'raw runs'
Confirm-Dev ($b.Summary.Count -eq 10 -and $b.Assemblies.Count -eq 5) 'unpooled and pooled'
$write=$b.Summary[0]
Confirm-Dev ($write.Operation -ceq 'CreateWrite' -and $write.Count -eq 5 -and $write.FirstNs -eq 300000 -and $write.RepeatP50Ns -eq 40000) 'first vs repeats'
Confirm-Dev ($write.MinNs -eq 0 -and $write.MeanNs -eq 92000 -and $write.P50Ns -eq 50000 -and $write.MadNs -eq 20000 -and
    $write.P95Ns -eq 300000 -and $write.P99Ns -eq 300000 -and $write.MaxNs -eq 300000) 'stats ignore warmup'
$pooled=@($b.Summary|Where-Object Operation -ceq 'Assembly')[0]
Confirm-Dev ($pooled.Count -eq 25 -and $pooled.MeanNs -eq 92000 -and $pooled.P50Ns -eq 50000 -and $pooled.MadNs -eq 20000 -and
    $null -eq $pooled.FirstNs -and $null -eq $pooled.RepeatP50Ns) 'pooled assemblies have five firsts'
# Saved text escapes backslashes, so look for the unique folder name.
Confirm-Dev ($text.IndexOf([IO.Path]::GetFileName($dir),[StringComparison]::OrdinalIgnoreCase) -lt 0) 'no parent path'
foreach($case in 'Normal','Missing','Update') {
    $result=if ($case -eq 'Normal') {$export} else {Test-DevRun $case}
    $name=if ($case -eq 'Normal') {'developer'} else {'developer-'+$case.ToLowerInvariant()}
    $parsed=[IO.File]::ReadAllText($result.JsonReport)|ConvertFrom-Json
    if ($case -eq 'Missing') {
        Confirm-Dev ($parsed.DeveloperBaseline.Processors.Count -eq 0 -and $null -eq $parsed.DeveloperBaseline.Status[0].RealTime -and
            $null -eq $parsed.DeveloperBaseline.Status[1].Platform -and $null -eq $parsed.DeveloperBaseline.Status[0].Engine) 'missing CPU and protection'
    } elseif ($case -eq 'Update') {
        Confirm-Dev ($parsed.DeveloperBaseline.Status[0].Platform -cne $parsed.DeveloperBaseline.Status[1].Platform) 'upgrade visible'
    }
    Copy-Item -LiteralPath $result.JsonReport -Destination (Join-Path $OutputRoot ($name+'.json')) -Force
    Copy-Item -LiteralPath $result.HtmlReport -Destination (Join-Path $OutputRoot ($name+'.html')) -Force
}
$prior=@(Get-ChildItem -LiteralPath $dir).Count
Reject-Dev {Test-DevRun Failed} 'Operation failed'
Confirm-Dev (@(Get-ChildItem -LiteralPath $dir).Count -eq $prior) 'no partial report after failure'
foreach ($case in 'Reverse','Short') {
    $probe=Test-DevRun $case
    $clocked=[IO.File]::ReadAllText($probe.JsonReport)|ConvertFrom-Json
    $reason=if ($case -eq 'Reverse') { 'Reversed' } else { 'Short interval' }
    Confirm-Dev ($clocked.DeveloperBaseline.Plan.ClockCheck -ceq $reason) "wall clock $case"
}
# The wait strategy can be exercised with delegates. No process is started.
$owner=[DefenderEvidence.DeveloperBaseline].GetMethod('WaitForProbe',[Reflection.BindingFlags]'Static,NonPublic')
Confirm-Dev ($null -ne $owner) 'owned process wait'
foreach($mode in 'Done','Timeout','Exited','Race','WaitError','Stuck') {
    $observed=@{Calls=0;Stops=0;Done=$false;Delay=0}
    $wait=[Func[int,bool]]{
        param($Timeout)
        $observed.Calls++
        $observed.Delay+=$Timeout
        if ($mode -eq 'WaitError' -and $observed.Calls -eq 1) {throw 'Wait failed.'}
        $observed.Done=($mode -in 'Done','Exited' -or ($observed.Stops -and $mode -ne 'Stuck'))
        return $mode -eq 'Done' -or ($observed.Stops -and $observed.Done)
    }
    $ended=[Func[bool]]{return $observed.Done}
    $stop=[Action]{
        $observed.Stops++
        if ($mode -eq 'Race') {
            $observed.Done=$true
            throw [InvalidOperationException]::new('Already exited.')
        }
    }
    $errorText=$null
    try { $null=$owner.Invoke($null,[object[]]@($wait,$ended,$stop)) } catch {$errorText=$_.Exception.ToString()}
    $expected=if ($mode -in 'Done','Exited') {0} else {1}
    Confirm-Dev ($observed.Stops -eq $expected -and $observed.Delay -le 10000 -and
        $observed.Calls -eq (1+$expected) -and (($null -eq $errorText) -eq ($mode -eq 'Done'))) "cleanup $mode"
    if ($mode -eq 'Stuck') { Confirm-Dev ($errorText -match 'cleanup') 'bounded shutdown warning' }
}
function Refuse-Dev([string]$Body,[string]$Case) {
    if ($Body -ceq $text){ throw "Invalid fixture unchanged for $Case" }
    $bad=Join-Path $dir 'bad.json'
    $dest=Join-Path $dir 'bad.xlsx'
    [IO.File]::WriteAllText($bad,$Body)
    $blocked=$false
    try { Export-MsDefenderWorkbook -ReportPath $bad -OutputPath $dest|Out-Null }
    catch { $blocked=$_.Exception.Message -match 'Invalid (developer|Defender)' }
    Confirm-Dev ($blocked -and -not [IO.File]::Exists($dest)) "block $Case"
}
Refuse-Dev $text.Replace('"SchemaVersion":3','"schemaVersion":3') '1 SchemaVersion'
Refuse-Dev $text.Replace('"DeveloperBaseline":','"developerBaseline":') '2 DeveloperBaseline'
Refuse-Dev $text.Replace('"ComputerName":"DEV-EXAMPLE"','"ComputerName":"OTHER"') '3 ComputerName'
Refuse-Dev $text.Replace('"Iterations":5','"Iterations":6') '4 Iterations'
Refuse-Dev $text.Replace('"Volume":"C:\\"','"Volume":"bad"') '5 Volume'
Refuse-Dev $text.Replace('"Socket":2','"Socket":1') '6 Socket'
Refuse-Dev $text.Replace('"Threads":8','"Threads":0') '7 Threads'
Refuse-Dev $text.Replace('"Frequency":10000000','"Frequency":9990000') '8 Frequency'
Refuse-Dev $text.Replace('"Runtime":"8.0.0"','"Runtime":""') '9 Runtime'
Refuse-Dev $text.Replace('"Ordinal":1,','"Ordinal":2,') '10 Ordinal'
Refuse-Dev $text.Replace('"Warmup":true','"Warmup":false') '11 Warmup'
Refuse-Dev $text.Replace('"Cycle":2,','"Cycle":3,') '12 Cycle'
Refuse-Dev $text.Replace('"ExitCode":0','"ExitCode":9') '13 ExitCode'
Refuse-Dev $text.Replace('"AlreadyLoaded":true','"AlreadyLoaded":false') '14 AlreadyLoaded'
Refuse-Dev $text.Replace('"ElapsedNs":12000000','"ElapsedNs":11999999') '15 ElapsedNs'
Refuse-Dev $text.Replace('"OffsetQpc":120000','"OffsetQpc":1') '16 OffsetQpc'
Refuse-Dev $text.Replace('"ElapsedQpc":3000','"ElapsedQpc":3001') '17 ElapsedQpc'
Refuse-Dev $text.Replace('"ElapsedQpc":0,','"ElapsedQpc":0.0,') '18 ElapsedQpc'
Refuse-Dev $text.Replace('"Count":25','"Count":24') '19 Count'
Refuse-Dev $text.Replace('"FirstNs":300000','"FirstNs":1') '20 FirstNs'
Refuse-Dev $text.Replace('"MadNs":20000','"MadNs":20001') '21 MadNs'
Refuse-Dev $text.Replace('"Point":"After"','"Point":"Before"') '22 Point'
Refuse-Dev $text.Replace('"Behavior":false','"Behavior":"no"') '23 Behavior'
Refuse-Dev $text.Replace('"Platform":"4.18.10.0"','"Platform":"error"') '24 Platform'
Refuse-Dev $text.Replace('b03f5f7f11d50a3a','b77a5c561934e089') '25 token'
Refuse-Dev $text.Replace('"Operation":"Read"','"Operation":"Write"') '26 Operation'
Refuse-Dev $text.Replace('"MeanNs":92000','"MeanNs":92001') '27 MeanNs'
Refuse-Dev $text.Replace('"SizeBytes":10240','"SizeBytes":10240,"SizeBytes":10240') '28 SizeBytes'
Refuse-Dev $text.Replace('"OffsetQpc":120000,','"OffsetQpc":120001,') 'altered OffsetQpc'
Refuse-Dev $text.Replace('"AtUnixMs":1791000001000','"AtUnixMs":1790999999999') 'altered AtUnixMs'
Refuse-Dev $text.Replace('"ClockCheck":"Consistent"','"ClockCheck":"Reversed"') 'altered ClockCheck'
Reject-Dev {Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'redacted.xlsx') -Redact} 'restricted data'
$book=Export-MsDefenderWorkbook -ReportPath $export.JsonReport -OutputPath (Join-Path $dir 'developer.xlsx')
Confirm-Dev ($book.Length -gt 0) 'open workbook'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($book.FullName)
try {
    $reader=[IO.StreamReader]::new($archive.GetEntry('xl/workbook.xml').Open())
    try {$names=$reader.ReadToEnd()} finally { $reader.Dispose() }
    foreach ($name in 'DeveloperPlan','DeveloperProcessors','DeveloperStatus','DeveloperAssemblies','DeveloperSummary','DeveloperSamples') {
        Confirm-Dev ($names.Contains('name="'+$name+'"')) "sheet $name"
    }
} finally { $archive.Dispose() }
Write-Host "[PASS] $checks developer baseline checks."
