#Requires -Version 5.1
<#
.SYNOPSIS
    Make three fictitious saved audits and a portable dashboard. No Defender access.
#>
[CmdletBinding()]
param([string]$OutputRoot)

if (-not $OutputRoot) { $OutputRoot = Join-Path $PSScriptRoot '..\tests\results\demo' }

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\MSDefender\MSDefender.psd1') -Force
$directory = [IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputRoot))
$processes = @(
    'D:\Build\Tools\MSBuild.exe'
    'C:\Program Files\dotnet\dotnet.exe'
    'D:\Build\Tools\VBCSCompiler.exe'
    'C:\Program Files\Git\bin\git.exe'
    'D:\Build\Tools\node.exe'
    'D:\Build\Tools\nuget.exe'
)
$folders = 'D:\Build\Atlas\obj\Release','D:\Build\Atlas\bin\Release','D:\Build\.nuget\packages','D:\Build\Atlas\src','D:\Build\Atlas\logs','D:\Build\Atlas\web'
$extensions = '.pdb','.dll','.nupkg','.cs','.log','.json'
$seconds = 180,300,300
$paths = foreach ($run in 0..2) {
    $time = [DateTime]::new(2026,4,(6+$run),14,32,18)
    $origin = [datetimeoffset]::new([datetime]::SpecifyKind($time,[DateTimeKind]::Utc)).AddSeconds(-$seconds[$run]).ToUnixTimeMilliseconds()
    $samples = @(for ($n=0;$n -lt $seconds[$run];$n+=5) {
        $cpu=[math]::Round((7+13*[math]::Pow([math]::Sin($n/22),2)+17*[math]::Pow([math]::Sin($n/8),8))*@(0.65,0.8,1)[$run],1)
        $ram=352+($n%65)
        $io=[math]::Round($cpu*1.35,1)
        [pscustomobject]@{
            AtMs=$origin+$n*1000; HostCpu=($cpu+34+($n%22)); HostRam=64; DefenderCpu=$cpu
            EngineCpu=($cpu-2); DefenderMiB=$ram; DefenderIoMiBs=$io
            Groups=@(@{Group='Defender';Count=3;Cpu=$cpu;MiB=$ram;IoMiBs=$io},@{Group='Other';Count=38;Cpu=32;MiB=2048;IoMiBs=78})
            Top=@(@{Name='MSBuild';Group='Other';Cpu=32;MiB=576;IoMiBs=71})
        }
    })
    $summary=& (Get-Module MSDefender) {param($rows) Get-DefenderResourceSummary $rows} $samples
    $impact = @()
    $hotspots = @()
    $contexts = @()
    for ($i=0; $i -lt 6; $i++) {
        $factor = @(
            @(0.38,0.82,0.72,0.34,0.58,0.66),
            @(0.76,1.12,1.12,0.92,1.12,0.96),
            @(1,1,1,1,1,1)
        )[$run][$i]
        $procMs = [int](@(18640,11290,7240,3430,2450,1750)[$i]*$factor)
        $extMs = [int](@(17480,12060,6670,3980,2750,1860)[$i]*$factor)
        $count = [int](@(1648,1240,880,686,372,278)[$i]*$factor)
        $file = $folders[$i]+'\Atlas.'+@('Core','Services','SDK','Worker','Build','Config')[$i]+$extensions[$i]
        $fileMs = [int]($extMs * 0.26)
        $level = if ($extMs -ge 5000) { 'HIGH' } elseif ($extMs -ge 1000) { 'MEDIUM' } else { 'LOW' }
        $coverage = @(84,73,62,54,46,22)[$i]
        $hotspots += [ordered]@{
            Extension=$extensions[$i]; RawExtension=$extensions[$i].TrimStart('.'); Count=$count
            EstimatedImpact=$level; TotalDurationMs=$extMs; ObservedCoveragePercent=$coverage
            DominantFolderPath=$folders[$i]; DominantProcessPath=$processes[$i]
            DominantFolderShare=100; AttributionSource='Extension scans'
            HotspotFolders=@([ordered]@{
                FolderPath=$folders[$i]; TotalDurationMs=($extMs*$coverage/100); ShareOfObservedDuration=100
                TopProcessPath=$processes[$i]; ExamplePaths=@($file)
            })
        }
        foreach ($kind in 'Process','Extension','File') {
            $ms = switch ($kind) { 'Process' { $procMs } 'Extension' { $extMs } 'File' { $fileMs } }
            $item = switch ($kind) { 'Process' { $processes[$i] } 'Extension' { $extensions[$i] } 'File' { $file } }
            $impact += [ordered]@{
                Category=$kind; Item=$item; DurationMs=$ms
                Count=if ($kind -eq 'File') { 12+$i } else { $count }
                Impact=if ($ms -ge 5000) { 'HIGH' } elseif ($ms -ge 1000) { 'MEDIUM' } else { 'LOW' }
            }
        }
        for ($j=0; $j -lt 3; $j++) {
            $duration = [math]::Max(100,[int](($fileMs/6) * (3-$j)))
            $scanType = if ($j -eq 1) { 'OnClose' } else { 'OnOpen' }
            $rating = if ($duration -ge 1000) { 'MEDIUM' } else { 'LOW' }
            $contexts += [ordered]@{
                TargetPath=$file; ProcessPath=$processes[$i]; ScanType=$scanType; DurationMs=$duration
                EstimatedImpact=$rating; Reason='RealTime'; ScanState='Measured'; SkipReason='Not skipped'
                StartUnixMs=$origin+1000*(3+($i*9)+($j*58))
                StartTimeLocal=$time.AddSeconds(-$seconds[$run]+3+($i*9)+($j*58)).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
            }
            $impact += [ordered]@{ Category='Scan'; Item="$scanType | $file"; DurationMs=$duration; Count=1; Impact=$rating }
        }
    }
    # Keep both observations stable on the two comparable builds. The first
    # machine illustrates why a version shift prevents a timing verdict.
    $signature=if ($run -eq 0) { '1.447.120.0' } else { '1.447.121.0' }
    $report = [ordered]@{
        ReportMetadata=[ordered]@{
            Demo=$true; ComputerName=@('BUILD-SRV-02','BUILD-SRV-04','BUILD-SRV-04')[$run]
            RecordingStartUnixMs=$origin; SampleIntervalSeconds=5; LogicalProcessors=8; Platform='Demo'
            WorkloadId='Example build'; WorkloadHash=('A'*64); GeneratedAt=$time.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
            RecordDuration=$seconds[$run]; TopN=25; MinDurationMs=0; SyntheticWorkload=$false
            RealTimeProtection=$true; RealTimeProtectionEnd=$true
            VersionCheck=1; VersionStartUnixMs=$origin-1000; VersionEndUnixMs=$origin+1000*$seconds[$run]+1000
            DefenderEngine='4.18.26020.6'; DefenderEngineEnd='4.18.26020.6'
            DefenderCoreEngine='1.1.26020.3'; DefenderCoreEngineEnd='1.1.26020.3'
            SignatureVersion=$signature; SignatureVersionEnd=$signature
            CABSnapshot=@{Fresh=$true; LastWriteTime=$time.AddMinutes(-6).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)}
        }
        ResourceSamples=$samples; ResourceSummary=$summary
        ResourcePressure=& (Get-Module MSDefender) {param($s,$t) Get-DefenderPressure $s $t 5} $summary $seconds[$run]
        WorkloadMeasurement=@{Succeeded=$true;Warmup=1;ElapsedMs=@(@(26000,26800,26400),@(32000,32400,31900),@(38200,39700,39100))[$run]}
        Endpoint=@{
            Status=@{AMRunningMode='Normal';AntivirusSignatureAge=0;AntivirusSignatureVersion=$signature
                AMProductVersion='4.18.26020.6';AMEngineVersion='1.1.26020.3';RealTimeProtectionEnabled=$true}
            Preferences=@{EnableNetworkProtection=if ($run) { 1 } else { 2 }}
            ASR=@(@{RuleId='Example rule';Action=if ($run) { 'Block' } else { 'Audit' }})
            Detailed=$true; Events=@(@{When='2026-04-06';Area='ASR';Id=1122;Level='Information';Source='Antivirus';Message='Illustrative audit event'})
        }
        ExtensionHotspots=$hotspots; PerformanceImpactTable=$impact; TopScanContexts=$contexts
        ExclusionDiscovery=@{ Source='Get-MpPreference'; Paths=@('D:\Legacy\Build\*.cache'); Processes=@(); Extensions=@() }
        ExclusionSuggestions=@(); SuppressedCandidates=@()
        CABIntelligence=@{
            EffectiveConfig=@{ RealTimeProtectionEnabled=$true; BehaviorMonitoringEnabled=$true; ScriptScanningEnabled=$true }
            NetworkProtection=@{ Mode=if($run -eq 0){'Audit'}else{'Block'} }
            ScanSkips=@{ TotalSkipped=(8-$run); ByReason=@{Cached=(8-$run)} }
            RecentDetections=@(); FilterDrivers=@(@{Name='WdFilter'; Altitude=328010; Instances=5})
        }
    }
    $path = Join-Path $directory.FullName "DefenderPerf_Demo_$run.json"
    $report | ConvertTo-Json -Depth 12 | Out-File -LiteralPath $path -Encoding UTF8
    $path
}
Export-MsDefenderDashboard -ReportPath $paths -OutputPath (Join-Path $directory.FullName 'DefenderDashboard-Demo.html') -Force
