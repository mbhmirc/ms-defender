#Requires -Version 5.1
# Exercise real file and pipeline paths. Inject deterministic data at OS boundaries.
[CmdletBinding()]
param([string]$OutputRoot)
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$dir=[IO.Directory]::CreateDirectory((Join-Path $OutputRoot ([guid]::NewGuid().ToString('N'))))
& (Get-Module MSDefender) {
    param($dir)
    $ErrorActionPreference='Stop'
    $checks=[Collections.Generic.List[string]]::new()
    function Check([bool]$Condition,[string]$Label) {
        if (-not $Condition) { throw "Failed $Label" }
        $checks.Add($Label)
    }
    function Reject([scriptblock]$Action,[string]$Expected) {
        try { & $Action | Out-Null }
        catch { if ($_.Exception.Message -like "*$Expected*") { $checks.Add($Expected);return };throw }
        throw "Expected rejection for $Expected"
    }
    $mac=ConvertFrom-MacProcessSample @(' 64.0 1024 /opt/mdatp/wdavdaemon_unprivileged','32,0 2048 /opt/mdatp/wdavdaemon','16.0 4096 /usr/app/Other') 8 100 -Detail
    Check ($mac.HostCpu -eq 14 -and $mac.EngineCpu -eq 12 -and $mac.DefenderMiB -eq 3) 'macOS process scaling'
    Check ($null -eq $mac.DefenderIoMiBs -and $null -eq $mac.HostRam) 'unreported macOS readings remain unknown'
    Reject { ConvertFrom-MacProcessSample @('bad row') 4 100 } 'No readable macOS'
    $memory=@{TotalVisibleMemorySize=8192;FreePhysicalMemory=2048}
    $processes=@(foreach ($name in 'MsMpEng','MsSense','chrome#1','frxsvc','CtxApp','WINWORD','svchost','build','Idle','_Total') {
        [pscustomobject]@{Name=$name;PercentProcessorTime=80;WorkingSet=8MB;IOReadBytesPersec=1MB;IOWriteBytesPersec=2MB}
    })
    $now=[datetimeoffset]::new(2026,1,1,12,0,0,[timespan]::Zero)
    $sample=ConvertTo-DefenderSample $now.ToUnixTimeMilliseconds() 8 64 $memory $processes -Detail
    Check ($sample.HostRam -eq 75 -and $sample.HostCpu -eq 64) 'host counters'
    Check ($sample.DefenderCpu -eq 20 -and $sample.EngineCpu -eq 10) 'CPU normalisation'
    Check ($sample.DefenderMiB -eq 16 -and $sample.DefenderIoMiBs -eq 6) 'working set and throughput'
    Check ($sample.Groups.Count -eq 7 -and $sample.Top.Count -eq 5) 'workload attribution and caps'
    $absent=ConvertTo-DefenderSample 2 4 $null $null @($processes[1])
    Check ($null -eq $absent.DefenderCpu -and $null -eq $absent.HostRam) 'unknown engine and RAM'
    $s=Get-DefenderResourceSummary @($sample,$sample,$sample,$absent)
    Check ($s.DefenderCpuMean -eq 20 -and $s.DefenderCpuSamples -eq 3) 'means ignore missing samples'
    $p=Get-DefenderPressure $s 8 2
    Check ($p.Status -eq 'Elevated' -and $p.CoveragePct -eq 75) 'high CPU with coverage'
    $fraction=Get-DefenderPressure $s 9 2
    Check ($fraction.Status -eq 'Unknown' -and $fraction.CoveragePct -eq 66.7) 'four and a half expected intervals do not round to four'
    $near=Get-DefenderPressure $s 8.575 2
    Check ($near.Status -eq 'Unknown' -and $near.CoveragePct -eq 70 -and !$near.CoverageMet) 'rounded display does not grant coverage'
    $exact=Get-DefenderPressure @{DefenderCpuSamples=7;DefenderCpuMean=20;DefenderCpuPeak=30} 20 2
    Check ($exact.Status -eq 'Elevated' -and $exact.CoveragePct -eq 70 -and $exact.CoverageMet) 'include exactly seventy percent'
    $sparse=Get-DefenderPressure $s 10 2
    Check ($sparse.Status -eq 'Unknown') 'insufficient coverage'
    $suggestions=@(foreach ($v in 1,2,3) { @{EvidenceMs=1000*$v;RelativeSharePercent=50-11*$v;Value="sample$v"} })
    $screen=Select-DefenderReviewCandidates @{Suggestions=$suggestions} $p
    Check ($screen.Candidates.Count -eq 1 -and $screen.Candidates[0].Value -eq 'sample2' -and $screen.Held.Count -eq 2) 'duration and share gates'
    Check ((Select-DefenderReviewCandidates @{Suggestions=$suggestions} $sparse).Candidates.Count -eq 0) 'unknown CPU withholds all'
    $folder=[IO.Directory]::CreateDirectory((Join-Path $dir DefenderHistory))
    $machine=[Environment]::MachineName
    $old=Join-Path $folder.FullName ("DefenderResource_$($machine)_20251201_"+('a'*32)+'.jsonl')
    $keep=Join-Path $folder.FullName 'sentinel.jsonl'
    Set-Content -LiteralPath $old,$keep -Value 'keep unrelated files'
    function Get-MsDefenderResourceSample { param([switch]$Detail) $sample }
    $out=@(Watch-MsDefenderPerformance -IntervalSeconds 1 -DurationSeconds 1 -HistoryDirectory $dir -LiveDashboard -Detail)
    Check ($out.Count -eq 1 -and -not (Test-Path -LiteralPath $old) -and (Test-Path -LiteralPath $keep)) 'retention limited to owned journals'
    $page=Get-ChildItem -LiteralPath $folder.FullName -Filter '*.html'
    Check (([IO.File]::ReadAllText($page.FullName)) -notmatch '"LiveRefreshSeconds":') 'stopped dashboard does not reload'
    $journal=Get-ChildItem -LiteralPath $folder.FullName -Filter 'DefenderResource_*.jsonl'
    $lines=@('{"AtMs":'+($sample.AtMs+50)+',"DefenderCpu":72}')
    [IO.File]::AppendAllText($journal.FullName,($lines -join '')+"`n{partial`n")
    $window=Export-MsDefenderHistory -HistoryDirectory $dir -Since $now -Until $now.AddHours(1) -WarningAction SilentlyContinue
    $report=Read-DefenderReport $window.JsonReport
    $point=$report.ResourceSamples[0]
    Check ($point.DefenderCpu -eq 46 -and $point.DefenderCpuPeak -eq 72 -and $point.Readings -eq 2) 'history compaction preserves peak'
    Check ($point.HostCpu -eq 64) 'missing history values excluded from means'
    Reject {Export-MsDefenderHistory -HistoryDirectory $dir -Since $now.AddDays(1) -Until $now.AddDays(2)} 'No journal samples'
    Reject {Export-MsDefenderHistory -HistoryDirectory $dir -Since $now -Until $now} 'later than Since'

    function FakeRun([double[]]$times) {
        [pscustomobject]@{ReportMetadata=@{ComputerName='host';WorkloadId='compile';WorkloadHash=('A'*64);RealTimeProtection=$true
            Platform='Windows';LogicalProcessors=4;SyntheticWorkload=$false};WorkloadMeasurement=@{ElapsedMs=$times;Succeeded=$true;Warmup=1};ResourceSummary=$s}
    }
    $a=FakeRun @(100,101,99)
    $b=FakeRun @(80,81,79)
    $result=Get-DefenderVerification $a $b
    Check ($result.Verdict -eq 'Faster' -and $result.ElapsedReductionPct -eq 20 -and -not $result.CausationEstablished) 'clear improvement'
    Check ((Get-DefenderVerification $b $a).Verdict -eq 'Slower') 'regression'
    foreach ($times in @(89,94,100),@(96,97,96),@(20,30),@(20,30,0),@(1,2,3,4)) {
        Check ((Get-DefenderVerification $a (FakeRun $times)).Verdict -eq 'Inconclusive') "uncertain timings $times"
    }
    foreach ($field in 'ComputerName','WorkloadId','WorkloadHash','LogicalProcessors','RealTimeProtection','Platform','SyntheticWorkload','Redacted') {
        $other=FakeRun @(20,25,30)
        $other.ReportMetadata[$field]='false'
        Check ((Get-DefenderVerification $a $other).Verdict -eq 'Inconclusive') "reject mismatch $field"
    }
    $other=FakeRun @(20,25,30)
    $other.WorkloadMeasurement.Succeeded='false'
    Check ((Get-DefenderVerification $a $other).Verdict -eq 'Inconclusive') 'strict booleans'
    $task={ Write-Output 'do-not-serialize-098' }
    $one=Measure-MsDefenderWorkload -WorkloadId demo -OutputPath $dir -Iterations 3 -Workload $task
    $two=Measure-MsDefenderWorkload -WorkloadId demo -OutputPath $dir -Iterations 3 -Workload $task -BaselineReport $one.JsonReport
    Check ((Test-Path -LiteralPath $two.VerificationPath) -and (Test-Path -LiteralPath $two.HtmlReport)) 'benchmark files'
    Check (-not ([IO.File]::ReadAllText($two.JsonReport).Contains('do-not-serialize-098'))) 'no script source or output'
    Reject {Measure-MsDefenderWorkload -WorkloadId bad -OutputPath $dir -Workload {throw 'Failed operation'}} 'Failed operation'
    if ($env:OS -eq 'Windows_NT') {
        Reject {Measure-MsDefenderWorkload -WorkloadId bad -OutputPath $dir -Workload { & cmd.exe /c 'exit 9' }} 'exit code 9'
    } else {
        Reject {Measure-MsDefenderWorkload -WorkloadId bad -OutputPath $dir -Workload { & /bin/false }} 'exit code 1'
    }
    $global:LASTEXITCODE=0
    $e=Get-DefenderEndpointEvidence @{'AMRunningMode'='Passive'} @{AttackSurfaceReductionRules_Ids=@('a','b','c','d','e');AttackSurfaceReductionRules_Actions=@(0,1,2,6)}
    Check (($e.ASR.Action -join ',') -eq 'Disabled,Block,Audit,Warn,Unknown') 'ASR pairing'
    Check ($e.Status.AMRunningMode -eq 'Passive') 'status projection'
    function Get-MpComputerStatus { @{AMRunningMode='Normal';RealTimeProtectionEnabled=$true} }
    function Get-MpPreference { @{ExclusionIpAddress=@('192.0.2.1');ExclusionProcess=@();EnableNetworkProtection=1} }
    function Get-DlpCompliancePolicy { [pscustomobject]@{Name='Example DLP'} }
    function Get-DlpComplianceRule { [pscustomobject]@{Name='Review';BlockAccess=$true} }
    $diag=Export-MsDefenderDiagnostics -OutputPath $dir -IncludePurview
    $snapshot=Read-DefenderReport $diag.JsonReport
    Check ($snapshot.Endpoint.Purview.Policies[0].Name -eq 'Example DLP' -and $snapshot.ExclusionDiscovery.IpAddresses.Count -eq 1) 'existing DLP session and IPs'
    $manifestVersion=[string](Get-Module MSDefender).Version
    Check ($manifestVersion -and $snapshot.ReportMetadata.ModuleVersion -ceq $manifestVersion) 'report names the module version that wrote it'
    Check ($null -eq (Get-DefenderModuleVersion (Join-Path $dir 'missing.psd1'))) 'missing manifest leaves the version unknown'
    Check ($null -eq $snapshot.ExclusionDiscovery.Paths -and $snapshot.ExclusionDiscovery.Processes -is [array] -and
        $snapshot.ExclusionDiscovery.Processes.Count -eq 0) 'absent preferences do not become empty exclusion lists'
    $lists=Get-EndpointPreferenceLists @{}
    Check ($null -eq $lists.ASRExceptions -and $lists.ControlledFolderState -eq 'Not reported' -and
        $snapshot.Endpoint.ASRReview.AssignmentState -eq 'Not reported') 'absent detailed lists and assignments'
    $partial=Get-EndpointPreferenceLists @{ControlledFolderAccessProtectedFolders=@('Test');AttackSurfaceReductionOnlyExclusions=@()}
    Check ($partial.ControlledFolders.Count -eq 1 -and $partial.ControlledFolderState -eq 'Partial' -and
        $partial.ASRExceptions -is [array] -and $partial.ASRExceptions.Count -eq 0) 'readable folder entries retained with partial coverage'
    $source=Join-Path $dir 'input.etl'
    Set-Content -LiteralPath $source -Value 'fixture'
    function Get-MpPerformanceReport {
        [CmdletBinding()]
        param($Path,$TopFiles,$TopProcesses,$TopExtensions,$TopScans,$TopScansPerFile,$TopScansPerProcess,$TopScansPerExtension,$TopPaths,$TopFilesPerPath,$TopProcessesPerFile,$MinDuration,[switch]$Raw)
        if ($TopScansPerExtension -ne 3 -or $TopScansPerFile -or $TopScansPerProcess -or $TopFilesPerPath -or $TopProcessesPerFile) {
            throw 'Request only the nested extension rows used for attribution.'
        }
        if (-not $Raw -or $MinDuration -ne '0ms' -or $TopPaths -ne 25) { throw 'Incorrect replay options.' }
        [pscustomobject]@{TopFiles=@();TopExtensions=@();TopProcesses=@();TopPaths=@([pscustomobject]@{Path='D:\sample';Count=1;TotalDuration=1234500})
          TopScans=@([pscustomobject]@{Path='D:\sample\file.txt';Duration=1234500;StartTime=$now.ToFileTime();ProcessPath='D:\test.exe'})}
    }
    $replay=Import-MsDefenderRecording -Path $dir -OutputPath $dir -SourceHost 'hidden-machine' -RecordingSeconds 30
    $data=Read-DefenderReport $replay.JsonReport
    Check ($data.PerformanceImpactTable.Count -eq 2 -and $data.PerformanceImpactTable[0].DurationMs -eq 123.45) 'ETL replay ticks and paths'
    Check ($data.TopScanContexts[0].StartUnixMs -eq $sample.AtMs) 'alignment clock'
    $invalid=Join-Path $dir 'hidden-missing.json'
    $fleet=Invoke-MsDefenderFleet -ReportPath $replay.JsonReport,$window.JsonReport,$invalid -OutputPath $dir -Redact
    Check ($fleet.Failed -eq 1 -and $fleet.Received -eq 2 -and (Test-Path -LiteralPath $fleet.HtmlReport)) 'partial fleet'
    Check ([IO.File]::ReadAllText($fleet.HtmlReport) -notmatch 'hidden-machine|hidden-missing|frxsvc|1767268800000') 'no path, name, timestamp or groups in shared output'
    Reject {Invoke-MsDefenderFleet -ReportPath $invalid -OutputPath $dir} 'No reports received'

    $csv=Join-Path $dir 'device.csv'
    $gz=Join-Path $dir 'devices.jsonl.gz'
    [IO.File]::WriteAllText($csv,"DeviceId,CveId,Severity,SoftwareName,CvssScore`na,CVE-2026-0001,Critical,Editor,9.3")
    $stream=[IO.Compression.GZipStream]::new([IO.File]::Create($gz),[IO.Compression.CompressionMode]::Compress)
    $writer=[IO.StreamWriter]::new($stream)
    try {
        $writer.WriteLine('{"DeviceId":"A","CveId":"CVE-2026-0001","SoftwareName":"Editor"}')
        $writer.WriteLine('{"DeviceName":"b","CveId":"CVE-2026-0002","VulnerabilitySeverityLevel":"Low","RecommendedSecurityUpdate":"Update editor"}')
    } finally { $writer.Dispose() }
    $import=Import-MsDefenderExposure -Path $csv,$gz -OutputPath $dir
    $snapshot=Read-DefenderReport $import.JsonReport
    Check ($snapshot.Exposure.Records.Count -eq 2 -and $snapshot.Exposure.Duplicates -eq 1) 'CSV and gzip JSONL deduplication'
    Check ($snapshot.Exposure.Records[0].Score -eq 9.3 -and $snapshot.Exposure.Records[1].Severity -eq 'Low') 'severity and numeric fields'
    Reject {Import-MsDefenderExposure -Path $one.JsonReport -OutputPath $dir} 'Expected DeviceName'
    Reject {Export-MsDefenderDashboard -ReportPath $import.JsonReport -OutputPath $page.FullName -Redact} 'restricted data'
    $plan=@{Ticket='Case 125';Owner='review-private';Reason='Confirm matched run';ReviewBy=[datetimeoffset]::UtcNow.AddDays(7);OutputPath=$dir}
    $review=New-MsDefenderReview @plan -ReportPath $two.JsonReport -Decision Investigate
    $next=New-MsDefenderReview @plan -ReportPath $review.JsonReport -Decision Retest
    $log=Read-DefenderReport $next.JsonReport
    Check ($log.Reviews.Count -eq 2 -and $log.Reviews[1].ReportSha256 -eq (Get-FileHash -LiteralPath $review.JsonReport).Hash) 'review provenance and follow-up'
    Reject { New-MsDefenderReview @plan -ReportPath $review.JsonReport -Decision Keep -RollbackPlan 'Restore prior policy' } 'matched non-demo'
    $shared=Export-MsDefenderDashboard -ReportPath $review.JsonReport -OutputPath (Join-Path $dir shared.html) -Redact
    Check (-not [IO.File]::ReadAllText($shared.FullName).Contains('review-private')) 'review and owner redaction'
    $sheet=Join-Path $dir 'review.xlsx'
    $special=Read-DefenderReport $replay.JsonReport
    $special.PerformanceImpactTable[0].Item='=1+1 <tag> & "quotes"'
    $safe=Save-DefenderReport $special $dir
    $book=Export-MsDefenderWorkbook -ReportPath $safe.JsonReport,$window.JsonReport,$import.JsonReport -OutputPath $sheet
    Check ($book.Length -gt 1024) 'real workbook written'
    Reject { Export-MsDefenderWorkbook -ReportPath $safe.JsonReport -OutputPath $sheet } 'already exists'
    $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($sheet),[IO.Compression.ZipArchiveMode]::Read)
    try {
        $reader=[IO.StreamReader]::new($zip.GetEntry('xl/worksheets/sheet3.xml').Open())
        try { $xml=[xml]$reader.ReadToEnd() } finally { $reader.Dispose() }
        $cells=$xml.worksheet.sheetData.row[1].c
        Check ($cells[3].t -eq 'inlineStr' -and $cells[3].is.t.InnerText -eq $special.PerformanceImpactTable[0].Item) 'workbook formula text and XML escaping'
        Check ($cells[4].v -eq '123.45') 'invariant numeric cell'
    } finally { $zip.Dispose() }
    foreach ($pair in @(@('review',$next.HtmlReport),@('exposure',$import.HtmlReport),@('history',$window.HtmlReport),@('fleet',$fleet.HtmlReport),@('benchmark',$two.HtmlReport),@('endpoint',$diag.HtmlReport))) {
        Copy-Item -LiteralPath $pair[1] -Destination (Join-Path (Split-Path $dir -Parent) ($pair[0]+'.html')) -Force
    }
    Write-Host "[PASS] $($checks.Count) resource, history, evidence, benchmark, diagnostics, replay, fleet and exposure checks."
} $dir.FullName
