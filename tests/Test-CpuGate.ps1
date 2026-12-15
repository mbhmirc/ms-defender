#Requires -Version 5.1
# Defender CPU gate arithmetic, console notes and processor count. Synthetic samples only.
# Nothing here reads or changes Defender; CIM is replaced inside the module scope.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$repo=Split-Path -Parent $PSScriptRoot
& (Get-Module MSDefender) {
    param($repo)
    $ErrorActionPreference='Stop'
    Set-StrictMode -Version Latest
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Gate([bool]$Condition,[string]$Label) {
        if (-not $Condition) { throw "Failed $Label" }
        $checks.Add($Label)
    }
    function New-Summary([int]$Count,$Mean,$Peak) {
        [pscustomobject]@{DefenderCpuSamples=$Count;DefenderCpuMean=$Mean;DefenderCpuPeak=$Peak}
    }
    function Get-Text($Messages) { (@($Messages) | ForEach-Object { $_.Text }) -join "`n" }

    # F21: three busy cores on a 32-processor server are 9.375% of the machine.
    $busy=New-Summary 30 9.375 12.5
    $legacy=Get-DefenderPressure $busy 60 2
    Confirm-Gate ($legacy.Status -eq 'Below threshold') 'machine-wide percentages alone stay unchanged without a core count'
    Confirm-Gate ((@($legacy.PSObject.Properties.Name) -join ',') -eq 'Status,CoveragePct,CoverageMet,MeanThreshold,PeakThreshold,MinimumTargetShare,MinimumTargetMs') 'legacy pressure shape for workstation and history reports'
    $server=Get-DefenderPressure $busy 60 2 -Cores 32
    Confirm-Gate ($server.Status -eq 'Elevated') 'three busy cores on 32 processors are elevated'
    Confirm-Gate ($server.Cores -eq 32 -and $server.MeanThresholdCores -eq 1 -and $server.PeakThresholdCores -eq 2) 'core thresholds reported'
    Confirm-Gate ($server.DefenderCpuMeanCores -eq 3 -and $server.DefenderCpuPeakCores -eq 4) 'mean and peak expressed in cores'
    Confirm-Gate ($server.MeanThreshold -eq 15 -and $server.PeakThreshold -eq 30) 'percentage thresholds kept'
    $strict=Get-DefenderPressure $busy 60 2 -Cores 32 -MeanCores 4 -PeakCores 8
    Confirm-Gate ($strict.Status -eq 'Below threshold' -and $strict.MeanThresholdCores -eq 4) 'core thresholds are parameters'
    $peakOnly=Get-DefenderPressure (New-Summary 30 1 6.25) 60 2 -Cores 32
    Confirm-Gate ($peakOnly.Status -eq 'Elevated') 'two-core peak on 32 processors is elevated'
    $quiet=Get-DefenderPressure (New-Summary 30 3 6) 60 2 -Cores 32
    Confirm-Gate ($quiet.Status -eq 'Below threshold') 'under one core mean and two cores peak stays below'
    # On small hosts the percentage gate is lower than one core and still applies.
    $small=Get-DefenderPressure (New-Summary 30 16 20) 60 2 -Cores 4
    Confirm-Gate ($small.Status -eq 'Elevated' -and $small.DefenderCpuMeanCores -eq 0.64) 'percentage gate kept on four processors'
    $smallQuiet=Get-DefenderPressure (New-Summary 30 9 20) 60 2 -Cores 4
    Confirm-Gate ($smallQuiet.Status -eq 'Below threshold') 'quiet four-processor host stays below'
    $sparse=Get-DefenderPressure (New-Summary 2 50 90) 60 2 -Cores 32
    Confirm-Gate ($sparse.Status -eq 'Unknown') 'coverage still required'
    $none=Get-DefenderPressure (Get-DefenderResourceSummary @()) 60 2 -Cores 32
    Confirm-Gate ($none.Status -eq 'Unknown' -and $null -eq $none.DefenderCpuMeanCores) 'no readings stay unknown'

    $suggestions=@(
        @{EvidenceMs=5000;RelativeSharePercent=60;Value='D:\Sample\Build'}
        @{EvidenceMs=3000;RelativeSharePercent=30;Value='sample.exe'}
    )
    $elevated=Select-DefenderReviewCandidates @{Suggestions=$suggestions} $server
    Confirm-Gate ($elevated.Candidates.Count -eq 2 -and $elevated.Held.Count -eq 0) 'many-core candidates reach review'

    # F22: held candidates and an unevaluated gate are reported on the console.
    $unknown=Get-DefenderPressure (Get-DefenderResourceSummary @()) 600 2 -Cores 8
    $heldAll=Select-DefenderReviewCandidates @{Suggestions=$suggestions} $unknown
    $disabled=@(Get-DefenderGateMessages -Screen $heldAll -Pressure $unknown -Summary (Get-DefenderResourceSummary @()) -SamplingDisabled)
    $text=Get-Text $disabled
    Confirm-Gate ($text -match 'could not be evaluated' -and $text -match '-NoResourceSampling') 'disabled sampling explains the unevaluated gate'
    Confirm-Gate ($text -match '2 candidate' -and $text -match 'lack of CPU evidence' -and $text -match 'not a finding that no change is warranted') 'held candidates attributed to missing CPU evidence'
    Confirm-Gate ($text.Contains('D:\Sample\Build') -and $text.Contains('sample.exe') -and $text -match 'Defender CPU evidence is Unknown') 'held items and reasons listed'
    Confirm-Gate (@($disabled | Where-Object Level -eq 'Warn').Count -ge 2) 'unevaluated gate is a warning'
    Confirm-Gate (Test-DefenderGateBlocking -Screen $heldAll -Pressure $unknown) 'held candidates block an OK verdict'
    $failed=Get-Text (Get-DefenderGateMessages -Screen $heldAll -Pressure $unknown -Summary (Get-DefenderResourceSummary @()) -SamplerFailed)
    Confirm-Gate ($failed -match 'could not start' -and $failed -match 'could not be evaluated') 'sampler failure explained'
    $few=Get-Text (Get-DefenderGateMessages -Screen $heldAll -Pressure (Get-DefenderPressure (New-Summary 2 40 80) 600 2 -Cores 8) -Summary (New-Summary 2 40 80))
    Confirm-Gate ($few -match '2 usable Defender CPU reading' -and $few -match 'at least 3') 'too few readings explained'
    $thin=Get-Text (Get-DefenderGateMessages -Screen $heldAll -Pressure (Get-DefenderPressure (New-Summary 100 40 80) 600 2 -Cores 8) -Summary (New-Summary 100 40 80))
    Confirm-Gate ($thin -match 'covered 33\.3%' -and $thin -match '70%') 'low coverage explained'
    $belowScreen=Select-DefenderReviewCandidates @{Suggestions=$suggestions} $quiet
    $below=@(Get-DefenderGateMessages -Screen $belowScreen -Pressure $quiet -Summary (New-Summary 30 3 6))
    $belowText=Get-Text $below
    Confirm-Gate ($belowText -match 'below the review threshold' -and $belowText -match '0\.96 core' -and $belowText -match '32 logical processors' -and
        $belowText -match 'mean of 15% or 1 core' -and $belowText -match 'peak of 30% or 2 core')'below-threshold gate shows cores and thresholds'
    Confirm-Gate ($belowText -notmatch 'could not be evaluated' -and $belowText -match '2 candidate') 'below-threshold candidates listed without claiming missing evidence'
    $many=@(foreach ($n in 1..14) { @{EvidenceMs=100;RelativeSharePercent=1;Value="item$n"} })
    $manyText=Get-Text (Get-DefenderGateMessages -Screen (Select-DefenderReviewCandidates @{Suggestions=$many} $server) -Pressure $server -Summary $busy)
    Confirm-Gate ($manyText -match '14 candidate' -and $manyText -match 'item10' -and $manyText -notmatch 'item11' -and
        $manyText -match '4 more' -and $manyText -match 'WithheldEvidence') 'long held lists are capped'
    Confirm-Gate (@(Get-DefenderGateMessages -Screen $elevated -Pressure $server -Summary $busy).Count -eq 0) 'nothing to say when the gate passed and nothing was held'
    Confirm-Gate (-not (Test-DefenderGateBlocking -Screen $elevated -Pressure $server)) 'passing gate does not block'
    $emptyUnknown=Get-Text (Get-DefenderGateMessages -Screen (Select-DefenderReviewCandidates @{Suggestions=@()} $unknown) -Pressure $unknown -Summary (Get-DefenderResourceSummary @()) -SamplingDisabled)
    Confirm-Gate ($emptyUnknown -match 'could not be evaluated' -and $emptyUnknown -notmatch 'candidate\(s\)') 'unevaluated gate reported even without candidates'
    Confirm-Gate (Test-DefenderGateBlocking -Screen (Select-DefenderReviewCandidates @{Suggestions=@()} $unknown) -Pressure $unknown) 'unevaluated gate blocks an OK verdict'
    # Scope and measurement checks run before the CPU check, so only some held items lack CPU evidence.
    $mixed=@($suggestions)+@(
        @{EvidenceMs=4000;RelativeSharePercent=40;Value='outside.exe';EvidenceSource='Historical'}
        @{EvidenceMs=0;RelativeSharePercent=10;Value='unmeasured.exe'}
    )
    $mixedScreen=Select-DefenderReviewCandidates @{Suggestions=$mixed} $unknown
    $mixedText=Get-Text (Get-DefenderGateMessages -Screen $mixedScreen -Pressure $unknown -Summary (Get-DefenderResourceSummary @()) -SamplingDisabled)
    Confirm-Gate ($mixedScreen.Held.Count -eq 4 -and $mixedText -match '4 candidate\(s\) were held back' -and $mixedText -match '2 for lack of CPU evidence' -and
        $mixedText -notmatch '4 candidate\(s\) were withheld for lack of CPU evidence') 'header counts only CPU-evidence holds'
    $scopeOnly=Select-DefenderReviewCandidates @{Suggestions=@(@{EvidenceMs=4000;RelativeSharePercent=40;Value='outside.exe';EvidenceSource='Historical'})} $unknown
    $scopeText=Get-Text (Get-DefenderGateMessages -Screen $scopeOnly -Pressure $unknown -Summary (Get-DefenderResourceSummary @()) -SamplingDisabled)
    Confirm-Gate ($scopeText -match '1 candidate\(s\) were held back' -and $scopeText -notmatch 'lack of CPU evidence' -and $scopeText -match 'outside the workload scope') 'scope-only holds not blamed on CPU evidence'

    # The HTML report states the same gate. Run the page helpers in Node when it is available.
    $node=Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    function Get-JsFunction([string]$Path,[string]$Name) {
        $lines=[IO.File]::ReadAllLines($Path)
        $start=-1
        for ($i=0;$i -lt $lines.Length;$i++) { if ($lines[$i] -match ('^(\s*)function '+$Name+'\(')) { $start=$i; $indent=$Matches[1]; break } }
        if ($start -lt 0) { throw "Failed missing $Name in $Path" }
        $end=$start
        while ($end -lt $lines.Length -and $lines[$end] -ne ($indent+'}')) { $end++ }
        ($lines[$start..$end]) -join "`n"
    }
    $dashboard=Join-Path $repo 'dashboard/dashboard.js'
    $resources=Join-Path $repo 'dashboard/resources.js'
    $gateJs=Get-JsFunction $resources 'cpuGateNote'
    $blankJs=Get-JsFunction $dashboard 'reviewCandidatesBlank'
    if ($node) {
        $helpers=@([IO.File]::ReadAllLines($dashboard) | Where-Object { $_ -match '^\s*const (arr|text|number|fmt|percent) = ' }) -join "`n"
        $page=@{
            server=$server;legacy=$legacy;unknown=$unknown;quiet=$quiet
            reports=@(
                @{ResourcePressure=$unknown;WithheldEvidence=@($heldAll.Held)}
                @{ResourcePressure=$unknown;WithheldEvidence=@()}
                @{ResourcePressure=$quiet;WithheldEvidence=@($belowScreen.Held)}
                @{ResourcePressure=$server;WithheldEvidence=@()}
                @{}
            )
        } | ConvertTo-Json -Depth 8 -Compress
        $js=$helpers+"`n"+$gateJs+"`n"+$blankJs+"`nconst d="+$page+";`n"+
            "console.log(JSON.stringify({server:cpuGateNote(d.server),legacy:cpuGateNote(d.legacy),unknown:cpuGateNote(d.unknown),quiet:cpuGateNote(d.quiet),blank:d.reports.map(reviewCandidatesBlank)}));"
        $script=Join-Path ([IO.Path]::GetTempPath()) ('cpugate-'+[guid]::NewGuid().ToString('N')+'.js')
        [IO.File]::WriteAllText($script,$js)
        try {
            $out=& $node.Source $script
            if ($LASTEXITCODE) { throw "Failed node exited $LASTEXITCODE" }
        } finally { Remove-Item -LiteralPath $script -ErrorAction SilentlyContinue }
        $r=($out -join "`n") | ConvertFrom-Json
        Confirm-Gate ($r.legacy -match 'mean [^ ]+15% or peak [^ ]+30%' -and $r.legacy -notmatch 'core') 'HTML gate text without a core count keeps the percentage rule'
        Confirm-Gate ($r.server -match 'Elevated' -and $r.server -match '1 core' -and $r.server -match '2 cores' -and $r.server -match '32 logical processors' -and
            $r.server -match 'mean 3 cores' -and $r.server -match 'peak 4 cores') 'HTML gate text explains the core-based alternative'
        Confirm-Gate ($r.quiet -match 'Below threshold' -and $r.quiet -match 'mean 0\.96 cores') 'HTML gate text shows measured cores'
        Confirm-Gate ($r.unknown -match 'Unknown' -and $r.unknown -notmatch 'mean null') 'HTML gate text tolerates missing core values'
        Confirm-Gate ($r.blank[0] -match 'not evaluated' -and $r.blank[0] -match 'not a finding' -and $r.blank[0] -notmatch 'No exclusion change recommended') 'HTML review grid does not claim no change when the gate was not evaluated'
        Confirm-Gate ($r.blank[1] -match 'not evaluated' -and $r.blank[1] -notmatch 'No exclusion change recommended') 'HTML unevaluated gate without held items'
        Confirm-Gate ($r.blank[2] -match '2 item' -and $r.blank[2] -match 'Insufficient performance evidence' -and $r.blank[2] -notmatch 'No exclusion change recommended') 'HTML review grid points to held items'
        Confirm-Gate ($r.blank[3] -eq 'No exclusion change recommended from this sample.' -and $r.blank[4] -eq $r.blank[3]) 'HTML blank text unchanged when nothing was held'
    }
    else {
        Write-Host '[SKIP] Node is unavailable; checking the HTML gate helpers by source only.'
        Confirm-Gate ($gateJs.Contains('MeanThresholdCores') -and $blankJs.Contains('WithheldEvidence')) 'HTML gate helpers present'
    }

    # The workbook keeps the core-based gate fields after the original columns.
    $bookDir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('cpugate-'+[guid]::NewGuid().ToString('N'))))
    try {
        $reportPath=Join-Path $bookDir.FullName 'gate.json'
        $report=[ordered]@{ReportMetadata=@{ComputerName='host-a';GeneratedAt='2026-03-05T12:00:00Z';Kind='Diagnostics';Demo=$true};PerformanceImpactTable=@();ResourcePressure=$server}
        [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 8))
        $book=Export-MsDefenderWorkbook -ReportPath $reportPath -OutputPath (Join-Path $bookDir.FullName 'gate.xlsx')
        $zip=[IO.Compression.ZipArchive]::new([IO.File]::OpenRead($book.FullName),[IO.Compression.ZipArchiveMode]::Read)
        try {
            $sheetXml=@(foreach ($entry in $zip.Entries) {
                if ($entry.FullName -notlike 'xl/worksheets/*.xml') { continue }
                $reader=[IO.StreamReader]::new($entry.Open())
                try { $reader.ReadToEnd() } finally { $reader.Dispose() }
            }) | Where-Object { $_.Contains('>MinimumTargetMs<') }
        } finally { $zip.Dispose() }
        Confirm-Gate (@($sheetXml).Count -eq 1) 'workbook has one resource pressure sheet'
        $fields='Status|CoveragePct|CoverageMet|MeanThreshold|PeakThreshold|MinimumTargetShare|MinimumTargetMs|Cores|MeanThresholdCores|PeakThresholdCores|DefenderCpuMeanCores|DefenderCpuPeakCores'
        $order=@([regex]::Matches($sheetXml,'>('+$fields+')<') | ForEach-Object { $_.Groups[1].Value })
        Confirm-Gate (($order -join ',') -eq ($fields -replace '\|',',')) 'workbook exports core gate fields after the original columns'
    } finally { Remove-Item -LiteralPath $bookDir.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    # F23: count logical processors in every processor group.
    $real=[Environment]::ProcessorCount
    function Get-CimInstance {
        [CmdletBinding()]
        param([Parameter(Position=0)][string]$ClassName,[string]$Filter,[string[]]$Property,[int]$OperationTimeoutSec)
        $script:cimCalls++
        if ($ClassName -eq 'Win32_Process') {
            return [pscustomobject]@{ProcessId=4242;CreationDate=[datetime]::new(2026,3,5,12,0,0,[DateTimeKind]::Utc);KernelModeTime=[uint64]10000;UserModeTime=[uint64]20000}
        }
        if ($ClassName -ne 'Win32_ComputerSystem') { throw "Unexpected class $ClassName" }
        & $script:cimResult
    }
    $script:cimCalls=0
    $script:cimResult={ [pscustomobject]@{NumberOfLogicalProcessors=128} }
    Confirm-Gate ((Get-DefenderLogicalProcessorCount -Refresh) -eq [math]::Max(128,$real)) 'all processor groups counted'
    Confirm-Gate ((Get-DefenderLogicalProcessorCount) -eq [math]::Max(128,$real) -and $script:cimCalls -eq 1) 'count cached'
    $script:cimResult={ throw 'CIM unavailable' }
    Confirm-Gate ((Get-DefenderLogicalProcessorCount -Refresh) -eq $real) 'falls back when CIM fails'
    $script:cimResult={ [pscustomobject]@{NumberOfLogicalProcessors=0} }
    Confirm-Gate ((Get-DefenderLogicalProcessorCount -Refresh) -eq $real) 'falls back on an invalid count'
    $script:cimResult={ [pscustomobject]@{NumberOfLogicalProcessors=1} }
    Confirm-Gate ((Get-DefenderLogicalProcessorCount -Refresh) -eq $real) 'never below the current group'
    $script:cimResult={ [pscustomobject]@{NumberOfLogicalProcessors=128} }
    $null=Get-DefenderLogicalProcessorCount -Refresh
    $clock=Get-EngineClock -UseCim
    Confirm-Gate ($null -ne $clock -and $clock.Source -eq 'CIM' -and $clock.Pid -eq 4242 -and $clock.Cores -eq [math]::Max(128,$real)) 'engine clock uses the full count'
    # The process path reads the live engine without changing it; it may be unavailable without elevation.
    $clock=Get-EngineClock
    Confirm-Gate ($null -eq $clock -or $clock.Cores -eq [math]::Max(128,$real)) 'process engine clock uses the full count when readable'
    # Drop the mocked count so later checks in this process read the real inventory.
    Remove-Variable -Name DefenderLogicalProcessorCount -Scope Script -ErrorAction SilentlyContinue
    $source=@(foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $repo 'analysis') -Filter '*.ps1') + @(Get-Item -LiteralPath (Join-Path $repo 'defender.ps1'))) {
        if ($file.Name -eq 'ProcessorCount.ps1') { continue }
        Select-String -LiteralPath $file.FullName -SimpleMatch '[Environment]::ProcessorCount'
    })
    Confirm-Gate ($source.Count -eq 0) 'no single-group processor counts remain'
    $text=[IO.File]::ReadAllText((Join-Path $repo 'defender.ps1'))
    Confirm-Gate ($text.Contains('-Cores $logicalProcessors') -and $text.Contains('Get-DefenderGateMessages') -and $text.Contains('Test-DefenderGateBlocking')) 'audit passes the core count and prints gate notes'
    Write-Host "[PASS] $($checks.Count) CPU gate checks."
} $repo
# Later offline checks share this process, so the mocked processor count must not stay cached.
$leftover=& (Get-Module MSDefender) { Get-Variable -Name DefenderLogicalProcessorCount -Scope Script -ValueOnly -ErrorAction SilentlyContinue }
if ($null -ne $leftover) { throw "Failed processor count cache left at $leftover" }
