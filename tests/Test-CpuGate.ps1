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

    # F23: count logical processors in every processor group.
    $real=[Environment]::ProcessorCount
    function Get-CimInstance {
        [CmdletBinding()]
        param([Parameter(Position=0)][string]$ClassName,[string]$Filter,[string[]]$Property,[int]$OperationTimeoutSec)
        $script:cimCalls++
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
    $clock=Get-EngineClock
    Confirm-Gate ($null -eq $clock -or $clock.Cores -eq [math]::Max(128,$real)) 'engine clock uses the full count'
    $null=Get-DefenderLogicalProcessorCount -Refresh
    $source=@(foreach ($file in @(Get-ChildItem -LiteralPath (Join-Path $repo 'analysis') -Filter '*.ps1') + @(Get-Item -LiteralPath (Join-Path $repo 'defender.ps1'))) {
        if ($file.Name -eq 'ProcessorCount.ps1') { continue }
        Select-String -LiteralPath $file.FullName -SimpleMatch '[Environment]::ProcessorCount'
    })
    Confirm-Gate ($source.Count -eq 0) 'no single-group processor counts remain'
    $text=[IO.File]::ReadAllText((Join-Path $repo 'defender.ps1'))
    Confirm-Gate ($text.Contains('-Cores $logicalProcessors') -and $text.Contains('Get-DefenderGateMessages') -and $text.Contains('Test-DefenderGateBlocking')) 'audit passes the core count and prints gate notes'
    Write-Host "[PASS] $($checks.Count) CPU gate checks."
} $repo
