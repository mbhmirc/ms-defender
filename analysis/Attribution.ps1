# Classification is separate from cost. An observation can identify a path
# without proving that a scan ran, or that it ran in the proposed scope.
function Get-DefenderScanState {
    param([string]$Type,[string]$Skip)
    if ($Type -in 'Skipped','SkippedScan','ScanSkipped' -or $Skip -in 'Optimization','Excluded','Exclusion','Skipped') { return 'Skipped' }
    if ($Skip -in '0','None','Not skipped','NotSkipped') { return 'Measured' }
    if ([string]::IsNullOrWhiteSpace($Skip)) { return 'Unspecified' }
    'Unknown'
}

function Get-SafePathExtension([string]$Path) {
    if (-not $Path) { return }
    try { [IO.Path]::GetExtension($Path) } catch { return }
}

function Get-RecommendationEvidenceSource {
    param([string]$Path,[string]$ProcessPath,[switch]$SyntheticOnly,[bool]$ValidateLoad)
    if ($SyntheticOnly) { return 'Synthetic' }
    foreach ($name in $Path,$ProcessPath) {
        if (-not $name) { continue }
        $target=$name.Replace('/','\')
        if ($target -match '(?:^|\\)DefenderWorkload_[^\\]+(?:\\|$)|(?:^|\\)defender-workload-helper\.exe$') { return 'Synthetic' }
        if ($target -match '\\Packages\\OpenAI\.Codex_[^\\]+(?:\\|$)|\\OpenAI\.Codex_[^\\]+\\app\\Codex\.exe$|\\Codex\\Network(?:\\|$)') { return 'ToolingNoise' }
    }
    if ($ValidateLoad) { return 'Mixed' }
    'Observed'
}

function Get-ProcessScanEvidence {
    param($Entry,[string]$ProcessPath,[switch]$RawTicks)
    $sum=0.0
    foreach ($record in (Get-Prop $Entry Scans)) {
        $path=Get-Prop $record Path
        $proc=Get-Prop $record ProcessPath
        $kind=Get-Prop $record ScanType
        if ($proc -ne $ProcessPath -or -not $path -or $kind -notin 'RealTimeScan','OnOpen','OnAccess','RealTime') { continue }
        if ((Get-DefenderScanState $kind (Get-Prop $record SkipReason)) -ne 'Measured' -or
            (Get-RecommendationEvidenceSource $path $proc) -ne 'Observed') { continue }
        $duration=Get-DurationMs $record -RawTicks:$RawTicks
        if ($duration -gt 0 -and $duration -lt [double]::PositiveInfinity) { $sum+=$duration }
    }
    [math]::Round($sum,4)
}
