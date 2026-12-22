#Requires -Version 5.1
<#
.SYNOPSIS
    Compare two Defender performance advisor JSON reports.

.DESCRIPTION
    Diffs two saved report JSON files and highlights what changed in discovered
    exclusions, recommendation output, extension hotspots, scan contexts, and
    CAB-derived intelligence. Produces both JSON and HTML comparison reports.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$BaselineReport,
    [Parameter(Mandatory)][string]$CurrentReport,
    [string]$OutputPath,
    [switch]$NoOpenReport,
    [ValidateRange(0.1,100)][double]$MinCpuImprovementPoints=5,
    [ValidateRange(0.1,100)][double]$MinCpuImprovementPct=15,
    [ValidateRange(0.1,100)][double]$MaxRamIncreasePoints=5
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$reportLib = Join-Path $scriptDir 'defender-report-lib.ps1'
if (-not (Test-Path -LiteralPath $reportLib)) {
    throw "Shared report library not found: $reportLib"
}
. $reportLib
. (Join-Path $scriptDir 'analysis/Verification.ps1')

. (Join-Path $scriptDir 'dashboard\Export-Dashboard.ps1')

# Newest ReportMetadata.SchemaVersion this comparison understands. Versions
# are per report kind: native file capture reports are 4, the rest are 3.
$SupportedSchemaVersion = @{ Default = 3; FileIo = 4 }

function Get-ReportSchemaVersion($Report, [string]$Role, [string]$Kind) {
    $value = Get-Prop (Get-Prop $Report ReportMetadata) SchemaVersion
    if ($null -eq $value) { return $null }
    # JSON 3.0 is a double in PowerShell 7 and a decimal in 5.1. Compare numerically.
    $number = $null
    if ($value -is [int] -or $value -is [long] -or $value -is [double] -or $value -is [decimal]) {
        $real = [double]$value
        if ($real -ge 1 -and $real -le [int]::MaxValue -and [math]::Floor($real) -eq $real) { $number = [int]$real }
    }
    if ($null -eq $number) {
        throw "$Role report has an unrecognised ReportMetadata.SchemaVersion ($value). Compare reports written by this tool."
    }
    $limit = if ($SupportedSchemaVersion.ContainsKey($Kind)) { $SupportedSchemaVersion[$Kind] } else { $SupportedSchemaVersion.Default }
    if ($number -gt $limit) {
        throw "$Role $Kind report uses ReportMetadata.SchemaVersion $number. This comparison supports version $limit or earlier. Update the tool before comparing these reports."
    }
    return $number
}

function Get-ReportKind($Report) {
    $kind = Get-Prop (Get-Prop $Report ReportMetadata) Kind
    # Legacy audits omit Kind. An investigation is an audit with a linked replay.
    if ($null -eq $kind -or [string]$kind -eq '' -or [string]$kind -eq 'Investigation') { return 'Audit' }
    return [string]$kind
}

function Get-ComparableReportList($Report,[string]$Name) {
    $metadata=Get-Prop $Report ReportMetadata
    if ((Get-Prop $metadata Redacted) -or ($Name -ne 'TopScanContexts' -and (Get-Prop $metadata Kind) -in 'Replay','Support')) { return }
    $list=Get-ConfigurationSection $Report $Name
    if ($list -isnot [array]) { return }
    foreach ($row in $list) {
        $key=if ($Name -eq 'TopScanContexts') {Get-Prop $row TargetPath} else {Get-Prop $row Value}
        if ($key -isnot [string] -or -not $key.Trim()) { return }
    }
    return ,$list
}

function Get-StringSetDelta($BaselineItems,$CurrentItems,[ScriptBlock]$Selector,[switch]$DifferentSources) {
    $status = if ($null -eq $BaselineItems -and $null -eq $CurrentItems) { 'Unavailable' }
        elseif ($null -eq $BaselineItems) { 'Current only' } elseif ($null -eq $CurrentItems) { 'Baseline only' }
        elseif ($DifferentSources) { 'Different sources' } else { 'Both' }
    $entry=[pscustomobject]@{
        Coverage=$status
        BaselineCount=if ($null -ne $BaselineItems) { $BaselineItems.Count } else { $null }
        CurrentCount=if ($null -ne $CurrentItems) { $CurrentItems.Count } else { $null }
        Added=@();Removed=@()
    }
    if ($status -ne 'Both') { return $entry }
    $baseline = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $current = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($item in @($BaselineItems)) {
        $value = [string](& $Selector $item)
        if (-not [string]::IsNullOrWhiteSpace($value)) { [void]$baseline.Add($value) }
    }
    foreach ($item in @($CurrentItems)) {
        $value = [string](& $Selector $item)
        if (-not [string]::IsNullOrWhiteSpace($value)) { [void]$current.Add($value) }
    }

    $entry.Added=@($current | Where-Object { -not $baseline.Contains($_) } | Sort-Object)
    $entry.Removed=@($baseline | Where-Object { -not $current.Contains($_) } | Sort-Object)
    $entry
}

function Convert-ComparableArray([object[]]$Items) {
    # Preserve all fields (including product state) and array boundaries.
    $values = @(foreach ($item in $Items) { ConvertTo-Json -InputObject $item -Compress -Depth 20 })
    return '[' + (@($values | Sort-Object) -join ',') + ']'
}

function Add-CabChangeRows {
    param(
        [System.Collections.Generic.List[object]]$Rows,
        [string]$Prefix,
        $BaselineValue,
        $CurrentValue
    )

    if ($Prefix -eq '.ScanSkips.Sources' -or $Prefix.TrimStart('.') -in $recordRules.Path) {return}
    if ($BaselineValue -is [PSCustomObject] -or $CurrentValue -is [PSCustomObject]) {
        $names = @(
            foreach ($value in $BaselineValue, $CurrentValue) {
                if ($value -is [PSCustomObject]) {
                    foreach ($property in $value.PSObject.Properties) { $property.Name }
                }
            }
        )
        foreach ($name in ($names | Sort-Object -Unique)) {
            # Compare projected settings by identity in ConfigurationReview.
            # File hashes and inventory order identify the capture itself.
            if (-not $Prefix -and $name -in 'Settings','SettingsSummary','SettingOrigins','ExclusionTrail','ChangeSources','Manifest','ExclusionEvidence','MitigationPolicy','DeviceControlPolicy','OperationalHistory','DetectionLogs','MpCmdRunLogs','SignatureHistory','CommandHistory','CacheReferences') { continue }
            # Avoid pipeline unrolling of empty and one-element arrays.
            $before = $null
            $after = $null
            if ($null -ne $BaselineValue -and $BaselineValue.PSObject.Properties[$name]) { $before = $BaselineValue.$name }
            if ($null -ne $CurrentValue -and $CurrentValue.PSObject.Properties[$name]) { $after = $CurrentValue.$name }
            Add-CabChangeRows -Rows $Rows -Prefix "$Prefix.$name" -BaselineValue $before -CurrentValue $after
        }
        return
    }

    $baselineText = if ($BaselineValue -is [System.Array]) { Convert-ComparableArray $BaselineValue } else { [string]$BaselineValue }
    $currentText = if ($CurrentValue -is [System.Array]) { Convert-ComparableArray $CurrentValue } else { [string]$CurrentValue }

    $baselineComparable = if ($null -ne $baselineText) { $baselineText } else { '' }
    $currentComparable = if ($null -ne $currentText) { $currentText } else { '' }

    if ($baselineComparable -ne $currentComparable) {
        $Rows.Add([PSCustomObject]@{
                Field    = $Prefix.TrimStart('.')
                Baseline = $baselineText
                Current  = $currentText
            })
    }
}

function Get-HotspotTotals([object[]]$Items) {
    $map=@{}
    foreach ($item in $Items) {
        $key=Get-Prop $item RawExtension
        if (-not $key) { $key=Get-Prop $item Extension }
        $key=Normalize-Extension $key
        if (-not $key) { continue }
        $duration=Get-Prop $item TotalDurationMs
        $count=Get-Prop $item Count
        if (-not $map.ContainsKey($key)) {
            $map[$key]=@{
                Rows=1;TotalDurationMs=$duration;Count=$count
                DominantFolderPath=Get-Prop $item DominantFolderPath
                DominantProcessPath=Get-Prop $item DominantProcessPath
            }
            continue
        }
        # The source ordinal is local to a single recording. Sum listed
        # durations by normalized key and withhold incomplete measurements.
        $total=$map[$key]
        $total.Rows++
        $total.TotalDurationMs=if ($null -ne $duration -and $null -ne $total.TotalDurationMs) {
            [double]([decimal]$total.TotalDurationMs+[decimal]$duration)
        } else { $null }
        $total.Count=if ($null -ne $count -and $null -ne $total.Count) { [long]$total.Count+[long]$count } else { $null }
        $total.DominantFolderPath=$null
        $total.DominantProcessPath=$null
    }
    $map
}

function Get-HotspotChanges($BaselineReportData, $CurrentReportData) {
    $left = Get-HotspotTotals @(Get-Prop $BaselineReportData 'ExtensionHotspots')
    $right = Get-HotspotTotals @(Get-Prop $CurrentReportData 'ExtensionHotspots')
    $beforeSec = Get-Prop $BaselineReportData.ReportMetadata 'RecordDuration'
    $afterSec = Get-Prop $CurrentReportData.ReportMetadata 'RecordDuration'
    $rows = foreach ($key in @($left.Keys + $right.Keys | Sort-Object -Unique)) {
        $a = $left[$key]
        $b = $right[$key]
        $msA = Get-Prop $a 'TotalDurationMs'
        $msB = Get-Prop $b 'TotalDurationMs'
        $countA = Get-Prop $a 'Count'
        $countB = Get-Prop $b 'Count'
        $folderA = Get-Prop $a 'DominantFolderPath'
        $folderB = Get-Prop $b 'DominantFolderPath'
        $procA = Get-Prop $a 'DominantProcessPath'
        $procB = Get-Prop $b 'DominantProcessPath'
        $rateA = if ($null -ne $msA -and [double]$beforeSec -gt 0) { [double]$msA * 60 / $beforeSec }
        $rateB = if ($null -ne $msB -and [double]$afterSec -gt 0) { [double]$msB * 60 / $afterSec }
        if ($a -and $b -and $msA -eq $msB -and $countA -eq $countB -and $folderA -eq $folderB -and
            $procA -eq $procB -and $rateA -eq $rateB -and $a.Rows -eq $b.Rows) { continue }

        # Top-N lists are truncated. An absent row is not a measurement of zero.
        [PSCustomObject]@{
            Extension              = Format-ExtensionDisplay $key
            Presence               = if (-not $a) { 'Current only' } elseif (-not $b) { 'Baseline only' } else { 'Both' }
            BaselineRows           = Get-Prop $a Rows
            CurrentRows            = Get-Prop $b Rows
            BaselineDuration       = if ($null -ne $msA) { Format-Duration $msA } else { $null }
            CurrentDuration        = if ($null -ne $msB) { Format-Duration $msB } else { $null }
            BaselineDurationMs     = $msA
            CurrentDurationMs      = $msB
            DurationDeltaMs        = if ($null -ne $msA -and $null -ne $msB) { [math]::Round(($msB - $msA), 4) } else { $null }
            BaselineMsPerMinute    = if ($null -ne $rateA) { [math]::Round($rateA, 2) } else { $null }
            CurrentMsPerMinute     = if ($null -ne $rateB) { [math]::Round($rateB, 2) } else { $null }
            DeltaMsPerMinute       = if ($null -ne $rateA -and $null -ne $rateB) { [math]::Round(($rateB - $rateA), 4) } else { $null }
            BaselineCount          = $countA
            CurrentCount           = $countB
            BaselineDominantFolder = $folderA
            CurrentDominantFolder  = $folderB
            BaselineProcess        = $procA
            CurrentProcess         = $procB
        }
    }
    $rows | Sort-Object { [math]::Abs([double]$_.DurationDeltaMs) } -Descending
}

function Get-ScanContextChanges([object[]]$BaselineContexts, [object[]]$CurrentContexts) {
    $selector = {
        param($item)
        if (-not $item) { return }
        '{0}|{1}|{2}' -f ([string](Get-Prop $item 'TargetPath')), ([string](Get-Prop $item 'ProcessPath')), ([string](Get-Prop $item 'ScanType'))
    }
    return Get-StringSetDelta -BaselineItems $BaselineContexts -CurrentItems $CurrentContexts -Selector $selector
}

function Get-SummaryBlock($Report, [string]$Path) {
    $metadata = Get-Prop $Report 'ReportMetadata'
    return [ordered]@{
        Path        = (Resolve-Path -LiteralPath $Path).Path
        GeneratedAt = Get-Prop $metadata 'GeneratedAt'
        SchemaVersion = Get-Prop $metadata 'SchemaVersion'
        Kind        = Get-Prop $metadata 'Kind'
        Computer    = Get-Prop $metadata 'ComputerName'
        DurationSec = Get-Prop $metadata 'RecordDuration'
        StrictCAB   = Get-Prop $metadata 'StrictCAB'
        SyntheticWorkload = Get-Prop $metadata 'SyntheticWorkload'
        TopN = Get-Prop $metadata 'TopN'
        MinDurationMs = Get-Prop $metadata 'MinDurationMs'
    }
}

$baseline = Read-DefenderReport $BaselineReport
$current = Read-DefenderReport $CurrentReport
# Refuse before any output is written. Legacy reports have no version.
$baselineKind = Get-ReportKind $baseline
$currentKind = Get-ReportKind $current
if ($baselineKind -ne $currentKind) {
    throw "Incompatible report kinds: baseline is $baselineKind and current is $currentKind. Compare two reports of the same kind."
}
$schemaWarnings = @(
    foreach ($role in 'Baseline','Current') {
        $report = if ($role -eq 'Baseline') { $baseline } else { $current }
        if ($null -eq (Get-ReportSchemaVersion $report $role $baselineKind)) {
            "$role report has no ReportMetadata.SchemaVersion (legacy format). Fields added since then are missing or may be read differently."
        }
    }
)
foreach ($message in $schemaWarnings) { Write-Warning $message }

if (-not $OutputPath) {
    $OutputPath = Split-Path -Parent (Resolve-Path -LiteralPath $CurrentReport).Path
}
$privateEvidence=Test-PrivateEvidenceOutput @($baseline,$current)
if ($privateEvidence) {
    . (Join-Path $scriptDir 'analysis/LocalOutput.ps1')
    $outsideCheckout=Test-CheckoutRestrictedEvidence @($baseline,$current)
    if ($outsideCheckout) { $OutputPath=Resolve-ValidationOutput $OutputPath $scriptDir }
    else { $OutputPath=Resolve-LocalEvidencePath -Path $OutputPath }
}
if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$exclusionDiscovery = [ordered]@{}
foreach ($key in 'Paths','Processes','Extensions','IpAddresses') {
    $left = Get-ComparableExclusions $baseline $key
    $right = Get-ComparableExclusions $current $key
    $a=Get-ExclusionListSource $baseline $key
    $b=Get-ExclusionListSource $current $key
    $entry=Get-StringSetDelta $left $right -DifferentSources:($a -ne $b) -Selector {
        param($item)
        if ($key -eq 'Extensions') { Format-ExtensionDisplay $item } else { $item }
    }
    $entry | Add-Member NoteProperty BaselineSource $a
    $entry | Add-Member NoteProperty CurrentSource $b
    $exclusionDiscovery[$key]=$entry
}

$suggestionChanges = Get-StringSetDelta -BaselineItems (Get-ComparableReportList $baseline 'ExclusionSuggestions') -CurrentItems (Get-ComparableReportList $current 'ExclusionSuggestions') -Selector {
    param($item)
    if ($item) { '{0}|{1}|{2}' -f (Get-Prop $item 'Type'), (Get-Prop $item 'Value'), (Get-Prop $item 'Command') }
}
$suppressedChanges = Get-StringSetDelta -BaselineItems (Get-ComparableReportList $baseline 'SuppressedCandidates') -CurrentItems (Get-ComparableReportList $current 'SuppressedCandidates') -Selector {
    param($item)
    if ($item) { '{0}|{1}' -f (Get-Prop $item 'Type'), (Get-Prop $item 'Value') }
}
$hotspotChanges = @(Get-HotspotChanges $baseline $current)
$scanContextChanges = Get-ScanContextChanges -BaselineContexts (Get-ComparableReportList $baseline 'TopScanContexts') -CurrentContexts (Get-ComparableReportList $current 'TopScanContexts')
$cabRows = [System.Collections.Generic.List[object]]::new()
$recordRules=Get-Content -LiteralPath (Join-Path $scriptDir 'analysis/EvidenceSets.json') -Raw -Encoding UTF8|ConvertFrom-Json
Add-CabChangeRows -Rows $cabRows -Prefix '' -BaselineValue (Get-Prop $baseline 'CABIntelligence') -CurrentValue (Get-Prop $current 'CABIntelligence')
$cabChanges = @($cabRows | Sort-Object Field)
$configuration=Get-DefenderConfigurationReview $baseline $current

$warnings = @(
    $schemaWarnings
    foreach ($field in 'SchemaVersion','ComputerName','SyntheticWorkload','SyntheticWorkloadMode','TopN','MinDurationMs','RecordDuration') {
        $before = Get-Prop $baseline.ReportMetadata $field
        $after = Get-Prop $current.ReportMetadata $field
        # A missing version already has the legacy warning above.
        if ($field -eq 'SchemaVersion' -and ($null -eq $before -or $null -eq $after)) { continue }
        if ($before -ne $after) { "Different $field values ($before vs $after)." }
    }
    foreach ($report in $baseline, $current) {
        if ((Get-Prop $report.ReportMetadata DuplicateStartWarnings) -gt 0 -or
            (Get-Prop $report.ReportMetadata ReplayDuplicateStartWarnings) -gt 0) {
            $role=if ([object]::ReferenceEquals($report,$baseline)) { 'Baseline' } else { 'Current' }
            "$role trace reader dropped duplicate start events. Scan coverage may be incomplete."
        }
        if (((Get-Prop $report PerformanceImpactTable) -or (Get-Prop $report ExtensionHotspots)) -and
            [double](Get-Prop $report.ReportMetadata 'RecordDuration') -le 0) { 'Missing recording length. Rates are unavailable.' }
        if ((Get-Prop (Get-Prop $report 'ExclusionDiscovery') 'Source') -eq 'none') { 'Exclusion visibility is uncertain.' }
        if (Get-Prop (Get-Prop $report.ReportMetadata 'CABSnapshot') 'StaleFallbackUsed') { 'A CAB snapshot is stale.' }
    }
)
$summary = [ordered]@{
    ComparisonWarnings       = @($warnings | Select-Object -Unique)
    LegacySchema             = $schemaWarnings.Count -gt 0
    ComparedAt               = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    AddedDiscoveredItems     = @($exclusionDiscovery.Paths.Added + $exclusionDiscovery.Processes.Added + $exclusionDiscovery.Extensions.Added + $exclusionDiscovery.IpAddresses.Added).Count
    RemovedDiscoveredItems   = @($exclusionDiscovery.Paths.Removed + $exclusionDiscovery.Processes.Removed + $exclusionDiscovery.Extensions.Removed + $exclusionDiscovery.IpAddresses.Removed).Count
    AddedSuggestions         = @($suggestionChanges.Added).Count
    RemovedSuggestions       = @($suggestionChanges.Removed).Count
    AddedSuppressedCandidates = @($suppressedChanges.Added).Count
    RemovedSuppressedCandidates = @($suppressedChanges.Removed).Count
    HotspotChanges           = @($hotspotChanges).Count
    ScanContextAdds          = @($scanContextChanges.Added).Count
    ScanContextRemovals      = @($scanContextChanges.Removed).Count
    CABFieldChanges          = @($cabChanges).Count
    ConfigurationDifferences = $configuration.Changes.Count
}

$compareResult = [ordered]@{
    Verification               = Get-DefenderVerification $baseline $current $MinCpuImprovementPoints $MinCpuImprovementPct $MaxRamIncreasePoints
    Summary                    = $summary
    Baseline                   = Get-SummaryBlock -Report $baseline -Path $BaselineReport
    Current                    = Get-SummaryBlock -Report $current -Path $CurrentReport
    ExclusionDiscoveryChanges  = $exclusionDiscovery
    RecommendationChanges      = $suggestionChanges
    SuppressedCandidateChanges = $suppressedChanges
    ExtensionHotspotChanges    = @($hotspotChanges)
    ScanContextChanges         = $scanContextChanges
    CABIntelligenceChanges     = @($cabChanges)
    ConfigurationReview        = $configuration
    EvidenceSets               = @(Compare-DefenderEvidenceSets $baseline $current $recordRules)
}

$runId = (Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)
$jsonFile = Join-Path $OutputPath "DefenderPerfCompare_$runId.json"
$htmlFile = Join-Path $OutputPath "DefenderPerfCompare_$runId.html"
if ($privateEvidence) {
    $null=Resolve-PrivateEvidenceFile $jsonFile -OutsideCheckout:$outsideCheckout
    $null=Resolve-PrivateEvidenceFile $htmlFile -OutsideCheckout:$outsideCheckout
}
$compareResult | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $jsonFile -Encoding utf8 -NoClobber

Write-DefenderDashboard -Reports @($baseline, $current) -Comparison $compareResult -OutputPath $htmlFile | Out-Null
Write-Host "JSON compare report: $jsonFile" -ForegroundColor Green
Write-Host "HTML compare report: $htmlFile" -ForegroundColor Green

if (-not $NoOpenReport) {
    Start-Process $htmlFile
}
