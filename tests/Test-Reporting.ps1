# Called by defender-offline-fixture-tests.ps1 in a child scope. No Defender calls.
[CmdletBinding()]
param([string]$Root, [string]$Output)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $Root 'MSDefender\MSDefender.psd1') -Force
. (Join-Path $Root 'Resolve-ScheduledStart.ps1')
$dir = New-Item -ItemType Directory -Path (Join-Path $Output 'dashboard') -Force
$baseline = Join-Path $Root 'tests\fixtures\report-compare\baseline.json'
$current = Join-Path $Root 'tests\fixtures\report-compare\current.json'
$compare = Join-Path $Root 'defender-compare.ps1'

function Read-Payload([string]$Page) {
    $html = [IO.File]::ReadAllText($Page)
    $found = [regex]::Match($html, '<script id="report-data" type="application/json">(.*?)</script>', 'Singleline')
    if (-not $found.Success) { throw 'Missing JSON data block.' }
    return ConvertFrom-Json -InputObject $found.Groups[1].Value
}

function Invoke-Pair([string]$Left, [string]$Right, [string]$Name) {
    $out = Join-Path $dir.FullName $Name
    & $compare -BaselineReport $Left -CurrentReport $Right -OutputPath $out -NoOpenReport
    $path = Get-ChildItem -LiteralPath $out -Filter '*.json' | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
    return Get-Content -LiteralPath $path.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Test-Rejected([scriptblock]$Action) {
    try { & $Action | Out-Null }
    catch { return $true }
    return $false
}

foreach ($command in 'Invoke-MsDefenderPerformanceAudit','Invoke-MsDefenderSingleRun','Test-MsDefenderPerformanceAudit','Invoke-MsDefenderValidationLoop') {
    $filter = (Get-Command $command).Parameters['MinDurationMs']
    Add-TestResult "$command exposes the duration filter" ($filter -and $filter.ParameterType -eq [int])
}
$future = Resolve-ScheduledStart -TimeOfDay '23:30' -TimeOfDaySpecified $true
Add-TestResult 'Schedule resolves to a future local time' ($future.StartAt -gt (Get-Date) -and $future.StartAt.Hour -eq 23)
Add-TestResult 'Schedule rejects multi-day intervals' (Test-Rejected { Resolve-ScheduledStart -TimeOfDay '2.01:00' -TimeOfDaySpecified $true })
Add-TestResult 'Schedule rejects conflicting options' (Test-Rejected { Resolve-ScheduledStart -ExplicitStartSpecified $true -TimeOfDaySpecified $true })

$emptyDiscovery = @{Paths=@(); Processes=@(); Extensions=@()}
$raw = [PSCustomObject]@{
    TopFiles = @()
    TopProcesses = @()
    TopScans = @([PSCustomObject]@{Path='D:\Build\obj\core.pdb'; ProcessPath='D:\Tools\builder.exe'; Duration=[uint64]12000000})
    TopExtensions = @([PSCustomObject]@{
        Extension='pdb'; TotalDuration=[uint64]30000000; Count=3
        Scans=@([PSCustomObject]@{Path='D:\Build\obj\core.pdb'; ProcessPath='D:\Tools\builder.exe'; Duration=[uint64]12000000})
    })
}
$live = Get-MsDefenderRecommendationResult -PerfReport $raw -DiscoveredExclusions $emptyDiscovery
Add-TestResult 'UInt64 raw ticks converted once' ($live.ExtensionHotspots[0].TotalDurationMs -eq 3000 -and $live.TopScanContexts[0].DurationMs -eq 1200)
Add-TestResult 'Same scan in two top lists counted once' ($live.ExtensionHotspots[0].ObservedCoveragePercent -eq 40)
$fromJson = $raw | ConvertTo-Json -Depth 10 | ConvertFrom-Json
$replay = Get-MsDefenderRecommendationResult -PerfReport $fromJson -DiscoveredExclusions $emptyDiscovery -RawTicks
Add-TestResult 'Signed JSON ticks match original live duration' ($replay.ExtensionHotspots[0].TotalDurationMs -eq 3000)
$quiet = Get-MsDefenderRecommendationResult -PerfReport ([PSCustomObject]@{}) -DiscoveredExclusions $emptyDiscovery
Add-TestResult 'Empty capture produces no suggestions' ($quiet.Suggestions.Count -eq 0 -and $quiet.WithheldEvidence.Count -eq 0 -and $quiet.ExtensionHotspots.Count -eq 0)
$catalog = Get-DefenderRiskCatalog
foreach ($path in @('D:\', 'D:\..\Temp', 'D:\Build\*', "$env:SystemRoot\Logs", 'D:\DefenderWorkload_example\logs')) {
    Add-TestResult 'Root, unsafe or synthetic folder rejected' (-not (Test-SafeSuggestedFolderPath $path $catalog.DangerousPathPrefixes))
}
# The export holds these status-less rows, so inspect the engine's ranked output.
$ranked = @((Get-DefenderRecommendationResult -PerfReport $raw -DiscoveredExclusions $emptyDiscovery).Suggestions)
Add-TestResult 'Module export withholds rows without verified evidence' ($ranked.Count -gt 0 -and $live.Suggestions.Count -eq 0 -and $live.WithheldEvidence.Count -eq $ranked.Count)
Add-TestResult 'No global extension command in advice or fallbacks' ($ranked.Count -gt 0 -and -not (($ranked | ConvertTo-Json -Depth 10) -match 'ExclusionExtension'))
$raw.TopProcesses = @([PSCustomObject]@{Process='D:\Build\DefenderWorkload_demo\defender-workload-helper.exe';TotalDuration=[uint64]80000000})
$mixed = Get-MsDefenderRecommendationResult -PerfReport $raw -DiscoveredExclusions $emptyDiscovery -ValidateLoad $true -ContextualExclusionsSupported $true -RequireExistingProcessPath
Add-TestResult 'Synthetic capture has no live recommendations' ($mixed.Suggestions.Count -eq 0 -and $mixed.WithheldEvidence.Count -eq 0)
Add-TestResult 'Cleaned-up native helper still recorded as validation only' ($mixed.SuppressedCandidates.Count -eq 1 -and $mixed.SuppressedCandidates[0].Type -eq 'ValidationOnlyProcess')
$raw.TopExtensions[0].Extension = 'ps1'
$blocked = Get-MsDefenderRecommendationResult -PerfReport $raw -DiscoveredExclusions $emptyDiscovery
Add-TestResult 'Blocked extension never promoted' ($blocked.Suggestions.Count -eq 0 -and $blocked.WithheldEvidence.Count -eq 0)
$registryDump = @"
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths
    D:\Build outputs\*.pdb    REG_DWORD    0x0
    d:\build outputs\*.pdb    REG_DWORD    0x0
    (Default)    REG_DWORD    0x0
    D:\Old    REG_DWORD    0x1
HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Other
    Ignore    REG_DWORD    0x0
[HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes]
"D:\\Build\\Tool.exe"=dword:00000000
[HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions]
    .PDB    REG_DWORD    0
    pdb    REG_DWORD    0x0
[HKEY_LOCAL_MACHINE\SOFTWARE\Unrelated\Exclusions\Extensions]
    fake    REG_DWORD    0
"@
$cabEntries = Get-DefenderCabExclusions -Content $registryDump
Add-TestResult 'CAB registry sections stop at unrelated keys' ($cabEntries.Paths.Count -eq 1 -and $cabEntries.Paths[0] -eq 'D:\Build outputs\*.pdb')
Add-TestResult 'CAB quoted process values are decoded' ($cabEntries.Processes.Count -eq 1 -and $cabEntries.Processes[0] -eq 'D:\Build\Tool.exe')
Add-TestResult 'CAB extension entries are normalised once' ($cabEntries.Extensions.Count -eq 1 -and $cabEntries.Extensions[0] -eq 'pdb')
Add-TestResult 'Empty CAB registry produces empty lists' ((Get-DefenderCabExclusions -Content '').Paths.Count -eq 0)
$cfg = Join-Path $dir.FullName 'MPSupportEffectiveConfig.json'
'{"DisableRealtimeMonitoring":"false","DisableBehaviorMonitoring":1,"DisableIOAVProtection":false}' | Set-Content -LiteralPath $cfg -Encoding UTF8
$intel = Get-MsDefenderCabIntelligence -ExtractedDirectory $dir.FullName
Add-TestResult 'Effective settings distinguish true, false and unknown' ($intel.EffectiveConfig.RealTimeProtectionEnabled -and -not $intel.EffectiveConfig.BehaviorMonitoringEnabled -and $null -eq $intel.EffectiveConfig.ScriptScanningEnabled)
$identical = Invoke-Pair $baseline $baseline 'identical'
Add-TestResult 'Identical reports allow zero changes' ($identical.Summary.HotspotChanges -eq 0 -and $identical.Summary.CABFieldChanges -eq 0)
$edited = Get-Content -LiteralPath $baseline -Raw | ConvertFrom-Json
$edited.ReportMetadata.RecordDuration = 360
$edited.ExtensionHotspots[0].TotalDurationMs = 30140
$edited.CABIntelligence.SecurityCenterProducts[0].ProductState = 1
$edited.CABIntelligence | Add-Member NoteProperty 'NewSection' ([PSCustomObject]@{ Flag = $true })
$one = Join-Path $dir.FullName 'one [changed].json'
$edited | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $one -Encoding UTF8
$single = Invoke-Pair $baseline $one 'single'
Add-TestResult 'One changed extension is an array' ($single.ExtensionHotspotChanges.Count -eq 1)
Add-TestResult 'Rates normalise unequal recording lengths' ($single.ExtensionHotspotChanges[0].DeltaMsPerMinute -eq 0 -and $single.Summary.ComparisonWarnings.Count -gt 0)
Add-TestResult 'Same product with changed state detected' ('SecurityCenterProducts' -in $single.CABIntelligenceChanges.Field)
Add-TestResult 'One-sided nested CAB fields detected' ('NewSection.Flag' -in $single.CABIntelligenceChanges.Field)
$delta = Invoke-Pair $baseline $current 'partial'
$new = $delta.ExtensionHotspotChanges | Where-Object Extension -eq '.pdb'
Add-TestResult 'Missing top-N entry is not zero' ($new.Presence -eq 'Current only' -and $null -eq $new.DurationDeltaMs -and $null -eq $new.BaselineCount)
Add-TestResult 'Legacy reports compare with a schema flag' ((Get-Prop $delta.Summary LegacySchema) -eq $true -and
    @($delta.Summary.ComparisonWarnings -match 'no ReportMetadata\.SchemaVersion').Count -eq 2)
# A version given as a string is written as a raw JSON number, so 3.0 has the same spelling in both editions.
function Save-Variant([string]$Name, $Version, [string]$Kind) {
    $copy = Get-Content -LiteralPath $baseline -Raw | ConvertFrom-Json
    $raw = $Version -is [string] -and $Version -match '^[0-9.e+-]+$'
    if ($null -ne $Version) { $copy.ReportMetadata | Add-Member NoteProperty SchemaVersion $(if ($raw) { '@raw' } else { $Version }) -Force }
    if ($Kind) { $copy.ReportMetadata | Add-Member NoteProperty Kind $Kind -Force }
    $path = Join-Path $dir.FullName "$Name.json"
    $text = $copy | ConvertTo-Json -Depth 10
    if ($raw) { $text = $text.Replace('"@raw"', $Version) }
    $text | Set-Content -LiteralPath $path -Encoding UTF8
    return $path
}
function Get-Refusal([string]$Left, [string]$Right, [string]$Name) {
    try { Invoke-Pair $Left $Right $Name | Out-Null } catch { return $_.Exception.Message }
    return $null
}
$audit3 = Save-Variant 'schema-audit' 3 'Audit'
$versioned = Invoke-Pair $audit3 $audit3 'schema-same'
Add-TestResult 'Same schema version compares without a legacy flag' ((Get-Prop $versioned.Summary LegacySchema) -eq $false -and
    @($versioned.Summary.ComparisonWarnings -match 'SchemaVersion').Count -eq 0 -and (Get-Prop $versioned.Current SchemaVersion) -eq 3 -and (Get-Prop $versioned.Current Kind) -eq 'Audit')
$mixed = Invoke-Pair $baseline $audit3 'schema-mixed'
Add-TestResult 'Legacy baseline still compares with a current audit' ((Get-Prop $mixed.Summary LegacySchema) -eq $true -and
    @($mixed.Summary.ComparisonWarnings -match 'Baseline report has no ReportMetadata\.SchemaVersion').Count -eq 1 -and
    @($mixed.Summary.ComparisonWarnings -match 'Different SchemaVersion').Count -eq 0)
$whole = Invoke-Pair $audit3 (Save-Variant 'schema-decimal' '3.0' 'Audit') 'schema-decimal'
Add-TestResult 'Whole-number decimal schema version compares' ((Get-Prop $whole.Summary LegacySchema) -eq $false -and
    @($whole.Summary.ComparisonWarnings -match 'SchemaVersion').Count -eq 0)
$fraction = Get-Refusal $audit3 (Save-Variant 'schema-fraction' '3.5' 'Audit') 'schema-fraction'
Add-TestResult 'Fractional schema version refused' ("$fraction" -match 'unrecognised ReportMetadata\.SchemaVersion')
$order = Get-Refusal (Save-Variant 'schema-replay-newer' 4 'Replay') $audit3 'schema-order'
Add-TestResult 'Kind mismatch reported before the version limit' ("$order" -match 'Incompatible report kinds')
$newer = Get-Refusal $audit3 (Save-Variant 'schema-newer' 4 'Audit') 'schema-newer'
Add-TestResult 'Newer schema version refused' ("$newer" -match 'SchemaVersion 4' -and -not (Test-Path -LiteralPath (Join-Path $dir.FullName 'schema-newer')))
$unknown = Get-Refusal $audit3 (Save-Variant 'schema-text' 'three' 'Audit') 'schema-text'
Add-TestResult 'Unrecognised schema version refused' ("$unknown" -match 'unrecognised ReportMetadata\.SchemaVersion')
$kind = Get-Refusal $audit3 (Save-Variant 'schema-support' 3 'Support') 'schema-kind'
Add-TestResult 'Audit and Support reports refused' ("$kind" -match 'Incompatible report kinds' -and -not (Test-Path -LiteralPath (Join-Path $dir.FullName 'schema-kind')))
$replay = Get-Refusal (Save-Variant 'schema-replay' 3 'Replay') $audit3 'schema-replay'
Add-TestResult 'Replay and Audit reports refused' ("$replay" -match 'Incompatible report kinds')
$hostile = '</script><img src=x onerror=alert(1)>@@DATA@@'
$data = [ordered]@{
    ReportMetadata=@{ ComputerName='PRIVATE-HOST'; GeneratedAt='2026-04-04 10:00:00'; RecordDuration=60; RealTimeProtection=$null }
    PerformanceImpactTable=@([ordered]@{ Category='Process'; Item=$hostile; DurationMs=12; Count=1; Impact='LOW' })
    TopScanContexts=@(); ExtensionHotspots=@(); CABIntelligence=@{ UnfamiliarField='private-tenant-value' }
}
$inputPath = Join-Path $dir.FullName 'input [1].json'
$data | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $inputPath -Encoding UTF8
$target = Join-Path $dir.FullName 'test [1].html'
$page = Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath $target -Force
$html = [IO.File]::ReadAllText($page.FullName)
$model = Read-Payload $page.FullName
Add-TestResult 'Untrusted text round-trips without creating HTML' (-not $html.Contains('<img src=x') -and $model.Reports[0].PerformanceImpactTable[0].Item -ceq $hostile)
Add-TestResult 'Embedded text cannot close a script element' ([regex]::Matches($html,'(?i)</script').Count -eq [regex]::Matches([IO.File]::ReadAllText((Join-Path $Root 'dashboard/index.html')),'(?i)</script').Count)
Add-TestResult 'No network dependencies' ($html.Contains("connect-src 'none'") -and $html -notmatch '<script\s+src=|<link\s+')
$scriptText = [regex]::Match($html,'<script>(.*?)</script>','Singleline').Groups[1].Value.Replace("`r`n","`n")
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($scriptText))) }
finally { $sha.Dispose() }
Add-TestResult 'Browser policy matches the exact embedded script' ($scriptText.Length -gt 0 -and $html.Contains("script-src 'sha256-$hash'"))
Add-TestResult 'Existing report protected without Force' (Test-Rejected { Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath $target })
Add-TestResult 'JSON cannot be overwritten by HTML' (Test-Rejected { Export-MsDefenderDashboard -ReportPath $inputPath -OutputPath $inputPath -Force })
Add-TestResult 'Unrelated JSON rejected before writing' (Test-Rejected { Export-MsDefenderDashboard -ReportPath $cfg -OutputPath $target -Force })
$redacted = Join-Path $dir.FullName 'redacted.html'
Export-MsDefenderDashboard -ReportPath $inputPath,$inputPath,$current -OutputPath $redacted -Redact -Force | Out-Null
$sanitized = [IO.File]::ReadAllText($redacted)
$views = (Read-Payload $redacted).Reports
Add-TestResult 'No host, paths, commands or unknown fields in redacted HTML' ($sanitized -notmatch 'PRIVATE-HOST|private-tenant-value|@@DATA@@|BackupCache|Add-MpPreference|SERVER01')
Add-TestResult 'Aliases stable within multi-run export' ($views.Count -eq 3 -and $views[0].PerformanceImpactTable[0].Item -eq 'Process 01' -and $views[1].PerformanceImpactTable[0].Item -eq 'Process 01' -and $views[2].ReportMetadata.ComputerName -eq 'Host 02')
# One label must name one item, whichever table or report it comes from.
$mixed = & (Get-Module MSDefender) {
    param($Impact)
    $aliases = @{}
    $row = { param($Name,$File) [pscustomobject]@{AtMs=1;DurationMs=1;DurationTicks=10000;Process=$Name;Path=$File} }
    $io = { param($Name,$File,$Folder,$Extension) [pscustomobject]@{Ordinal=1;Path=$File;ProcessName=$Name;Directory=$Folder;Extension=$Extension;Operation='Read';Status='Success';DurationUs=5;OffsetTicks=$null;DurationTicks=$null} }
    $meta = [pscustomobject]@{ComputerName='Synthetic'}
    $first = [pscustomobject]@{ReportMetadata=$meta;PerformanceImpactTable=@(
        [pscustomobject]@{Category='Process';Item='D:\Demo\Alpha.exe'},[pscustomobject]@{Category='File';Item='D:\Demo\one.obj'},[pscustomobject]@{Category='Extension';Item='obj'})
        ExtensionHotspots=@([pscustomobject]@{Extension='.OBJ';DominantFolderPath='D:\Demo\';DominantProcessPath='d:\demo\alpha.exe'})}
    $second = [pscustomobject]@{ReportMetadata=$meta;TraceStream=[pscustomobject]@{Mode='Replay';Rows=@(
        (& $row 'D:\Demo\beta.exe' 'D:\Demo\two.tlog'),(& $row 'D:\demo\alpha.exe' 'D:\Demo\one.obj'),(& $row 'D:\Demo\ALPHA.exe' 'D:\Demo\one.obj'))}}
    $third = [pscustomobject]@{ReportMetadata=$meta;IoTrace=[pscustomobject]@{Summary=[pscustomobject]@{};Groups=@([pscustomobject]@{Dimension='Extension';Key='.pdb'},[pscustomobject]@{Dimension='Directory';Key='D:\Demo'})
        Rows=@((& $io 'gamma.exe' 'D:\Demo\three.pdb' 'D:\Demo' '.pdb'),(& $io 'D:\Demo\beta.exe' 'D:\Demo\two.tlog' 'D:\Demo' '.tlog'))}}
    $i = 0
    foreach ($report in $first,$second,$third) { $i++; ConvertTo-RedactedReport $report $aliases $i }
}
$streamRows = $mixed[1].TraceStream.Rows
$ioRows = $mixed[2].IoTrace.Rows
Add-TestResult 'Different processes never share an alias across report types' ($mixed[0].PerformanceImpactTable[0].Item -ceq 'Process 01' -and
    $streamRows[0].Process -ceq 'Process 02' -and $ioRows[0].ProcessName -ceq 'Process 03')
Add-TestResult 'The same item keeps its alias across report types' ($ioRows[1].ProcessName -ceq 'Process 02' -and $streamRows[1].Process -ceq 'Process 01' -and
    $mixed[0].ExtensionHotspots[0].DominantProcessPath -ceq 'Process 01' -and $streamRows[1].Path -ceq 'File 01' -and $ioRows[1].Path -ceq $streamRows[0].Path -and $ioRows[0].Path -ceq 'File 03')
Add-TestResult 'Folders and extensions share one numbering' ($mixed[0].ExtensionHotspots[0].DominantFolderPath -ceq 'Folder 01' -and $streamRows[0].Folder -ceq 'Folder 01' -and
    $ioRows[0].Directory -ceq 'Folder 01' -and $mixed[2].IoTrace.Groups[1].Key -ceq 'Folder 01' -and $streamRows[1].Extension -ceq 'Extension 01' -and
    $streamRows[0].Extension -ceq 'Extension 02' -and $mixed[2].IoTrace.Groups[0].Key -ceq 'Extension 03' -and $ioRows[1].Extension -ceq 'Extension 02')
Add-TestResult 'Spellings that differ only in case stay separate and linked' ($streamRows[2].Process -ceq 'Process 01 (variant 2)')
$emptyPath = Join-Path $dir.FullName 'empty.json'
'{"ReportMetadata":{"ComputerName":"NoData"},"PerformanceImpactTable":[]}' | Set-Content -LiteralPath $emptyPath -Encoding UTF8
$emptyPage = Export-MsDefenderDashboard -ReportPath $emptyPath -OutputPath (Join-Path $dir.FullName 'empty.html') -Force
Add-TestResult 'Missing optional sections still render' ($emptyPage.Length -gt 0)
