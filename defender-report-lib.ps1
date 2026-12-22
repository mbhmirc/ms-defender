param([switch]$ReplayTablesOnly)
Set-StrictMode -Version Latest

function Get-Prop($Object, [string]$Name) {
    if ($null -eq $Object -or [string]::IsNullOrWhiteSpace($Name)) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    $property = $Object.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

# Version of this copy, for ReportMetadata. Null when the manifest is missing.
function Get-DefenderModuleVersion([string]$Path=(Join-Path $PSScriptRoot 'MSDefender/MSDefender.psd1')) {
    try { [string](Import-PowerShellDataFile -LiteralPath $Path -ErrorAction Stop).ModuleVersion } catch { $null }
}

function Get-DefenderNativeReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Options)
    # The Windows provider invokes a native reader. On Windows PowerShell,
    # redirecting an audit to a log turns even its stderr warnings into errors.
    # Inspect the full stream and fail closed on every unrecognised diagnostic.
    $previous=Get-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue
    $old=if ($previous) { $previous.Value }
    try {
        $global:LASTEXITCODE=0
        $items=@(Get-MpPerformanceReport @Options -ErrorAction Continue 2>&1)
        $code=$global:LASTEXITCODE
    } finally {
        if ($previous) { $global:LASTEXITCODE=$old }
        else { Remove-Variable LASTEXITCODE -Scope Global -ErrorAction SilentlyContinue }
    }
    $duplicates=0
    $report=$null
    foreach ($item in $items) {
        if ($item -is [Management.Automation.ErrorRecord]) {
            if ($item.FullyQualifiedErrorId -in 'NativeCommandError','NativeCommandErrorMessage' -and
                $item.Exception -is [Management.Automation.RemoteException] -and
                $item.Exception.Message.Trim() -ceq 'warning: duplicate start event with same key dropped') {
                $duplicates++
                continue
            }
            throw $item
        }
        if ($null -ne $report -or $null -eq $item -or $item.TopScans -isnot [array]) {
            throw 'Unexpected output from Defender performance reader.'
        }
        $report=$item
    }
    if ($code -ne 0) { throw "Defender performance reader exited with code $code." }
    if (-not $report -or ($duplicates -and -not $report.TopScans.Count)) { throw 'No usable Defender performance report.' }
    if ($duplicates) { Write-Warning "Defender dropped duplicate start events. Warning count $duplicates. Reported scan coverage may be incomplete." }
    $report | Add-Member NoteProperty DuplicateStartWarnings $duplicates
    $report
}

function Get-DefenderMedian([double[]]$Values) {
    $sorted=@($Values | Sort-Object)
    if (-not $sorted.Count) { return $null }
    $i=[int][math]::Floor($sorted.Count/2)
    if ($sorted.Count % 2) { return $sorted[$i] }
    return $sorted[$i-1]+($sorted[$i]-$sorted[$i-1])/2.0
}

function Format-Duration([double]$Milliseconds) {
    if ($Milliseconds -lt 1) { return ("{0:N3} ms" -f $Milliseconds) }
    if ($Milliseconds -lt 1000) { return ("{0:N1} ms" -f $Milliseconds) }
    if ($Milliseconds -lt 60000) { return ("{0:N2} s" -f ($Milliseconds / 1000)) }
    return ("{0:N1} min" -f ($Milliseconds / 60000))
}

function Normalize-Extension([string]$Extension) {
    if ([string]::IsNullOrWhiteSpace($Extension)) { return $null }
    return $Extension.Trim().TrimStart('.').ToLowerInvariant()
}

function Format-ExtensionDisplay([string]$Extension) {
    $normalized = Normalize-Extension $Extension
    if (-not $normalized) { return $null }
    return ".$normalized"
}

function Get-ExclusionCategory([string]$Label) {
    foreach ($canonical in 'Paths','Processes','Extensions','IpAddresses') {
        if ($canonical -eq $Label) { return $canonical }
    }
}

function Add-CabExclusionSection($Sections,$Stores,[string]$Name,[string]$Store) {
    if (-not $Sections.ContainsKey($Name)) {
        $Sections[$Name]=[pscustomobject]@{Status='Reported';Stores=$null}
        $Stores[$Name]=@{}
    }
    if ($Store) {
        $Stores[$Name][$Store]=$true
        $Sections[$Name].Stores=($Stores[$Name].Keys|Sort-Object) -join ' + '
    }
    $Sections[$Name]
}

function Get-DefenderCabExclusions {
    # MpRegistry.txt can contain bracketed .reg headers and reg query output
    # with absolute keys, or relative keys such as [Exclusions\Paths] inside
    # 'Current configuration options for location' blocks. Real CABs have not
    # been checked for which layout they use, so read both. A new key or
    # location always ends the preceding section, even without a blank line.
    param([AllowEmptyString()][string]$Content)
    $found = @{
        IpAddresses = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Paths = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Processes = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        Extensions = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    }
    # Only system policy and preferences map to one registry key. The other
    # locations keep their own label and never claim a registry store.
    $locations = @{'effective policy'='Effective policy';'system policy'='Policy registry';'mdm policy'='MDM policy';'preferences'='Local registry';'scc'='SCC'}
    $records = [Collections.Generic.List[object]]::new()
    $sections = @{}
    $stores = @{}
    $section = $null
    $store = $null
    $location = $null
    $lineNo = 0
    foreach ($line in ($Content -split '\r?\n')) {
        $lineNo++
        $entry = $line.Trim()
        $indented = $line -match '^\s'
        if ($entry -match '^(?:Current configuration|Windows Setup keys from )') {
            $section = $null
            $location = $null
            if (-not $indented -and $entry -match '^Current configuration options for location "(?<name>[^"]{1,32})"$') {
                $location = $locations[$Matches['name']]
            }
            continue
        }
        if ($entry -match '^(?:\[|HKLM[:\\]|HKEY_LOCAL_MACHINE\\)') {
            if ($section -and $location -and $indented) { $sections[$section].Status='Partial' }
            $section = $null
            if ($entry -match '^\[?(?:HKLM:?|HKEY_LOCAL_MACHINE)\\SOFTWARE\\(?<policy>Policies\\)?Microsoft\\Windows Defender\\Exclusions\\(?<section>Paths|Processes|Extensions|IpAddresses)\]?$') {
                $section = Get-ExclusionCategory $Matches['section']
                $store = if ($Matches['policy']) { 'Policy registry' } else { 'Local registry' }
                $null = Add-CabExclusionSection $sections $stores $section $store
                continue
            }
            if ($entry -notmatch '^\[Exclusions\\(?<section>Paths|Processes|Extensions|IpAddresses)\](?<rest>.*)$') { continue }
            $name = Get-ExclusionCategory $Matches['section']
            $rest = $Matches['rest'].Trim()
            if ($indented -or -not $location) {
                # An indented key or one outside a known location cannot be
                # attributed. Record that the list was seen but not read.
                (Add-CabExclusionSection $sections $stores $name $null).Status='Partial'
                continue
            }
            $section = $name
            $store = $location
            $null = Add-CabExclusionSection $sections $stores $section $store
            if (-not $rest) { continue }
            $entry = $rest
        }
        if (-not $section) { continue }
        # An entry is a DWORD 0, or the REG_SZ "0" that Group Policy writes.
        if ($entry -match '^(.+?)\s+REG_DWORD\s+(?:0x)?0+$' -or $entry -match '^(.+?)\s+REG_SZ\s+0$') {
            $value = $Matches[1].Trim()
        }
        elseif ($entry -match '^"(.+)"\s*=\s*(?:dword:0+|"0")$') {
            $value = $Matches[1].Replace('\\','\').Replace('\"','"')
        }
        elseif ($entry -match '^(.+?)\s+\[REG_DWORD\]\s*:\s*(?:0+(?:\s*\(0x0+\))?|0x0+)$' -or $entry -match '^(.+?)\s+\[REG_SZ\]\s*:\s*0$') {
            $value = $Matches[1].Trim()
        }
        elseif (-not $entry -or $entry -match '^(?:;|#|\(Default\)\s)') { continue }
        # Non-zero, inconsistent or unknown data was seen but not read, so the list is not Empty.
        else { $sections[$section].Status='Partial';continue }
        if (-not $value -or $value -eq '(Default)') { continue }
        if ($section -eq 'Extensions') { $value = Normalize-Extension $value }
        if ($value) {
            [void]$found[$section].Add($value)
            $records.Add([pscustomobject]@{ Type=$section; Value=$value; Source=$store; Line=$lineNo })
        }
    }
    [pscustomobject]@{
        Evidence=$records.ToArray()
        Sections=$sections
        IpAddresses=@($found.IpAddresses | Sort-Object)
        Paths = @($found.Paths | Sort-Object)
        Processes = @($found.Processes | Sort-Object)
        Extensions = @($found.Extensions | Sort-Object)
    }
}

function Get-DefenderCabSectionStatus($Entries) {
    # Keep an unrecognised layout distinct from a list that is truly empty.
    $status = [ordered]@{}
    $sections = Get-Prop $Entries 'Sections'
    foreach ($key in 'Paths','Processes','Extensions','IpAddresses') {
        $section = Get-Prop $sections $key
        $status[$key] = if (-not $section) { 'NotFound' } elseif ($section.Status -ne 'Reported') { 'Partial' }
            elseif (@(Get-Prop $Entries $key).Count) { 'Reported' } else { 'Empty' }
    }
    $status
}

function Test-DefenderCabExclusion($Entries,[string]$Type,[string]$Value) {
    # Exact entry match on the parsed lists, so validation agrees with discovery.
    if ($null -eq $Entries -or [string]::IsNullOrWhiteSpace($Value)) { return $false }
    if ($Type -eq 'Extensions') { $Value = Normalize-Extension $Value }
    foreach ($item in @(Get-Prop $Entries $Type)) {
        if ([string]::Equals([string]$item,$Value,[StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

function Read-DefenderCabRegistry {
    # Status is InvalidCabinet, ExtractFailed, MissingMember, Unreadable or Parsed.
    param([string]$CabPath,[string]$Destination)
    $result = [ordered]@{Status=$null;Error=$null;SectionStatus=$null;Exclusions=$null}
    $extracted = Invoke-DefenderCabExtraction $CabPath $Destination
    $result.Status = $extracted.Status
    $result.Error = $extracted.Error
    if ($extracted.Status -eq 'Extracted') {
        $file = Get-ChildItem -LiteralPath $Destination -Filter 'MpRegistry.txt' -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $file) { $result.Status = 'MissingMember' }
        else {
            try {
                $entries = Get-DefenderCabExclusions (Read-NormalizedTextFile $file.FullName)
                $result.SectionStatus = Get-DefenderCabSectionStatus $entries
                $result.Exclusions = $entries
                $result.Status = 'Parsed'
            }
            catch { $result.Status = 'Unreadable';$result.Error = $_.Exception.Message }
        }
    }
    [pscustomobject]$result
}

function Test-DefenderHiddenExclusion($Value) {
    # Get-MpPreference reports a hidden list with a placeholder such as
    # 'N/A: Must be an administrator to view exclusions'. The wording varies.
    return ($Value -is [string] -and $Value -match '^\s*N/A:')
}

function Get-DefenderVisibleExclusionList($Values) {
    $hidden = $false
    $list = [Collections.Generic.List[object]]::new()
    foreach ($value in @($Values)) {
        if ($null -eq $value -or -not ([string]$value).Trim()) { continue }
        if (Test-DefenderHiddenExclusion $value) { $hidden = $true;continue }
        $list.Add($value)
    }
    [pscustomobject]@{Values=$list.ToArray();Hidden=$hidden}
}

function Convert-DisabledFlagToEnabled($Value) {
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return -not $Value }
    switch ([string]$Value) {
        '0' { return $true }
        'false' { return $true }
        '1' { return $false }
        'true' { return $false }
        default { return $null }
    }
}

# A saved Windows report may be reviewed on a host with a different separator.
function Get-ReportLeaf([string]$Path) {
    return ($Path -split '[\\/]')[-1]
}

function Get-PathDirectory([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    try {
        if ([IO.Path]::DirectorySeparatorChar -eq '/' -and $Path.Contains('\')) {
            return [IO.Path]::GetDirectoryName($Path.Replace('\','/')).Replace('/','\')
        }
        return [System.IO.Path]::GetDirectoryName($Path)
    }
    catch {
        return $null
    }
}

function Join-PatternPath([string]$FolderPath, [string]$LeafPattern) {
    if ([string]::IsNullOrWhiteSpace($FolderPath)) { return $LeafPattern }
    if ([string]::IsNullOrWhiteSpace($LeafPattern)) { return $FolderPath }
    return ('{0}\{1}' -f $FolderPath.TrimEnd('\'), $LeafPattern.TrimStart('\'))
}

function Get-DurationMs($Item, [switch]$RawTicks) {
    if ($null -eq $Item) { return 0 }

    $value = Get-Prop $Item 'TotalDuration'
    if ($null -eq $value) { $value = Get-Prop $Item 'Duration' }
    # Defender -Raw returns UInt64 ticks. JSON rehydrates those as signed
    # integers, so keep the unit explicit for saved data and legacy ms callers.
    if ($value -is [uint64] -or $RawTicks) { return Convert-TraceDurationValueToMs $value }
    if ($null -eq $value) { return 0 }
    if ($value -is [TimeSpan]) { return $value.TotalMilliseconds }
    if ($value -is [double] -or $value -is [single] -or $value -is [decimal]) { return [double]$value }
    if ($value -is [byte] -or $value -is [int16] -or $value -is [int32] -or $value -is [int64] -or $value -is [uint16] -or $value -is [uint32] -or $value -is [uint64]) {
        return [double]$value
    }
    if ($value.PSObject -and $value.PSObject.Properties['TotalMilliseconds']) {
        return [double]$value.TotalMilliseconds
    }
    return 0
}

function Convert-FileTimeValueToLocalText($Value) {
    if ($null -eq $Value) { return $null }
    try {
        return ([DateTime]::FromFileTimeUtc([int64]$Value).ToLocalTime()).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
    }
    catch {
        return $null
    }
}

function Convert-TraceDurationValueToMs($Value) {
    if ($null -eq $Value) { return 0 }
    if ($Value -is [TimeSpan]) { return $Value.TotalMilliseconds }
    if ($Value -is [double] -or $Value -is [single] -or $Value -is [decimal]) { return [double]$Value }
    if ($Value -is [byte] -or $Value -is [int16] -or $Value -is [int32] -or $Value -is [int64] -or $Value -is [uint16] -or $Value -is [uint32] -or $Value -is [uint64]) {
        return ([double]$Value) / 10000.0
    }
    try {
        return ([double]$Value) / 10000.0
    }
    catch {
        return 0
    }
}

function Parse-ScanComment([string]$Comment) {
    if ([string]::IsNullOrWhiteSpace($Comment)) { return $null }

    if ($Comment -match '^(?<scanType>\w+)\s+(?<path>[A-Za-z]:\\.+?)\s+lasted\s+(?<duration>\d+)$') {
        $commentPath = $Matches['path']
        return [PSCustomObject]@{
            ScanType   = $Matches['scanType']
            Path       = $commentPath
            FolderPath = Get-PathDirectory $commentPath
            Extension  = Normalize-Extension ([System.IO.Path]::GetExtension($commentPath))
            DurationMs = Convert-TraceDurationValueToMs ([int64]$Matches['duration'])
        }
    }

    return $null
}

function Add-FolderAggregateObservation {
    param(
        [Parameter(Mandatory)][hashtable]$Map,
        [string]$FolderPath,
        [double]$DurationMs,
        [string]$ProcessPath,
        [string]$Image,
        [string]$ExamplePath,
        [string]$ScanState='Unspecified',
        [string]$ScanType
    )

    if ([string]::IsNullOrWhiteSpace($FolderPath) -or $ScanState -in 'Skipped','Unknown' -or
        $DurationMs -le 0 -or [double]::IsNaN($DurationMs) -or [double]::IsInfinity($DurationMs)) { return }

    if (-not $Map.ContainsKey($FolderPath)) {
        $Map[$FolderPath] = [ordered]@{
            FolderPath       = $FolderPath
            TotalDurationMs  = [double]0
            Count            = 0
            ProcessDurations = @{}
            OnAccessDurations = @{}
            VerifiedMs       = 0.0
            ObserverRows     = 0
            ExamplePaths     = [System.Collections.Generic.List[string]]::new()
            SyntheticOnly    = $true
        }
    }

    $entry = $Map[$FolderPath]
    $entry.TotalDurationMs += $DurationMs
    $entry.Count++
    $source=Get-RecommendationEvidenceSource -Path $ExamplePath -ProcessPath $ProcessPath
    if ($source -ne 'Observed') { $entry.ObserverRows++ }
    if ($source -eq 'Observed' -and $ScanState -eq 'Measured') {
        $entry.VerifiedMs+=$DurationMs
        if ($ProcessPath -and $ScanType -in 'RealTimeScan','OnOpen','OnAccess','RealTime') {
            $entry.OnAccessDurations[$ProcessPath]+=$DurationMs
        }
    }

    $processKey = if (-not [string]::IsNullOrWhiteSpace($ProcessPath)) { $ProcessPath } elseif (-not [string]::IsNullOrWhiteSpace($Image)) { "Image:$Image" } else { $null }
    if ($processKey) {
        if (-not $entry.ProcessDurations.ContainsKey($processKey)) {
            $entry.ProcessDurations[$processKey] = [double]0
        }
        $entry.ProcessDurations[$processKey] = [double]$entry.ProcessDurations[$processKey] + $DurationMs
    }

    if (-not [string]::IsNullOrWhiteSpace($ExamplePath) -and -not $entry.ExamplePaths.Contains($ExamplePath) -and $entry.ExamplePaths.Count -lt 3) {
        [void]$entry.ExamplePaths.Add($ExamplePath)
    }

    # Same rule as Get-RecommendationEvidenceSource: a whole path segment.
    $workload='(?:^|[\\/])DefenderWorkload_[^\\/]+(?:[\\/]|$)'
    if ($FolderPath -notmatch $workload -and $ExamplePath -notmatch $workload) {
        $entry.SyntheticOnly = $false
    }
}

function Convert-FolderAggregateMapToRows {
    param(
        [Parameter(Mandatory)][hashtable]$Map,
        [double]$ObservedDurationMs
    )

    $rows = foreach ($entry in $Map.Values) {
        $topProcessKey=$null
        $longest=-1.0
        foreach ($candidate in $entry.ProcessDurations.GetEnumerator()) {
            if ($candidate.Value -gt $longest -or ($candidate.Value -eq $longest -and
                [string]::CompareOrdinal($candidate.Key,$topProcessKey) -lt 0)) {
                $longest=$candidate.Value
                $topProcessKey=[string]$candidate.Key
            }
        }
        $topProcessPath = if ($topProcessKey -and -not $topProcessKey.StartsWith('Image:', [System.StringComparison]::OrdinalIgnoreCase)) { $topProcessKey } else { $null }
        $topProcessImage = if ($topProcessPath) { (Get-ReportLeaf $topProcessPath) } elseif ($topProcessKey) { $topProcessKey.Substring(6) } else { $null }
        $shareOfObserved = if ($ObservedDurationMs -gt 0) { [math]::Round(($entry.TotalDurationMs / $ObservedDurationMs) * 100, 1) } else { 0 }

        [PSCustomObject]@{
            FolderPath              = $entry.FolderPath
            TotalDurationMs         = [math]::Round($entry.TotalDurationMs, 2)
            Duration                = Format-Duration $entry.TotalDurationMs
            Count                   = $entry.Count
            ShareOfObservedDuration = $shareOfObserved
            TopProcessPath          = $topProcessPath
            TopProcessDurationMs    = if ($topProcessKey) { [math]::Round([double]$longest,4) } else { $null }
            TopProcessOnAccessMs    = if ($topProcessPath) { [math]::Round([double]$entry.OnAccessDurations[$topProcessPath],4) } else { 0 }
            VerifiedDurationMs      = [math]::Round($entry.VerifiedMs,4)
            ObserverRows            = $entry.ObserverRows
            TopProcessImage         = $topProcessImage
            ExamplePaths            = @($entry.ExamplePaths)
            SyntheticOnly           = [bool]$entry.SyntheticOnly
        }
    }

    if ($Map.Count -le 1) { return $rows }
    return @($rows | Sort-Object TotalDurationMs -Descending)
}

function Format-ContextualExclusionPath([string]$Path, [string]$PathType, [string]$ScanTrigger, [string]$ProcessPath) {
    $cleanPath = $Path.TrimEnd('\')
    $escapedProcess = $ProcessPath -replace '"', '\"'
    return "{0}\:{{PathType:{1},ScanTrigger:{2},Process:""{3}""}}" -f $cleanPath, $PathType, $ScanTrigger, $escapedProcess
}

# PowerShell also ends a single-quoted string at U+2018-U+201B, so escape with
# the engine's own rules rather than doubling only the ASCII apostrophe.
function ConvertTo-SingleQuotedArgument([string]$Value) {
    return "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value) + "'"
}

function Format-ExclusionPathCommand([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    return "Add-MpPreference -ExclusionPath $(ConvertTo-SingleQuotedArgument $Path)"
}

function Format-ExclusionProcessCommand([string]$ProcessPath) {
    if ([string]::IsNullOrWhiteSpace($ProcessPath)) { return $null }
    return "Add-MpPreference -ExclusionProcess $(ConvertTo-SingleQuotedArgument $ProcessPath)"
}

function New-RankedFallback {
    param(
        [int]$TierOrder,
        [string]$Label,
        [string]$Command
    )

    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    return "Tier $TierOrder - ${Label}: $Command"
}

function Get-ImpactOrder([string]$Impact) {
    switch ($Impact) {
        'HIGH' { return 0 }
        'MEDIUM' { return 1 }
        'LOW' { return 2 }
        default { return 3 }
    }
}

function Get-RelativeSharePercent([double]$DurationMs, [double]$TotalMs) {
    if ($TotalMs -le 0) { return $null }
    return [math]::Round(($DurationMs / $TotalMs) * 100, 1)
}

function Get-ImpactLevel {
    param(
        [double]$DurationMs,
        [double]$HighThresholdMs = 5000,
        [double]$MediumThresholdMs = 1000
    )

    if ($DurationMs -ge $HighThresholdMs) { return 'HIGH' }
    if ($DurationMs -ge $MediumThresholdMs) { return 'MEDIUM' }
    return 'LOW'
}

function Test-PathStartsWithAnyPrefix([string]$Path, [string[]]$Prefixes) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    foreach ($prefix in @($Prefixes | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        if ($Path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

# Typographic quotes end PowerShell strings; ';' and the backtick are statement
# and escape characters. Paths containing them are never turned into commands.
# Built from code points so this file stays ASCII (U+2018 to U+201F).
$script:UnsafeCommandCharacters = '[{0}-{1};`]' -f [char]0x2018, [char]0x201F

# Writable landing zones that Microsoft lists as exclusions to avoid. Matched by
# shape so the result never depends on how %TEMP% is spelled on the reviewer's host.
function Test-UserWritableLocation([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $p = $Path.TrimEnd('\')
    return ($p -match '(?i)^[a-z]:$' -or
        $p -match '(?i)^[a-z]:\\(Users|ProgramData)$' -or
        $p -match '(?i)^[a-z]:\\Users\\[^\\]+$' -or
        $p -match '(?i)^[a-z]:\\Users\\Public(\\|$)' -or
        $p -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData(\\(Local|LocalLow|Roaming))?$' -or
        $p -match '(?i)^[a-z]:\\Users\\[^\\]+\\AppData\\(Local|LocalLow|Roaming)\\Temp(\\|$)' -or
        $p -match '(?i)^[a-z]:\\Users\\[^\\]+\\(Downloads|Desktop)(\\|$)' -or
        $p -match '(?i)^[a-z]:\\Temp(\\|$)' -or
        $p -match '(?i)^[a-z]:\\\$Recycle\.Bin(\\|$)')
}

function Test-SafeSuggestedFolderPath {
    param(
        [string]$Path,
        [string[]]$DangerousPathPrefixes
    )

    if ($Path -notmatch '^[A-Za-z]:\\[^\\]' -or $Path -match '(^|\\)\.{1,2}(\\|$)|[*/?"<>|%]|[. ]($|\\)|[\x00-\x1f]' -or
        $Path -match $script:UnsafeCommandCharacters -or
        $Path.Substring(2).Contains(':') -or $Path -match '(?i)^[A-Z]:\\(Windows|Users|Program Files( \(x86\))?|ProgramData)$|\\DefenderWorkload_') { return $false }
    # Application install folders are on Microsoft's avoid list as folder targets.
    if ($Path -match '(?i)^[A-Z]:\\Program Files( \(x86\))?\\' -or (Test-UserWritableLocation $Path)) { return $false }
    return (-not (Test-PathStartsWithAnyPrefix -Path $Path -Prefixes $DangerousPathPrefixes))
}

function Test-SafeSuggestedProcessPath {
    param(
        [string]$Path,
        [string[]]$SystemProcessPathPrefixes,
        [string[]]$DangerousPathPrefixes
    )

    if ($Path -match '(^|\\)\.{1,2}(\\|$)|[*/?"<>|%]|[. ](\\|$)|[\x00-\x1f]' -or $Path -match $script:UnsafeCommandCharacters) { return $false }
    # An image that any user can drop or replace is not a trusted process.
    if (Test-UserWritableLocation (Get-PathDirectory $Path)) { return $false }
    if (Test-PathStartsWithAnyPrefix -Path $Path -Prefixes $DangerousPathPrefixes) { return $false }
    return (-not (Test-PathStartsWithAnyPrefix -Path $Path -Prefixes $SystemProcessPathPrefixes))
}

function Test-ProcessNameListed([string]$Name, [object[]]$Lists) {
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $lower = $Name.ToLowerInvariant()
    foreach ($list in $Lists) { if (@($list) -contains $lower) { return $true } }
    return $false
}

# Long-name form of a configured folder, so an 8.3 %TEMP% still matches the
# long paths that Defender reports. Missing folders keep their given spelling.
function Get-LongPathForms([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return @() }
    $forms = [System.Collections.Generic.List[string]]::new()
    $forms.Add($Path.TrimEnd('\'))
    try {
        if (Test-Path -LiteralPath $Path -PathType Container) {
            $long = [IO.Path]::GetFullPath($Path).TrimEnd('\')
            if (-not $forms.Contains($long)) { $forms.Add($long) }
        }
    }
    catch { }
    return @($forms)
}

function Test-EligibleProcessPath {
    param(
        [string]$Path,
        [switch]$RequireExistingPath
    )

    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if ($Path -notmatch '^[A-Za-z]:\\') { return $false }

    $extension = [System.IO.Path]::GetExtension($Path)
    if ([string]::IsNullOrWhiteSpace($extension) -or $extension.ToLowerInvariant() -ne '.exe') {
        return $false
    }

    if ($RequireExistingPath) {
        return [bool](Test-Path -LiteralPath $Path -PathType Leaf -ErrorAction SilentlyContinue)
    }

    return $true
}

function Get-DefenderRiskCatalog {
    param(
        [string]$SystemRoot = $env:SystemRoot,
        [string]$TempPath = $env:TEMP,
        [string]$TmpPath = $env:TMP
    )

    # Extensions and processes follow Microsoft's "exclusions to avoid" list
    # (Defender for Endpoint exclusions guidance), plus executable containers,
    # macro-enabled documents and content handlers that open untrusted files.
    return [ordered]@{
        BlockedExtensions = @(
            'exe', 'dll', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'wsf', 'msi', 'scr',
            'com', 'hta', 'inf', 'reg', 'sys', 'cpl', 'lnk', 'pif', 'ocx', 'drv',
            'psm1', 'psd1', 'vbe', 'jse', 'wsh', 'msp', 'msix', 'py', 'pyc', 'pyo',
            'rb', 'class', 'so', 'wasm', 'whl', 'egg', 'gem',
            '7z', 'bin', 'cab', 'gz', 'tar', 'tmp', 'zip', 'rar', 'jar', 'java',
            'fla', 'gif', 'jpg', 'jpeg', 'png', 'job', 'url', 'ko',
            'iso', 'img', 'vhd', 'vhdx', 'one', 'docm', 'xlsm', 'pptm'
        )
        CautionExtensions = @(
            'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx',
            'pdf', 'rtf', 'html', 'htm', 'xml', 'svg', 'bz2',
            'txt', 'csv', 'json', 'yaml', 'yml', 'ini', 'cfg', 'conf', 'log',
            'bak', 'dat', 'db', 'cache', 'nupkg', 'crate'
        )
        SafeExtensions = @(
            'go', 'rs',
            'cs', 'cpp', 'c', 'h', 'hpp', 'ts', 'tsx', 'jsx', 'vue', 'svelte',
            'css', 'scss', 'less', 'sass', 'md', 'rst', 'lock', 'sum',
            'o', 'obj', 'lib', 'a', 'pdb', 'idb', 'map'
        )
        # Never a process exclusion, a contextual process qualifier or a folder target owner.
        DangerousProcesses = @(
            'cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe',
            'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'msiexec.exe',
            'svchost.exe', 'explorer.exe', 'taskhostw.exe', 'conhost.exe',
            'dllhost.exe', 'wmic.exe', 'certutil.exe', 'bitsadmin.exe',
            'schtasks.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'msxsl.exe',
            'cmstp.exe', 'odbcconf.exe', 'mavinject.exe', 'msdt.exe',
            'addinprocess.exe', 'addinprocess32.exe', 'addinutil.exe',
            'bash.exe', 'sh.exe', 'wsl.exe', 'wslhost.exe', 'bginfo.exe',
            'csi.exe', 'rcsi.exe', 'fsi.exe', 'fsianycpu.exe',
            'cdb.exe', 'kd.exe', 'ntkd.exe', 'ntsd.exe', 'windbg.exe', 'windbgx.exe', 'dbghost.exe', 'dbgsvc.exe',
            'psexec.exe', 'psexec64.exe', 'psexesvc.exe',
            'excel.exe', 'winword.exe', 'powerpnt.exe', 'outlook.exe', 'olk.exe', 'msaccess.exe',
            'onenote.exe', 'mspub.exe', 'visio.exe', 'teams.exe', 'ms-teams.exe',
            'acrord32.exe', 'acrobat.exe', 'iexplore.exe', 'msedge.exe', 'chrome.exe',
            'firefox.exe', 'brave.exe', 'opera.exe', 'thunderbird.exe'
        )
        # Build hosts and interpreters run arbitrary code. They may qualify a
        # Tier 1 contextual file pattern, but never a process or folder exclusion.
        RestrictedProcesses = @(
            'dotnet.exe', 'dnx.exe', 'msbuild.exe', 'node.exe', 'python.exe', 'pythonw.exe', 'py.exe',
            'java.exe', 'javaw.exe', 'ruby.exe', 'perl.exe', 'php.exe', 'deno.exe', 'bun.exe'
        )
        ValidationOnlyProcesses = @(
            'defender-workload-helper.exe'
        )
        DangerousPathPrefixes = @(
            $SystemRoot,
            "$SystemRoot\System32",
            "$SystemRoot\SysWOW64",
            "$SystemRoot\Temp"
            Get-LongPathForms $TempPath
            Get-LongPathForms $TmpPath
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique
        SystemProcessPathPrefixes = @(
            $SystemRoot,
            "$SystemRoot\System32",
            "$SystemRoot\SysWOW64",
            "$SystemRoot\WinSxS",
            "$SystemRoot\servicing"
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }
}

function Get-ExtensionRisk {
    param(
        [string]$Extension,
        [Parameter(Mandatory)]$RiskCatalog
    )

    $normalized = Normalize-Extension $Extension
    if (-not $normalized) { return 'UNKNOWN' }
    if ($RiskCatalog.BlockedExtensions -contains $normalized) { return 'BLOCKED' }
    if ($RiskCatalog.CautionExtensions -contains $normalized) { return 'CAUTION' }
    if ($RiskCatalog.SafeExtensions -contains $normalized) { return 'SAFE' }
    return 'UNKNOWN'
}

function Get-DefenderTopScanContexts {
    param(
        [object[]]$TopScans,
        [double]$HighThresholdMs = 5000,
        [double]$MediumThresholdMs = 1000,
        [switch]$RawTicks
    )

    if (-not $TopScans) { return @() }

    return @(
        foreach ($scan in $TopScans) {
            $durationMs = Get-DurationMs -RawTicks:$RawTicks $scan
            $scanPath=Get-Prop $scan Path
            if (-not $scanPath) { $scanPath=Get-Prop $scan File }
            if (-not $scanPath) { $scanPath='<unresolved scan target>' }
            $processPath=Get-Prop $scan ProcessPath
            if (-not $processPath) { $processPath=Get-Prop $scan Process }
            $image=Get-Prop $scan Image
            if (-not $image -and $processPath) { $image=Get-ReportLeaf $processPath }
            $type=Get-Prop $scan ScanType
            $skip=Get-Prop $scan SkipReason
            $rawStart=Get-Prop $scan StartTime
            $state=Get-DefenderScanState $type $skip
            if ($state -eq 'Measured' -and $RawTicks -and [string](Get-Prop $scan Duration) -notmatch '^[0-9]{1,18}$') {
                $state='Unknown'
            }
            $relatedFolderMap = @{}
            $commentSamples = [System.Collections.Generic.List[string]]::new()
            $commentCount=0
            foreach ($comment in (Get-Prop $scan Comments)) {
                if ([string]::IsNullOrWhiteSpace($comment)) { continue }
                $commentCount++
                if ($commentSamples.Count -lt 5) { $commentSamples.Add($comment) }
                $parsedComment = Parse-ScanComment $comment
                if (-not $parsedComment) { continue }

                Add-FolderAggregateObservation -Map $relatedFolderMap `
                    -FolderPath $parsedComment.FolderPath `
                    -DurationMs $parsedComment.DurationMs `
                    -ProcessPath $processPath `
                    -Image $image `
                    -ExamplePath $parsedComment.Path
            }

            $relatedFolders = @()
            if ($relatedFolderMap.Count -gt 0) {
                $observedRelatedDurationMs = 0.0
                foreach ($folderEntry in $relatedFolderMap.Values) {
                    $observedRelatedDurationMs += [double]$folderEntry['TotalDurationMs']
                }
                $relatedFolders = @(Convert-FolderAggregateMapToRows -Map $relatedFolderMap -ObservedDurationMs $observedRelatedDurationMs)
                if ($relatedFolders.Count -gt 5) { $relatedFolders=$relatedFolders[0..4] }
            }
            [PSCustomObject]@{
                EstimatedImpact  = if ($state -eq 'Measured') { Get-ImpactLevel $durationMs $HighThresholdMs $MediumThresholdMs } else { $null }
                DurationMs       = [math]::Round($durationMs, 4)
                Duration         = Format-Duration $durationMs
                StartUnixMs      = $(try {
                    if ($rawStart) { [datetimeoffset]::FromFileTime([long]$rawStart).ToUnixTimeMilliseconds() } else { $null }
                } catch { $null })
                StartTimeLocal   = Convert-FileTimeValueToLocalText $rawStart
                ScanState        = $state
                EvidenceSource   = Get-RecommendationEvidenceSource -Path $scanPath -ProcessPath $processPath
                ScanType         = if ($type) { $type } else { 'n/a' }
                Reason           = Get-Prop $scan 'Reason'
                SkipReason       = $skip
                TargetPath       = $scanPath
                ProcessPath      = $processPath
                ProcessImage     = $image
                ProcessName      = Get-Prop $scan 'ProcessName'
                RelatedFileCount = $commentCount
                RelatedFolders   = @($relatedFolders)
                CommentSamples   = @($commentSamples)
            }
        }
    )
}

# Index the optional context fallback once, after discovering that a nested
# table could not supply folder evidence. Keep one slot per observation. A
# comment matching the target suffix already represents that target.
function Get-DefenderExtensionIndex {
    param([object[]]$Contexts)
    $index=@{}
    foreach ($context in $Contexts) {
        $state=Get-Prop $context ScanState
        if ($state -in 'Skipped','Unknown') { continue }
        $target=$context.TargetPath
        $suffix=if ($target) { Normalize-Extension (Get-SafePathExtension $target) }
        $covered=$false
        foreach ($comment in $context.CommentSamples) {
            $parsed=Parse-ScanComment $comment
            if (-not $parsed -or -not $parsed.Extension) { continue }
            $extension=$parsed.Extension
            if ($extension -eq $suffix) { $covered=$true }
            if (-not $index.ContainsKey($extension)) { $index[$extension]=[Collections.Generic.List[object]]::new() }
            $index[$extension].Add(@{Context=$context;Comment=$parsed;State=$state})
        }
        if ($covered -or -not $suffix) { continue }
        if (-not $index.ContainsKey($suffix)) { $index[$suffix]=[Collections.Generic.List[object]]::new() }
        $index[$suffix].Add(@{Context=$context;Comment=$null;State=$state})
    }
    $index
}

function Get-DefenderExtensionHotspots {
    param(
        [object[]]$TopExtensions,
        [object[]]$TopScanContexts,
        [double]$HighThresholdMs = 5000,
        [double]$MediumThresholdMs = 1000,
        [switch]$RawTicks
    )

    if (-not $TopExtensions) { return @() }

    # A global context cannot identify one of multiple entries that share
    # a suffix. Only each entry's own nested observations are unambiguous.
    $suffixes=@{}
    $names=@(foreach ($entry in $TopExtensions) {
        if ($null -eq $entry) { continue }
        $name=[string](Normalize-Extension (Get-Prop $entry Extension))
        $suffixes[$name]=1+[int]$suffixes[$name]
        $name
    })
    $fallbackIndex=$null
    $sourceOrdinal=0
    return @(
        foreach ($extensionEntry in $TopExtensions) {
            if ($null -eq $extensionEntry) { continue }
            $sourceOrdinal++
            $rawExtension = $names[$sourceOrdinal-1]
            if (-not $rawExtension) { continue }

            $folderMap = @{}
            $totalDurationMs = Get-DurationMs -RawTicks:$RawTicks $extensionEntry
            $commentMatches = 0

            foreach ($scan in @(Get-Prop $extensionEntry 'Scans')) {
                $scanPath = Get-Prop $scan 'Path'
                if ((Normalize-Extension (Get-SafePathExtension $scanPath)) -ne $rawExtension) { continue }
                $scanType=Get-Prop $scan ScanType
                $state=Get-DefenderScanState $scanType (Get-Prop $scan SkipReason)
                $folderPath = Get-PathDirectory $scanPath
                Add-FolderAggregateObservation -Map $folderMap `
                    -FolderPath $folderPath `
                    -DurationMs (Get-DurationMs -RawTicks:$RawTicks $scan) `
                    -ProcessPath (Get-Prop $scan 'ProcessPath') `
                    -Image (Get-Prop $scan 'Image') `
                    -ExamplePath $scanPath -ScanType $scanType -ScanState $state
            }

            # The same scan can appear in both top lists. Use a single source
            # per extension so repeated evidence never inflates coverage.
            $ambiguous=-not $folderMap.Count -and $suffixes[$rawExtension] -gt 1
            $attribution = if ($folderMap.Count) { 'Extension scans' } elseif ($ambiguous) { 'Ambiguous extension' } else { 'Scan contexts' }
            if (-not $folderMap.Count -and -not $ambiguous -and $TopScanContexts) {
                if ($null -eq $fallbackIndex) { $fallbackIndex=Get-DefenderExtensionIndex $TopScanContexts }
                foreach ($match in $fallbackIndex[$rawExtension]) {
                    $scanContext=$match.Context
                    if ($match.Comment) {
                        $parsedComment=$match.Comment
                        $commentMatches++
                        Add-FolderAggregateObservation -Map $folderMap `
                            -FolderPath $parsedComment.FolderPath `
                            -DurationMs $parsedComment.DurationMs `
                            -ProcessPath $scanContext.ProcessPath `
                            -Image $scanContext.ProcessImage `
                            -ExamplePath $parsedComment.Path
                    } else {
                        Add-FolderAggregateObservation -Map $folderMap `
                            -FolderPath (Get-PathDirectory ([string]$scanContext.TargetPath)) `
                            -DurationMs ([double]$scanContext.DurationMs) `
                            -ProcessPath $scanContext.ProcessPath `
                            -Image $scanContext.ProcessImage `
                            -ExamplePath ([string]$scanContext.TargetPath) -ScanType $scanContext.ScanType -ScanState $match.State
                    }
                }
            }

            $observedDurationMs = 0.0
            foreach ($entry in $folderMap.Values) {
                $observedDurationMs += [double]$entry.TotalDurationMs
            }

            $hotspotFolders = @()
            if ($folderMap.Count -gt 0) {
                $hotspotFolders = @(Convert-FolderAggregateMapToRows -Map $folderMap -ObservedDurationMs $observedDurationMs)
                if ($hotspotFolders.Count -gt 5) { $hotspotFolders=$hotspotFolders[0..4] }
            }

            $dominantFolder = $hotspotFolders
            $observedCoveragePercent = if ($totalDurationMs -gt 0) { [math]::Round(($observedDurationMs / $totalDurationMs) * 100, 1) } else { 0 }

            [PSCustomObject]@{
                SourceOrdinal           = $sourceOrdinal
                Extension               = Format-ExtensionDisplay $rawExtension
                RawExtension            = $rawExtension
                EstimatedImpact         = Get-ImpactLevel -DurationMs $totalDurationMs -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                TotalDurationMs         = [math]::Round($totalDurationMs, 4)
                Duration                = Format-Duration $totalDurationMs
                Count                   = Get-Prop $extensionEntry 'Count'
                ObservedDurationMs      = [math]::Round($observedDurationMs, 2)
                ObservedDuration        = Format-Duration $observedDurationMs
                ObservedCoveragePercent = if (-not $ambiguous -and $totalDurationMs -gt 0 -and $observedDurationMs -le $totalDurationMs) { $observedCoveragePercent } else { $null }
                AttributionSource       = $attribution
                CommentMatchCount       = $commentMatches
                DominantFolderPath      = if ($dominantFolder.Count -gt 0) { $dominantFolder[0].FolderPath } else { $null }
                DominantFolderShare     = if ($dominantFolder.Count -gt 0) { $dominantFolder[0].ShareOfObservedDuration } else { $null }
                DominantProcessPath     = if ($dominantFolder.Count -gt 0) { $dominantFolder[0].TopProcessPath } else { $null }
                DominantProcessImage    = if ($dominantFolder.Count -gt 0) { $dominantFolder[0].TopProcessImage } else { $null }
                HotspotFolders          = @($hotspotFolders)
            }
        }
    ) | Sort-Object TotalDurationMs -Descending
}

function Get-DefenderRecommendationResult {
    param(
        [Parameter(Mandatory)]$PerfReport,
        [Parameter(Mandatory)]$DiscoveredExclusions,
        [bool]$ContextualExclusionsSupported,
        [bool]$ValidateLoad,
        [double]$HighThresholdMs = 5000,
        [double]$MediumThresholdMs = 1000,
        [switch]$RequireExistingProcessPath,
        [switch]$RawTicks
    )

    $riskCatalog = Get-DefenderRiskCatalog
    $metadata = Get-Prop $PerfReport 'ReportMetadata'
    if ((Get-Prop $metadata 'RawDurationUnit') -eq 'ticks') { $RawTicks = $true }
    if ((Get-Prop $metadata 'SyntheticWorkload') -eq $true) { $ValidateLoad = $true }
    $topScans = @(Get-Prop $PerfReport 'TopScans' | Where-Object { $null -ne $_ })
    $topProcesses = @(Get-Prop $PerfReport 'TopProcesses' | Where-Object { $null -ne $_ })
    $topExtensions = @(Get-Prop $PerfReport 'TopExtensions' | Where-Object { $null -ne $_ })
    $topScanContexts = @(Get-DefenderTopScanContexts -TopScans $topScans -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs -RawTicks:$RawTicks)
    $extensionHotspots = @(Get-DefenderExtensionHotspots -TopExtensions $topExtensions -TopScanContexts $topScanContexts -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs -RawTicks:$RawTicks)

    $suggestions = [System.Collections.Generic.List[object]]::new()
    $suppressedCandidates = [System.Collections.Generic.List[object]]::new()
    $suggestedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $suggestedContextualKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $coveredFolders = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $suggestedProcesses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $coveredProcessPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    $existingPathsLower = @(Get-Prop $DiscoveredExclusions 'Paths' | ForEach-Object { [string]$_ } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $existingProcsLower = @(Get-Prop $DiscoveredExclusions 'Processes' | ForEach-Object { [string]$_ } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    $existingExtsLower = @(Get-Prop $DiscoveredExclusions 'Extensions' | ForEach-Object { Normalize-Extension $_ } | Where-Object { $_ })
    $totalTopScanMs = [double](@($topScans | ForEach-Object { Get-DurationMs -RawTicks:$RawTicks $_ }) | Measure-Object -Sum).Sum
    $totalTopProcessMs = [double](@($topProcesses | ForEach-Object { Get-DurationMs -RawTicks:$RawTicks $_ }) | Measure-Object -Sum).Sum
    $totalTopExtensionMs = [double](@($topExtensions | ForEach-Object { Get-DurationMs -RawTicks:$RawTicks $_ }) | Measure-Object -Sum).Sum

    if (-not $ValidateLoad -and $ContextualExclusionsSupported -and $topScans) {
        foreach ($scan in $topScans) {
            $ms = Get-DurationMs -RawTicks:$RawTicks $scan
            if ($ms -lt $MediumThresholdMs) { continue }
            $scanPath = if (Get-Prop $scan 'Path') { $scan.Path } elseif (Get-Prop $scan 'File') { $scan.File } else { $null }
            $procPath = if ((Get-Prop $scan 'ProcessPath') -and $scan.ProcessPath) { $scan.ProcessPath } elseif ((Get-Prop $scan 'Process') -and $scan.Process) { $scan.Process } else { $null }
            if (-not $scanPath -or -not (Test-EligibleProcessPath -Path $procPath -RequireExistingPath:$RequireExistingProcessPath)) { continue }

            $kind=Get-Prop $scan ScanType
            $state=Get-DefenderScanState $kind (Get-Prop $scan SkipReason)
            if ($state -ne 'Measured' -or $kind -notin 'RealTimeScan','OnOpen','OnAccess','RealTime' -or
                (Get-RecommendationEvidenceSource $scanPath $procPath) -ne 'Observed') { continue }
            $procName = (Get-ReportLeaf $procPath)
            if (-not $procName) { $procName = $procPath }
            # A folder-wide contextual exclusion is too broad for a code host.
            if (Test-ProcessNameListed $procName $riskCatalog.DangerousProcesses,$riskCatalog.RestrictedProcesses) { continue }
            if (-not (Test-SafeSuggestedProcessPath -Path $procPath -SystemProcessPathPrefixes $riskCatalog.SystemProcessPathPrefixes -DangerousPathPrefixes $riskCatalog.DangerousPathPrefixes)) { continue }

            $target = Get-PathDirectory $scanPath
            if (-not $target) { continue }
            if (-not (Test-SafeSuggestedFolderPath -Path $target -DangerousPathPrefixes $riskCatalog.DangerousPathPrefixes)) { continue }
            if ($riskCatalog.ValidationOnlyProcesses -contains $procName) { continue }
            $targetExtension = Normalize-Extension (Get-SafePathExtension $scanPath)
            if (-not $targetExtension -or $riskCatalog.BlockedExtensions -contains $targetExtension) { continue }
            if ($existingExtsLower -contains $targetExtension -or $existingPathsLower -contains $scanPath) { continue }
            if ($existingPathsLower -contains $target.ToLowerInvariant()) { continue }

            $contextKey = "{0}|{1}" -f $target.ToLowerInvariant(), $procPath.ToLowerInvariant()
            if (-not $suggestedContextualKeys.Add($contextKey)) { continue }
            if (-not $suggestedPaths.Add($target)) { continue }

            $contextualPath = Format-ContextualExclusionPath -Path $target -PathType 'folder' -ScanTrigger 'OnAccess' -ProcessPath $procPath
            if ($existingPathsLower -contains $contextualPath) { continue }
            $processFallback = New-RankedFallback -TierOrder 4 -Label 'Exact process fallback' -Command (Format-ExclusionProcessCommand -ProcessPath $procPath)
            $relativeShare = Get-RelativeSharePercent -DurationMs $ms -TotalMs $totalTopScanMs
            $suggestions.Add([PSCustomObject]@{
                    EvidenceMs = $ms
                    CategoryMs = $ms
                    TotalRankedMs = $totalTopScanMs
                    EvidenceSource = 'Observed'
                    EvidenceBasis = 'One measured on-access scan for this folder and process'
                    Type     = 'ContextualPath'
                    Value    = "$target <= $procName"
                    Reason   = "On-access scans in this folder by $procName consumed $(Format-Duration $ms)"
                    Impact   = Get-ImpactLevel -DurationMs $ms -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                    Command  = Format-ExclusionPathCommand $contextualPath
                    Risk     = 'CAUTION'
                    Advisory = 'Start with this process-scoped folder exclusion before considering a broader process exclusion. The exclusion also covers every subfolder. Protect the folder with restrictive ACLs.'
                    Scope    = 'MDAV on-access only for this folder and all its subfolders, for the exact process path'
                    Preference = 'Tier 2 - Contextual folder recommendation'
                    TierOrder = 2
                    Fallbacks = @($processFallback | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                    RelatedProcessPath = $procPath
                    RelativeSharePercent = $relativeShare
                    RelativeShareBasis = 'of observed top-scan duration in this run'
                    ConcentrationPercent = $null
                    ConcentrationBasis = $null
                })
            [void]$coveredProcessPaths.Add($procPath)
        }
    }

    if ($topProcesses) {
        foreach ($processEntry in $topProcesses) {
            $ms = Get-DurationMs -RawTicks:$RawTicks $processEntry
            if ($ms -lt $MediumThresholdMs) { continue }
            $procPath = if ((Get-Prop $processEntry 'Process') -and $processEntry.Process) { $processEntry.Process } elseif ((Get-Prop $processEntry 'ProcessPath') -and $processEntry.ProcessPath) { $processEntry.ProcessPath } else { continue }
            # The temporary native helper is normally gone by analysis time.
            $isHelper = (Get-ReportLeaf $procPath) -in $riskCatalog.ValidationOnlyProcesses
            if (-not (Test-EligibleProcessPath -Path $procPath -RequireExistingPath:($RequireExistingProcessPath -and -not $isHelper))) { continue }

            $procName = (Get-ReportLeaf $procPath)
            if (-not $procName) { $procName = $procPath }
            if ($riskCatalog.ValidationOnlyProcesses -contains $procName) {
                $relSharePct = Get-RelativeSharePercent -DurationMs $ms -TotalMs $totalTopProcessMs
                $suppressedCandidates.Add([PSCustomObject]@{
                    EvidenceSource    = 'Synthetic'
                    EvidenceBasis     = 'Native helper process total during validation'
                    EvidenceMs        = $ms
                    CategoryMs        = $ms
                    Type              = 'ValidationOnlyProcess'
                    Value             = $procPath
                    Impact            = Get-ImpactLevel -DurationMs $ms -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                    Reason            = "Process consumed $(Format-Duration $ms) of scan time"
                    SuppressedBecause = 'Validation-only evidence: this process is the synthetic workload helper. Captured as proof that native-exe scan load was observed, but not promoted into a live recommendation.'
                    Commands          = @(Format-ExclusionProcessCommand -ProcessPath $procPath)
                    Scope             = 'MDAV real-time opened-file exclusion for this process'
                    Evidence          = $procPath
                    Fallbacks         = @()
                    Preference        = 'Tier 4 - Validation-only process observation'
                    RelativeSharePercent  = $relSharePct
                    RelativeShareBasis    = 'of observed top-process scan duration in this run'
                    ConcentrationPercent  = $null
                    ConcentrationBasis    = $null
                })
                continue
            }
            if (Test-ProcessNameListed $procName $riskCatalog.DangerousProcesses,$riskCatalog.RestrictedProcesses) { continue }
            if (-not (Test-SafeSuggestedProcessPath -Path $procPath -SystemProcessPathPrefixes $riskCatalog.SystemProcessPathPrefixes -DangerousPathPrefixes $riskCatalog.DangerousPathPrefixes)) { continue }
            if ($ValidateLoad -or (Get-RecommendationEvidenceSource -ProcessPath $procPath) -ne 'Observed') { continue }
            if ($existingProcsLower -contains $procPath.ToLowerInvariant()) { continue }
            if (-not $suggestedProcesses.Add($procPath)) { continue }
            $onAccess=Get-ProcessScanEvidence $processEntry $procPath -RawTicks:$RawTicks
            if ($onAccess -gt $ms) { $onAccess=0 }
            $relativeShare = Get-RelativeSharePercent -DurationMs $onAccess -TotalMs $totalTopProcessMs

            $suggestions.Add([PSCustomObject]@{
                    EvidenceMs = $onAccess
                    CategoryMs = $ms
                    TotalRankedMs = $totalTopProcessMs
                    EvidenceSource = 'Observed'
                    EvidenceBasis = 'Measured on-access rows for the exact process'
                    Type     = 'Process'
                    Value    = $procPath
                    Reason   = "Measured on-access scans for this process account for $(Format-Duration $onAccess) of the $(Format-Duration $ms) process total."
                    Impact   = Get-ImpactLevel -DurationMs $onAccess -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                    Command  = Format-ExclusionProcessCommand -ProcessPath $procPath
                    Risk     = 'CAUTION'
                    Advisory = 'Fallback only after narrower contextual or file-pattern options have been ruled out. A process exclusion covers every file the process opens in any folder, and attack surface reduction rules and network protection also stop inspecting this process. The process image itself is still scanned.'
                    Scope    = 'MDAV real-time opened-file exclusion for this process'
                    Preference = 'Tier 4 - Exact process fallback recommendation'
                    TierOrder = 4
                    Fallbacks = @()
                    RelatedProcessPath = $procPath
                    RelativeSharePercent = $relativeShare
                    RelativeShareBasis = 'of observed top-process scan duration in this run'
                    ConcentrationPercent = $null
                    ConcentrationBasis = $null
                })
        }
    }

    if ($topExtensions) {
        $bySource=@{}
        foreach ($entry in $extensionHotspots) { $bySource[$entry.SourceOrdinal]=$entry }
        $sourceOrdinal=0
        foreach ($extensionEntry in $topExtensions) {
            $sourceOrdinal++
            $ms = Get-DurationMs -RawTicks:$RawTicks $extensionEntry
            if ($ms -lt $MediumThresholdMs) { continue }

            $ext = Normalize-Extension (Get-Prop $extensionEntry 'Extension')
            if ($ext -notmatch '^[a-z0-9][a-z0-9_+-]{0,63}$') { continue }

            $extensionDisplay = Format-ExtensionDisplay $ext
            $hotspot = @(if ($bySource.ContainsKey($sourceOrdinal)) { $bySource[$sourceOrdinal] })
            $risk = Get-ExtensionRisk -Extension $ext -RiskCatalog $riskCatalog

            if ($risk -eq 'BLOCKED') { continue }
            if ($existingExtsLower -contains $ext) { continue }

            $recommendedFolder = $null
            $safeObservedFolders = @()
            $allObservedFolders = @()
            $hotspotIsSyntheticOnly = $false
            $allObservedPatternExamples = @()

            if ($hotspot.Count -gt 0 -and $hotspot[0].HotspotFolders) {
                $allObservedFolders = @($hotspot[0].HotspotFolders)
                $hotspotIsSyntheticOnly = (@($allObservedFolders).Count -gt 0) -and (@($allObservedFolders | Where-Object { -not $_.SyntheticOnly }).Count -eq 0)
                $allObservedPatternExamples = @($allObservedFolders | Select-Object -First 3 | ForEach-Object { Join-PatternPath $_.FolderPath "*$extensionDisplay" })

                $safeObservedFolders = @(
                    $allObservedFolders |
                    Where-Object {
                        (Test-SafeSuggestedFolderPath -Path $_.FolderPath -DangerousPathPrefixes $riskCatalog.DangerousPathPrefixes) -and
                        -not $_.SyntheticOnly -and -not $_.ObserverRows -and -not $ValidateLoad
                    } |
                    Select-Object -First 3
                )

                if ($safeObservedFolders.Count -gt 0) {
                    $recommendedFolder = $safeObservedFolders[0]
                }
            }

            $advisory = ''
            $command = ''
            $suggestionType = 'Extension'
            $suggestionValue = $extensionDisplay
            $reason = "Extension scans consumed $(Format-Duration $ms)"
            $scope = ''
            $preference = ''
            $tierOrder = 90
            $fallbacks = @()
            $relatedProcessPath = $null
            $contextualProcessPath = $null
            $relativeShare = Get-RelativeSharePercent -DurationMs $ms -TotalMs $totalTopExtensionMs
            $concentrationPercent = $null
            $concentrationBasis = $null

            if ($recommendedFolder) {
                $folderPath = $recommendedFolder.FolderPath
                $patternPath = Join-PatternPath $folderPath "*$extensionDisplay"
                if ($existingPathsLower -contains $folderPath -or $existingPathsLower -contains $patternPath) { continue }
                if ($null -eq $hotspot[0].ObservedCoveragePercent -or $recommendedFolder.TotalDurationMs -lt $MediumThresholdMs) { continue }
                if ($recommendedFolder.TopProcessPath -match 'defender-workload-helper\.exe$') { continue }
                $shareText = if ($recommendedFolder.ShareOfObservedDuration) { "$($recommendedFolder.ShareOfObservedDuration)% of observed hotspot duration" } else { 'the heaviest observed hotspot activity' }

                # When the dominant process is untrusted, a pattern for every process
                # would be broader than the evidence, so the hotspot is withheld.
                $topProcessName = if ($recommendedFolder.TopProcessPath) { Get-ReportLeaf $recommendedFolder.TopProcessPath } else { [string]$recommendedFolder.TopProcessImage }
                if (Test-ProcessNameListed $topProcessName $riskCatalog.DangerousProcesses) { continue }
                $qualifierOnly = $false
                if ($recommendedFolder.TopProcessPath -and
                    (Test-EligibleProcessPath -Path $recommendedFolder.TopProcessPath -RequireExistingPath:$RequireExistingProcessPath)) {
                    if (-not (Test-SafeSuggestedProcessPath -Path $recommendedFolder.TopProcessPath -SystemProcessPathPrefixes $riskCatalog.SystemProcessPathPrefixes -DangerousPathPrefixes $riskCatalog.DangerousPathPrefixes)) { continue }
                    $contextualProcessPath = $recommendedFolder.TopProcessPath
                    $qualifierOnly = Test-ProcessNameListed $topProcessName $riskCatalog.RestrictedProcesses
                }

                $processText = if ($contextualProcessPath) {
                    $contextualProcessPath
                }
                elseif ($recommendedFolder.TopProcessPath) {
                    $recommendedFolder.TopProcessPath
                }
                elseif ($recommendedFolder.TopProcessImage) {
                    $recommendedFolder.TopProcessImage
                }
                else {
                    'n/a'
                }

                $suggestionType = 'ExtensionHotspot'
                $suggestionValue = "$extensionDisplay @ $folderPath"
                $reason = "The heaviest observed $extensionDisplay scans clustered in this folder ($shareText)"
                $relatedProcessPath = $contextualProcessPath
                $concentrationPercent = if ($recommendedFolder.ShareOfObservedDuration) { [double]$recommendedFolder.ShareOfObservedDuration } else { $null }
                $concentrationBasis = 'of observed folder-attributed duration for this extension'
                # A build host or interpreter only ever qualifies the file pattern.
                $processFallbackCommand = if ($qualifierOnly) { $null } else { Format-ExclusionProcessCommand -ProcessPath $contextualProcessPath }
                $contextualFolderFallbackCommand = if ($contextualProcessPath -and -not $qualifierOnly) {
                    Format-ExclusionPathCommand (Format-ContextualExclusionPath -Path $folderPath -PathType 'folder' -ScanTrigger 'OnAccess' -ProcessPath $contextualProcessPath)
                }
                else {
                    $null
                }
                $patternFallbackCommand = Format-ExclusionPathCommand $patternPath

                if ($ContextualExclusionsSupported -and $contextualProcessPath) {
                    $contextualPattern = Format-ContextualExclusionPath -Path $patternPath -PathType 'file' -ScanTrigger 'OnAccess' -ProcessPath $contextualProcessPath
                    if ($existingPathsLower -contains $contextualPattern) { continue }
                    $command = Format-ExclusionPathCommand $contextualPattern
                    $scope = "MDAV on-access only for $extensionDisplay files in this folder and exact process path"
                    $preference = 'Tier 1 - Preferred contextual file-pattern recommendation'
                    $tierOrder = 1
                    $fallbacks = @(
                        New-RankedFallback -TierOrder 2 -Label 'Contextual folder fallback' -Command $contextualFolderFallbackCommand
                        New-RankedFallback -TierOrder 3 -Label 'File-pattern path fallback' -Command $patternFallbackCommand
                        New-RankedFallback -TierOrder 4 -Label 'Exact process fallback' -Command $processFallbackCommand
                    )
                    [void]$coveredProcessPaths.Add($contextualProcessPath)
                    [void]$coveredFolders.Add("$folderPath <= $topProcessName")
                }
                else {
                    $command = $patternFallbackCommand
                    $scope = "MDAV file-pattern exclusion for $extensionDisplay files in this folder across scan types"
                    $preference = 'Tier 3 - Preferred file-pattern recommendation'
                    $tierOrder = 3
                    $fallbacks = @(
                        New-RankedFallback -TierOrder 4 -Label 'Exact process fallback' -Command $processFallbackCommand
                    )
                }

                $advisory = "Review the evidence before any change. Dominant observed process is $processText. Protect the folder with restrictive ACLs."
            }
            elseif ($hotspotIsSyntheticOnly) {
                $suppressedBecause = 'Validation-only evidence: observed folders are synthetic workload paths and the dominant process is a Windows/system scripting engine, so this was not promoted into a live exclusion recommendation.'
                $evidenceText = if ($hotspot[0].DominantProcessPath) { "Dominant process: $($hotspot[0].DominantProcessPath)" } else { "Dominant folder: $($hotspot[0].DominantFolderPath)" }
                $suppressedCommands = @()
                $suppressedType = 'ValidationOnlyPattern'
                $suppressedScope = "Validation-only file-pattern candidates for $extensionDisplay"
                $suppressedPreference = ''

                if ($ContextualExclusionsSupported -and
                    $hotspot[0].DominantProcessPath -and
                    -not (Test-ProcessNameListed (Get-ReportLeaf $hotspot[0].DominantProcessPath) $riskCatalog.DangerousProcesses) -and
                    (Test-EligibleProcessPath -Path $hotspot[0].DominantProcessPath) -and
                    (Test-SafeSuggestedProcessPath -Path $hotspot[0].DominantProcessPath -SystemProcessPathPrefixes $riskCatalog.SystemProcessPathPrefixes)) {
                    $suppressedCommands = @(
                        $allObservedFolders |
                        Select-Object -First 3 |
                        ForEach-Object {
                            Format-ExclusionPathCommand (Format-ContextualExclusionPath -Path (Join-PatternPath $_.FolderPath "*$extensionDisplay") -PathType 'file' -ScanTrigger 'OnAccess' -ProcessPath $hotspot[0].DominantProcessPath)
                        }
                    )
                    $suppressedType = 'ValidationOnlyContextualPattern'
                    $suppressedScope = "Validation-only MDAV on-access contextual file-pattern candidates for $extensionDisplay and the exact helper process"
                    $suppressedPreference = 'Tier 1 - Validation-only preferred contextual file-pattern recommendation'
                    $suppressedBecause = 'Validation-only evidence: this contextual file-pattern candidate came from the synthetic workload, so it was captured for proof but not promoted into a live recommendation.'
                }
                else {
                    $suppressedCommands = @($allObservedPatternExamples | ForEach-Object { Format-ExclusionPathCommand $_ })
                }

                $suppressedCandidates.Add([PSCustomObject]@{
                        EvidenceSource    = 'Synthetic'
                        EvidenceBasis     = 'Folder observations from the validation workload'
                        EvidenceMs        = $hotspot[0].ObservedDurationMs
                        CategoryMs        = $ms
                        Type              = $suppressedType
                        Value             = "$extensionDisplay @ synthetic workload folders"
                        Impact            = Get-ImpactLevel -DurationMs $ms -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                        Reason            = "Observed $extensionDisplay scans clustered in synthetic validation folders"
                        SuppressedBecause = $suppressedBecause
                        Commands          = @($suppressedCommands | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
                        Scope             = $suppressedScope
                        Fallbacks         = @()
                        Evidence          = $evidenceText
                        Preference        = $suppressedPreference
                        RelativeSharePercent = $relativeShare
                        RelativeShareBasis = 'of observed extension scan duration in this run'
                        ConcentrationPercent = if ($hotspot[0].DominantFolderShare) { [double]$hotspot[0].DominantFolderShare } else { $null }
                        ConcentrationBasis = 'of observed folder-attributed duration for this extension'
                    })
                continue
            }

            if ([string]::IsNullOrWhiteSpace($command)) { continue }

            # Compare the same scope on both sides of the review gates.
            # A broad extension total cannot stand in for one folder or process.
            $observed=if ($tierOrder -eq 1) { $recommendedFolder.TopProcessOnAccessMs } else { $recommendedFolder.VerifiedDurationMs }
            $relativeShare=Get-RelativeSharePercent -DurationMs $observed -TotalMs $totalTopExtensionMs
            $suggestions.Add([PSCustomObject]@{
                    EvidenceMs = $observed
                    CategoryMs = $ms
                    TotalRankedMs = $totalTopExtensionMs
                    EvidenceSource = 'Observed'
                    EvidenceBasis = if ($tierOrder -eq 1) { 'Measured on-access scans for this extension, folder and process' } else { 'Measured scans for this extension and folder' }
                    Type     = $suggestionType
                    Value    = $suggestionValue
                    Reason   = $reason
                    Impact   = Get-ImpactLevel -DurationMs $observed -HighThresholdMs $HighThresholdMs -MediumThresholdMs $MediumThresholdMs
                    Command  = $command
                    Risk     = $risk
                    Advisory = $advisory
                    Scope    = $scope
                    Preference = $preference
                    TierOrder = $tierOrder
                    Fallbacks = @($fallbacks | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
                    RelatedProcessPath = $relatedProcessPath
                    RelativeSharePercent = $relativeShare
                    RelativeShareBasis = 'of observed extension scan duration in this run'
                    ConcentrationPercent = $concentrationPercent
                    ConcentrationBasis = $concentrationBasis
                })
        }
    }

    if ($suggestions.Count -gt 0) {
        foreach ($suggestion in @($suggestions)) {
            if ($suggestion.Type -eq 'Process') { continue }
            if ([string]::IsNullOrWhiteSpace([string]$suggestion.RelatedProcessPath)) { continue }
            if (Test-ProcessNameListed (Get-ReportLeaf $suggestion.RelatedProcessPath) $riskCatalog.DangerousProcesses,$riskCatalog.RestrictedProcesses) { continue }

            $processFallback = New-RankedFallback -TierOrder 4 -Label 'Exact process fallback' -Command (Format-ExclusionProcessCommand -ProcessPath $suggestion.RelatedProcessPath)
            if ([string]::IsNullOrWhiteSpace($processFallback)) { continue }

            $existingFallbacks = @($suggestion.Fallbacks)
            if ($existingFallbacks -notcontains $processFallback) {
                $suggestion.Fallbacks = @($existingFallbacks + $processFallback | Select-Object -Unique)
            }
        }

        $retainedSuggestions = [System.Collections.Generic.List[object]]::new()
        foreach ($suggestion in @($suggestions)) {
            # A narrower recommendation already carries the folder as a fallback.
            if ($suggestion.Type -eq 'ContextualPath' -and $coveredFolders.Contains($suggestion.Value)) { continue }
            if ($suggestion.Type -eq 'Process' -and
                -not [string]::IsNullOrWhiteSpace([string]$suggestion.RelatedProcessPath) -and
                $coveredProcessPaths.Contains([string]$suggestion.RelatedProcessPath)) {
                continue
            }

            $retainedSuggestions.Add($suggestion)
        }

        $suggestions = $retainedSuggestions
    }

    $sortedSuggestions = @(
        $suggestions |
        Sort-Object `
            @{ Expression = { if (Get-Prop $_ 'TierOrder') { [int]$_.TierOrder } else { 99 } } }, `
            @{ Expression = { Get-ImpactOrder -Impact (Get-Prop $_ 'Impact') } }, `
            @{ Expression = { if ($null -ne (Get-Prop $_ 'RelativeSharePercent')) { -1 * [double](Get-Prop $_ 'RelativeSharePercent') } else { 0 } } }, `
            @{ Expression = { if ($null -ne (Get-Prop $_ 'ConcentrationPercent')) { -1 * [double](Get-Prop $_ 'ConcentrationPercent') } else { 0 } } }, `
            @{ Expression = { [string](Get-Prop $_ 'Value') } }
    )

    return [PSCustomObject]@{
        Suggestions          = @($sortedSuggestions)
        SuppressedCandidates = @($suppressedCandidates)
        TopScanContexts      = @($topScanContexts)
        ExtensionHotspots    = @($extensionHotspots)
    }
}

if ($ReplayTablesOnly) {
    . (Join-Path $PSScriptRoot 'analysis/Attribution.ps1')
    . (Join-Path $PSScriptRoot 'analysis/ProtectionVersions.ps1')
} else {
    . (Join-Path $PSScriptRoot 'analysis/TextInput.ps1')
    . (Join-Path $PSScriptRoot 'analysis/Attribution.ps1')
    . (Join-Path $PSScriptRoot 'analysis/Policy.ps1')
    . (Join-Path $PSScriptRoot 'analysis/ImpactLog.ps1')
    . (Join-Path $PSScriptRoot 'analysis/ScanSkipLog.ps1')
    . (Join-Path $PSScriptRoot 'analysis/DetectionLogs.ps1')
    . (Join-Path $PSScriptRoot 'analysis/OperationalHistory.ps1')
    . (Join-Path $PSScriptRoot 'analysis/Configuration.ps1')
    . (Join-Path $PSScriptRoot 'analysis/ProtectionVersions.ps1')
    . (Join-Path $PSScriptRoot 'analysis/VersionReference.ps1')
    . (Join-Path $PSScriptRoot 'analysis/LoadEvidence.ps1')
    . (Join-Path $PSScriptRoot 'analysis/ProtectionPolicy.ps1')
    . (Join-Path $PSScriptRoot 'analysis/CacheReferences.ps1')
    . (Join-Path $PSScriptRoot 'analysis/DiagnosticLog.ps1')
    . (Join-Path $PSScriptRoot 'analysis/CabFindings.ps1')
}

function Get-DefenderCabIntelligenceFromExtractedDirectory {
    param(
        [Parameter(Mandatory)][string]$ExtractedDirectory,
        [ValidateSet('Standard','None')][string]$RedactionLevel='Standard',
        [object[]]$EvidenceInventory,
        [switch]$IncludeLogContext
    )

    if (-not (Test-Path -LiteralPath $ExtractedDirectory -PathType Container)) {
        throw "Extracted CAB directory not found: $ExtractedDirectory"
    }

    if (-not $PSBoundParameters.ContainsKey('EvidenceInventory')) {
        $EvidenceInventory=@(Get-ExtractedCabInventory $ExtractedDirectory)
        Set-DefenderSnapshotStatus $EvidenceInventory
    }
    # Reuse the inspected inventory. A second recursive search can pick a
    # different snapshot, an unrelated text file or an over-budget member.
    $base=(Get-Item -LiteralPath $ExtractedDirectory -Force).FullName.TrimEnd('/','\')+[IO.Path]::DirectorySeparatorChar
    $cabFiles=@(foreach ($entry in $EvidenceInventory) {
        if ($entry.Status -ne 'CAB parser' -or $entry.Nested -or -not $entry.Location) { continue }
        $absolute=[IO.Path]::GetFullPath($entry.Location)
        if (-not $absolute.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)) { throw 'Evidence outside the CAB directory.' }
        $item=Get-Item -LiteralPath $absolute -Force -ErrorAction Stop
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'The CAB member was replaced.' }
        $item | Add-Member NoteProperty SourceMember $entry.File -Force
        $item | Add-Member NoteProperty MemberHash $entry.Sha256 -Force
        $item
    })
    $cabIntel = [ordered]@{}
    $settingsEvidence = @()
    $effectiveLists = @()
    $trail=New-ExclusionTrail

    $effConfigFile = $cabFiles | Where-Object Name -eq 'MPSupportEffectiveConfig.json' | Select-Object -First 1
    if ($effConfigFile) {
        try {
            # Reject repeated keys before PowerShell can silently select a
            # different effective value or discard a nested origin field.
            $configText=Read-NormalizedTextFile $effConfigFile.FullName
            . (Join-Path $PSScriptRoot 'analysis/JsonReader.ps1')
            Initialize-DefenderJsonReader
            [DefenderEvidence.BenchmarkJson]::CheckSettingNumbers($configText,$false)
            $config=ConvertFrom-Json -InputObject $configText -ErrorAction Stop
            $projection = ConvertFrom-SupportSettings $config $effConfigFile.SourceMember $effConfigFile.MemberHash $trail
            $effConfig = $projection.Values
            $settingsEvidence = $projection.Evidence
            $effectiveLists = $projection.Lists
            $cabIntel['Settings'] = $projection.Settings
            $cabIntel['SettingsSummary'] = $projection.Summary
            if ($projection.Origins) { $cabIntel['SettingOrigins']=$projection.Origins }
            $disableRealtimeMonitoring = Get-Prop $effConfig 'DisableRealtimeMonitoring'
            $disableBehaviorMonitoring = Get-Prop $effConfig 'DisableBehaviorMonitoring'
            $disableIOAVProtection = Get-Prop $effConfig 'DisableIOAVProtection'
            $disableScriptScanning = Get-Prop $effConfig 'DisableScriptScanning'
            $cabIntel['EffectiveConfig'] = [PSCustomObject][ordered]@{
                DisableLocalAdminMerge        = Get-Prop $effConfig 'DisableLocalAdminMerge'
                HideExclusionsFromLocalAdmins = Get-Prop $effConfig 'HideExclusionsFromLocalAdmins'
                HideExclusionsFromLocalUsers  = Get-Prop $effConfig 'HideExclusionsFromLocalUsers'
                DisableAutoExclusions         = Get-Prop $effConfig 'DisableAutoExclusions'
                TPExclusions                  = Get-Prop $effConfig 'TPExclusions'
                EnableNetworkProtection       = Get-Prop $effConfig 'EnableNetworkProtection'
                EnableControlledFolderAccess  = Get-Prop $effConfig 'EnableControlledFolderAccess'
                ScanAvgCPULoadFactor          = Get-Prop $effConfig 'ScanAvgCPULoadFactor'
                SignatureUpdateInterval       = Get-Prop $effConfig 'SignatureUpdateInterval'
                LastSignatureUpdateResult     = Get-Prop $effConfig 'LastSignatureUpdateResult'
                CloudProtection               = Get-Prop $effConfig 'MAPSReporting'
                CloudBlockLevel               = Get-Prop $effConfig 'CloudBlockLevel'
                SubmitSamplesConsent          = Get-Prop $effConfig 'SubmitSamplesConsent'
                PUAProtection                 = Get-Prop $effConfig 'PUAProtection'
                RealTimeProtectionEnabled     = Convert-DisabledFlagToEnabled $disableRealtimeMonitoring
                BehaviorMonitoringEnabled     = Convert-DisabledFlagToEnabled $disableBehaviorMonitoring
                IOAVProtectionEnabled         = Convert-DisabledFlagToEnabled $disableIOAVProtection
                ScriptScanningEnabled         = Convert-DisabledFlagToEnabled $disableScriptScanning
                DisableRealtimeMonitoring     = $disableRealtimeMonitoring
                DisableBehaviorMonitoring     = $disableBehaviorMonitoring
                DisableIOAVProtection         = $disableIOAVProtection
                DisableScriptScanning         = $disableScriptScanning
            }
        }
        catch {
            $trail=New-ExclusionTrail
            Write-Warning 'Could not parse effective config JSON.'
        }
    }

    $fileVersionsFile = $cabFiles | Where-Object Name -eq 'FileVersions.txt' | Select-Object -First 1
    if ($fileVersionsFile) {
        $fileVersionsContent = Read-NormalizedTextFile $fileVersionsFile.FullName
        $platformVersions = [ordered]@{}

        if ($fileVersionsContent -match 'OS Build/Branch info:\s*([^\r\n]+)') {
            $platformVersions['OSBuildBranch'] = $Matches[1].Trim()
        }
        if ($fileVersionsContent -match 'GetOsVersion\(\)\s*reports:\s*([^\r\n]+)') {
            $platformVersions['ReportedOSVersion'] = $Matches[1].Trim()
        }
        if ($fileVersionsContent -match 'Windows Defender\\Platform\\([0-9A-Za-z\.\-]+)') {
            $platformVersions['DefenderPlatformVersion'] = $Matches[1].Trim()
        }

        if ($platformVersions.Count -gt 0) {
            $cabIntel['PlatformVersions'] = [PSCustomObject]$platformVersions
        }
    }

    $mpStateFile = $cabFiles | Where-Object Name -eq 'MPStateInfo.txt' | Select-Object -First 1
    if ($mpStateFile) {
        $mpStateContent = Read-NormalizedTextFile $mpStateFile.FullName
        $healthState = [ordered]@{}

        if ($mpStateContent -match 'Threat Stats\s*:\s*Threats\(([0-9]{1,9})\)\s*Suspicious\(([0-9]{1,9})\)') {
            $healthState['ThreatCount'] = [int]$Matches[1]
            $healthState['SuspiciousCount'] = [int]$Matches[2]
        }
        if ($mpStateContent -match 'Overall product status\s*:\s*(0x[0-9A-Fa-f]+)') {
            $healthState['OverallProductStatus'] = $Matches[1]
        }

        $statusPhrases = [ordered]@{
            AutoScanEnabled            = 'Auto scan enabled'
            AutoSignatureUpdateEnabled = 'Auto sigupdate enabled'
            RealtimeMonitorEnabled     = 'Realtime monitor enabled'
            OnAccessProtectionEnabled  = 'OnAccess protection enabled'
            IOAVProtectionEnabled      = 'IOAV protection enabled'
        }

        foreach ($statusEntry in $statusPhrases.GetEnumerator()) {
            $on=$mpStateContent -match [regex]::Escape($statusEntry.Value)
            $off=$mpStateContent -match [regex]::Escape(($statusEntry.Value -replace ' enabled$',' disabled'))
            $healthState[$statusEntry.Key] = if ($on -ne $off) { $on } else { $null }
        }

        if ($healthState.Count -gt 0) {
            $cabIntel['HealthState'] = [PSCustomObject]$healthState
        }
    }

    $networkProtectionFile = $cabFiles | Where-Object Name -eq 'NetworkProtectionState.txt' | Select-Object -First 1
    if ($networkProtectionFile) {
        $networkProtectionContent = Read-NormalizedTextFile $networkProtectionFile.FullName
        $networkProtection = [ordered]@{}
        $networkFlags = [ordered]@{}
        $disabledFeatures = @()

        if ($networkProtectionContent -match 'Network Protection is currently set in ([^\r\n]+?) mode') {
            $networkProtection['Mode'] = $Matches[1].Trim()
        }

        foreach ($match in [regex]::Matches($networkProtectionContent, '"([^"]+)":(true|false)')) {
            $flagName = $match.Groups[1].Value
            $flagValue = $match.Groups[2].Value -eq 'true'
            $networkFlags[$flagName] = $flagValue
            if ($flagName -like 'disable*' -and $flagValue) {
                $disabledFeatures += $flagName
            }
        }

        if ($networkFlags.Count -gt 0) {
            $networkProtection['Flags'] = [PSCustomObject]$networkFlags
            $networkProtection['DisabledFeatures'] = @($disabledFeatures)
            $networkProtection['DisabledFeatureCount'] = $disabledFeatures.Count
        }

        if ($networkProtection.Count -gt 0) {
            $cabIntel['NetworkProtection'] = [PSCustomObject]$networkProtection
        }
    }

    $deviceControlFile = $cabFiles | Where-Object Name -eq 'DeviceControlInfo.txt' | Select-Object -First 1
    if ($deviceControlFile) {
        $deviceControlContent = Read-NormalizedTextFile $deviceControlFile.FullName
        $deviceControl = [ordered]@{}

        if ($deviceControlContent -match 'Defender service running mode:\s*([^\r\n]+)') {
            $deviceControl['ServiceMode'] = $Matches[1].Trim()
        }
        if ($deviceControlContent -match 'PackageVersion:\s*([^\r\n]+)') {
            $deviceControl['PackageVersion'] = $Matches[1].Trim()
        }
        if ($deviceControlContent -match 'State:\s*([^\r\n]+)') {
            $deviceControl['State'] = $Matches[1].Trim()
        }
        if ($deviceControlContent -match 'DefaultEnforcement:\s*([^\r\n]+)') {
            $deviceControl['DefaultEnforcement'] = $Matches[1].Trim()
        }
        if ($deviceControlContent -match 'PoliciesLastUpdated:\s*([^\r\n]+)') {
            $deviceControl['PoliciesLastUpdated'] = $Matches[1].Trim()
        }

        $deviceControlLog = $cabFiles | Where-Object Name -Match '^MPDeviceControl(?:-.+)?\.log$' |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 1
        if ($deviceControlLog) {
            $deviceControlLogContent = Read-NormalizedTextFile $deviceControlLog.FullName
            if ($deviceControlLogContent -match 'IsAvailable\[([0-9]{1,9})\]') {
                $deviceControl['Available'] = ([int]$Matches[1] -ne 0)
            }
            if ($deviceControlLogContent -match 'fDeviceControlEnabled\[([0-9]{1,9})\]') {
                $deviceControl['EnabledByPolicy'] = ([int]$Matches[1] -ne 0)
            }
            if ($deviceControlLogContent -match 'fDeviceControlPolicyPresent\[([0-9]{1,9})\]') {
                $deviceControl['PolicyPresent'] = ([int]$Matches[1] -ne 0)
            }
        }

        if ($deviceControl.Count -gt 0) {
            $cabIntel['DeviceControl'] = [PSCustomObject]$deviceControl
        }
    }

    $logs=@($cabFiles | Where-Object Name -Match '^MPOperationalEvents\.txt(?:\.bak)?$' | Sort-Object Name,SourceMember)
    if ($logs.Count) { $cabIntel['OperationalHistory']=Get-DefenderOperationalHistory $logs }
    $operationalEventsFile = $cabFiles | Where-Object Name -eq 'MPOperationalEvents.txt' | Select-Object -First 1
    if ($operationalEventsFile) {
        $operationalEventsContent = Read-NormalizedTextFile $operationalEventsFile.FullName
        $cloudOperationalEvents = [ordered]@{}
        $cloudEventCount = [regex]::Matches($operationalEventsContent, 'used cloud protection to get additional security intelligence', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
        $recentCloudEvents = [System.Collections.Generic.List[object]]::new()

        if ($cloudEventCount -gt 0) {
            $cloudOperationalEvents['CloudProtectionEventCount'] = $cloudEventCount
        }
        if ($operationalEventsContent -match 'Current security intelligence Version:\s*([^\r\n]+)') {
            $cloudOperationalEvents['LatestSecurityIntelligenceVersion'] = $Matches[1].Trim()
        }
        if ($operationalEventsContent -match 'Current Engine Version:\s*([^\r\n]+)') {
            $cloudOperationalEvents['LatestEngineVersion'] = $Matches[1].Trim()
        }

        foreach ($eventChunk in ($operationalEventsContent -split '\*{20,}')) {
            if ($recentCloudEvents.Count -ge 5) { break }
            if ($eventChunk -notmatch 'used cloud protection to get additional security intelligence') { continue }

            $eventInfo = [ordered]@{}
            if ($eventChunk -match '(?m)^(?<timestamp>\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M)\s+') {
                $eventInfo['Timestamp'] = $Matches['timestamp'].Trim()
            }
            if ($eventChunk -match 'Current security intelligence Version:\s*([^\r\n]+)') {
                $eventInfo['SecurityIntelligenceVersion'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Current Engine Version:\s*([^\r\n]+)') {
                $eventInfo['EngineVersion'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Cloud protection intelligence Type:\s*([^\r\n]+)') {
                $eventInfo['IntelligenceType'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Persistence Path:\s*([^\r\n]+)') {
                $eventInfo['PersistencePath'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Cloud protection intelligence Compilation Timestamp:\s*([^\r\n]+)') {
                $eventInfo['CompilationTimestamp'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Persistence Limit Type:\s*([^\r\n]+)') {
                $eventInfo['PersistenceLimitType'] = $Matches[1].Trim()
            }
            if ($eventChunk -match 'Persistence Limit:\s*([^\r\n]+)') {
                $eventInfo['PersistenceLimit'] = $Matches[1].Trim()
            }

            if ($eventInfo.Count -gt 0) {
                $recentCloudEvents.Add([PSCustomObject]$eventInfo)
            }
        }

        if ($recentCloudEvents.Count -gt 0) {
            $cloudOperationalEvents['RecentCloudEvents'] = @($recentCloudEvents)
        }

        if ($cloudOperationalEvents.Count -gt 0) {
            $cabIntel['CloudOperationalEvents'] = [PSCustomObject]$cloudOperationalEvents
        }
    }

    $wscInfoFile = $cabFiles | Where-Object Name -eq 'WSCInfo.txt' | Select-Object -First 1
    if ($wscInfoFile) {
        $wscLines = Get-NormalizedTextLines $wscInfoFile.FullName
        $rawProducts = [System.Collections.Generic.List[object]]::new()
        $currentProduct = [ordered]@{}

        foreach ($line in $wscLines) {
            $trimmedLine = $line.Trim()

            if ($trimmedLine -match '^displayName = \[(.+)\]$') {
                if ($currentProduct.Count -gt 0 -and $currentProduct['DisplayName']) {
                    $rawProducts.Add([PSCustomObject]$currentProduct)
                }
                $currentProduct = [ordered]@{ DisplayName = $Matches[1].Trim() }
                continue
            }

            if ($trimmedLine -match '^pathToSignedProductExe = \[(.*)\]$') {
                if ($currentProduct.Count -gt 0) {
                    $currentProduct['ProductPath'] = $Matches[1].Trim()
                }
                continue
            }

            if ($trimmedLine -match '^productState = \[([0-9]{1,9})\]$') {
                if ($currentProduct.Count -gt 0) {
                    $currentProduct['ProductState'] = [int]$Matches[1]
                    $rawProducts.Add([PSCustomObject]$currentProduct)
                    $currentProduct = [ordered]@{}
                }
            }
        }

        if ($currentProduct.Count -gt 0 -and $currentProduct['DisplayName']) {
            $rawProducts.Add([PSCustomObject]$currentProduct)
        }

        $uniqueProducts = [System.Collections.Generic.List[object]]::new()
        $seenProducts = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($product in $rawProducts) {
            $productKey = '{0}|{1}|{2}' -f $product.DisplayName, (Get-Prop $product ProductPath), (Get-Prop $product ProductState)
            if ($seenProducts.Add($productKey)) {
                $uniqueProducts.Add($product)
            }
        }

        if ($uniqueProducts.Count -gt 0) {
            $cabIntel['SecurityCenterProducts'] = @($uniqueProducts)
        }
    }

    $senseSource=$cabFiles | Where-Object Name -eq 'MdeAadTenantIdMapping.json' | Select-Object -First 1
    if ($senseSource) {
        try {
            Initialize-DefenderDiagnosticLog
            $mapping=Read-DefenderSensorDocument $senseSource.FullName $senseSource.MemberHash -Mapping
            $cabIntel['MDEOnboarding']=[pscustomobject]@{
                MappingPresent=$true
                HasOrganisation=[DefenderEvidence.SensorIdentity]::HasValue($mapping['orgId'])
                HasTenant=[DefenderEvidence.SensorIdentity]::HasValue($mapping['mdeAadTenantId'])
                Onboarded=$null
                SourceFile=$senseSource.SourceMember
            }
        } catch { Write-Warning 'The tenant mapping could not be read.' }
    }

    $detectionLog=New-DetectionLogBuffer
    $mpLogFiles = @($cabFiles | Where-Object Name -Match '^MPLog(?:-.+)?\.log$' | Sort-Object LastWriteTime -Descending)
    if ($mpLogFiles) {
        $mpLogHighlights = [ordered]@{
            FileCount           = $mpLogFiles.Count
            LatestFile          = $mpLogFiles[0].Name
            LatestFileWriteTime = $mpLogFiles[0].LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
        }
        $dynamicSignatureEvents = [System.Collections.Generic.List[object]]::new()
        $impactBuffer=New-ImpactBuffer
        $pathExclusions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $processExclusions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        $extensionExclusions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        foreach ($mpLogFile in $mpLogFiles) {
            $mpLogLines = @(Get-NormalizedTextLines $mpLogFile.FullName)
            $impactBuffer.Pending=$null
            $impactStamp=$null
            $currentTimestamp = $null

            for ($i = 0; $i -lt $mpLogLines.Count; $i++) {
                $line = $mpLogLines[$i]
                if ([string]::IsNullOrWhiteSpace($line)) {
                    $impactBuffer.Pending=$null
                    $impactStamp=$null
                    continue
                }

                $trimmedLine = $line.Trim()
                if ($trimmedLine -match '\sDETECTION(?:EVENT|_ADD|_CLEANEVENT|\s)') {
                    Add-DetectionLogMarker $detectionLog $mpLogFile 'MPLog' $trimmedLine ($i+1)
                }
                if ($trimmedLine -match '^(?<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?)') {
                    $currentTimestamp = $Matches['timestamp']
                    if ($impactStamp -ne $currentTimestamp) { $impactBuffer.Pending=$null }
                    $impactStamp=$currentTimestamp
                    $trimmedLine=$trimmedLine.Substring($currentTimestamp.Length).TrimStart()
                }
                if ($trimmedLine -match '^(?:Per-process counts:\s*)?(?:ProcessImageName|ProcessPath|ProcessName|ImageName|Estimated\s*Impact)\s*[:=]') {
                    Add-ImpactObservation $impactBuffer $trimmedLine $impactStamp $mpLogFile.SourceMember ($i+1)
                    continue
                }

                if ($trimmedLine -match '^PathExclusion:\s*(.+)$') {
                    [void]$pathExclusions.Add($Matches[1].Trim())
                    Add-ExclusionLocation $trail Paths $Matches[1] 'MPLog mention' $mpLogFile.SourceMember $mpLogFile.MemberHash ($i+1)
                }
                elseif ($trimmedLine -match '^ProcessExclusion:\s*(.+)$') {
                    [void]$processExclusions.Add($Matches[1].Trim())
                    Add-ExclusionLocation $trail Processes $Matches[1] 'MPLog mention' $mpLogFile.SourceMember $mpLogFile.MemberHash ($i+1)
                }
                elseif ($trimmedLine -match '^ExtensionExclusion:\s*(.+)$') {
                    $normalizedExtension = Normalize-Extension $Matches[1]
                    if ($normalizedExtension) {
                        [void]$extensionExclusions.Add($normalizedExtension)
                        Add-ExclusionLocation $trail Extensions $normalizedExtension 'MPLog mention' $mpLogFile.SourceMember $mpLogFile.MemberHash ($i+1)
                    }
                }

                if ($trimmedLine -match 'Dynamic signature dropped$') {
                    $event = [ordered]@{
                        Timestamp = $currentTimestamp
                        SourceLog = $mpLogFile.Name
                    }

                    for ($j = $i + 1; $j -lt [Math]::Min($mpLogLines.Count, $i + 8); $j++) {
                        $detailLine = $mpLogLines[$j].Trim()
                        if ([string]::IsNullOrWhiteSpace($detailLine)) { break }
                        if ($detailLine -match '^\d{4}-\d{2}-\d{2}T') { break }
                        if ($detailLine -match '^Dynamic Signature Type:\s*(.+)$') {
                            $event['SignatureType'] = $Matches[1].Trim()
                        }
                        elseif ($detailLine -match '^Signature Path:\s*(.+)$') {
                            $event['SignaturePath'] = $Matches[1].Trim()
                        }
                        elseif ($detailLine -match '^Dynamic Signature Compilation Timestamp:\s*(.+)$') {
                            $event['CompilationTimestamp'] = $Matches[1].Trim()
                        }
                        elseif ($detailLine -match '^Persistence Type:\s*(.+)$') {
                            $event['PersistenceType'] = $Matches[1].Trim()
                        }
                        elseif ($detailLine -match '^Time remaining:\s*(.+)$') {
                            $event['TimeRemaining'] = $Matches[1].Trim()
                        }
                    }

                    $dynamicSignatureEvents.Add([PSCustomObject]$event)
                }
            }
        }

        if ($dynamicSignatureEvents.Count -gt 0) {
            $mpLogHighlights['DynamicSignatureDropCount'] = $dynamicSignatureEvents.Count
            $mpLogHighlights['RecentDynamicSignatureEvents'] = @($dynamicSignatureEvents | Select-Object -First 5)
        }

        if ($pathExclusions.Count -gt 0 -or $processExclusions.Count -gt 0 -or $extensionExclusions.Count -gt 0) {
            $mpLogHighlights['ExclusionMentions'] = [PSCustomObject][ordered]@{
                Paths      = @($pathExclusions)
                Processes  = @($processExclusions)
                Extensions = @($extensionExclusions | ForEach-Object { Format-ExtensionDisplay $_ })
            }
        }

        $mpLogHighlights['ImpactCoverage']=$impactBuffer.Coverage
        $mpLogHighlights['ImpactRecordCount']=$impactBuffer.Coverage.Inline+$impactBuffer.Coverage.Block
        $mpLogHighlights['ImpactRecords']=@($impactBuffer.Rows | Sort-Object -Property @{Expression='Timestamp';Descending=$true},SourceLog,Line)

        if ($mpLogHighlights.Count -gt 0) {
            $cabIntel['MPLogHighlights'] = [PSCustomObject]$mpLogHighlights
        }
    }

    $scanSkipFiles = $cabFiles | Where-Object Name -Match '^MPScanSkip(?:-.+)?\.log(?:\.bak)?$'
    if ($scanSkipFiles) {
        $cabIntel['ScanSkips']=Get-DefenderSkipHistory $scanSkipFiles
    }

    $detectionFiles = $cabFiles | Where-Object Name -Match '^MPDetection(?:-.+)?\.log$'
    if ($detectionFiles) {
        foreach ($detectionFile in $detectionFiles) {
            $reader=Open-DefenderText $detectionFile.FullName
            try {
                $lineNo=0
                while ($null -ne ($line=$reader.ReadLine())) {
                    $lineNo++
                    if ($line -match '\sDETECTION') {
                        Add-DetectionLogMarker $detectionLog $detectionFile 'MPDetection' $line.Trim() $lineNo
                    }
                }
            } finally { $reader.Dispose() }
        }
        $cabIntel['RecentDetections']=$detectionLog.Recent.ToArray()
    }
    if ($detectionLog.Markers) { $cabIntel['DetectionLogs']=Complete-DetectionLogs $detectionLog }

    $fltmcFile = $cabFiles | Where-Object Name -eq 'FltmcInfo.txt' | Select-Object -First 1
    if ($fltmcFile) {
        $drivers = [System.Collections.Generic.List[object]]::new()
        foreach ($line in (Get-Content -LiteralPath $fltmcFile.FullName -ErrorAction SilentlyContinue)) {
            if ($line -match '^\S+\s+[0-9]{1,9}\s+[0-9]+') {
                $parts = $line.Trim() -split '\s+'
                $drivers.Add([PSCustomObject][ordered]@{
                        Name      = $parts[0]
                        Instances = [int]$parts[1]
                        Altitude  = $parts[2]
                    })
            }
        }

        if ($drivers.Count -gt 0) {
            $cabIntel['FilterDrivers'] = @($drivers)
        }
    }

    $ifeoFile = $cabFiles | Where-Object Name -eq 'IFEO.txt' | Select-Object -First 1
    if ($ifeoFile) {
        $ifeoContent = Get-Content -LiteralPath $ifeoFile.FullName -Raw -ErrorAction SilentlyContinue
        $debuggerHijacks = [System.Collections.Generic.List[string]]::new()
        if ($ifeoContent -match 'Debugger') {
            foreach ($ifeoLine in ($ifeoContent -split '\r?\n')) {
                if ($ifeoLine -match 'Debugger.*=.*\S') {
                    $debuggerHijacks.Add($ifeoLine.Trim())
                }
            }
        }

        if ($debuggerHijacks.Count -gt 0) {
            $cabIntel['IFEODebuggerHijacks'] = @($debuggerHijacks)
        }
    }

    $origin = Get-SupportPolicyEvidence $cabFiles $settingsEvidence $effectiveLists (Get-Prop $cabIntel MPLogHighlights) $trail
    if ($trail.Limited -or $trail.Observations -or $trail.PolicyItems) { $cabIntel['ExclusionTrail']=$trail }
    $cabIntel['ExclusionEvidence']=$origin.Evidence
    $cabIntel['ChangeHistory']=$origin.History
    if ($origin.Sources) { $cabIntel['ChangeSources']=$origin.Sources }
    $cabIntel['PolicySummary']=$origin.Summary
    Add-CabFindings -Intel $cabIntel -Inventory $EvidenceInventory -RedactionLevel $RedactionLevel -IncludeLogContext:$IncludeLogContext
    return [PSCustomObject]$cabIntel
}
