#Requires -Version 5.1
# Shared by live capture, report comparison and the offline module command.
# A case-insensitive property projection would turn an ambiguous header
# into apparently canonical evidence before the browser can check it.
function Assert-DefenderVersionHeader($Report) {
    if (Test-VersionAlias $Report @('ReportMetadata','WorkloadMeasurement','Endpoint','VersionReference','ScanProfile','SourceInfo','TraceLink','LoadEvidence','LoadReplay','SupportBundle','CABIntelligence','FirewallLog','FirewallPolicy','PreferenceHistory','Remediation','ResponseHistory','ScanBatch','ScanBreakdown','BuildTimings','Workstation','StationTiming','DeveloperBaseline')) {
        throw 'Invalid Defender evidence field casing.'
    }
    if (Test-VersionField $Report VersionReference) {
        Assert-DefenderVersionReference (Get-ConfigurationSection $Report VersionReference)
    }
}

function Read-DefenderReport {
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Report not found at $Path" }
    $text = Get-Content -LiteralPath $Path -Encoding UTF8 -Raw -ErrorAction Stop
    ConvertFrom-DefenderReportJson $text $Path
}

# Decide from parsed properties. Escaped names and partial profiles still
# carry the reader's identity fields, even if the source was removed.
function Test-PlatformReplayFields($Report) {
    $direct=Get-Prop $Report SourceInfo
    $linked=Get-Prop $Report TraceLink
    if (($direct -and ($direct.PSObject.Properties['Reader'] -or $direct.PSObject.Properties['ReaderSha256'] -or
            $direct.PSObject.Properties['ReaderVersion'])) -or
        ($linked -and ($linked.PSObject.Properties['ReplaySource'] -or $linked.PSObject.Properties['ReplayTopN']))) { return $true }
    $profile=Get-Prop $Report ScanProfile
    if (!$profile -or !$profile.PSObject.Properties['Rows']) { return $false }
    foreach ($row in $profile.Rows) {
        if ($null -eq $row) {continue}
        $keys=$row.PSObject.Properties
        if ($keys['PidSource'] -or $keys['CallerIdToken'] -or $keys['ScannedProcessId'] -or $keys['ThreadId']) {return $true}
    }
    $false
}

function Initialize-DefenderLiteralText {
    . (Join-Path $PSScriptRoot '../analysis/ReaderSource.ps1')
    $file=Join-Path $PSScriptRoot 'LiteralReportText.cs'
    if (Test-DefenderReaderLoaded 'DefenderEvidence.LiteralReportText' LiteralReportText $file) { return }
    Add-Type -TypeDefinition ([IO.File]::ReadAllText($file)+(Get-DefenderReaderStamp LiteralReportText $file)) -ErrorAction Stop
}

# The report checks below replace reader errors with a message about the report.
# Find types from an older source first, so a valid report is never blamed.
# Loading the reader scripts costs far more than reading a small report, so
# check once per load. A reader compiled later still has its own first-use check.
$script:DefenderReadersChecked=$false
function Assert-DefenderReaderVersion {
    if (Get-Variable -Name DefenderReadersChecked -Scope Script -ValueOnly -ErrorAction Ignore) { return }
    if ('DefenderEvidence.FileIoTrace' -as [type]) {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
    }
    if ('DefenderEvidence.SignatureHistory' -as [type]) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
    }
    . (Join-Path $PSScriptRoot '../analysis/ReaderSource.ps1')
    $null=Test-DefenderReaderLoaded 'DefenderProvider.SavedReader' PlatformReader (Get-DefenderReaderFile PlatformReader)
    $null=Test-DefenderReaderLoaded 'DefenderReplay.ScanBreakdown' ReplayProjection (Get-DefenderReaderFile ReplayProjection)
    $null=Test-DefenderReaderLoaded 'DefenderEvidence.SingleGzipStream' SingleGzip (Get-DefenderReaderFile SingleGzip)
    $script:DefenderReadersChecked=$true
}

function ConvertFrom-DefenderLiteralJson([string]$Text) {
    # Preserve timestamp spelling and precision on PowerShell editions that
    # otherwise turn incoming ISO strings into local DateTime values.
    $options=@{}
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $options.DateKind='String' }
    $report = ConvertFrom-Json -InputObject $text -ErrorAction Stop @options
    if ($PSVersionTable.PSVersion.Major -ge 7 -and -not $options.ContainsKey('DateKind')) {
        Initialize-DefenderLiteralText
        [DefenderEvidence.LiteralReportText]::Restore($report,$Text)
    }
    return ,$report
}

function ConvertFrom-DefenderReportJson {
    param([string]$Text,[string]$Path)
    if (-not $text -or $text.TrimStart()[0] -ne '{') { throw "Expected a report object in $Path" }
    Assert-DefenderReaderVersion
    $report=ConvertFrom-DefenderLiteralJson $Text
    Assert-DefenderVersionHeader $report
    $fields = $report.PSObject.Properties
    if (-not $fields['ReportMetadata'] -or -not $report.ReportMetadata -or $fields['HandoffVersion'] -or
        -not ($fields['PerformanceImpactTable'] -or $fields['ExtensionHotspots'] -or $fields['TopScanContexts'])) {
        throw "Expected a full DefenderPerf audit JSON file at $Path"
    }
    if ($fields['SupportBundle']) {
        $bundle=$report.SupportBundle
        if ($bundle -and $bundle.PSObject.Properties['ComponentSchema']) {
            . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
            . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
            Initialize-DefenderJsonReader
            try {
                [DefenderEvidence.BenchmarkJson]::CheckKeys($Text)
                (New-DefenderAnalyzerComponents).ValidateReport($report)
            } catch { throw 'Invalid Analyzer components. Check field names, private values and source files.' }
        } elseif ($bundle) {
            foreach ($member in (Get-Prop $bundle Files)) {
                if ($member -and $member.PSObject.Properties['ComponentCount']) {throw 'Invalid Analyzer components. Missing member readings.'}
            }
            foreach ($row in (Get-Prop $bundle Components)) {
                if ($row -and $row.PSObject.Properties['Observation']) {throw 'Invalid Analyzer components. Missing component format.'}
            }
        }
        if ($bundle -and $bundle.PSObject.Properties['SensorIdentity']) {
            try {
                if (!$bundle.PSObject.Properties['ComponentSchema']) {
                    . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
                    . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
                    Initialize-DefenderJsonReader
                    [DefenderEvidence.BenchmarkJson]::CheckKeys($Text)
                }
                (New-DefenderSensorIdentity).ValidateReport($report)
            } catch { throw 'Invalid sensor identity. Check source files, field groups and comparisons.' }
        } elseif ($bundle) {
            if ($bundle.PSObject.Properties['ComponentSchema'] -and $bundle.ComponentSchema -ceq 'AnalyzerComponents/2') {
                try { (New-DefenderSensorIdentity).ValidateAbsence($bundle) }
                catch {throw 'Invalid sensor identity. Missing comparison.'}
            } else {
                foreach ($member in (Get-Prop $bundle Files)) {
                    if ($member -and ($member.PSObject.Properties['SensorSourceId'] -or $member.PSObject.Properties['ComponentLimited'])) {
                        throw 'Invalid sensor identity. Missing comparison.'
                    }
                }
            }
        }
        if (Test-VersionAlias $bundle @('OptionSchema')) {throw 'Invalid Analyzer options format.'}
        if ($bundle -and $bundle.PSObject.Properties['OptionSchema']) {
            try {
                if (!$bundle.PSObject.Properties['ComponentSchema'] -and !$bundle.PSObject.Properties['SensorIdentity']) {
                    . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
                    . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
                    Initialize-DefenderJsonReader
                    [DefenderEvidence.BenchmarkJson]::CheckKeys($Text)
                }
                (New-DefenderAnalyzerOptions).ValidateReport($report)
            } catch {throw 'Invalid Analyzer options. Check command lines, inventory and matching files.'}
        } elseif ($bundle) {
            foreach ($member in (Get-Prop $bundle Files)) {
                if ($member -and ($member.PSObject.Properties['OptionCount'] -or $member.PSObject.Properties['OptionLineCount'])) {
                    throw 'Invalid Analyzer options. Missing source format.'
                }
            }
            foreach ($entry in (Get-Prop $bundle Options)) {
                if ($entry -and ($entry.PSObject.Properties['SourceHash'] -or $entry.PSObject.Properties['HeaderLine'])) {
                    throw 'Invalid Analyzer options. Missing command format.'
                }
            }
        }
        if (Test-VersionAlias $bundle @('Events')) {throw 'Invalid saved event channel casing.'}
        if ($bundle -and $bundle.PSObject.Properties['Events'] -and $null -ne $bundle.Events) {
            if ($bundle.Events -isnot [array]) { throw 'Invalid saved event channel list.' }
            foreach ($header in $bundle.Events) {
                if ($null -eq $header) { throw 'Invalid saved event channel record.' }
                $channel=$header.PSObject.Properties['Channel']
                if ($null -eq $channel) { continue } # Older reports have no channel.
                if ($channel.Name -cne 'Channel' -or ($null -ne $channel.Value -and
                    ($channel.Value -isnot [string] -or $channel.Value -cnotmatch '\AMicrosoft-Windows-Windows Defender/(Operational|WHC)\z'))) {
                    throw 'Invalid saved event channel.'
                }
            }
        }
    }
    if ($fields['LoadReplay']) {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            [DefenderEvidence.BenchmarkJson]::CheckKeys($Text)
            [DefenderEvidence.ScanBreakdown]::ValidateWorkloadReport($report)
        } catch { throw 'Invalid workload replay. Check the file, process, rank, time window and scan counts.' }
    }
    $platformFields=Test-PlatformReplayFields $report
    if (!$platformFields -and !$fields['LoadReplay'] -and $fields['TraceLink'] -and
        ((Get-Prop $report.TraceLink Method) -cne 'Ranked scan match' -or
            $null -ne (Get-Prop $report.ReportMetadata RecordingSha256))) {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            [DefenderEvidence.BenchmarkJson]::CheckKeys($Text)
            [DefenderEvidence.ScanBreakdown]::ValidateNativeLink($report)
        } catch { throw 'Invalid native profile or recording clocks.' }
    }
    if ($platformFields) {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            if (!$fields['LoadReplay']) { [DefenderEvidence.BenchmarkJson]::CheckKeys($Text) }
            [DefenderEvidence.ScanBreakdown]::ValidateReplayReport($report)
        } catch { throw 'Invalid platform replay. Check reader details, identifiers, times, coverage and the original evidence.' }
    }
    if ($fields['WorkloadMeasurement'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Benchmark') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { [DefenderEvidence.BenchmarkJson]::CheckKeys($Text) }
        catch { throw 'Invalid benchmark keys or JSON structure. Use a single value for every field.' }
    }
    # Only the allowlisted export below may claim a report is redacted.
    $claim=$report.ReportMetadata.PSObject.Properties['Redacted']
    if ($claim -and ($claim.Value -isnot [bool] -or $claim.Value)) {
        throw 'Invalid report. Supply full reports and use -Redact to create fresh aliases.'
    }
    foreach ($key in 'PerformanceImpactTable','TopScanContexts','ExtensionHotspots','ExclusionSuggestions','SuppressedCandidates','ResourceSamples','WithheldEvidence','Reviews','FleetErrors') {
        if ($fields[$key] -and $null -ne $report.$key -and $report.$key -isnot [array]) {
            throw "Expected an array for $key in $Path"
        }
    }
    foreach ($section in 'Endpoint','CABIntelligence') {
        $device=Get-Prop (Get-Prop $report $section) DeviceControlPolicy
        if (-not $device) {continue}
        $current=$device.PSObject.Properties['AccessModel'] -or $device.PSObject.Properties['Conditions']
        if (-not $current) {
            foreach ($list in 'Entries','Sources') {
                foreach ($row in (Get-Prop $device $list)) {
                    if ($row -and ($row.PSObject.Properties.Name -match '^(EntryKnown|ConditionCount|ConditionMode|ReportedDefault|DefaultConflict|GroupDocument|RuleDocument|GroupCount|RuleCount)$')) {
                        $current=$true;break
                    }
                }
            }
        }
        if ($current) {
            . (Join-Path $PSScriptRoot '../analysis/DeviceControl.ps1')
            . (Join-Path $PSScriptRoot '../analysis/DevicePolicyValidation.ps1')
            try {
                Assert-DevicePolicyEvidence $device $report ($section -eq 'CABIntelligence')
            }
            catch { throw "Invalid device policy. $($_.Exception.Message)" }
        }
    }
    if ($fields['Mdatp'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Mdatp') {
        . (Join-Path $PSScriptRoot '../analysis/MdatpValidation.ps1')
        try { Assert-MdatpReport $report }
        catch { throw 'Invalid mdatp report. Check row values, totals and rankings.' }
    }
    if ($fields['StationTiming'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'WorkstationHistory') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            [DefenderEvidence.WorkstationStudy]::CheckIntervals($Text)
            . (Join-Path $PSScriptRoot '../analysis/Resources.ps1')
            . (Join-Path $PSScriptRoot '../analysis/History.ps1')
            . (Join-Path $PSScriptRoot '../analysis/WorkstationCapture.ps1')
            $fresh=New-StationHistory $report.ResourceSamples $report.ReportMetadata.SampleIntervalSeconds
            [DefenderEvidence.WorkstationStudy]::CheckReview((Get-StationReviewJson $fresh),(Get-StationReviewJson $report))
        }
        catch { throw 'Invalid workstation history. Check private capture metadata, sample order and counter intervals.' }
    }
    if ($fields['Workstation'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Workstation') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $report.Workstation=[DefenderEvidence.WorkstationStudy]::Restore($Text) }
        catch { throw 'Invalid workstation report. Check column order, session boundaries, values and totals.' }
    }
    if ($fields['BuildTimings'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'BuildTimings') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $report.BuildTimings=[DefenderEvidence.BuildTimings]::Restore($Text) }
        catch { throw 'Invalid build timings. Check command order, clock values, source counts and differences.' }
    }
    if ($fields['DeveloperBaseline'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'DeveloperBaseline') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $report.DeveloperBaseline=[DefenderEvidence.DeveloperBaseline]::Restore($Text) }
        catch { throw 'Invalid developer baseline. Check the context, operation sequence and recomputed timings.' }
    }
    if ($fields['ScanBreakdown'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'ScanBreakdown') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $report.ScanBreakdown=[DefenderEvidence.ScanBreakdown]::Restore($Text) }
        catch { throw 'Invalid scan breakdown. Check grouping, duration totals and source coverage.' }
    }
    if ($fields['ScanBatch'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'ScanBatch') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $report.ScanBatch=[DefenderEvidence.ScanBatchReport]::Validate($Text) }
        catch { throw 'Invalid scan batch. Check recording totals, clock boundaries and ranking coverage.' }
    }
    if ($fields['ResponseHistory'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Response') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            # Rebuild the cases from the three independent projections.
            $restored=[DefenderEvidence.ResponseReview]::Validate($Text)
            $report.ResponseHistory=$restored
        } catch { throw 'Invalid response history. Check the source counts, IDs, event order and response records.' }
    }
    if ($fields['Remediation'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Remediation') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try {
            $saved=[DefenderEvidence.RemediationReview]::Validate($Text)
            # Restore strings from the original JSON even when PowerShell
            # parsed a date-like device or product label as a DateTime.
            foreach ($key in 'Summary','Findings','Days','Actions','Devices','Inventory') {
                $report.Remediation.$key=$saved.$key
            }
            # Pre-DateKind PowerShell 7 can shorten the validated seven
            # fractional digits when serializing a UTC reference timestamp.
            $reference=$report.Remediation.Reference
            if ($reference.KevReleased -is [datetime]) {
                $reference.KevReleased=$reference.KevReleased.ToUniversalTime().ToString('o',[cultureinfo]::InvariantCulture)
            }
        } catch { throw "Invalid remediation review. $($_.Exception.Message)" }
    }
    if ($fields['PreferenceHistory'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Preferences') {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderDiagnosticLog
        Initialize-DefenderJsonReader
        try {
            $null=[DefenderEvidence.PreferenceJson]::Verify($text,$false)
            $null=[DefenderEvidence.Preferences]::Read($report)
        } catch { throw "Invalid preference history. $($_.Exception.Message)" }
    }
    if ($fields['FirewallPolicy'] -or (Test-VersionField $report.ReportMetadata FirewallRules)) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        . (Join-Path $PSScriptRoot '../analysis/FirewallRules.ps1')
        try { $null=Get-DefenderFirewallRuleViews $report }
        catch { throw "Invalid firewall policy. $($_.Exception.Message)" }
    }
    if ($fields['FirewallLog'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'Firewall' -or
        (Test-VersionField $report.ReportMetadata FirewallOrigin)) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.FirewallLog]::ValidateReport($report.FirewallLog,$report) }
        catch { throw "Invalid firewall log. $($_.Exception.Message)" }
    }
    $inspection=Get-Prop (Get-Prop $report SupportBundle) Inspection
    if ($inspection -and $inspection.PSObject.Properties['Journals']) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.ArchiveJournal]::ValidateReport($inspection,$report) }
        catch { throw "Invalid journal index. $($_.Exception.Message)" }
    }
    $operational=Get-Prop (Get-Prop $report SupportBundle) OperationalLog
    if ($null -ne $operational) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.OperationalLog]::ValidateReport($operational,$report) }
        catch { throw "Invalid operational log. $($_.Exception.Message)" }
    }
    $originCab=Get-Prop $report CABIntelligence
    if ($originCab -and $originCab.PSObject.Properties['SettingOrigins']) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderDiagnosticLog
        Initialize-DefenderJsonReader
        try {
            [DefenderEvidence.BenchmarkJson]::CheckSettingNumbers($Text,$true)
            if ($originCab.PSObject.Properties['SettingOrigins'].Name -cne 'SettingOrigins') {throw 'Unexpected field name.'}
            [DefenderEvidence.SettingOrigins]::ValidateReport($originCab.SettingOrigins,$report)
        } catch { throw "Invalid setting origins. $($_.Exception.Message)" }
    }
    if ($originCab -and $originCab.PSObject.Properties['ExclusionTrail']) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try {
            if (!$originCab.PSObject.Properties['SettingOrigins']) {
                . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
                Initialize-DefenderJsonReader
                [DefenderEvidence.BenchmarkJson]::CheckSettingNumbers($Text,$true)
            }
            if ($originCab.PSObject.Properties['ExclusionTrail'].Name -cne 'ExclusionTrail') {throw 'Unexpected field name.'}
            [DefenderEvidence.ExclusionTrail]::ValidateReport($originCab.ExclusionTrail,$report)
        } catch { throw "Invalid exclusion trail. $($_.Exception.Message)" }
    }
    if ($originCab -and !$originCab.PSObject.Properties['ChangeSources']) {
        $summary=Get-Prop $originCab PolicySummary
        if ($summary -and ($summary.PSObject.Properties['ChangeLimited'] -or $summary.PSObject.Properties['ChangeWithheld']) -and
                ((Get-Prop $summary ChangeLimited) -or (Get-Prop $summary ChangeWithheld) -or
                (Get-Prop $summary ChangeFieldsShown) -or (Get-Prop $summary ChangeEvents))) {
            throw 'Invalid change sources. Missing source inventory.'
        }
        foreach ($row in (Get-Prop $originCab ChangeHistory)) {
            if ($row -and ($row.PSObject.Properties['EventIndex'] -or $row.PSObject.Properties['EventLine'] -or
                    $row.PSObject.Properties['SourceId'] -or $row.PSObject.Properties['Line'] -or $row.PSObject.Properties['Copy'])) {
                throw 'Invalid change sources. Missing source inventory.'
            }
        }
    }
    if ($originCab -and $originCab.PSObject.Properties['ChangeSources']) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try {
            if (!$originCab.PSObject.Properties['SettingOrigins'] -and !$originCab.PSObject.Properties['ExclusionTrail']) {
                . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
                Initialize-DefenderJsonReader
                [DefenderEvidence.BenchmarkJson]::CheckSettingNumbers($Text,$true)
            }
            if ($originCab.PSObject.Properties['ChangeSources'].Name -cne 'ChangeSources') {throw 'Unexpected field name.'}
            [DefenderEvidence.ChangeSources]::ValidateReport($originCab.ChangeSources,$report)
        } catch { throw "Invalid change sources. $($_.Exception.Message)" }
    }
    $registry=Get-Prop (Get-Prop $report SupportBundle) Registry
    if ($null -ne $registry) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.RegistryHistory]::ValidateReport($registry,$report) }
        catch { throw "Invalid registry index. $($_.Exception.Message)" }
    }
    $service=Get-Prop (Get-Prop $report SupportBundle) ServiceLogs
    if ($null -ne $service) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.ServiceHistory]::ValidateReport($service,$report) }
        catch { throw "Invalid service logs. $($_.Exception.Message)" }
    }
    $commandHistory=Get-Prop (Get-Prop $report CABIntelligence) CommandHistory
    if ($null -ne $commandHistory) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.CommandHistory]::ValidateReport($commandHistory,$report) }
        catch { throw "Invalid command history. $($_.Exception.Message)" }
    }
    $signatures=Get-Prop (Get-Prop $report CABIntelligence) SignatureHistory
    if ($null -ne $signatures) {
        . (Join-Path $PSScriptRoot '../analysis/DiagnosticLog.ps1')
        Initialize-DefenderDiagnosticLog
        try { [DefenderEvidence.SignatureHistory]::ValidateReport($signatures,$report) }
        catch { throw "Invalid signature history. $($_.Exception.Message)" }
    }
    if ($fields['WatchHistory'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'WatchHistory') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { $null=[DefenderEvidence.WatchHistory]::ValidateReport($report) }
        catch { throw "Invalid window history. $($_.Exception.Message)" }
    }
    if ($fields['IoTrace'] -or (Get-Prop $report.ReportMetadata Kind) -eq 'FileIo') {
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        try { [DefenderEvidence.FileIoTrace]::ValidateReport($report) }
        catch { throw "Invalid file operation report. $($_.Exception.Message)" }
    }
    return $report
}

function Get-ReportAlias {
    param([hashtable]$Aliases, [string]$Group, $Value)

    if ([string]::IsNullOrWhiteSpace([string]$Value)) { return $null }
    # File I/O and scan stream rows number their items in the same maps.
    if (-not $Aliases.ContainsKey($Group)) { $Aliases[$Group] = [hashtable]::new([StringComparer]::OrdinalIgnoreCase) }
    $map = $Aliases[$Group]
    $key = [string]$Value
    if ($Group -eq 'Host') { $key=$key.Trim() }
    if ($Group -eq 'Extension') { $key=$key.Trim().TrimStart('.').ToLowerInvariant() }
    if ($Group -eq 'Folder') {
        $cut=$key.TrimEnd([char[]]'\/')
        if ($cut -and -not $cut.EndsWith(':')) { $key=$cut }
    }
    if (-not $map.ContainsKey($key)) { $map[$key] = '{0} {1:00}' -f $Group, ($map.psbase.Count + 1) }
    return $map[$key]
}

function Get-ReportNumber($Value) {
    if ($Value -is [int] -or $Value -is [long] -or $Value -is [double] -or $Value -is [decimal]) {
        if (-not [double]::IsNaN($Value) -and -not [double]::IsInfinity($Value)) { return $Value }
    }
    # Windows PowerShell serializes a missing pipeline result as {} inside a report.
    return $null
}

function ConvertTo-RedactedFileIo {
    param($Source,[hashtable]$Aliases)
    if ($Source.Rows -isnot [array] -or $Source.Groups -isnot [array] -or $Source.Rows.Count -gt 100000 -or $Source.Groups.Count -gt 50000) {
        throw 'Expected bounded operation and group arrays.'
    }
    . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
    Initialize-DefenderJsonReader
    $operations=@('Create','Read','Write','Cleanup','Close','Other')
    $stats=@('Requests','TotalUs','MinUs','MeanUs','P50Us','P95Us','P99Us','MaxUs','Success','Informational','Warnings','Errors',
        'BaselineUs','AboveBaselineUs','Ratio','LegacyMeanUs','LegacyRatio')
    $summary=[ordered]@{Origin='Redacted';Clock='Relative'}
    foreach ($k in $stats+@('Retained','MissingPaths','MissingNames','AvailableGroups','ImportedGroups','ReportedFraction','CreateUs','ReadUs','WriteUs','DeleteUs')) {
        $summary[$k]=Get-ReportNumber (Get-Prop $Source.Summary $k)
    }
    $groups=@(foreach ($g in $Source.Groups) {
        $type=$g.Dimension
        if ($type -isnot [string] -or $type -cnotin 'Process','File','Directory','Extension','Operation' -or $g.Key -isnot [string]) {
            throw 'Invalid I/O group.'
        }
        $key=if ($type -eq 'Operation') {
            if ($g.Key -cnotin $operations) { throw 'Invalid operation name.' }
            $g.Key
        } elseif ($type -eq 'Directory') { [DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,'Folder',$g.Key) }
        else { [DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,$type,$g.Key) }
        $item=[ordered]@{Dimension=$type;Key=$key}
        foreach ($k in $stats+@('Rank','SourceRatio')) { $item[$k]=Get-ReportNumber (Get-Prop $g $k) }
        [pscustomobject]$item
    })
    $rows=[DefenderEvidence.FileIoTrace]::AliasRows($Source.Rows,$Aliases)
    $answer=[ordered]@{Summary=[pscustomobject]$summary;Rows=$rows;Groups=$groups;Filters=@()}
    $capture=Get-Prop $Source Capture
    if ($capture) {
        $scope=[ordered]@{SessionClosed=($capture.SessionClosed -is [bool] -and $capture.SessionClosed)}
        foreach ($k in 'DurationSeconds','Limit','Eligible','Pairs','TotalTicks','RetainedTicks','Omitted','Pending','CapacityDrops',
                'OpenFiles','ReusedRequests','ReusedObjects','InvalidTimes','InvalidSchema','InvalidNames','StreamRequests','SkippedDirectories','MissingKeys','Unconfirmed','UnknownPids','LostEvents','LostBuffers') {
            $scope[$k]=Get-ReportNumber (Get-Prop $capture $k)
        }
        $answer.Capture=[pscustomobject]$scope
        $matching=Get-Prop $Source ScanCoverage
        if ($matching) {
            $counts=[ordered]@{}
            foreach ($k in 'Pairs','Omitted','LostEvents','LostBuffers','InvalidTimes','Pending','MissingActivity','OrphanStops','IdConflicts',
                    'DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','MatchingScans','OverlappingScans',
                    'OverlappingOperations','Intersections','OperationTicks') {
                $counts[$k]=Get-ReportNumber (Get-Prop $matching $k)
            }
            $answer.ScanCoverage=[pscustomobject]$counts
            $answer.Scans=[DefenderEvidence.FileIoTrace]::NumericScans($Source.Scans)
            $answer.Overlap=[DefenderEvidence.FileIoTrace]::NumericOverlap($Source.Overlap)
        }
    }
    [pscustomobject]$answer
}

function ConvertTo-RedactedReport {
    # Construct a new model from an allowlist. Removing strings by regex from
    # serialized evidence could leak names in comments, commands or new fields.
    param($Report, [hashtable]$Aliases, [int]$Index)
    $source = $Report.ReportMetadata
    if ((Get-Prop $Report PreferenceHistory) -or (Get-Prop $source Kind) -eq 'Preferences') {
        throw 'Preference digests are private. Omit these reports from shared exports.'
    }
    $metadata = [ordered]@{
        Redacted     = $true
        ComputerName = Get-ReportAlias $Aliases 'Host' (Get-Prop $source 'ComputerName')
        GeneratedAt  = "Run $Index"
    }
    if ((Get-Prop $source Kind) -ceq 'Firewall') {
        # Only known labels, counts and a host alias may cross this boundary.
        # Group unknown protocols together so labels cannot leak arbitrary text.
        $log=$Report.FirewallLog
        $safe=[ordered]@{}
        foreach ($group in $log.Groups) {
            $protocol=if ($group.Protocol -cin 'TCP','UDP','ICMP','ICMPV6','IGMP','GRE','ESP','AH' -or
                $group.Protocol -cmatch '\A[0-9]{1,3}\z') { $group.Protocol } else { 'Other' }
            $key=$group.Action+'|'+$protocol+'|'+$group.Direction
            if (-not $safe.Contains($key)) {
                $safe[$key]=[pscustomobject]@{Action=$group.Action;Protocol=$protocol;Direction=$group.Direction;Records=0}
            }
            $safe[$key].Records+=$group.Records
        }
        $totals=[ordered]@{Files=$log.Sources.Count;Unavailable=0;Duplicates=0;Gaps=0;Rejected=0;LossMarkers=0;Reported=[long]0;Records=$log.Rows.Count}
        foreach ($file in $log.Sources) {
            if ($file.Status -in 'Unavailable','Limit reached') { $totals.Unavailable++ }
            if ($file.Status -eq 'Duplicate') { $totals.Duplicates++ }
            if ($file.Status -eq 'Gaps') { $totals.Gaps++ }
            $totals.Rejected+=$file.Rejected
            $totals.LossMarkers+=$file.LossMarkers
        }
        foreach ($issue in $log.Issues) { $totals.Reported+=[long]$issue.Reported }
        $metadata.Kind='Firewall'
        return [pscustomobject]@{
            ReportMetadata=[pscustomobject]$metadata
            PerformanceImpactTable=@()
            FirewallLog=[pscustomobject]@{Groups=@($safe.Values);Coverage=[pscustomobject]$totals}
        }
    }
    foreach ($key in 'RecordDuration','TopN','MinDurationMs','HighThresholdMs','MediumThresholdMs','DuplicateStartWarnings','ReplayDuplicateStartWarnings') {
        $metadata[$key] = Get-ReportNumber (Get-Prop $source $key)
    }
    foreach ($key in 'Demo','SyntheticWorkload','RealTimeProtection') {
        $value = Get-Prop $source $key
        if ($value -is [bool]) { $metadata[$key] = $value }
    }
    $impactRows = @(
        foreach ($row in (Get-Prop $Report 'PerformanceImpactTable')) {
            $category = Get-Prop $row 'Category'
            if ($category -isnot [string] -or $category -cnotin 'Process','Extension','File','Scan','Path') { continue }
            $rating = Get-Prop $row 'Impact'
            $entry = [ordered]@{
                Category = $category
                Item = Get-ReportAlias $Aliases $category (Get-Prop $row 'Item')
                Count = Get-ReportNumber (Get-Prop $row 'Count')
                DurationMs = Get-ReportNumber (Get-Prop $row 'DurationMs')
            }
            foreach ($key in 'Rank','PeakPercent','ListedPercent','CumulativePercent','MinMs','ReportedMeanMs','MedianMs','MaxMs','SourceOrdinal') {
                $value=Get-ReportNumber (Get-Prop $row $key)
                if ($null -ne $value) { $entry[$key]=$value }
            }
            $state=Get-Prop $row 'ScanState'
            if ($category -eq 'Scan' -and $state -is [string] -and $state -cin 'Measured','Skipped','Unknown') {
                $entry.ScanState=$state
            }
            $band=Get-Prop $row 'RelativeBand'
            if ($band -is [string] -and $band -cin 'HIGH','MEDIUM','LOW') { $entry.RelativeBand=$band }
            if ($rating -is [string] -and $rating -cin 'HIGH','MEDIUM','LOW') { $entry.Impact = $rating }
            $entry
        }
    )
    $hotspots = @(
        foreach ($row in (Get-Prop $Report 'ExtensionHotspots')) {
            $entry = [ordered]@{
                Extension = Get-ReportAlias $Aliases 'Extension' (Get-Prop $row 'Extension')
                DominantFolderPath = Get-ReportAlias $Aliases 'Folder' (Get-Prop $row 'DominantFolderPath')
                DominantProcessPath = Get-ReportAlias $Aliases 'Process' (Get-Prop $row 'DominantProcessPath')
            }
            foreach ($key in 'TotalDurationMs','Count','ObservedCoveragePercent','DominantFolderShare','SourceOrdinal') {
                $entry[$key] = Get-ReportNumber (Get-Prop $row $key)
            }
            $rating = Get-Prop $row 'EstimatedImpact'
            if ($rating -is [string] -and $rating -cin 'HIGH','MEDIUM','LOW') { $entry.EstimatedImpact = $rating }
            $entry
        }
    )
    $view = [ordered]@{ ReportMetadata=$metadata; PerformanceImpactTable=$impactRows; ExtensionHotspots=$hotspots }
    $origin=$null
    $time=Get-Prop $Report EngineTime
    if ($time) {
        $summary=[ordered]@{Status='Unavailable'}
        if ($time.Status -is [string] -and $time.Status -cin 'Measured','SourceChanged','ProcessChanged','CapacityChanged','ClockUnavailable','CounterReset') {
            $summary.Status=$time.Status
        }
        foreach ($k in 'Cores','SpanMs','KernelMs','UserMs','TotalMs','HostPercent') {
            $summary[$k]=Get-ReportNumber (Get-Prop $time $k)
        }
        $view.EngineTime=[pscustomobject]$summary
    }
    if (Get-Prop $Report WatchHistory) {
        $metadata.Kind='WatchHistory'
        $metadata.SchemaVersion=1
        if (-not $Aliases.ContainsKey('Watch')) {
            $Aliases.Watch=@{}
            foreach ($key in 'Segment','FoldedSegment','Suffix','FoldedSuffix') {
                $Aliases.Watch[$key]=[hashtable]::new([StringComparer]::Ordinal)
            }
        }
        $projection=[DefenderEvidence.WatchHistory]::ValidateReport($Report)
        $projection.Redact($Aliases.Watch)
        $view.WatchHistory=$projection
    }
    $io=Get-Prop $Report IoTrace
    if ($io) {
        $metadata.Kind='FileIo'
        $view.IoTrace=ConvertTo-RedactedFileIo $io $Aliases
    }
    $stream=Get-Prop $Report TraceStream
    if ($stream) {
        # Use a common relative clock across samples and requests. No GUIDs,
        # digests, PIDs, file times, absolute clocks or raw components survive.
        $metadata.Kind='ScanStream'
        $projected=[ordered]@{Mode='Redacted';IsReplay=($stream.Mode -is [string] -and $stream.Mode -ceq 'Replay')}
        foreach ($k in 'RecordCount','LostEvents','LostBuffers','CounterErrors','LateSamples','Retained','TotalMs','RetainedMs',
            'Starts','Stops','Pairs','MissingActivity','OrphanStops','IdConflicts','InvalidTimes','DuplicateStarts',
            'AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema','Pending','Omitted','P95Ms','P50Ms',
            'Peak','BusyMs','OverlapMs','SpanMs') {
            $projected[$k]=Get-ReportNumber (Get-Prop $stream $k)
        }
        foreach ($set in @(Get-Prop $Report ResourceSamples)+@($stream.Rows)) {
            if ($null -eq $set) { continue }
            $at=Get-ReportNumber (Get-Prop $set AtMs)
            if ($null -ne $at -and ($null -eq $origin -or $at -lt $origin)) { $origin=$at }
        }
        if ($stream.Rows -isnot [array] -or $stream.Rows.Count -gt 100000) {throw 'Expected a bounded set of stream rows.'}
        # A Windows trace may include a case-sensitive directory. Preserve
        # exact file, path and process groups when assigning aliases.
        . (Join-Path $PSScriptRoot '../analysis/JsonReader.ps1')
        Initialize-DefenderJsonReader
        $projected.Rows=@(foreach ($row in $stream.Rows) {
            $at=Get-ReportNumber $row.AtMs
            $ms=Get-ReportNumber $row.DurationMs
            $ticks=Get-ReportNumber $row.DurationTicks
            if ($null -eq $at -or $null -eq $ms -or $null -eq $ticks -or $ticks -lt 0 -or $ms -lt 0 -or
                $row.Path -isnot [string] -or $row.Process -isnot [string]) { throw 'Unexpected request fields.' }
            $folder=$row.Path -replace '[^\\/]+$',''
            $extension=if ($row.Path -match '[^\\/](\.[^\\/.]+)$') { $Matches[1].ToLowerInvariant() }
            [pscustomobject]@{
                AtMs=([double]$at-$origin)
                Process=[DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,'Process',$row.Process)
                Path=[DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,'File',$row.Path)
                Folder=[DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,'Folder',$folder)
                Extension=[DefenderEvidence.FileIoTrace]::SharedAlias($Aliases,'Extension',$extension)
                DurationMs=$ms
                DurationTicks=$ticks
            }
        })
        $view.TraceStream=[pscustomobject]$projected
    }
    $samples=@(foreach ($row in (Get-Prop $Report ResourceSamples)) {
        $at=Get-ReportNumber (Get-Prop $row AtMs)
        if ($null -eq $at) { continue }
        if ($null -eq $origin) { $origin=$at }
        $point=[ordered]@{AtMs=([double]$at-$origin)}
        foreach ($k in 'DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','HostCpu','HostRam','Readings','DefenderCpuPeak','DefenderCpuSamples') {
            $point[$k]=Get-ReportNumber (Get-Prop $row $k)
        }
        if ([object]::Equals((Get-Prop $row CounterSource),'Windows process deltas')) {
            $point.CounterSource='Windows process deltas'
            foreach ($k in 'CounterElapsedMs','ProcessPairs','ProcessGaps','InstanceStarts','InstanceStops','ReusedIds','CpuResets','IoResets','UnassignedCpu','DefenderPrivateMiB','ObserverCpu') {
                $point[$k]=Get-ReportNumber (Get-Prop $row $k)
            }
            $flag=Get-Prop $row CpuConflict
            if ($flag -is [bool]) { $point.CpuConflict=$flag }
        }
        if ([object]::Equals((Get-Prop $row CounterSource),'macOS top / ps')) {
            $point.CounterSource='macOS top / ps'
            foreach ($k in 'CounterElapsedMs','ProcessPairs','ProcessGaps') {
                $point[$k]=Get-ReportNumber (Get-Prop $row $k)
            }
        }
        [pscustomobject]$point
    })
    if ($samples.Count) {
        $metadata.SampleIntervalSeconds=Get-ReportNumber (Get-Prop $source SampleIntervalSeconds)
        $view.ResourceSamples=$samples
        $view.ResourceSummary=Get-DefenderResourceSummary $samples
        # A compacted journal has a different number of valid readings per
        # counter and bucket. Project its numeric statistics, never the clocks.
        $activity=Get-Prop $Report ResourceActivity
        $measured=Get-Prop $Report ResourceSummary
        if ($activity -and $measured -and $null -ne (Get-ReportNumber (Get-Prop $activity CpuReadings))) {
            foreach ($key in $view.ResourceSummary.PSObject.Properties.Name) {
                $view.ResourceSummary.$key=Get-ReportNumber (Get-Prop $measured $key)
            }
            $metadata.OriginalReadingSummary=$true
        }
    }
    $mdatp=Get-Prop $Report Mdatp
    if ($mdatp) { $view.Mdatp=ConvertTo-RedactedMdatp $mdatp $Aliases }
    $measurement=Get-Prop $Report WorkloadMeasurement
    if ($measurement) {
        $mode=Get-WorkloadCaptureMode $source
        if ($mode -in 'Standard','Clock','Scans.Light') {$metadata.TrialCapture=$mode}
        $metadata.WorkloadId=Get-ReportAlias $Aliases Workload (Get-Prop $source WorkloadId)
        $view.WorkloadMeasurement=@{
            ElapsedMs=@(foreach ($time in (Get-Prop $measurement ElapsedMs)) { Get-ReportNumber $time })
            Warmup=Get-ReportNumber (Get-Prop $measurement Warmup)
        }
    }
    if ((Get-Prop $Report SupportBundle) -or (Get-Prop $Report Exposure) -or (Get-Prop $Report Remediation) -or (Get-Prop $Report ResponseHistory) -or (Get-Prop $Report ScanBatch) -or (Get-Prop $Report ScanBreakdown) -or (Get-Prop $Report DeveloperBaseline) -or (Get-Prop $Report BuildTimings) -or (Get-Prop $Report Workstation) -or ((Get-Prop $source Kind) -eq 'Diagnostics')) {
        throw 'Support, endpoint-only and exposure reports contain restricted data with no redacted performance view.'
    }
    return [PSCustomObject]$view
}

function Test-PlatformReplaySource($Report) {
    (Get-Prop (Get-Prop $Report SourceInfo) Reader) -eq 'Platform' -or
        (Get-Prop (Get-Prop (Get-Prop $Report TraceLink) ReplaySource) Reader) -eq 'Platform'
}

function Test-CheckoutRestrictedEvidence($Reports) {
    foreach ($report in $Reports) {
        if ((Get-Prop (Get-Prop $report ReportMetadata) PrivateOutput) -or (Test-PlatformReplaySource $report) -or
            (Get-Prop $report PreferenceHistory) -or (Get-Prop $report Remediation) -or (Get-Prop $report ResponseHistory) -or
            (Get-Prop $report ScanBatch) -or (Get-Prop $report ScanBreakdown) -or (Get-Prop $report DeveloperBaseline) -or
            (Get-Prop $report StationTiming) -or (Get-Prop (Get-Prop $report ReportMetadata) Kind) -eq 'WorkstationHistory' -or
            (Get-Prop $report BuildTimings) -or (Get-Prop $report Workstation)) { return $true }
    }
    return $false
}

# Defender hides exclusion lists from standard users. A report that lists any
# entry is private evidence. Redacted exports omit the lists, so callers that
# check the source reports before redaction can ignore them.
function Test-ExclusionListEvidence($Report) {
    $discovery=Get-Prop $Report ExclusionDiscovery
    if (-not $discovery) { return $false }
    foreach ($key in 'Paths','Processes','Extensions','IpAddresses') {
        foreach ($item in @(Get-Prop $discovery $key)) {
            # 'N/A: ...' marks a list Defender did not disclose.
            if ($null -ne $item -and "$item".Trim() -and "$item" -notmatch '^\s*N/A:') { return $true }
        }
    }
    return $false
}

function Test-PrivateEvidenceOutput($Reports,[switch]$IgnoreExclusionLists) {
    if (Test-CheckoutRestrictedEvidence $Reports) { return $true }
    foreach ($report in $Reports) {
        if ((Get-Prop $report FirewallPolicy) -or (Get-Prop $report FirewallLog) -or (Get-Prop $report Exposure) -or
            (Get-Prop (Get-Prop $report Endpoint) Detailed) -eq $true) { return $true }
        if (-not $IgnoreExclusionLists -and (Test-ExclusionListEvidence $report)) { return $true }
    }
    return $false
}

function Resolve-PrivateEvidenceFile([string]$Path,[switch]$OutsideCheckout) {
    . (Join-Path $PSScriptRoot '../analysis/LocalOutput.ps1')
    $roots=@($env:OneDrive,$env:OneDriveCommercial,$env:OneDriveConsumer)
    if ($OutsideCheckout) { $roots+=Split-Path -Parent $PSScriptRoot }
    Resolve-LocalEvidencePath -Path $Path -OutputFile -Blocked $roots
}

# Expand the trusted script template once. Don't repeatedly copy the already
# assembled modules or interpret output from one component as another marker.
function Join-DefenderDashboardScript([string]$Template) {
    $expected=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($part in 'insights','fleet','timing','replay','rankings','build','versions','stream','fileio','watch','events','endpoint','exposure','remediation','response','scanbatch','breakdown','trials','developer','steps','workstation','resources','benchmark','device-access','device','configuration','impactlog','updates','commands','servicelogs','registry','origins','exclusions','operationallog','changehistory','journal','firewall','firewallrules','preferences','mdatp','analyzer','sensor','analyzer-options') {
        $null=$expected.Add($part.ToUpperInvariant())
    }
    $chunks=[regex]::Split($Template,'/\*@@([A-Z-]+)@@\*/')
    $analysis=[IO.Path]::Combine($PSScriptRoot,'../analysis')
    for ($i=1;$i -lt $chunks.Length;$i+=2) {
        $name=$chunks[$i]
        if (!$expected.Remove($name)) {throw 'Unexpected or duplicate dashboard component.'}
        $js=[IO.File]::ReadAllText([IO.Path]::Combine($PSScriptRoot,$name.ToLowerInvariant()+'.js'))
        if ($name -eq 'FIREWALLRULES') {
            $fields=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'FirewallRules.json'))
            $js=$js.Replace('/*@@FIREWALL_RULE_FIELDS@@*/[]',$fields.Trim())
        } elseif ($name -eq 'ANALYZER-OPTIONS') {
            $fields=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'AnalyzerOptions.json'))
            $js=$js.Replace('/*@@OPTION_RULES@@*/{}',$fields.Trim())
        } elseif ($name -eq 'SENSOR') {
            $fields=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'SensorFields.json'))
            $js=$js.Replace('/*@@SENSOR_FIELDS@@*/{}',$fields.Trim())
        } elseif ($name -eq 'ANALYZER') {
            $fields=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'AnalyzerFields.json'))
            $js=$js.Replace('/*@@ANALYZER_FIELDS@@*/{}',$fields.Trim())
        } elseif ($name -eq 'BUILD') {
            $markers=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'BuildPatterns.json'))
            $js=$js.Replace('/*@@BUILD_RULES@@*/{}',$markers.Trim())
        } elseif ($name -eq 'CONFIGURATION') {
            $rules=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'Configuration.json'))
            $records=[IO.File]::ReadAllText([IO.Path]::Combine($analysis,'EvidenceSets.json'))
            $js=$js.Replace('/*@@CONFIGURATION_RULES@@*/[]',$rules.Trim()).Replace('/*@@RECORD_RULES@@*/[]',$records.Trim())
        }
        $chunks[$i]=$js
    }
    $code=[string]::Concat($chunks)
    if ($expected.Count -or $code.Contains('/*@@')) {throw 'Missing or invalid dashboard component.'}
    $code.Replace(([string][char]13+[char]10),[string][char]10)
}

function Write-DefenderDashboard {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Reports,
        [Parameter(Mandatory)][string]$OutputPath,
        $Comparison,
        [int]$LiveRefreshSeconds=0,
        [switch]$Force,
        $FleetProfile,
        [switch]$PrivateOutput,
        [switch]$OutsideCheckout
    )

    $ErrorActionPreference = 'Stop'
    $outsideCheckout=$OutsideCheckout -or (Test-CheckoutRestrictedEvidence $Reports)
    $privateEvidence=$outsideCheckout -or $PrivateOutput -or (Test-PrivateEvidenceOutput $Reports)
    $destination=if ($privateEvidence) { Resolve-PrivateEvidenceFile $OutputPath -OutsideCheckout:$outsideCheckout }
                 else { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath) }
    if ([IO.Path]::GetExtension($destination) -ne '.html') { throw 'OutputPath must end in .html' }
    # Leave raw ETW structures in the original JSON. The dashboard needs only
    # derived evidence. Do not copy unknown top-level properties to the HTML.
    $views = @(
        foreach ($report in $Reports) {
            Assert-DefenderVersionHeader $report
            $view = [ordered]@{}
            foreach ($key in 'ReportMetadata','ExclusionDiscovery','ExclusionValidationDetails','ExclusionGuidance',
                'CABIntelligence','PerformanceImpactTable','TopScanContexts','ExtensionHotspots','ScanProfile','TraceLink','TraceStream','EngineTime','IoTrace','WatchHistory',
                'ExclusionSuggestions','SuppressedCandidates','ResourceSamples','ResourceSummary','ResourcePressure','ResourceActivity',
                'Endpoint','WorkloadMeasurement','VersionReference','FirewallLog','FirewallPolicy','PreferenceHistory','LoadEvidence','LoadReplay','WithheldEvidence','Reviews','Exposure','Remediation','ResponseHistory','ScanBatch','ScanBreakdown','BuildTimings','Workstation','StationTiming','DeveloperBaseline','SupportBundle','Mdatp','FleetErrors','SourceInfo') {
                if (($report -is [Collections.IDictionary] -and $report.Contains($key)) -or $report.PSObject.Properties[$key]) { $view[$key] = $report.$key }
            }
            $view
        }
    )
    $model = [ordered]@{ Reports = $views; Comparison = $Comparison }
    if ($null -ne $FleetProfile) { $model.FleetProfile=$FleetProfile }
    if ($LiveRefreshSeconds -ge 5 -and $LiveRefreshSeconds -le 300) { $model.LiveRefreshSeconds=$LiveRefreshSeconds }
    $json = ConvertTo-Json -InputObject $model -Depth 30 -Compress -ErrorAction Stop
    # HTML parses end tags even in a non-executable JSON script element.
    $json = $json.Replace('<','\u003c').Replace('>','\u003e').Replace('&','\u0026')
    $template = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'index.html'))
    $style = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'dashboard.css'))
    $code = Join-DefenderDashboardScript ([IO.File]::ReadAllText([IO.Path]::Combine($PSScriptRoot,'dashboard.js')))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($code))) }
    finally { $sha.Dispose() }

    $fallback = foreach ($view in $views) {
        $hostName = [Net.WebUtility]::HtmlEncode([string](Get-Prop $view.ReportMetadata 'ComputerName'))
        $date = [Net.WebUtility]::HtmlEncode([string](Get-Prop $view.ReportMetadata 'GeneratedAt'))
        "<h2>$hostName &middot; $date</h2>"
        '<table><thead><tr><th>Category</th><th>Item</th><th>Duration (ms)</th><th>Count</th></tr></thead><tbody>'
        foreach ($row in $view['PerformanceImpactTable']) {
            $map=$row -is [Collections.IDictionary]
            $fields=$null
            if (!$map -and $null -ne $row) { $fields=$row.PSObject.Properties }
            $cells = foreach ($key in 'Category','Item','DurationMs','Count') {
                $item=if ($map) { $row[$key] } elseif ($null -ne $fields -and $fields[$key]) { $fields[$key].Value }
                '<td>' + [Net.WebUtility]::HtmlEncode([string]$item) + '</td>'
            }
            '<tr>' + ($cells -join '') + '</tr>'
        }
        '</tbody></table>'
    }
    # Resolve all slots in the original template only. Data and scripts may
    # contain marker text or dollar signs and must remain literal.
    $fragments=@{HASH=$hash;STYLE=$style;APP=$code;FALLBACK=($fallback -join [char]10);DATA=$json}
    $html = [regex]::Replace($template, '@@(HASH|STYLE|APP|FALLBACK|DATA)@@', [Text.RegularExpressions.MatchEvaluator]{
        param($match)
        return $fragments[$match.Groups[1].Value]
    })

    if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $destination -OutsideCheckout:$outsideCheckout }
    $directory = [IO.Path]::GetDirectoryName($destination)
    [void][IO.Directory]::CreateDirectory($directory)
    $temp = [IO.Path]::Combine($directory,[IO.Path]::GetRandomFileName())
    if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $temp -OutsideCheckout:$outsideCheckout }
    $stream=[IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try {
        try {
            $writer=[IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
            try { $writer.Write($html) } finally { $writer.Dispose() }
        } finally { $stream.Dispose() }
        if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $destination -OutsideCheckout:$outsideCheckout }
        if ($Force -and [IO.File]::Exists($destination)) {
            # A browser or an indexer can hold the live view during refresh.
            # Keep the old page in place and retry the same atomic replacement.
            $attempt=0
            while ($true) {
                try {
                    if ($privateEvidence) { $null=Resolve-PrivateEvidenceFile $destination -OutsideCheckout:$outsideCheckout }
                    [IO.File]::Replace($temp, $destination, [NullString]::Value)
                    break
                } catch [IO.IOException] {
                    $code=$_.Exception.GetBaseException().HResult -band 65535
                    if ($env:OS -ne 'Windows_NT' -or $code -notin 32,33,1175 -or
                        ++$attempt -gt 6 -or -not [IO.File]::Exists($temp) -or
                        -not [IO.File]::Exists($destination)) { throw }
                    Start-Sleep -Milliseconds (50*$attempt)
                }
            }
        }
        else { [IO.File]::Move($temp, $destination) }
    }
    finally { if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) } }
    Get-Item -LiteralPath $destination
}

function Export-MsDefenderDashboard {
    <#
    .SYNOPSIS
        Render one or more saved DefenderPerf JSON reports as a portable HTML dashboard.
    .DESCRIPTION
        No elevation, trace collection, Defender cmdlets or web server required.
        The final report is selected initially. Use -Force to replace existing HTML.
    .PARAMETER Redact
        Replace identifiers with numbered aliases and omit free text, timestamps,
        scan context, CAB, validation and exclusion details. Within one export a
        label such as 'Process 01' always means the same item in every report and
        table. File I/O and scan stream rows keep spellings that differ only in
        case apart, as 'Process 01 (variant 2)'. An item listed under two kinds,
        such as File and Scan, has a label for each. Watch history aliases each
        path segment under its own 'Segment' and 'Suffix' labels.
    .PARAMETER VersionReference
        Compare each report with the supplied release page readings in this export only.
    .EXAMPLE
        Export-MsDefenderDashboard -ReportPath .\before.json,.\after.json -OutputPath .\review.html
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$ReportPath,
        [string]$OutputPath,
        [switch]$Redact,
        [switch]$Force,
        [ValidateNotNull()]$VersionReference
    )
    $privateEvidence=$false
    $outsideCheckout=$false
    $aliases = @{}
    $index = 0
    $reports = @(
        foreach ($path in $ReportPath) {
            $index++
            $data = Read-DefenderReport -Path $path
            if (Test-PrivateEvidenceOutput @($data) -IgnoreExclusionLists:$Redact) { $privateEvidence=$true }
            if (Test-CheckoutRestrictedEvidence @($data)) { $outsideCheckout=$true }
            if ($PSBoundParameters.ContainsKey('VersionReference')) { Add-DefenderVersionReference $data $VersionReference }
            if ($Redact) { ConvertTo-RedactedReport -Report $data -Aliases $aliases -Index $index }
            else { $data }
        }
    )
    if (-not $OutputPath) {
        $directory = Split-Path -Parent (Resolve-Path -LiteralPath $ReportPath[-1]).Path
        $OutputPath = Join-Path $directory ("DefenderDashboard_{0}.html" -f ((Get-Date).ToString('yyyyMMdd_HHmmss_fff',[Globalization.CultureInfo]::InvariantCulture)))
    }
    Write-DefenderDashboard -Reports $reports -OutputPath $OutputPath -Force:$Force -PrivateOutput:$privateEvidence -OutsideCheckout:$outsideCheckout
}
