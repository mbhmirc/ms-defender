# Member provenance is shared by the direct directory reader and the archive
# importer. Only the original archive-relative name leaves the staging layer.
function Read-BundleDirectory([string]$Directory) {
    $base=Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if ($base.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Links are not accepted in support bundles.' }
    $stack=[Collections.Generic.Stack[string]]::new()
    $stack.Push($base.FullName)
    $count=0
    while ($stack.Count) {
        foreach ($f in (Get-ChildItem -LiteralPath $stack.Pop() -Force -ErrorAction Stop)) {
            if (++$count -gt 4096) { throw 'Too many items in bundle.' }
            if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Links are not accepted in support bundles.' }
            if ($f.PSIsContainer) { $stack.Push($f.FullName) } else { $f }
        }
    }
}

function Get-CabReader([string]$Leaf) {
    switch -Regex ($Leaf) {
        '^MPSupportEffectiveConfig\.json$' { return 'EffectiveConfig' }
        '^MitigationPolic(?:y|ies)(?:-[\w-]{1,120})?\.xml$' { return 'MitigationPolicy' }
        '^MpCmdRun(?:-[\w-]+)?\.log(?:\.bak)?$' { return 'MpCmdRun' }
        '^SecurityHealth(?:Appx|Registry)\.txt$' { return 'SecurityHealth' }
        '^TaskSchedulerInfo-[\w-]+\.(?:log|xml|txt)$' { return 'TaskScheduler' }
        '^(MPDetection|MPScanSkip|MPDeviceControl|MPLog)-.+\.log$' { return $Matches[1] }
        '^(MPRegistry|WindowsProxyInfo|WdatpInfo|MPStateInfo|MPOperationalEvents|FileVersions|FltmcInfo|IFEO|WSCInfo|NetworkProtectionState|DeviceControlInfo)\.txt$' { return $Matches[1] }
        '^MdeAadTenantIdMapping\.json$' { return 'MDE' }
        '^MPOperationalEvents\.txt\.bak$' { return 'OperationalHistory' }
        '^MpSigStub\.log(?:\.bak)?$' { return 'MpSigStub' }
        default { return $null }
    }
}

function Get-BundleParser([string]$Name) {
    switch -Regex ($Name) {
        '^MDEClientAnalyzer(Result)?\.xml$' { return 'Client Analyzer' }
        '^MpSupportFiles\.cab$' { return 'Embedded CAB' }
        '^(MPLog|MPDeviceControl|MPDetection|MPScanSkip)-.*\.log$|^MpSigStub\.log(?:\.bak)?$' { return 'Defender log' }
        '^MPOperationalEvents\.txt\.bak$' { return 'Defender state' }
        '^MpCmdRun(?:-[\w-]+)?\.log\.bak$' { return 'Text signals' }
        '^(MpRegistry|DeviceControlInfo|FileVersions|FltmcInfo|IFEO|MPOperationalEvents|MPStateInfo|NetworkProtectionState|WSCInfo)\.txt$' { return 'Defender state' }
        '^(MPSupportEffectiveConfig|MdeAadTenantIdMapping)\.json$' { return 'Defender state' }
        '^MitigationPolic(?:y|ies)(?:-[\w-]{1,120})?\.xml$' { return 'Defender state' }
        '^dsregcmd\.txt$' { return 'Device registration' }
        '^AddRemovePrograms(WOW64)?\.csv$' { return 'Software inventory' }
        '^InstalledPackages\.csv$' { return 'App packages' }
        '^InstalledUpdates\.txt$' { return 'Update references' }
        '^(RegOnboardedInfoCurrent|RegOnboardingInfoPolicy)\.json$' { return 'Onboarding' }
        '^(SecurityManagementConfiguration|policies|report_.*)\.json$' { return 'Policy' }
        '\.evtx$' { return 'Event log' }
        '^(MDEClientAnalyzer(_User|Result)?\.txt|URLCheckLog\.txt|CertValidate\.log|issuerInfo\.txt)$' { return 'Diagnostics' }
        '^(MDMLogs|ArcLogs)\.zip$' { return 'Nested ZIP' }
        '^WfpDiag\.cab$' { return 'Network CAB' }
        '\.(txt|log|reg|ini|out|inf|jsonl|ndjson)$' { return 'Text signals' }
        '\.xml$' { return 'Structured XML' }
        '\.json$' { return 'Structured JSON' }
        '\.csv$' { return 'CSV records' }
        '\.etl$' { return 'Trace index' }
        '\.blg$' { return 'Counter log' }
        '\.(pcapng|pcap|npcap)$' { return 'Network capture' }
        '\.(dmp|mdmp|pml)$' { return 'Binary metadata' }
        '\.(htm|html|mht|mhtml|xsl|xslt|js|vbs|cmd|bat|ps1|psm1|psd1|exe|dll|msi|lnk|url|com|zip|cab|jpg|gif|png|bmp|mp4)$' { return 'Inventory only' }
        default { return 'File metadata' }
    }
}

function Get-ExtractedCabInventory([string]$Path) {
    $base=(Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName.TrimEnd('/','\')
    $budget=512MB
    foreach ($f in (Read-BundleDirectory $base)) {
        $reader=Get-CabReader $f.Name
        $kind=Get-BundleParser $f.Name
        $status='Inventory only'
        $hash=$null
        if (-not $f.Length) { $status='Empty' }
        elseif ($reader -or $kind -ne 'Inventory only') {
            # Supplemental files can be fingerprinted without interpreting
            # their contents. Executables, scripts and markup stay unopened.
            if ($f.Length -gt 64MB -or $f.Length -gt $budget) { $status='Over limit' }
            else {
                $budget-=$f.Length
                $status=if ($reader) { 'CAB parser' } else { 'Hashed only' }
                try { $hash=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
                catch { $status='Unreadable or malformed' }
            }
        }
        [pscustomobject]@{
            File=$f.FullName.Substring($base.Length+1).Replace('\','/');Location=$f.FullName
            Parser=if ($reader) { $reader } else { $kind }
            Status=$status;Sha256=$hash;Bytes=$f.Length;Nested=$false;Signals=$null
            ModifiedUtc=$f.LastWriteTimeUtc.ToString('o')
        }
    }
}

# Withhold conflicting point-in-time sources. Multiple MPLog files and
# historical records are separate observations and remain available.
function Set-DefenderSnapshotStatus([object[]]$Inventory) {
    $groups=@{}
    foreach ($entry in $Inventory) {
        if ($entry.Nested -or $entry.Status -notin 'Selected','CAB parser') { continue }
        $key=[IO.Path]::GetFileName($entry.File)
        if ($key -match '^MitigationPolic(?:y|ies)(?:-[\w-]{1,120})?\.xml$') { $key='MitigationPolicy.xml' }
        if ($key -notin 'MitigationPolicy.xml','MPSupportEffectiveConfig.json','MPStateInfo.txt','NetworkProtectionState.txt','DeviceControlInfo.txt',
            'WSCInfo.txt','FileVersions.txt','MdeAadTenantIdMapping.json','IFEO.txt','FltmcInfo.txt') {continue}
        if (-not $groups.ContainsKey($key)) { $groups[$key]=[Collections.Generic.List[object]]::new() }
        $groups[$key].Add($entry)
    }
    foreach ($rows in $groups.Values) {
        if ($rows.Count -le 1) { continue }
        $distinct=@($rows | Select-Object -ExpandProperty Sha256 -Unique)
        if ($distinct.Count -ne 1 -or -not $distinct[0]) {
            foreach ($entry in $rows) {
                $entry.Status='Conflicting snapshots'
                $entry.Signals='Values withheld. Import the different snapshots separately.'
            }
        } else {
            for ($i=1;$i -lt $rows.Count;$i++) { $rows[$i].Status='Additional snapshot';$rows[$i].Signals='Identical digest.' }
        }
    }
}

# Standard excerpts are built from controlled labels and bounded numeric
# observations. Attempting to remove every possible secret from a raw string
# with regular expressions can expose unrecognised values.
# Command lines can include account names, paths and other private input.
# Classify only the first whole token after an exact MpCmdRun.exe name.
function Get-RecordedCommand([string]$Arguments) {
    if ($Arguments -notmatch '^(?:"(?:[^"]*[\\/])?MpCmdRun\.exe"|(?:[^\s"]*[\\/])?MpCmdRun\.exe)\s+[-/]?([A-Za-z]+)(?:\s|$)') {return 'Other'}
    switch ($Matches[1]) {
        'Scan' {'Scan'}
        'SignatureUpdate' {'Intelligence update'}
        'GetFiles' {'Support collection'}
        'GetFilesDiagTrack' {'Support collection'}
        'ValidateMapsConnection' {'Cloud connectivity check'}
        'CheckExclusion' {'Exclusion check'}
        'WdEnable' {'Antivirus service request'}
        'Trace' {'Trace request'}
        default {'Other'}
    }
}

function Add-CabFindings {
    param([Collections.IDictionary]$Intel,[object[]]$Inventory,[string]$RedactionLevel,[switch]$IncludeLogContext)
    $signatures=$null
    $observations=[Collections.Generic.List[object]]::new()
    $files=[Collections.Generic.List[object]]::new()
    $health=[Collections.Generic.List[string]]::new()
    $sensor=[Collections.Generic.List[string]]::new()
    $proxy=[Collections.Generic.List[string]]::new()
    $hints=[ordered]@{}
    $failures=0
    $commands=[Collections.Generic.List[object]]::new()
    $unscoped=0
    $disabled=0
    $truncated=0
    $standard=$RedactionLevel -eq 'Standard'
    function Add-Observation {
        param([string]$Key,[string]$Severity,[string]$Category,[string]$Summary,
            [string]$Label,[string]$Next,[int]$Line=0,[string]$Text='',[int]$Count=1)
        if ($observations.Count -ge 500) { $limits.Omitted++;return }
        $excerpt=if ($standard -or -not $Text) { $Label } else { $Text.Substring(0,[Math]::Min(300,$Text.Length)) }
        $observations.Add([pscustomobject][ordered]@{
            SchemaVersion=1;FindingId=$Key;Severity=$Severity;Category=$Category;Summary=$Summary
            SourceFile=$entry.File;SourceHash=$entry.Sha256;Parser=$parser
            EvidenceType='Recorded evidence';Line=if ($Line -gt 0) { $Line } else { $null }
            RawExcerpt=$excerpt;Count=$Count;NextStep=$Next
        })
    }
    $limits=@{Omitted=0}
    $readers=@{}
    $devicePolicySource=$null
    foreach ($entry in $Inventory) {
        $leaf=($entry.File -split '/')[-1]
        $parser=if (-not $entry.Nested) { Get-CabReader $leaf }
        $state=switch ($entry.Status) {
            'CAB parser' { 'Parsed' }
            'Analysed' { 'Parsed' }
            'Expanded' { 'Parsed' }
            'Unreadable or malformed' { 'Failed' }
            'Conflicting snapshots' { 'Conflict' }
            'Inventory only' { 'Unsupported' }
            default { $entry.Status }
        }
        $hint=$null
        if (-not $parser -and $entry.Parser -eq 'File metadata' -and $entry.Sha256 -and $entry.Location) {
            if ($entry.Signals -match '^([a-z0-9 -]+)\. SHA-256 [a-f0-9]{64}$') { $hint=$Matches[1] }
            else {
                try { $hint=Get-DefenderFileHint $entry.Location } catch { $hint='Unreadable prefix' }
            }
        }
        $item=[pscustomobject]@{
            HeaderHint=$hint
            File=$entry.File;Bytes=$entry.Bytes;ModifiedUtc=$entry.ModifiedUtc;Sha256=$entry.Sha256
            Parser=if ($parser) { $parser } elseif ($entry.Parser) { $entry.Parser } else { 'Inventory' }
            ParserStatus=$state
        }
        $files.Add($item)
        if (-not $parser -or $state -notin 'Parsed','Line count only' -or -not $entry.Location) {continue}
        # Only the shared parser's chosen singleton may explain a projected
        # state. Duplicate sources do not inherit another member's finding.
        if ($parser -in 'EffectiveConfig','MPStateInfo','NetworkProtectionState','DeviceControlInfo','WSCInfo','FileVersions','MDE','IFEO','FltmcInfo') {
            if ($readers.ContainsKey($parser)) { $item.ParserStatus='Additional snapshot';continue }
            $readers[$parser]=$entry.File
        }
        if ($parser -eq 'MitigationPolicy') {
            try {
                $Intel.MitigationPolicy=Read-DefenderMitigationPolicy $entry.Location $entry.File $entry.Sha256
                $policy=$Intel.MitigationPolicy
                if ($policy.Conflicts) {
                    Add-Observation 'MitigationPolicy.Conflicts' 'Warning' 'Exploit protection' 'Multiple values were reported for a policy flag.' "Conflicts $($policy.Conflicts)" 'Compare the conflicting lines and collect a new snapshot.' -Count $policy.Conflicts
                }
            } catch {
                $item.ParserStatus='Failed'
                Add-Observation 'MitigationPolicy.ParseFailed' 'Warning' 'Exploit protection' 'The mitigation policy could not be read.' 'Invalid XML or changed file' 'Check the file and collect a fresh export.'
            }
            continue
        }
        if ($parser -eq 'EffectiveConfig') {
            if (-not $Intel['EffectiveConfig']) {
                $item.ParserStatus='Failed'
                Add-Observation 'EffectiveConfig.ParseFailed' 'Warning' 'Configuration' 'The effective settings file could not be read.' 'Invalid settings' 'Check the file format and collect a fresh support package.'
                continue
            }
            $disputed=Get-Prop $Intel['SettingsSummary'] Conflicts
            if ($disputed) {
                Add-Observation 'EffectiveConfig.Conflicts' 'Warning' 'Configuration' 'Conflicting settings were withheld from the protection summary.' "Unresolved settings $disputed" 'Review the affected values and their reported sources in Effective settings.' -Count $disputed
            }
            foreach ($flag in 'RealTimeProtectionEnabled','BehaviorMonitoringEnabled','IOAVProtectionEnabled','ScriptScanningEnabled') {
                $v=Get-Prop $Intel['EffectiveConfig'] $flag
                if ($v -is [bool] -and -not $v) {
                    Add-Observation "EffectiveConfig.$flag.Disabled" 'High' 'Protection' "$flag was false at collection." "$flag = false" 'Verify the current state and the management source before acting.'
                }
            }
            continue
        }
        if ($parser -eq 'MPStateInfo') {
            $stateInfo=$Intel['HealthState']
            $threatCount=Get-Prop $stateInfo ThreatCount
            if ($threatCount -gt 0) {
                Add-Observation 'MPStateInfo.ThreatsPresent' 'Warning' 'Antivirus' 'Threats were counted in the saved state.' "Threats $threatCount" 'Check linked detection and action records for the outcome.' -Count $threatCount
            }
            $rt=Get-Prop $stateInfo RealtimeMonitorEnabled
            if ($rt -is [bool] -and -not $rt) {
                Add-Observation 'MPStateInfo.RealtimeDisabled' 'High' 'Protection' 'The saved state explicitly lists real-time monitoring as disabled.' 'Realtime monitor disabled' 'Check the current antivirus mode and effective management policy.'
            }
            continue
        }
        if ($parser -eq 'NetworkProtectionState') {
            $mode=Get-Prop $Intel['NetworkProtection'] Mode
            $toggles=Get-Prop $Intel['NetworkProtection'] DisabledFeatureCount
            if ($mode -in 'Audit','Off','Disabled') {
                Add-Observation 'NetworkProtection.NonBlockingMode' 'Info' 'Network' 'The saved network protection mode was non-blocking.' "Mode $mode" 'Compare the setting with the intended deployment stage.'
            }
            if ($toggles -gt 0) {
                Add-Observation 'NetworkProtection.DisabledFeatureToggles' 'Info' 'Network' 'Network feature flags included disable markers.' "Markers $toggles" 'Review the platform version and feature state before interpreting internal switches.' -Count $toggles
            }
            continue
        }
        if ($parser -eq 'WSCInfo' -and @($Intel['SecurityCenterProducts']).Count -gt 1) {
            Add-Observation 'SecurityCenter.MultipleProductsRegistered' 'Info' 'Registration' 'Security Center lists multiple products.' 'Multiple registrations' 'Check which provider is active and look for stale registrations.'
        }
        if ($parser -eq 'IFEO' -and $Intel['IFEODebuggerHijacks']) {
            Add-Observation 'IFEO.DebuggerEntriesPresent' 'Warning' 'Diagnostics' 'The snapshot contains debugger registrations.' 'Debugger entries' 'Confirm their ownership and purpose with the endpoint team.'
        }
        if ($parser -eq 'MDE' -and $Intel['MDEOnboarding']) {
            Add-Observation 'MDE.OnboardingMetadataPresent' 'Info' 'Sensor' 'Onboarding metadata was found.' 'Tenant mapping present' 'Check current sensor status separately.'
        }
        if ($parser -eq 'MPScanSkip') {
            $skip=Get-Prop $Intel ScanSkips
            $source=@(Get-Prop $skip Sources|Where-Object File -eq $entry.File)
            if ($source.Count -eq 1 -and $source[0].Count -gt 0) {
                Add-Observation 'ScanSkips.Present' 'Info' 'Performance' 'The scan log contains skip reasons.' 'Skip reason recorded' 'Review the recorded reasons separately from trace skip counts.' -Count $source[0].Count -Line $source[0].FirstLine
            }
            continue
        }
        if ($parser -eq 'MpSigStub') {
            if (-not $signatures) {
                Initialize-DefenderDiagnosticLog
                $signatures=[DefenderEvidence.SignatureHistory]::new($IncludeLogContext.IsPresent)
            }
            try { $parsed=Read-DefenderDiagnosticLog $signatures $entry }
            catch { $item.ParserStatus='Failed';continue }
            $item.ParserStatus=$parsed.Status
            if ($parsed.Status -eq 'Sampled') { $truncated++ }
            if ($parsed.WarningLines) {
                $key='MpSigStub.WarningSignals'
                $definition=$script:CabObservations[$key]
                Add-Observation $key $definition[0] $definition[1] $definition[2] 'Update warning' $definition[3] -Line $parsed.FirstWarning -Count $parsed.WarningLines
            }
            continue
        }
        if ($parser -notin 'MpCmdRun','SecurityHealth','WdatpInfo','WindowsProxyInfo','TaskScheduler','MPRegistry','MPDetection','MPDeviceControl','MPLog','MPOperationalEvents') { continue }
        $lineNo=0
        $lineLimit=if ($parser -eq 'MpCmdRun') {250000} else {100000}
        $commandGroups=@{}
        $current=$null
        $marked=$false
        $policyBlock=$false
        $counts=@{}
        $first=@{}
        $lastTask=$false
        $read=$null
        try {
            $read=Open-DefenderText $entry.Location
            while ($null -ne ($raw=$read.ReadLine())) {
                if (++$lineNo -gt $lineLimit) { $truncated++; $item.ParserStatus='Sampled';break }
                $line=$raw.Replace("`0",'').Trim()
                if (-not $line) { continue }
                if ($parser -in 'MPOperationalEvents','MPDeviceControl' -and
                    $line -match '(?:<|&(?:amp;)?lt;)(?:PolicyGroups|PolicyRules)\b') { $policyBlock=$true }
                if ($line.Length -gt 8192) { $line=$line.Substring(0,8192) }
                $key=$null
                $label=$null
                switch ($parser) {
                    'MpCmdRun' {
                        if ($line -match '^MpCmdRun:\s*Command Line:\s*(.*)$') {
                            $operation=Get-RecordedCommand $Matches[1]
                            if (-not $commandGroups.ContainsKey($operation)) {
                                $commandGroups[$operation]=[pscustomobject]@{
                                    SourceFile=$entry.File;SourceHash=$entry.Sha256;Operation=$operation
                                    Copy=if ($leaf -like '*.bak') {'Backup'} else {'Primary'}
                                    Commands=0;Ended=0;WithMarkers=0;FailureLines=0;FirstMarker=$null
                                    FirstLine=$lineNo;LastLine=$lineNo;Limited=$false
                                }
                            }
                            $current=$commandGroups[$operation]
                            $current.Commands++
                            $current.LastLine=$lineNo
                            $marked=$false
                            break
                        }
                        if ($line -match '^MpCmdRun:\s*End Time:') {
                            if ($current) { $current.Ended++ }
                            $current=$null
                            break
                        }
                        if ($line -match '\b(?:failed|failure|error)\b|\b(?:hr|hresult|errorcode)\s*[:=]\s*0x[8-9a-f][0-9a-f]{7}\b') {
                            $code=if ($line -match '\b0x[8-9a-f][a-f0-9]{7}\b') { $Matches[0] }
                            if ($code -or $line -notmatch '\b(?:no (?:error|failure)|(?:error|failure|failed)(?: code)?\s*[:=]\s*(?:0x)?0+\b|(?:hr|hresult)\s*[:=]\s*(?:0x)?0+\b)') {
                                $key='MpCmdRun.FailuresPresent'
                                $label="Command failure marker $code".Trim()
                                $failures++
                                if ($current) {
                                    $current.FailureLines++
                                    if (-not $current.FirstMarker) { $current.FirstMarker=$lineNo }
                                    if (-not $marked) { $current.WithMarkers++;$marked=$true }
                                } else { $unscoped++ }
                            }
                        }
                    }
                    'SecurityHealth' {
                        if ($line -match '^(?:Status|LastHealthCheck|Version|OnboardingState|PackageFullName|ServiceName)\s*[:=]') {
                            if ($health.Count -lt 50) { $health.Add(($line -split '\s*[:=]',2)[0]) }
                            $key='SecurityHealth.SignalsPresent';$label='Registration field present'
                        }
                    }
                    'WdatpInfo' {
                        if ($line -match '^(MDE onboarding state|Sense service running|Connectivity health|OnboardingState|Status|ServiceName)\b') {
                            if ($sensor.Count -lt 50) { $sensor.Add($Matches[1]) }
                        }
                        if ($line -match '\b(?:failed|warning|unhealthy|stopped|denied)\b') {
                            $key='MDE.HealthWarningSignals';$label='Sensor warning marker'
                        }
                    }
                    'WindowsProxyInfo' {
                        if ($line -match '^(WinHTTP proxy|Proxy bypass|Auto config URL|ProxyServer|AutoConfigURL|Proxy Server\(s\)|ProxyPacUrl)\s*(?::|REG_SZ)\s*\S+') {
                            if ($proxy.Count -lt 50) { $proxy.Add($Matches[1]) }
                            $key='Connectivity.ProxyConfigurationPresent';$label='Proxy field present'
                        }
                    }
                    'TaskScheduler' {
                        if ($line -match '(?:TaskName\s*:|<(?:Name|URI)>)') { $lastTask=$line -match 'Windows Defender|Microsoft Defender' }
                        if ($lastTask -and $line -match '(?:^State\s*:\s*Disabled\b|<State>\s*Disabled\s*</State>|<Enabled>\s*false\s*</Enabled>)') {
                            $disabled++
                            $key='TaskScheduler.DefenderTaskWarnings';$label='Disabled task marker'
                        }
                    }
                    'MPRegistry' {
                        if ($line -match '^"?(DisableLocalAdminMerge|MAPSReporting|CloudBlockLevel|PUAProtection|DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableScriptScanning|DisableIOAVProtection|HideExclusionsFromLocalAdmins)"?\s*(?:REG_DWORD\s+|=dword:)(0x[0-9a-f]{1,8}|[a-f0-9]{1,8})$') {
                            $name=$Matches[1];$value=$Matches[2]
                            if ($hints.Contains($name) -and $hints[$name] -ne $value) { $hints[$name]='Conflicting values' }
                            else { $hints[$name]=$value }
                            if ($name -match '^Disable(?!Local)' -and $value -match '^(?:0x)?0*1$') {
                                $key='MPRegistry.DisableFlag';$label="$name recorded as 1"
                            }
                        }
                    }
                    'MPDetection' {
                        if ($line -match '\b(?:threat|detection|quarantine)\b' -and $line -notmatch '\b(?:no threats?|no detection)\b') {
                            $key='Detections.Present';$label='Detection log reference'
                        }
                    }
                    'MPDeviceControl' {
                        if ($line -match 'fDeviceControlPolicyPresent\[0\]') { $key='DeviceControl.PolicyMissing';$label='Policy present = 0' }
                    }
                    'MPLog' {
                        if ($line -match 'Dynamic signature dropped') { $key='MPLog.DynamicSignatureDrops';$label='Dynamic signature drop' }
                        elseif ($line -match 'EstimatedImpact:') { $key='MPLog.ImpactRecordsPresent';$label='Estimated impact' }
                    }
                    'MPOperationalEvents' {
                        if ($line -match 'used cloud protection to get additional security intelligence') { $key='MPOperationalEvents.CloudProtectionUsed';$label='Cloud intelligence event' }
                    }
                }
                if ($key) {
                    if (-not $first.ContainsKey($key)) { $first[$key]=@{Line=$lineNo;Text=$line;Label=$label} }
                    $counts[$key]+=1
                }
            }
        } catch { $item.ParserStatus='Failed' }
        finally { if ($read) { $read.Dispose() } }
        foreach ($group in ($commandGroups.Values|Sort-Object FirstLine)) {
            $group.Limited=$item.ParserStatus -in 'Sampled','Failed'
            $commands.Add($group)
        }
        if ($policyBlock -and $devicePolicySource -ne $entry.Sha256) {
            try {
                if ($devicePolicySource) { throw 'Multiple possible device policies.' }
                $Intel.DeviceControlPolicy=Read-DefenderDevicePolicy -Path $entry.Location -SourceFile $entry.File -SourceHash $entry.Sha256
            } catch {
                $Intel.Remove('DeviceControlPolicy')
                Add-Observation 'DeviceControl.UnresolvedPolicy' 'Warning' 'Device control' 'Device control policy fragments could not be linked to one snapshot.' 'Unresolved policy XML' 'Review groups and rules from the same export separately.'
            }
            $devicePolicySource=$entry.Sha256
        }
        foreach ($key in ($counts.Keys | Sort-Object)) {
            $definition=$script:CabObservations[$key]
            $argsForFinding=$first[$key]
            Add-Observation $key $definition[0] $definition[1] $definition[2] -Next $definition[3] -Count $counts[$key] @argsForFinding
        }
    }
    if ($signatures) { Set-SignatureSummary $Intel $signatures }
    $indexes=@(Get-CacheReferences $Inventory)
    if ($indexes.Count) { $Intel['CacheReferences']=$indexes }
    $Intel['SchemaVersion']=2
    $Intel['Redaction']=[pscustomobject]@{Level=$RedactionLevel;Applied=$standard;Scope='Finding excerpts only'}
    $Intel['Findings']=@($observations | Sort-Object @{Expression={@('High','Warning','Info').IndexOf($_.Severity)}},FindingId,SourceFile)
    if ($health.Count) { $Intel['SecurityHealth']=[pscustomobject]@{Signals=$health.ToArray()} }
    if ($sensor.Count) { $Intel['MDEHealth']=[pscustomobject]@{Signals=$sensor.ToArray()} }
    if ($proxy.Count) { $Intel['WindowsProxy']=[pscustomobject]@{Signals=$proxy.ToArray()} }
    if ($hints.Count) { $Intel['RegistryPolicyHints']=[pscustomobject]$hints }
    if (@($files | Where-Object Parser -eq 'MpCmdRun').Count) {
        $totals=[ordered]@{
            Commands=0;Ended=0;WithMarkers=0;FailureEventCount=$failures
            UnscopedMarkers=$unscoped;Operations=$commands.ToArray()
        }
        foreach ($group in $commands) {
            $totals.Commands+=$group.Commands
            $totals.Ended+=$group.Ended
            $totals.WithMarkers+=$group.WithMarkers
        }
        $Intel['MpCmdRunLogs']=[pscustomobject]$totals
    }
    if (@($files | Where-Object Parser -eq 'TaskScheduler').Count) { $Intel['ScheduledTasks']=[pscustomobject]@{DisabledSignalCount=$disabled} }
    $coverage=@(foreach ($group in ($files | Group-Object Parser | Sort-Object Name)) {
        [pscustomobject]@{
            Parser=$group.Name;MatchedFileCount=$group.Count
            ParsedFileCount=@($group.Group | Where-Object ParserStatus -eq 'Parsed').Count
            FailedFileCount=@($group.Group | Where-Object ParserStatus -eq 'Failed').Count
            HashedFileCount=@($group.Group | Where-Object Sha256).Count
        }
    })
    $parsed=@($files | Where-Object ParserStatus -eq 'Parsed').Count
    $failed=@($files | Where-Object ParserStatus -eq 'Failed').Count
    $unsupported=@($files | Where-Object ParserStatus -eq 'Unsupported').Count
    $Intel['Manifest']=[pscustomobject]@{
        FileCount=$files.Count;Files=$files.ToArray();ParserCoverage=$coverage
        FailedFileCount=$failed;ParsedFileCount=$parsed;UnsupportedFileCount=$unsupported
        SkippedFileCount=$files.Count-$failed-$parsed-$unsupported
        HashedFileCount=@($files | Where-Object Sha256).Count
        OmittedFindings=$limits.Omitted;LineLimitedFiles=$truncated
    }
}

# Text signals record what was printed. They do not establish current status.
$script:CabObservations=@{
    'MpCmdRun.FailuresPresent'=@('Warning','Commands','Defender command logs contain failure markers.','Check the error code, operation and any later success in the same log.')
    'SecurityHealth.SignalsPresent'=@('Info','Registration','Windows Security reported registration fields.','Check the app and service status if the Windows Security view is stale.')
    'MDE.HealthWarningSignals'=@('Warning','Sensor','A sensor diagnostic contains warning markers.','Compare the sensor service and Client Analyzer connectivity results.')
    'Connectivity.ProxyConfigurationPresent'=@('Info','Network','The package contains proxy fields.','Check the machine and service proxy contexts separately.')
    'TaskScheduler.DefenderTaskWarnings'=@('Warning','Maintenance','A Defender scheduled task was marked disabled.','Check the assigned scan schedule and last successful run.')
    'MPRegistry.DisableFlag'=@('Info','Configuration','A registry export includes a disable flag.','Compare this historical hint with the effective setting and its source.')
    'Detections.Present'=@('Info','Antivirus','A detection log mentions a threat or response.','Use linked Operational events to verify the result.')
    'DeviceControl.PolicyMissing'=@('Info','Device control','A device control record reported no policy.','Compare the snapshot with the intended device scope.')
    'MPLog.DynamicSignatureDrops'=@('Info','Intelligence','The engine recorded dynamic signature drops.','Review nearby cloud intelligence events and the update timeline.')
    'MPLog.ImpactRecordsPresent'=@('Info','Performance','Engine logs contain estimated impact records.','Use a comparable recording to measure actual scan durations.')
    'MPOperationalEvents.CloudProtectionUsed'=@('Info','Intelligence','The log records a cloud intelligence request.','Check its time against the investigation window.')
    'MpSigStub.WarningSignals'=@('Warning','Intelligence','The signature update log contains warning markers.','Look for a later successful update and verify intelligence age.')
}
