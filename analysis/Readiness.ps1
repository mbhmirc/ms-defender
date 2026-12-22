# Names are short local labels for Microsoft's ASR rule GUIDs. See
# https://learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference
# The reference list describes rules, not which ones apply to this device.
$script:DefenderAsrRules=[ordered]@{
    '56a863a9-875e-4185-98a7-b882c64b5ce5'='Vulnerable signed drivers'
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'='Credential protection for LSASS'
    'e6db77e5-3df2-4cf1-b95a-636979351e5b'='WMI event subscription persistence'
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'='Adobe Reader child processes'
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a'='Office child processes'
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'='Executables received by email'
    '01443614-cd74-433a-b99e-2ecdc07bfc25'='Executable reputation and age'
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc'='Obfuscated scripts'
    'd3e037e1-3eb8-44c8-a917-57927947596d'='Downloaded executables launched by scripts'
    '3b576869-a4ec-4529-8536-b80a7769e899'='Executables created by Office'
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'='Code injection by Office'
    '26190899-1602-49e8-8b27-eb1d0a1ce869'='Child processes from Office communications apps'
    'd1e49aac-8f56-4280-b9ba-993a6d77406c'='Processes started through PsExec or WMI'
    '33ddedf1-c6e0-47cb-833e-de6133960387'='Safe Mode restarts'
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'='Untrusted USB executables'
    'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb'='Copied or impersonated system tools'
    'a8f5898e-1dc8-49a9-9878-85004b8a61e6'='Web shell creation on servers'
    '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'='Windows API calls by Office macros'
    'c1db55ab-c21a-4637-bb3f-a12568109d35'='Advanced ransomware protection'
}

function Get-DefenderAsrEvidence {
    param($Preferences,[object[]]$Events,[switch]$IncludeEntries,[switch]$Limited)
    function Get-PreferenceValues([string]$Name) {
        # Keep blank and null slots to prevent a shift in the parallel arrays.
        if ($Preferences -is [Collections.IDictionary]) { $value=$Preferences[$Name] }
        elseif ($Preferences -and $Preferences.PSObject.Properties[$Name]) { $value=$Preferences.PSObject.Properties[$Name].Value }
        else { $value=$null }
        if ($null -eq $value) { return ,@() }
        return ,@($value)
    }
    function Resolve-RuleId($Id) {
        $guid=[guid]::Empty
        if ([guid]::TryParse([string]$Id,[ref]$guid) -and $guid -ne [guid]::Empty) { return $guid.ToString('D') }
    }
    $ids=Get-PreferenceValues 'AttackSurfaceReductionRules_Ids'
    $actions=Get-PreferenceValues 'AttackSurfaceReductionRules_Actions'
    $exceptionIds=Get-PreferenceValues 'AttackSurfaceReductionRules_RuleSpecificExclusions_Id'
    $values=Get-PreferenceValues 'AttackSurfaceReductionRules_RuleSpecificExclusions'
    $reported=[Collections.Generic.List[object]]::new()
    $modes=@{}
    $names=[ordered]@{}
    foreach ($k in $script:DefenderAsrRules.Keys) { $names[$k]=$script:DefenderAsrRules[$k] }
    $missing=0
    for ($i=0;$i -lt $ids.Count;$i++) {
        $guid=Resolve-RuleId $ids[$i]
        $id=if ($guid) { $guid } else { [string]$ids[$i] }
        if ([string]::IsNullOrWhiteSpace($id)) { $missing++;continue }
        $value=if ($i -lt $actions.Count) { [string]$actions[$i] } else { $null }
        $mode=switch ([string]$value) {
            '0' {'Disabled'} '1' {'Block'} '2' {'Audit'} '5' {'Not configured'} '6' {'Warn'} default {'Unknown'}
        }
        if (-not $names.Contains($id)) { $names[$id]='Unrecognised rule' }
        $reported.Add([pscustomobject]@{ RuleId=$id;Rule=$names[$id];Action=$mode;Index=$i })
        if ($modes.ContainsKey($id) -and $modes[$id] -ne $mode) { $modes[$id]='Conflicting' }
        else { $modes[$id]=$mode }
    }
    $assignmentState=if ($ids.Count -ne $actions.Count) {'Length mismatch'}
        elseif ($missing) {'Partial'}
        elseif (-not $ids.Count -and (
            (Get-ConfigurationSection $Preferences 'AttackSurfaceReductionRules_Ids') -isnot [array] -or
            (Get-ConfigurationSection $Preferences 'AttackSurfaceReductionRules_Actions') -isnot [array])) {'Not reported'}
        else {'Aligned'}
    $perRule=[Collections.Generic.List[object]]::new()
    $readable=@{}
    $invalid=0
    $state=if ($values.Count -ne $exceptionIds.Count) { 'Length mismatch' }
        elseif (-not $values.Count -and (
            (Get-ConfigurationSection $Preferences 'AttackSurfaceReductionRules_RuleSpecificExclusions_Id') -isnot [array] -or
            (Get-ConfigurationSection $Preferences 'AttackSurfaceReductionRules_RuleSpecificExclusions') -isnot [array])) {
            'Not reported'
        } else { 'Aligned' }
    if ($state -eq 'Aligned') {
        for ($i=0;$i -lt $values.Count;$i++) {
            $id=Resolve-RuleId $exceptionIds[$i]
            if (-not $id -or $values[$i] -isnot [string] -or [string]::IsNullOrWhiteSpace($values[$i])) { $invalid++;continue }
            if (-not $names.Contains($id)) { $names[$id]='Unrecognised rule' }
            $readable[$id]+=1
            if ($IncludeEntries) { $perRule.Add([pscustomobject]@{ RuleId=$id;Rule=$names[$id];Value=$values[$i];Index=$i }) }
        }
        if ($invalid) { $state='Partial' }
    }
    $counts=@{}
    $observed=$PSBoundParameters.ContainsKey('Events') -and $null -ne $Events
    foreach ($event in $Events) {
        if ($event.Id -notin 1121,1122,1129) { continue }
        $id=Resolve-RuleId (Get-Prop $event RuleId)
        if (-not $id) { continue }
        if (-not $names.Contains($id)) { $names[$id]='Unrecognised rule' }
        $counts["$id|$($event.Id)"]+=1
    }
    $rows=@(foreach ($id in $names.Keys) {
        [pscustomobject]@{
            Rule=$names[$id];RuleId=$id
            Action=if ($modes.ContainsKey($id)) { $modes[$id] } else { 'Not reported' }
            ExceptionRows=if ($readable.ContainsKey($id)) { $readable[$id] } elseif ($state -eq 'Aligned') { 0 } else { $null }
            Blocked=if ($observed) { [int]$counts["$id|1121"] } else { $null }
            Audited=if ($observed) { [int]$counts["$id|1122"] } else { $null }
            Overrides=if ($observed) { [int]$counts["$id|1129"] } else { $null }
        }
    })
    [pscustomobject]@{
        CatalogCount=$script:DefenderAsrRules.Count;Rules=$rows;Reported=$reported.ToArray()
        AssignmentState=$assignmentState;MissingIds=$missing;ExtraActions=[math]::Max(0,$actions.Count-$ids.Count)
        MissingActions=[math]::Max(0,$ids.Count-$actions.Count);RuleExceptions=$perRule.ToArray()
        ExceptionState=$state;ExceptionValues=$values.Count;ExceptionIds=$exceptionIds.Count;InvalidExceptions=$invalid
        EventsCollected=$observed;EventsLimited=[bool]$Limited
    }
}

# Summarise observations without making a compliance decision. Client and
# server baselines can differ and co-management cannot be inferred here.
function Get-DefenderReadiness {
    param($Status,$Preferences,$Management,$Os,[object[]]$Services)
    $type=Get-Prop $Os ProductType
    $build=Get-Prop $Os BuildNumber
    $platform=if ($type -in 2,3) { 'Windows Server' }
        elseif ($type -eq 1 -and [string]$build -match '^\d{5,6}$' -and [int]$build -ge 22000) { 'Windows 11 client' }
        elseif ($type -eq 1 -and [string]$build -match '^\d{5,6}$' -and [int]$build -ge 10240) { 'Windows 10 client' }
        else { 'Unknown' }
    $checks=[Collections.Generic.List[object]]::new()
    function Add-Readiness([string]$Area,[string]$State,[string]$Observed,[string]$Source,[string]$Next) {
        $checks.Add([pscustomobject]@{Area=$Area;State=$State;Observation=$Observed;Source=$Source;NextStep=$Next})
    }
    $hints=@(foreach ($s in $Services) {
        switch ($s.Name) {
            'CcmExec' { 'Configuration Manager client' }
            'IntuneManagementExtension' { 'Intune Management Extension' }
        }
    })
    $mode=Get-Prop $Status AMRunningMode
    $rt=Get-Prop $Status RealTimeProtectionEnabled
    $disable=Get-Prop $Preferences DisableRealtimeMonitoring
    $rtState=if ($mode -in 'Passive','Passive mode','EDR Block Mode','SxS Passive Mode') { 'Context' }
        elseif ($mode -ne 'Normal' -or $rt -isnot [bool]) { 'Unknown' }
        elseif (-not $rt -or ($disable -is [bool] -and $disable)) { 'Review' }
        else { 'Reported' }
    $rtNote=if ($rt -is [bool]) { "Runtime $rt" } else { 'Runtime unavailable' }
    if ($mode) { $rtNote+=" | $mode" }
    if ($disable -is [bool]) { $rtNote+=" | DisableRealtimeMonitoring $disable" }
    Add-Readiness 'Real-time protection' $rtState $rtNote 'Status and preferences' 'Confirm the intended primary antivirus provider and compare its runtime state with policy.'
    $old=Get-Prop $Status DefenderSignaturesOutOfDate
    $age=Get-Prop $Status AntivirusSignatureAge
    $ageText=if ($null -ne $age -and [string]$age -match '^\d{1,5}$' -and [long]$age -lt 65535) { "Age in days $age" } else { 'Age unknown' }
    $updateState=if ($old -isnot [bool]) { 'Unknown' } elseif ($old) { 'Review' } else { 'Reported' }
    if ($old -is [bool]) { $ageText+=" | Out of date $old" }
    Add-Readiness 'Security intelligence' $updateState $ageText 'Computer status' 'Check the platform, engine and intelligence versions against the approved update channel. Look for later successes after a failure.'
    $tamper=Get-Prop $Status IsTamperProtected
    $tamperState=if ($tamper -isnot [bool]) { 'Unknown' } elseif ($tamper) { 'Reported' } else { 'Review' }
    $tamperText=if ($tamper -is [bool]) { "Protected $tamper" } else { 'No runtime value' }
    Add-Readiness 'Tamper protection' $tamperState $tamperText 'Computer status' 'Check the intended protection policy. This flag alone cannot establish which exclusions are managed.'
    $quick=Get-Prop $Status QuickScanOverdue
    $full=Get-Prop $Status FullScanOverdue
    $scanState=if (($quick -is [bool] -and $quick) -or ($full -is [bool] -and $full)) { 'Review' }
        elseif ($quick -is [bool] -and $full -is [bool]) { 'Reported' } else { 'Unknown' }
    $scanNote=@(if ($quick -is [bool]) { "Quick scan overdue $quick" };if ($full -is [bool]) { "Full scan overdue $full" })
    if (-not $scanNote.Count) { $scanNote=@('No overdue flags reported') }
    Add-Readiness 'Scheduled scans' $scanState ($scanNote -join ' | ') 'Computer status' 'Compare recent scan events with the planned schedule and maintenance window for this device class.'
    $sense=@($Services | Where-Object Name -eq 'Sense')
    $onboard=Get-Prop $Management OnboardingState
    $observed=if ($sense.Count -and $sense[0].State) { [string]$sense[0].State } else { 'Unavailable' }
    $sensorState=if ($onboard -eq 1 -and $observed -eq 'Running') { 'Reported' }
        elseif ($onboard -eq 1 -and $observed -eq 'Stopped') { 'Review' }
        elseif ($null -ne $onboard -or $sense.Count) { 'Context' } else { 'Unknown' }
    $sensorNote="Sense $observed"
    if ($null -ne $onboard) { $sensorNote+=" | Onboarding marker $onboard" }
    Add-Readiness 'Sensor' $sensorState $sensorNote 'Service and registry' 'Verify recent device reporting in the authorised console. Local markers alone cannot prove connectivity or tenant assignment.'
    $route=switch ($platform) {
        'Windows Server' { 'Use the server baseline and change window. Confirm the responsible management service before interpreting client-only rules.' }
        'Windows 10 client' { 'Check the assigned Windows 10 collection and management workload. Confirm whether Configuration Manager or another service owns each setting.' }
        'Windows 11 client' { 'Check assigned Windows 11 profiles and workload ownership in the management console. Compare per-setting sources with the support snapshot.' }
        default { 'Confirm the OS role and assigned baseline before assessing policy.' }
    }
    [pscustomobject]@{
        Platform=$platform;Build=$build;SourceHints=$hints;PolicyOwner='Unconfirmed';Guidance=$route
        Checks=$checks.ToArray();ReviewCount=@($checks | Where-Object State -eq 'Review').Count
        UnknownCount=@($checks | Where-Object State -eq 'Unknown').Count
    }
}
