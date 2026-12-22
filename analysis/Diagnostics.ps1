. (Join-Path $PSScriptRoot 'Detections.ps1')
. (Join-Path $PSScriptRoot 'EventAnalysis.ps1')
. (Join-Path $PSScriptRoot 'MitigationActivity.ps1')
. (Join-Path $PSScriptRoot 'Readiness.ps1')

function Get-ReportedPreferenceList($Preferences,[string]$Name) {
    $items=Get-ConfigurationSection $Preferences $Name
    if ($null -eq $items) { return $null }
    foreach ($value in $items) {
        # An 'N/A: ...' placeholder means the list is hidden, not listed.
        if ($value -isnot [string] -or -not $value.Trim() -or $value -match '^\s*N/A:') { return $null }
    }
    return ,@($items)
}

function Get-DefenderExclusionDiscovery([string]$Source,$Lists,$Preferences,$CabSections,$Evidence) {
    $result=[ordered]@{Source=$Source;ListSources=[ordered]@{}}
    # Hidden preference lists, CAB extraction status and per-list CAB status.
    if ($Evidence -and $Evidence.Count) { $result.Evidence=$Evidence }
    $preference=@{Paths='ExclusionPath';Processes='ExclusionProcess';Extensions='ExclusionExtension';IpAddresses='ExclusionIpAddress'}
    foreach ($key in 'Paths','Processes','Extensions','IpAddresses') {
        $origin=$Source
        $list=Get-ConfigurationSection $Lists $key
        if ($key -eq 'IpAddresses' -or $Source -eq 'Get-MpPreference') {
            # IP exclusions always come from the preference object, including
            # when the other lists came from a registry or log fallback.
            $observed=Get-ReportedPreferenceList $Preferences $preference[$key]
            if ($null -eq $Lists -or $key -eq 'IpAddresses' -or $null -eq $observed) { $list=$observed }
            $origin='Get-MpPreference'
        } elseif ($Source -eq 'CAB-MpRegistry.txt') {
            $section=Get-Prop $CabSections $key
            if ($section -and $section.Status -eq 'Reported') { $origin=$Source+' / '+$section.Stores }
            else { $origin=$null }
        } elseif ($Source -in 'none','CAB-MPLog') { $origin=$null }
        elseif ((Get-ConfigurationSection (Get-ConfigurationSection (Get-ConfigurationSection $Evidence 'RegistryLists') $Source) $key) -eq 'Unreadable') { $list=$null }
        if ($null -eq $list) { $origin=$null }
        $result[$key]=$list
        $result.ListSources[$key]=$origin
    }
    $result
}

function Get-EndpointPreferenceLists($Preferences) {
    $reported=0
    $folders=@(foreach ($slot in 'DefaultProtectedFolders','ProtectedFolders','AllowedApplications') {
        $items=Get-ReportedPreferenceList $Preferences ('ControlledFolderAccess'+$slot)
        if ($null -eq $items) { continue }
        $reported++
        foreach ($v in $items) { [pscustomobject]@{Kind=$slot;Value=$v} }
    })
    [pscustomobject]@{
        ASRExceptions=Get-ReportedPreferenceList $Preferences 'AttackSurfaceReductionOnlyExclusions'
        ControlledFolders=$folders
        ControlledFolderState=if ($reported -eq 3) {'Aligned'} elseif ($reported) {'Partial'} else {'Not reported'}
    }
}

function Select-DefenderFields {
    param($Source,[string[]]$Names)
    $picked=[ordered]@{}
    foreach ($name in $Names) {
        $value=Get-Prop $Source $name
        if ($value -is [datetime]) { $value=$value.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture) }
        if ($null -ne $value) { $picked[$name]=$value }
    }
    [pscustomobject]$picked
}

function Get-DefenderEndpointEvidence {
    param($Status,$Preferences,[switch]$Detailed,[ValidateRange(1,500)][int]$Limit=50,$FirewallEvidence,[switch]$FullFirewallPolicy)
    $available=Select-DefenderFields $Status @(
        'AMProductVersion','AMEngineVersion','AMServiceVersion','AMRunningMode','AMServiceEnabled','AntivirusEnabled',
        'AntispywareEnabled','NISEnabled','NISEngineVersion','NISSignatureVersion','AntivirusSignatureVersion',
        'AntispywareSignatureVersion','AntivirusSignatureAge','AntivirusSignatureLastUpdated','DefenderSignaturesOutOfDate',
        'IsVirtualMachine','RealTimeProtectionEnabled','OnAccessProtectionEnabled','BehaviorMonitorEnabled','IoavProtectionEnabled',
        'IsTamperProtected','TamperProtectionSource','FullScanAge','FullScanStartTime','FullScanEndTime','QuickScanAge',
        'QuickScanStartTime','QuickScanEndTime','QuickScanOverdue','FullScanOverdue','ComputerState','TroubleShootingMode'
    )
    $options=Select-DefenderFields $Preferences @(
        'MAPSReporting','CloudBlockLevel','CloudExtendedTimeout','DisableBlockAtFirstSeen','PUAProtection',
        'QuarantinePurgeItemsAfterDelay','EnableFileHashComputation','EnableNetworkProtection','EnableControlledFolderAccess',
        'DisableLocalAdminMerge','DisableScriptScanning','SignatureFallbackOrder','SignatureUpdateInterval','ScanAvgCPULoadFactor',
        'DisableIOAVProtection','DisableBehaviorMonitoring','DisableRealtimeMonitoring','DeviceControlEnabled'
    )
    $asr=Get-DefenderAsrEvidence -Preferences $Preferences -IncludeEntries:$Detailed
    $result=[ordered]@{
        Status=$available;Preferences=$options;ASR=$asr.Reported;ASRReview=$asr;Detailed=[bool]$Detailed
        Readiness=Get-DefenderReadiness $Status $Preferences @{} @{} @()
    }
    if (-not $Detailed) { return [pscustomobject]$result }
    $missing=[Collections.Generic.List[string]]::new()
    $result.Proxy=Select-DefenderFields $Preferences @('ProxyServer','ProxyPacUrl','ProxyBypass','ForceUseProxyOnly')
    $lists=Get-EndpointPreferenceLists $Preferences
    $result.ASRExceptions=$lists.ASRExceptions
    $result.ControlledFolders=$lists.ControlledFolders
    $result.ControlledFolderState=$lists.ControlledFolderState
    $result.Management=[ordered]@{}
    $paths=@{
        OnboardingState='HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
        TPExclusions='HKLM:\SOFTWARE\Microsoft\Windows Defender\Features'
        DisableLocalAdminMerge='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        HideExclusionsFromLocalAdmins='HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        ManagedDefenderProductType='HKLM:\SOFTWARE\Microsoft\Windows Defender'
        EnrollmentStatus='HKLM:\SOFTWARE\Microsoft\Windows Defender'
    }
    foreach ($name in $paths.Keys) {
        try { $result.Management[$name]=Get-ItemPropertyValue -LiteralPath $paths[$name] -Name $name -ErrorAction Stop }
        catch { $result.Management[$name]=$null }
    }
    $os=$null
    try {
        $os=Get-CimInstance -ClassName Win32_OperatingSystem -Property BuildNumber,ProductType,OSArchitecture -ErrorAction Stop
        $result.OperatingSystem=Select-DefenderFields $os @('BuildNumber','ProductType','OSArchitecture')
    } catch { $missing.Add('Operating system role') }
    $result.Services=@(foreach ($service in (Get-Service -Name WinDefend,Sense,WdNisSvc,SecurityHealthService,wscsvc,CcmExec,IntuneManagementExtension -ErrorAction SilentlyContinue)) {
        [pscustomobject]@{Name=$service.Name;State=[string]$service.Status;StartType=[string](Get-Prop $service StartType)}
    })
    $result.Readiness=Get-DefenderReadiness $Status $Preferences $result.Management $os $result.Services
    try {
        $selected=Read-DefenderActivity -ThreatLimit $Limit -EventLimit $Limit
        $result.Detections=$selected.Detections
        $result.Activity=Get-DefenderEventAnalysis -Rows $selected.Rows -Truncated:$selected.Limited -Rejected $selected.Rejected -Selections $selected.Selections
        $result.ASRReview=Get-DefenderAsrEvidence -Preferences $Preferences -Events $result.Activity.Events -Limited:$result.Activity.Limited -IncludeEntries
    } catch { $missing.Add('Defender detection and activity events') }
    $slices=@(foreach ($mode in 'KernelMode','UserMode') {
        $selection=Read-MitigationEvents -Log "Microsoft-Windows-Security-Mitigations/$mode" -Limit $Limit
        if ($selection.Selection.Unavailable) { $missing.Add($mode) }
        $selection
    })
    $result.MitigationActivity=Get-MitigationEventReview $slices
    $channels=[ordered]@{
        Antivirus='Microsoft-Windows-Windows Defender/Operational'
        Sense='Microsoft-Windows-SENSE/Operational'
        Win32k='Microsoft-Windows-Win32k/Operational'
        DLP='Microsoft-Windows-EDP-Audit-Regular/Admin'
    }
    $result.Events=@(foreach ($entry in $result.MitigationActivity.Rows) {
        [pscustomobject]@{Source=$entry.Channel.Replace('Mode','');Area='Exploit protection';Id=$entry.Id;Level=$null
            When=([datetimeoffset]$entry.Timestamp).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture)
            Message=$entry.Mitigation+' - '+$entry.Outcome}
    }
    foreach ($key in $channels.Keys) {
        try {
            foreach ($e in (Get-WinEvent -LogName $channels[$key] -MaxEvents $Limit -ErrorAction Stop)) {
                $area=switch ($e.Id) {
                    1121 {'ASR'} 1122 {'ASR'} 1129 {'ASR'} 1123 {'Controlled folder access'} 1124 {'Controlled folder access'}
                    5007 {'Configuration'} default {$key}
                }
                # SENSE text can hold sensor IDs and URLs. EDP audit text records
                # which user opened which data. Keep the event, not the text.
                $text=if ($key -in 'Sense','DLP') { 'Message text is not collected for this channel.' } else { [string]$e.Message }
                [pscustomobject]@{Source=$key; Area=$area; Id=$e.Id; Level=$e.LevelDisplayName
                    When=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture); Message=$text}
            }
        } catch { $missing.Add($key) }
    })
    try {
        $result.Firewall=@(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogAllowed,LogBlocked,LogFileName)
    } catch { $missing.Add('Firewall profiles') }
    if (-not $FullFirewallPolicy) {
        try {
            $rules=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop | Select-Object -First ($Limit+1))
            $result.FirewallRulesTruncated=$rules.Count -gt $Limit
            $result.FirewallRules=@(foreach ($rule in ($rules | Select-Object -First $Limit)) {
                $port=$rule | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
                $app=$rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
                [pscustomobject]@{Name=$rule.DisplayName; Direction=[string]$rule.Direction; Enabled=[string]$rule.Enabled
                    Action=[string]$rule.Action; Profile=[string]$rule.Profile; Protocol=Get-Prop $port 'Protocol'
                    LocalPort=Get-Prop $port 'LocalPort'; RemotePort=Get-Prop $port 'RemotePort'; Program=Get-Prop $app 'Program'}
            })
        } catch { $missing.Add('Firewall rules') }
    }
    try {
        $preview=if ($FirewallEvidence) {
            Get-DefenderFirewallPreview -FirewallEvidence $FirewallEvidence -Limit $Limit
        } else {
            $path=Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
            Get-DefenderFirewallPreview -Path $path -Limit $Limit
        }
        $result.FirewallLog=$preview.Rows.ToArray()
        $result.FirewallLogTruncated=$preview.Truncated
        $result.FirewallLogGaps=$preview.Gaps
        if (-not $result.FirewallLog.Count) { $missing.Add('Firewall log') }
    } catch {
        if ($FirewallEvidence) {throw}
        $missing.Add('Firewall log')
    }
    $result.UnavailableOrEmpty=$missing.ToArray()
    [pscustomobject]$result
}

function Export-MsDefenderDiagnostics {
    <#
    .SYNOPSIS
        Snapshot the local endpoint without starting ETW or altering settings.
        Optionally include policy metadata from an existing Purview PowerShell session.
    .PARAMETER Detailed
        Add recent events, proxy settings and firewall details. SENSE and EDP
        audit events keep the ID, level and time without their message. The
        report is private evidence: OutputPath must be outside the checkout and cloud sync folders.
    .PARAMETER IncludeFirewallRules
        Read the local active and persistent rule stores with their port,
        program, address, service and interface conditions. No settings change.
    .PARAMETER IncludeFirewallLog
        Read existing local firewall logs referenced by the active policy store.
        This does not enable logging. Save private reports outside the checkout.
    .PARAMETER IncludeMitigations
        Save the Windows mitigation XML beside the report and project its
        system and per-application flags. Treat both as private evidence.
    .PARAMETER VersionReference
        Embed a previously read release reference. This option makes no network requests.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputPath,[switch]$Detailed,[ValidateRange(1,500)][int]$Limit=50,
        [switch]$IncludePurview,[switch]$IncludeMitigations,[switch]$IncludeFirewallLog,[switch]$IncludeFirewallRules,[ValidateNotNull()]$VersionReference)
    if ($PSBoundParameters.ContainsKey('VersionReference')) { Assert-DefenderVersionReference $VersionReference }
    $additional=@{}
    # Detailed evidence carries firewall rows, rule programs, proxy settings and raw event text.
    $private=$Detailed -or $IncludeFirewallLog -or $IncludeFirewallRules
    if ($private) {
        $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
        if ($IncludeFirewallRules) {
            $additional.FullFirewallPolicy=$true
            $policy=Get-DefenderFirewallPolicy
        }
        if ($IncludeFirewallLog) { $additional.FirewallEvidence=Get-DefenderFirewallEvidence $null $true }
        $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot
    }
    $status=Get-MpComputerStatus -ErrorAction Stop
    $prefs=Get-MpPreference -ErrorAction Stop
    $evidence=Get-DefenderEndpointEvidence -Status $status -Preferences $prefs -Detailed:$Detailed -Limit $Limit @additional
    if ($IncludeMitigations) {
        $folder=[IO.Directory]::CreateDirectory($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
        $file=Join-Path $folder.FullName ('MitigationPolicies-'+[guid]::NewGuid().ToString('N')+'.xml')
        Get-ProcessMitigation -RegistryConfigFilePath $file -ErrorAction Stop | Out-Null
        $evidence | Add-Member NoteProperty MitigationPolicy (Read-DefenderMitigationPolicy -Path $file)
    }
    if ($IncludePurview) {
        $policies=@(Get-DlpCompliancePolicy -ErrorAction Stop | Select-Object Name,Mode,Enabled,Workload,WhenChangedUTC)
        $rules=@(Get-DlpComplianceRule -ErrorAction Stop | Select-Object Name,Policy,Disabled,Mode,Workload,BlockAccess,EndpointDlpRestriction)
        $evidence | Add-Member NoteProperty Purview ([pscustomobject]@{Policies=$policies;Rules=$rules})
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;ModuleVersion=Get-DefenderModuleVersion;Kind='Diagnostics';ComputerName=[Environment]::MachineName
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture);RealTimeProtection=Get-Prop $status 'RealTimeProtectionEnabled'}
        PerformanceImpactTable=@()
        ExclusionDiscovery=Get-DefenderExclusionDiscovery 'Get-MpPreference' $null $prefs $null
        Endpoint=$evidence
    }
    if ($PSBoundParameters.ContainsKey('VersionReference')) { Add-DefenderVersionReference $report $VersionReference }
    if ($IncludeFirewallLog) {
        $report.ReportMetadata | Add-Member NoteProperty FirewallOrigin 'Active profiles'
        $report | Add-Member NoteProperty FirewallLog $additional.FirewallEvidence
    }
    if ($IncludeFirewallRules) {
        $report.ReportMetadata | Add-Member NoteProperty FirewallRules 'Local stores'
        $report | Add-Member NoteProperty FirewallPolicy $policy
    }
    if ($private) { $OutputPath=Resolve-ValidationOutput $OutputPath $script:RepositoryRoot }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Diagnostics' -Compact:$private -PrivateOutput:$private
}
