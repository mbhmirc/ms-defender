. (Join-Path $PSScriptRoot 'Detections.ps1')
. (Join-Path $PSScriptRoot 'EventAnalysis.ps1')

function Select-DefenderFields {
    param($Source,[string[]]$Names)
    $picked=[ordered]@{}
    foreach ($name in $Names) {
        $value=Get-Prop $Source $name
        if ($value -is [datetime]) { $value=$value.ToString('yyyy-MM-dd HH:mm:ss') }
        if ($null -ne $value) { $picked[$name]=$value }
    }
    [pscustomobject]$picked
}

function Get-DefenderEndpointEvidence {
    param($Status,$Preferences,[switch]$Detailed,[ValidateRange(1,500)][int]$Limit=50)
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
    $rules=@(Get-Prop $Preferences 'AttackSurfaceReductionRules_Ids' | Where-Object { $_ })
    $actions=@(Get-Prop $Preferences 'AttackSurfaceReductionRules_Actions')
    $asr=@(for ($i=0;$i -lt $rules.Count;$i++) {
        $setting=if ($i -lt $actions.Count) { [string]$actions[$i] }
        $label=switch ([string]$setting) {
            '0' {'Disabled'} '1' {'Block'} '2' {'Audit'} '6' {'Warn'} default {'Unknown'}
        }
        [pscustomobject]@{RuleId=$rules[$i];Action=$label}
    })
    $result=[ordered]@{Status=$available; Preferences=$options; ASR=$asr; Detailed=[bool]$Detailed}
    if (-not $Detailed) { return [pscustomobject]$result }
    $missing=[Collections.Generic.List[string]]::new()
    $result.Proxy=Select-DefenderFields $Preferences @('ProxyServer','ProxyPacUrl','ProxyBypass','ForceUseProxyOnly')
    $result.ASRExceptions=@(Get-Prop $Preferences 'AttackSurfaceReductionOnlyExclusions' | Where-Object { $_ })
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
    try {
        $selected=Read-DefenderActivity -ThreatLimit $Limit -EventLimit $Limit
        $result.Detections=$selected.Detections
        $result.Activity=Get-DefenderEventAnalysis -Rows $selected.Rows -Truncated:$selected.Limited -Rejected $selected.Rejected
    } catch { $missing.Add('Defender detection and activity events') }
    $channels=[ordered]@{
        Antivirus='Microsoft-Windows-Windows Defender/Operational'
        Sense='Microsoft-Windows-SENSE/Operational'
        Kernel='Microsoft-Windows-Security-Mitigations/KernelMode'
        User='Microsoft-Windows-Security-Mitigations/UserMode'
        Win32k='Microsoft-Windows-Win32k/Operational'
        DLP='Microsoft-Windows-EDP-Audit-Regular/Admin'
    }
    $result.Events=@(foreach ($key in $channels.Keys) {
        try {
            foreach ($e in (Get-WinEvent -LogName $channels[$key] -MaxEvents $Limit -ErrorAction Stop)) {
                $area=switch ($e.Id) {
                    1121 {'ASR'} 1122 {'ASR'} 1123 {'Controlled folder access'} 1124 {'Controlled folder access'}
                    5007 {'Configuration'} default {$key}
                }
                [pscustomobject]@{Source=$key; Area=$area; Id=$e.Id; Level=$e.LevelDisplayName
                    When=$e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'); Message=[string]$e.Message}
            }
        } catch { $missing.Add($key) }
    })
    try {
        $result.Firewall=@(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction,LogAllowed,LogBlocked,LogFileName)
    } catch { $missing.Add('Firewall profiles') }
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
    try {
        $firewallLog=Join-Path $env:SystemRoot 'System32\LogFiles\Firewall\pfirewall.log'
        $result.FirewallLog=@(Get-Content -LiteralPath $firewallLog -Tail $Limit -ErrorAction Stop | Where-Object { $_ -notmatch '^#' } | ForEach-Object {
            $p=$_ -split '\s+'
            if ($p.Count -ge 8) { [pscustomobject]@{Time=$p[0]+' '+$p[1];Action=$p[2];Protocol=$p[3];Source=$p[4];Destination=$p[5];SourcePort=$p[6];DestinationPort=$p[7]} }
        })
    } catch { $missing.Add('Firewall log') }
    $result.UnavailableOrEmpty=$missing.ToArray()
    [pscustomobject]$result
}

function Export-MsDefenderDiagnostics {
    <#
    .SYNOPSIS
        Snapshot the local endpoint without starting ETW or altering settings.
        Optionally include policy metadata from an existing Purview PowerShell session.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$OutputPath,[switch]$Detailed,[ValidateRange(1,500)][int]$Limit=50,[switch]$IncludePurview)
    $status=Get-MpComputerStatus -ErrorAction Stop
    $prefs=Get-MpPreference -ErrorAction Stop
    $evidence=Get-DefenderEndpointEvidence -Status $status -Preferences $prefs -Detailed:$Detailed -Limit $Limit
    if ($IncludePurview) {
        $policies=@(Get-DlpCompliancePolicy -ErrorAction Stop | Select-Object Name,Mode,Enabled,Workload,WhenChangedUTC)
        $rules=@(Get-DlpComplianceRule -ErrorAction Stop | Select-Object Name,Policy,Disabled,Mode,Workload,BlockAccess,EndpointDlpRestriction)
        $evidence | Add-Member NoteProperty Purview ([pscustomobject]@{Policies=$policies;Rules=$rules})
    }
    $report=[pscustomobject]@{
        ReportMetadata=[pscustomobject]@{SchemaVersion=3;Kind='Diagnostics';ComputerName=[Environment]::MachineName
            GeneratedAt=(Get-Date).ToString('yyyy-MM-dd HH:mm:ss');RealTimeProtection=Get-Prop $status 'RealTimeProtectionEnabled'}
        PerformanceImpactTable=@()
        ExclusionDiscovery=@{Source='Get-MpPreference'; Paths=@(Get-Prop $prefs ExclusionPath)
            Processes=@(Get-Prop $prefs ExclusionProcess); Extensions=@(Get-Prop $prefs ExclusionExtension); IpAddresses=@(Get-Prop $prefs ExclusionIpAddress)}
        Endpoint=$evidence
    }
    Save-DefenderReport $report $OutputPath 'DefenderPerf_Diagnostics'
}
