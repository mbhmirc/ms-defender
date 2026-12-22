#Requires -Version 5.1
# Rule posture is read-only. Report omissions and inconsistent arrays explicitly.
[CmdletBinding()]
param([string]$OutputRoot)
$ErrorActionPreference='Stop'
if (-not $OutputRoot) { $OutputRoot=Join-Path $PSScriptRoot 'results/insights' }
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
& (Get-Module MSDefender) {
    param([string]$Root)
    $checks=[Collections.Generic.List[string]]::new()
    function Confirm-Posture([bool]$Pass,[string]$Test) {
        if (-not $Pass) {throw "Endpoint review failed for $Test"}
        $checks.Add($Test)
    }
    $office='d4f940ab-401b-4efc-aadc-ad5f3c50688a'
    $driver='56a863a9-875e-4185-98a7-b882c64b5ce5'
    $wmi='e6db77e5-3df2-4cf1-b95a-636979351e5b'
    $custom='aedce9f4-a3ef-4aa3-93f6-2bf66fd989db'
    $prefs=@{
        AttackSurfaceReductionRules_Actions=@(2,1,6,0)
        AttackSurfaceReductionOnlyExclusions=@('D:\Lab\global')
        AttackSurfaceReductionRules_RuleSpecificExclusions_Id=@($office,$office,$driver)
        AttackSurfaceReductionRules_RuleSpecificExclusions=@('D:\Lab\per-rule','D:\Lab\backup','D:\Lab\single')
        EnableControlledFolderAccess=2;ControlledFolderAccessDefaultProtectedFolders=@('D:\Default')
        ControlledFolderAccessProtectedFolders=@('D:\Lab\protected');ControlledFolderAccessAllowedApplications=@('D:\Tools\test.exe')
        DisableRealtimeMonitoring=$false;DisableLocalAdminMerge=$true
    }
    $prefs.AttackSurfaceReductionRules_Ids=@(('{'+$office.ToUpperInvariant()+'}'),$driver,$wmi,$custom)
    $events=@(@{Id=1121;RuleId=$office},@{Id=1122;RuleId=$office},@{Id=1129;RuleId=$wmi},@{Id=1123;RuleId=$wmi})
    $data=Get-DefenderAsrEvidence -Preferences $prefs -Events $events -IncludeEntries
    Confirm-Posture ($data.CatalogCount -eq 19 -and $data.Rules.Count -eq 20 -and $data.Reported.Count -eq 4) '19 reference rules plus unknown configured GUID'
    $row=$data.Rules | Where-Object RuleId -eq $office
    Confirm-Posture ($row.Rule -match 'Office' -and $row.Action -eq 'Audit' -and $row.ExceptionRows -eq 2) 'canonical GUID with exact rule exception linkage'
    Confirm-Posture ($row.Blocked -eq 1 -and $row.Audited -eq 1 -and $row.Overrides -eq 0) 'reported mode and historical events stay separate'
    Confirm-Posture (($data.Rules | Where-Object RuleId -eq $wmi).Overrides -eq 1) 'warn override event and unrelated area'
    Confirm-Posture (($data.Rules | Where-Object RuleId -eq $custom).Action -eq 'Disabled') 'explicit disabled mode preserved'
    Confirm-Posture (@($data.Rules | Where-Object Action -eq 'Not reported').Count -eq 16) 'no inference from absent rules'
    Confirm-Posture ($data.RuleExceptions.Count -eq 3 -and $data.RuleExceptions[0].Value -eq 'D:\Lab\per-rule' -and ($data | ConvertTo-Json -Depth 10) -notmatch 'global') 'global exceptions never assigned to a rule'
    $light=Get-DefenderAsrEvidence -Preferences $prefs
    Confirm-Posture ($null -eq $light.Rules[0].Blocked -and ($light | ConvertTo-Json -Depth 10) -notmatch 'Lab|per-rule') 'no path values or invented zero activity in basic snapshot'
    $inconsistent=$prefs.Clone()
    $inconsistent.AttackSurfaceReductionRules_Ids=@($office,'',$driver,$custom,$office)
    $inconsistent.AttackSurfaceReductionRules_Actions=@(1,2,6,8,2,1)
    $inconsistent.AttackSurfaceReductionRules_RuleSpecificExclusions_Id=@($office,$driver)
    $snapshot=Get-DefenderAsrEvidence $inconsistent -IncludeEntries
    Confirm-Posture (($snapshot.Rules | Where-Object RuleId -eq $driver).Action -eq 'Warn') 'blank identifier does not shift later actions'
    Confirm-Posture (($snapshot.Rules | Where-Object RuleId -eq $office).Action -eq 'Conflicting') 'contradictory duplicate assignments'
    $unset=Get-DefenderAsrEvidence @{AttackSurfaceReductionRules_Ids=@($office);AttackSurfaceReductionRules_Actions=@(5)}
    Confirm-Posture ($unset.Reported[0].Action -eq 'Not configured' -and ($unset.Rules | Where-Object RuleId -eq $office).Action -eq 'Not configured') 'action 5 is an explicit not configured state'
    Confirm-Posture (($snapshot.Rules | Where-Object RuleId -eq $custom).Action -eq 'Unknown' -and $snapshot.MissingIds -eq 1 -and $snapshot.ExtraActions -eq 1) 'invalid mode and unmatched arrays'
    Confirm-Posture ($snapshot.RuleExceptions.Count -eq 0 -and $snapshot.ExceptionState -eq 'Length mismatch' -and $snapshot.ExceptionValues -eq 3 -and $null -eq $snapshot.Rules[0].ExceptionRows) 'unequal exclusion lists never paired'
    $explicit=Get-DefenderAsrEvidence @{AttackSurfaceReductionRules_RuleSpecificExclusions_Id=@();AttackSurfaceReductionRules_RuleSpecificExclusions=@()} -IncludeEntries
    Confirm-Posture ($explicit.ExceptionState -eq 'Aligned' -and $explicit.ExceptionValues -eq 0 -and $explicit.Rules[0].ExceptionRows -eq 0) 'two observed empty lists'
    $one=Get-DefenderAsrEvidence @{AttackSurfaceReductionRules_RuleSpecificExclusions=@()} -IncludeEntries
    Confirm-Posture ($one.ExceptionState -eq 'Not reported') 'missing exception IDs'
    $empty=Get-DefenderAsrEvidence @{}
    Confirm-Posture ($empty.Rules.Count -eq 19 -and $empty.Reported.Count -eq 0 -and $empty.ExceptionState -eq 'Not reported') 'absent preferences'
    $status=@{AMRunningMode='Normal';AMServiceEnabled=$true;AntivirusEnabled=$true;RealTimeProtectionEnabled=$true
        IsTamperProtected=$true;DefenderSignaturesOutOfDate=$false;AntivirusSignatureAge=0;QuickScanOverdue=$false;FullScanOverdue=$false}
    $windows=@{ProductType=1;BuildNumber='26100';OSArchitecture='64-bit'}
    $service=@(@{Name='Sense';State='Running'},@{Name='CcmExec';State='Running'},@{Name='IntuneManagementExtension';State='Running'})
    $post=Get-DefenderReadiness $status $prefs @{OnboardingState=1} $windows $service
    Confirm-Posture ($post.Platform -eq 'Windows 11 client' -and $post.SourceHints.Count -eq 2 -and $post.PolicyOwner -eq 'Unconfirmed') 'coexisting agents do not establish ownership'
    Confirm-Posture (($post.Checks | Where-Object Area -eq 'Real-time protection').State -eq 'Reported') 'explicit active runtime'
    Confirm-Posture (($post.Checks | Where-Object Area -eq 'Sensor').State -eq 'Reported') 'sensor plus onboarding marker'
    $post10=Get-DefenderReadiness $status $prefs @{} @{ProductType=1;BuildNumber=19045} @()
    Confirm-Posture ($post10.Platform -eq 'Windows 10 client' -and ($post10.Checks | Where-Object Area -eq 'Sensor').State -eq 'Unknown') 'separate Windows 10 scope'
    $server=Get-DefenderReadiness @{AMRunningMode='Passive mode';RealTimeProtectionEnabled=$false} @{} @{} @{ProductType=3;BuildNumber=26100} @()
    Confirm-Posture ($server.Platform -eq 'Windows Server' -and ($server.Checks | Where-Object Area -eq 'Real-time protection').State -eq 'Context') 'a Server build cannot imply client policy or a passive-mode failure'
    $unknown=Get-DefenderReadiness @{AMRunningMode='Normal';RealTimeProtectionEnabled='False';AntivirusSignatureAge=4294967295L} @{} @{} @{} @()
    Confirm-Posture ($unknown.Platform -eq 'Unknown' -and @($unknown.Checks | Where-Object State -eq 'Review').Count -eq 0) 'absence and sentinel values do not become alerts'
    $attention=$status.Clone()
    $attention.RealTimeProtectionEnabled=$false
    $attention.DefenderSignaturesOutOfDate=$true
    $check=Get-DefenderReadiness $attention $prefs @{OnboardingState=1} $windows @(@{Name='Sense';State='Stopped'})
    Confirm-Posture (@($check.Checks | Where-Object State -eq 'Review').Count -ge 3) 'primary runtime, sensor and explicit stale-intelligence signals'
    $endpoint=Get-DefenderEndpointEvidence -Status $attention -Preferences $prefs
    Confirm-Posture ($endpoint.ASRReview.Rules.Count -eq 20 -and $endpoint.ASR.Count -eq 4) 'existing configured-only table remains stable'
    $endpoint.ASRReview=$data
    $endpoint.Readiness=$check
    $endpoint.Detailed=$true
    $endpoint | Add-Member NoteProperty ASRExceptions @('D:\Lab\global')
    $endpoint | Add-Member NoteProperty ControlledFolders @([pscustomobject]@{Kind='ProtectedFolders';Value='D:\Lab\protected'})
    $endpoint | Add-Member NoteProperty Services @([pscustomobject]@{Name='Sense';State='Stopped';StartType='Automatic'})
    $report=[pscustomobject]@{
        ReportMetadata=@{Kind='Diagnostics';ComputerName='Example';GeneratedAt='2026-03-15 12:01:00';Demo=$true}
        Endpoint=$endpoint;PerformanceImpactTable=@()
    }
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'readiness.html') -Force | Out-Null
    $endpoint.ASRReview=$snapshot
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'rule-conflicts.html') -Force | Out-Null
    $report.ReportMetadata.RealTimeProtection=$false
    $endpoint.Readiness=$server
    $endpoint.Status.AMRunningMode='Passive mode'
    Write-DefenderDashboard -Reports @($report) -OutputPath (Join-Path $Root 'server-passive.html') -Force | Out-Null
    # Sensor and data-access messages can hold device IDs, URLs and user names.
    # Every Windows read below is replaced with synthetic records.
    & {
        function Get-ItemPropertyValue { throw 'Not available' }
        function Get-CimInstance { throw 'Not available' }
        function Get-Service { }
        function Read-DefenderActivity { throw 'Not available' }
        function Read-MitigationEvents { [pscustomobject]@{Selection=[pscustomobject]@{Unavailable=$false}} }
        function Get-MitigationEventReview { [pscustomobject]@{Rows=@()} }
        function Get-NetFirewallProfile { throw 'Not available' }
        function Get-DefenderFirewallPreview { throw 'Not available' }
        function Get-WinEvent {
            param($LogName,$MaxEvents,$ErrorAction)
            foreach ($id in 5,5,67) {
                [pscustomobject]@{Id=$id;LevelDisplayName='Warning';TimeCreated=[datetime]'2026-03-15T12:00:00'
                    Message="private-text-$LogName https://sensor.example.invalid/device-1"}
            }
        }
        $private=Get-DefenderEndpointEvidence -Status $attention -Preferences $prefs -Detailed -FullFirewallPolicy
        foreach ($source in 'Sense','DLP') {
            $rows=@($private.Events | Where-Object Source -eq $source)
            Confirm-Posture ($rows.Count -eq 3 -and @($rows | Where-Object Id -eq 5).Count -eq 2 -and
                @($rows | Where-Object { $_.Level -ne 'Warning' -or $_.When -ne '2026-03-15 12:00:00' }).Count -eq 0) "$source keeps event ID, level, time and count"
            Confirm-Posture (@($rows | Where-Object { $_.Message -match 'private-text|sensor\.example' }).Count -eq 0) "$source message text is not collected"
        }
        Confirm-Posture (@($private.Events | Where-Object { $_.Source -eq 'Antivirus' -and $_.Message -match 'private-text' }).Count -eq 3) 'Antivirus messages are kept'
    }
    Write-Host "[PASS] $($checks.Count) endpoint modes, rule assignments, event coverage and platform checks."
} $OutputRoot
