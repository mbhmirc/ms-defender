#Requires -Version 5.1
# Exclusion validation bookkeeping with fake probes and a fake sleep.
# Nothing here adds, removes or reads Defender exclusions.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../analysis/ExclusionValidation.ps1')
$checks=[Collections.Generic.List[string]]::new()
function Check-Validation([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Exclusion validation bookkeeping failed for $Name"}
    $checks.Add($Name)
}
$script:slept=[Collections.Generic.List[int]]::new()
$sleep={param($ms) $script:slept.Add($ms)}

# Removal becomes visible on the third probe.
$script:calls=0
$probe={ $script:calls++; if ($script:calls -lt 3) {$true,$false} else {$true,$true} }
$result=Invoke-ExclusionCleanupCheck -Probe $probe -Sleep $sleep
Check-Validation ($result.Verified -eq $true -and $result.Attempts -eq 3 -and $script:calls -eq 3) 'entry disappears on attempt 3'
Check-Validation (($script:slept -join ',') -eq '250,500,1000' -and $result.WaitMs -eq 1750) 'exponential backoff stops once removal is confirmed'

# The entry never disappears: fail closed after the last attempt.
$script:slept.Clear()
$script:calls=0
$result=Invoke-ExclusionCleanupCheck -Probe { $script:calls++; $false } -Sleep $sleep
Check-Validation ($result.Verified -eq $false -and $result.Attempts -eq 5 -and $script:calls -eq 5) 'still visible after the last attempt fails closed'
Check-Validation (($script:slept -join ',') -eq '250,500,1000,2000,4000' -and $result.WaitMs -eq 7750) 'bounded total wait'

# No probe could run: unverified rather than verified or failed, and no retry.
$script:slept.Clear()
$result=Invoke-ExclusionCleanupCheck -Probe { } -Sleep $sleep
Check-Validation ($null -eq $result.Verified -and $result.Attempts -eq 1 -and $script:slept.Count -eq 1) 'no available probe leaves cleanup unverified'
$result=Invoke-ExclusionCleanupCheck -Probe { $false } -Sleep $sleep -DelaysMs 10,20
Check-Validation ($result.Verified -eq $false -and $result.Attempts -eq 2 -and $result.WaitMs -eq 30) 'custom schedule'

# Earlier sightings are not discarded when later checks go quiet or partial.
$script:calls=0
$result=Invoke-ExclusionCleanupCheck -Probe { $script:calls++; if ($script:calls -eq 1) {$false,$false} } -Sleep $sleep
Check-Validation ($result.Verified -eq $false -and $result.Attempts -eq 5) 'checks unavailable after a sighting still fail closed'
$script:calls=0
$result=Invoke-ExclusionCleanupCheck -Probe { $script:calls++; if ($script:calls -eq 1) {$true,$false} else {$true} } -Sleep $sleep
Check-Validation ($result.Verified -eq $false -and $result.Attempts -eq 5) 'one check cannot clear what two checks were watching'
$script:calls=0
$result=Invoke-ExclusionCleanupCheck -Probe { $script:calls++; if ($script:calls -eq 1) {$true,$false} elseif ($script:calls -eq 2) {$true} else {$true,$true} } -Sleep $sleep
Check-Validation ($result.Verified -eq $true -and $result.Attempts -eq 3) 'partial attempt retries until every check confirms removal'
$script:calls=0
$result=Invoke-ExclusionCleanupCheck -Probe { $script:calls++; if ($script:calls -eq 1) {$false} else {$true} } -Sleep $sleep
Check-Validation ($result.Verified -eq $true -and $result.Attempts -eq 2) 'single check confirms its own sighting'

# Applicable-method scoring.
$details=New-ExclusionValidationDetails -Requested $true
foreach ($key in 'Requested','Executed','TemporaryPath','Results','Evidence','WorkingMethods','TotalMethods','BestMethod','CleanupVerified','SkippedReason',
    'MethodStates','MethodElapsedMs','ApplicableMethods','SkippedMethods','NotApplicableMethods','CleanupVerificationAttempts','CleanupVerificationWaitMs') {
    Check-Validation ($details.Contains($key)) "details field $key"
}
Check-Validation ($details.Requested -eq $true -and $details.Executed -eq $false -and $null -eq $details.CleanupVerified -and $details.CleanupVerificationAttempts -eq 0) 'details defaults'
$states=[ordered]@{'Get-MpPreference'='Found';'Registry'='Found';'GroupPolicy-Registry'='NotApplicable';'CAB-MpRegistry'='Found'}
$elapsed=[ordered]@{'Get-MpPreference'=12;'Registry'=3;'GroupPolicy-Registry'=1;'CAB-MpRegistry'=9000}
$score=Update-ExclusionValidationDetails -Details $details -States $states -ElapsedMs $elapsed
Check-Validation ($score.WorkingMethods -eq 3 -and $score.TotalMethods -eq 3 -and $details.WorkingMethods -eq 3 -and $details.TotalMethods -eq 3) 'GroupPolicy NotApplicable leaves 3/3'
Check-Validation ($details.BestMethod -eq 'Get-MpPreference' -and ($details.NotApplicableMethods -join ',') -eq 'GroupPolicy-Registry' -and @($details.SkippedMethods).Count -eq 0) 'best and not-applicable methods'
Check-Validation ($details.Results['GroupPolicy-Registry'] -is [bool] -and -not $details.Results['GroupPolicy-Registry'] -and $details.Results['CAB-MpRegistry'] -eq $true -and $details.Results.Count -eq 4) 'Results keeps one boolean per method'
Check-Validation ($details.MethodStates['GroupPolicy-Registry'] -eq 'NotApplicable' -and $details.MethodStates.Count -eq 4) 'method states recorded'
Check-Validation ($details.MethodElapsedMs.Count -eq 4 -and $details.MethodElapsedMs['CAB-MpRegistry'] -eq 9000 -and $details.MethodElapsedMs['Registry'] -is [long]) 'per-method elapsed milliseconds'

$details=New-ExclusionValidationDetails -Requested $true
$states=[ordered]@{'Get-MpPreference'='Found';'Registry'='NotFound';'GroupPolicy-Registry'='NotApplicable';'CAB-MpRegistry'='Skipped'}
$score=Update-ExclusionValidationDetails -Details $details -States $states -ElapsedMs @{'Get-MpPreference'=5}
Check-Validation ($score.WorkingMethods -eq 1 -and $score.TotalMethods -eq 2 -and ($details.SkippedMethods -join ',') -eq 'CAB-MpRegistry') 'Skipped is excluded from the denominator'
Check-Validation (($details.ApplicableMethods -join ',') -eq 'Get-MpPreference,Registry' -and $details.Results['CAB-MpRegistry'] -eq $false) 'applicable methods listed'
Check-Validation ($details.MethodElapsedMs.Count -eq 1 -and $details.MethodElapsedMs['Get-MpPreference'] -eq 5) 'elapsed only for timed methods'

$details=New-ExclusionValidationDetails -Requested $true
$score=Update-ExclusionValidationDetails -Details $details -States ([ordered]@{'Registry'='NotFound';'GroupPolicy-Registry'='Found'})
Check-Validation ($score.WorkingMethods -eq 1 -and $score.TotalMethods -eq 2 -and $details.BestMethod -eq 'GroupPolicy-Registry') 'a policy entry that is found counts as applicable'
$score=Update-ExclusionValidationDetails -Details $details -States ([ordered]@{'CAB-MpRegistry'='Skipped'})
Check-Validation ($score.WorkingMethods -eq 0 -and $score.TotalMethods -eq 0 -and $null -eq $details.BestMethod) 'nothing applicable'
$rejected=$false
try { Update-ExclusionValidationDetails -Details $details -States @{Registry='Maybe'} | Out-Null } catch { $rejected=$true }
Check-Validation $rejected 'unknown state rejected'

# The audit uses these helpers instead of counting every probe.
$code=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../defender.ps1'))
Check-Validation ($code.Contains("analysis/ExclusionValidation.ps1") -and $code.Contains('Invoke-ExclusionCleanupCheck') -and
    $code.Contains('Update-ExclusionValidationDetails') -and $code.Contains('New-ExclusionValidationDetails')) 'audit wiring'
Check-Validation (-not $code.Contains('$validationResults.Count') -and -not $code.Contains('Start-Sleep -Seconds 1')) 'audit no longer scores every probe or sleeps once'

# Run the audit's own cleanup and summary block with fake cmdlets and sleep.
$start=$code.IndexOf('# Policy refresh can lag removal')
$stop=$code.IndexOf('if ($workingMethods -gt 0)',$start)
Check-Validation ($start -gt 0 -and $stop -gt $start) 'audit cleanup block located'
$auditBlock=$code.Substring($start,$stop-$start)
function Invoke-AuditCleanup([int]$VisibleFor,[bool]$RemovalFailed,[bool]$RegistryThrows) {
    & {
        param($block,$visibleFor,$removalFailed,$registryThrows)
        $script:prefCalls=0
        $script:auditSleeps=0
        $script:auditWarnings=[Collections.Generic.List[string]]::new()
        function Start-Sleep { param([int]$Milliseconds) $script:auditSleeps+=$Milliseconds }
        function Get-MpPreference { $script:prefCalls++; [pscustomobject]@{ExclusionPath=@(if ($script:prefCalls -le $visibleFor) {'C:\DefenderPerfTest_0000'})+'C:\Other'} }
        function Get-Item { if ($registryThrows) {throw 'registry read denied'}; [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { @('C:\Other') } -PassThru }
        function Write-OK { }; function Write-Warn { $script:auditWarnings.Add("$args") }; function Write-Info { }; function Write-Bad { }
        function Exit-Script([int]$Code) { throw "Exit-Script $Code" }
        $m1Found=$true; $m2Found=$true; $testExclPath='C:\DefenderPerfTest_0000'; $regBase='HKLM:\Fake'
        $validationStates=[ordered]@{'Get-MpPreference'='Found';'Registry'='Found';'GroupPolicy-Registry'='NotApplicable';'CAB-MpRegistry'='Skipped'}
        $validationElapsed=[ordered]@{'Get-MpPreference'=1;'Registry'=2;'GroupPolicy-Registry'=3;'CAB-MpRegistry'=4}
        $validationEvidence=[ordered]@{}
        $exclusionValidationDetails=New-ExclusionValidationDetails $true
        $exited=$null
        try { . ([scriptblock]::Create($block)) 6>$null } catch { if ("$_" -like 'Exit-Script *') {$exited="$_"} else {throw} }
        [pscustomobject]@{Details=$exclusionValidationDetails;Exited=$exited;Calls=$script:prefCalls;Slept=$script:auditSleeps;Total=$(if ($exited) {$null} else {$totalMethods});Warnings=@($script:auditWarnings)}
    } $auditBlock $VisibleFor $RemovalFailed $RegistryThrows
}
$run=Invoke-AuditCleanup -VisibleFor 2
Check-Validation ($null -eq $run.Exited -and $run.Details.CleanupVerified -eq $true -and $run.Details.CleanupVerificationAttempts -eq 3 -and $run.Calls -eq 3) 'audit block passes when the entry disappears on attempt 3'
Check-Validation ($run.Details.CleanupVerificationWaitMs -eq 1750 -and $run.Slept -eq 1750) 'audit block records the total wait'
Check-Validation ($run.Total -eq 2 -and $run.Details.WorkingMethods -eq 2 -and $run.Details.TotalMethods -eq 2 -and $run.Details.MethodElapsedMs.Count -eq 4) 'audit block scores applicable methods with timings'
$run=Invoke-AuditCleanup -VisibleFor 99
Check-Validation ($run.Exited -eq 'Exit-Script 1' -and $run.Details.CleanupVerified -eq $false -and $run.Details.CleanupVerificationAttempts -eq 5 -and $run.Calls -eq 5) 'audit block fails closed after the last attempt'
$run=Invoke-AuditCleanup -VisibleFor 0 -RemovalFailed $true
Check-Validation ($run.Exited -eq 'Exit-Script 1' -and $run.Details.CleanupVerificationAttempts -eq 0 -and $run.Calls -eq 0) 'failed removal exits without probing'
$run=Invoke-AuditCleanup -VisibleFor 2 -RegistryThrows $true
Check-Validation ($null -eq $run.Exited -and $run.Details.CleanupVerificationAttempts -eq 3 -and @($run.Warnings | Where-Object {$_ -like 'Registry verification unavailable*'}).Count -eq 1) 'a failing probe warns once across retries'

# Run the audit's own method probes so each method's state comes from defender.ps1.
$start=$code.IndexOf('$validationStates = [ordered]@{}')
$stop=$code.IndexOf('if ($m3Found) { Write-OK',$start)
Check-Validation ($start -gt 0 -and $stop -gt $start) 'audit probe block located'
$probeBlock=$code.Substring($start,$stop-$start)
Check-Validation ($probeBlock -notmatch '(Add|Set|Remove)-MpPreference\s+-' -and $probeBlock.Contains('Invoke-ExternalTool')) 'audit probe block is read-only and its tools are faked'
function Invoke-AuditProbes([bool]$PolicyHasEntry,[bool]$MpCmdRunPresent) {
    & {
        param($block,$policyHasEntry,$mpCmdRunPresent)
        $script:externalCalls=0
        function Get-MpPreference { [pscustomobject]@{ExclusionPath=@('C:\Other')} }
        function Get-ItemProperty { param([Parameter(Position=0)]$Path)
            if ($Path -like '*Policies*') { if ($policyHasEntry) {[pscustomobject]@{'C:\DefenderPerfTest_0000'=0}} else {throw 'no policy key'} }
            else {[pscustomobject]@{'C:\DefenderPerfTest_0000'=0;'C:\Other'=0}} }
        function Test-Path { $mpCmdRunPresent }
        function Invoke-ExternalTool { $script:externalCalls++; [pscustomobject]@{ExitCode=0} }
        function Get-MpSupportCabPath { $null }
        function Write-OK { }; function Write-Warn { }; function Write-Info { }; function Write-Bad { }
        $testExclPath='C:\DefenderPerfTest_0000'
        . ([scriptblock]::Create($block)) 6>$null
        [pscustomobject]@{States=$validationStates;Elapsed=$validationElapsed;Evidence=$validationEvidence;External=$script:externalCalls}
    } $probeBlock $PolicyHasEntry $MpCmdRunPresent
}
$run=Invoke-AuditProbes -PolicyHasEntry $false -MpCmdRunPresent $false
Check-Validation (($run.States.Values -join ',') -eq 'NotFound,Found,NotApplicable,Skipped' -and $run.External -eq 0) 'audit assigns NotApplicable to the policy key and Skipped without MpCmdRun.exe'
Check-Validation ($run.Evidence['CAB-MpRegistry']['SkipReason'] -eq 'MpCmdRun.exe not found' -and $run.Elapsed.Count -eq 4) 'audit records the skip reason and every method timing'
$run=Invoke-AuditProbes -PolicyHasEntry $true -MpCmdRunPresent $true
Check-Validation (($run.States.Values -join ',') -eq 'NotFound,Found,Found,Skipped' -and $run.External -eq 1) 'audit counts a policy entry it finds and skips a missing CAB'
Check-Validation ($run.Evidence['CAB-MpRegistry']['SkipReason'] -eq 'No fresh support CAB was generated') 'audit records the missing CAB reason'
Write-Host "[PASS] $($checks.Count) exclusion validation retry, scoring and timing checks."
