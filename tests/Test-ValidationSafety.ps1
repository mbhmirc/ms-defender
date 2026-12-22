#Requires -Version 5.1
# Safety of the temporary exclusion and of the support CAB the audit trusts.
# The audit blocks run with fake Defender cmdlets and fake tools. A guard
# checks that every command they call is a fake or a pure helper. Nothing here
# adds, removes or reads live Defender exclusions or runs MpCmdRun.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '../analysis/ExclusionValidation.ps1')
$checks=[Collections.Generic.List[string]]::new()
function Check-Safety([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Validation safety check failed: $Name"}
    $checks.Add($Name)
}
$defender=Join-Path $PSScriptRoot '../defender.ps1'
$code=[IO.File]::ReadAllText($defender)
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseInput($code,[ref]$tokens,[ref]$errors)
Check-Safety (@($errors).Count -eq 0) 'defender.ps1 parses'

# Every command an extracted block calls must be a fake or a pure helper.
function Assert-OnlyFakes([string]$Code,[string[]]$Allowed,[string]$Name) {
    $tree=[Management.Automation.Language.Parser]::ParseInput($Code,[ref]$null,[ref]$null)
    $commands=@($tree.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst]},$true))
    $dynamic=@($commands | Where-Object { -not $_.GetCommandName() })
    $unknown=@($commands | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -and $Allowed -notcontains $_ } | Sort-Object -Unique)
    Check-Safety ($dynamic.Count -eq 0 -and $unknown.Count -eq 0) "$Name calls only fakes and pure helpers (unexpected: $($unknown -join ', '))"
}

# ---------------------------------------------------------------------------
# F89: leftover test exclusions are found and reported, never removed.
$stale=@(Find-StaleValidationExclusion @('C:\DefenderPerfTest_1a2b3c4d','C:\ProgramData\DefenderPerfTest-0f\DefenderPerfTest_00112233445566778899aabbccddeeff',
    'D:\Data\DefenderPerfTestData','C:\Tools\defenderperftest_ABCDEF01\','N/A: Must be an administrator to view exclusions',$null,'C:\Other'))
Check-Safety ($stale.Count -eq 3 -and $stale -notcontains 'D:\Data\DefenderPerfTestData' -and $stale -notcontains 'C:\Other') 'stale test exclusions are recognised in old and new layouts'
Check-Safety (@(Find-StaleValidationExclusion @()).Count -eq 0 -and @(Find-StaleValidationExclusion $null).Count -eq 0) 'no exclusions, no stale entries'
$command=Get-StaleValidationCleanupCommand
Check-Safety ($command -match 'Remove-MpPreference -ExclusionPath' -and $command -notmatch '1a2b3c4d') 'cleanup command removes by pattern without naming a path'
$filter=[regex]::Match($command,"-match '([^']+)'").Groups[1].Value
Check-Safety ($filter -and 'C:\DefenderPerfTest_1a2b3c4d' -match $filter -and 'D:\Data\DefenderPerfTestData' -notmatch $filter) 'cleanup command uses the same name pattern'
$lab=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Test-LabValidation.ps1'))
$labRun=$lab.IndexOf('& $scriptPath')
Check-Safety ($lab.IndexOf('Find-StaleValidationExclusion') -gt 0 -and $lab.IndexOf('Find-StaleValidationExclusion') -lt $labRun -and
    $lab.Contains('Get-StaleValidationCleanupCommand')) 'the lab test refuses to start while an earlier test exclusion remains'
Check-Safety (-not $lab.Contains('-notin $before') -and $lab -notmatch '(Add|Set|Remove)-MpPreference\s+-') 'the lab test reports every leftover and removes nothing'

# Leftover administrator-only folders are found by their exact name shape.
$dirRoot=Join-Path ([IO.Path]::GetTempPath()) ('vsdirs_'+[guid]::NewGuid().ToString('N'))
try {
    foreach ($n in ('DefenderPerfTest-'+('a'*32)),('DefenderPerfTest-'+('0'*32)),'DefenderPerfTest-short','DefenderPerfTestData','Other') { [void][IO.Directory]::CreateDirectory((Join-Path $dirRoot $n)) }
    [IO.File]::WriteAllText((Join-Path $dirRoot ('DefenderPerfTest-'+('b'*32))),'synthetic')
    $dirs=@(Find-StaleValidationDirectory $dirRoot)
    Check-Safety ($dirs.Count -eq 2 -and @($dirs | Where-Object { (Split-Path -Leaf $_) -notmatch '^DefenderPerfTest-[0-9a-f]{32}$' }).Count -eq 0) 'leftover validation folders are recognised by name'
    Check-Safety (@(Find-StaleValidationDirectory (Join-Path $dirRoot 'missing')).Count -eq 0) 'a missing parent has no leftover folders'
} finally { Remove-Item -LiteralPath $dirRoot -Recurse -Force -ErrorAction SilentlyContinue }
$dirCommand=Get-StaleValidationDirectoryCleanupCommand
Check-Safety ($dirCommand -match 'Remove-Item' -and $dirCommand.Contains('DefenderPerfTest-') -and $dirCommand.Contains((Get-ValidationExclusionPattern)) -and
    $dirCommand -match '^if \(-not') 'the folder cleanup command deletes nothing while a test exclusion remains'

# ---------------------------------------------------------------------------
# F11: the protected validation folder (real, in a fresh temporary parent).
$elevated=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$parent=Join-Path ([IO.Path]::GetTempPath()) ('vsafety_'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($parent)
try {
    Check-Safety (-not (Test-ValidationProtectedDirectory $parent)) 'an ordinary inherited folder is not treated as protected'
    if ($elevated) {
        $protected=New-ValidationProtectedDirectory $parent
        Check-Safety ([IO.Path]::GetDirectoryName($protected) -eq $parent -and (Split-Path -Leaf $protected) -match '^DefenderPerfTest-[0-9a-f]{32}$') 'protected folder has a random name under the parent'
        $acl=Get-Acl -LiteralPath $protected
        $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
        $sids=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique)
        Check-Safety ($acl.AreAccessRulesProtected -and $owner -in 'S-1-5-18','S-1-5-32-544' -and ($sids -join ',') -eq 'S-1-5-18,S-1-5-32-544') 'protected folder grants only SYSTEM and Administrators'
        Check-Safety (Test-ValidationProtectedDirectory $protected) 'protected folder passes its own verification'
        $second=New-ValidationProtectedDirectory $parent
        Check-Safety ($second -ne $protected) 'each run uses a new folder'
    } else {
        $refused=$false
        try { [void](New-ValidationProtectedDirectory $parent) } catch { $refused=$true }
        Check-Safety $refused 'a non-elevated session cannot create the protected folder'
    }
} finally { Remove-Item -LiteralPath $parent -Recurse -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------------------
# F11: run the audit's own exclusion validation step with fakes.
$step=$ast.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Clauses[0].Item1.Extent.Text -eq '$ValidateExclusions' -and $n.Extent.Text.Contains('1b - Validating')},$true)
Check-Safety ($null -ne $step) 'exclusion validation step located'
$stepCode=$step.Extent.Text
$stepFakes='Write-Section','Write-Info','Write-OK','Write-Warn','Write-Bad','Write-Host','Add-MpPreference','Remove-MpPreference','Get-MpPreference',
    'Get-ItemProperty','Get-Item','Start-Sleep','Test-Path','Invoke-ExternalTool','Get-MpSupportCabPath','Get-FileSha256Hex','New-Item',
    'Read-DefenderCabRegistry','Test-DefenderCabExclusion','Remove-Item','Exit-Script','Get-Prop','New-ValidationProtectedDirectory','Find-StaleValidationDirectory'
$pure='Where-Object','ForEach-Object','Join-Path','Get-Date','Select-Object','Out-Null','Invoke-ExclusionCleanupCheck','Update-ExclusionValidationDetails',
    'New-ExclusionValidationDetails','Find-StaleValidationExclusion','Get-StaleValidationCleanupCommand','Get-StaleValidationDirectoryCleanupCommand'
Assert-OnlyFakes $stepCode ($stepFakes+$pure) 'exclusion validation step'
Check-Safety ($stepCode -notmatch 'SystemDrive|GetPathRoot') 'the test path is not built from a drive root'

# The harness records everything in $s, which the caller owns, so the state
# survives a stopped pipeline. 'stop' waits at the second probe until the
# caller stops the pipeline, which is what Ctrl+C does.
$harness={
        param($block,$case,$s,$helpers)
        if ($helpers) { . $helpers }
        function Write-Section { }
        function Write-Info([string]$m) { $s.Messages.Add("info $m"); if ($case['Throw'] -and $m -like 'Testing Method 2:*') {
            if ($case['Throw'] -eq 'stop') { $s.Waiting=$true; for ($i=0;$i -lt 600;$i++) { [Threading.Thread]::Sleep(50) } }
            throw 'probe failure' } }
        function Write-OK([string]$m) { $s.Messages.Add("ok $m") }
        function Write-Warn([string]$m) { $s.Messages.Add("warn $m") }
        function Write-Bad([string]$m) { $s.Messages.Add("bad $m") }
        function Write-Host { }
        function New-ValidationProtectedDirectory([string]$Parent) {
            if ($case['DirFails']) { throw 'cannot secure folder' }
            $d="C:\FakeValidationRoot\DefenderPerfTest-$([guid]::NewGuid().ToString('N'))"; $s.Dirs+=,@($Parent,$d); $d }
        function Find-StaleValidationDirectory([string]$Parent) { $s.Scanned+=$Parent; @($case['StaleDirs'] | Where-Object { $_ }) }
        function Add-MpPreference { param([string[]]$ExclusionPath) $s.Added+=$ExclusionPath
            if ($case['AddApplies'] -or -not $case['AddFails']) { foreach ($p in $ExclusionPath) {$s.Live.Add($p)} }
            if ($case['AddFails']) {throw 'add blocked'} }
        function Remove-MpPreference { param([string[]]$ExclusionPath) $s.Removed+=$ExclusionPath; if ($case['RemoveFails']) {throw 'remove blocked'}
            if (-not $case['StaysVisible']) { foreach ($p in $ExclusionPath) {[void]$s.Live.Remove($p)} } }
        function Get-MpPreference { [pscustomobject]@{ExclusionPath=@($case['Stale'])+@($s.Live)+'C:\Other'} }
        function Get-ItemProperty { throw 'registry read denied' }
        function Get-Item { $names=@($case['RegistryStale']); [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueNames -Value { $names }.GetNewClosure() -PassThru }
        function Start-Sleep { }
        function Test-Path { $false }
        function Invoke-ExternalTool { throw 'not expected' }
        function Get-MpSupportCabPath { $null }
        function Get-FileSha256Hex { $null }
        function New-Item { throw 'not expected' }
        function Read-DefenderCabRegistry { throw 'not expected' }
        function Test-DefenderCabExclusion { $false }
        function Remove-Item { param([string]$LiteralPath) $s.Deleted+=$LiteralPath }
        function Exit-Script([int]$Code) { throw "Exit-Script $Code" }
        function Get-Prop($Object,[string]$Name) { if ($Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name } }
        $ValidateExclusions=$true
        $prefs=Get-MpPreference
        $exclusionValidationDetails=New-ExclusionValidationDetails $true
        $s.Details=$exclusionValidationDetails
        try { . ([scriptblock]::Create($block)) } catch { $s.Failure=$_.Exception }
}
function New-StepState {
    @{Added=@();Removed=@();Deleted=@();Scanned=@();Messages=[Collections.Generic.List[string]]::new();Live=[Collections.Generic.List[string]]::new();Dirs=@();
        Details=$null;Failure=$null;Waiting=$false;Stopped=$false}
}
function Invoke-ValidationStep([hashtable]$Case) {
    $s=New-StepState
    & $harness $stepCode $Case $s $null
    [pscustomobject]$s
}
function Invoke-StoppedValidationStep {
    $s=New-StepState
    $ps=[PowerShell]::Create()
    try {
        [void]$ps.AddScript($harness.ToString()).AddArgument($stepCode).AddArgument(@{Throw='stop'}).AddArgument($s).AddArgument((Resolve-Path (Join-Path $PSScriptRoot '../analysis/ExclusionValidation.ps1')).Path)
        $async=$ps.BeginInvoke()
        $deadline=[DateTime]::UtcNow.AddSeconds(30)
        while (-not $s.Waiting -and -not $async.IsCompleted -and [DateTime]::UtcNow -lt $deadline) { [Threading.Thread]::Sleep(20) }
        $ps.Stop()
        try { [void]$ps.EndInvoke($async) } catch { $s.Stopped=$true }
        if ($ps.InvocationStateInfo.State -eq 'Stopped') { $s.Stopped=$true }
    } finally { $ps.Dispose() }
    [pscustomobject]$s
}
$commonData=[Environment]::GetFolderPath('CommonApplicationData')

$run=Invoke-ValidationStep @{}
Check-Safety ($null -eq $run.Failure) 'validation step completes with fakes'
$testPath=$run.Details.TemporaryPath
Check-Safety ($run.Added.Count -eq 1 -and $run.Added[0] -eq $testPath -and $run.Dirs.Count -eq 1 -and $run.Dirs[0][0] -eq $commonData) 'one exclusion is added inside a new folder under ProgramData'
Check-Safety ([IO.Path]::GetDirectoryName($testPath) -eq $run.Dirs[0][1] -and (Split-Path -Leaf $testPath) -match '^DefenderPerfTest_[0-9a-f]{32}$') 'the excluded path is random and sits inside the protected folder'
Check-Safety ([IO.Path]::GetDirectoryName($testPath) -ne [IO.Path]::GetPathRoot($testPath)) 'the excluded path is not at a drive root'
Check-Safety (@($run.Messages | Where-Object { $_.Contains((Split-Path -Leaf $testPath)) }).Count -eq 0) 'the console does not show the excluded path'
Check-Safety ($run.Removed.Count -eq 1 -and $run.Removed[0] -eq $testPath -and $run.Live.Count -eq 0 -and $run.Details.CleanupVerified -eq $true) 'the exclusion is removed and its removal verified'
Check-Safety ($run.Deleted -contains $run.Dirs[0][1] -and $run.Details.Executed) 'the protected folder is deleted once removal is verified'
Check-Safety ($run.Details.StaleTestExclusions -eq 0) 'no leftover test exclusions recorded'

$run=Invoke-ValidationStep @{Throw='error'}
Check-Safety ("$($run.Failure.Message)" -eq 'probe failure' -and $run.Added.Count -eq 1 -and ($run.Removed -join '|') -eq $run.Added[0] -and $run.Live.Count -eq 0) 'the exclusion is removed when a probe fails'
Check-Safety ($run.Deleted -notcontains $run.Dirs[0][1]) 'the protected folder is kept when removal is not verified after an error'
Check-Safety (@($run.Messages | Where-Object { $_ -like 'warn Keeping the administrator-only folder*' }).Count -eq 1) 'a folder kept after an error is reported'
$run=Invoke-StoppedValidationStep
Check-Safety ($run.Waiting -and $run.Stopped -and $null -eq $run.Failure -and $run.Added.Count -eq 1) 'the run was stopped mid-probe, as Ctrl+C does'
Check-Safety (($run.Removed -join '|') -eq $run.Added[0] -and $run.Live.Count -eq 0 -and $run.Deleted.Count -eq 0) 'the exclusion is removed when the run is stopped and the folder is kept'

$run=Invoke-ValidationStep @{AddFails=$true}
Check-Safety ($null -eq $run.Failure -and -not $run.Details.Executed -and $run.Details.SkippedReason -like '*add blocked*') 'a failed add skips validation'
Check-Safety (($run.Removed -join '|') -eq $run.Added[0] -and $run.Deleted -contains $run.Dirs[0][1]) 'a failed add is still followed by a removal request'

$run=Invoke-ValidationStep @{AddFails=$true;RemoveFails=$true}
Check-Safety ($null -eq $run.Failure -and $run.Deleted -contains $run.Dirs[0][1] -and
    @($run.Messages | Where-Object { $_ -like '*Keeping the administrator-only folder*' -or $_ -like '*Manual cleanup*' }).Count -eq 0) 'a blocked add and removal leave no folder and no misleading warning'
$run=Invoke-ValidationStep @{AddFails=$true;AddApplies=$true;RemoveFails=$true}
Check-Safety ($null -eq $run.Failure -and $run.Deleted.Count -eq 0 -and
    @($run.Messages | Where-Object { $_ -like 'warn Keeping the administrator-only folder*' }).Count -eq 1) 'a failed add that still shows as an exclusion keeps the folder'

$run=Invoke-ValidationStep @{DirFails=$true}
Check-Safety ($null -eq $run.Failure -and $run.Added.Count -eq 0 -and $run.Removed.Count -eq 0 -and $run.Details.SkippedReason -like 'Failed to create the protected test folder*cannot secure folder*') 'no exclusion is added without a protected folder'
Check-Safety (@($run.Messages | Where-Object { $_ -match 'Tamper Protection|test exclusion' }).Count -eq 0 -and
    @($run.Messages | Where-Object { $_ -like 'bad *protected test folder*' }).Count -eq 1) 'a folder failure is not reported as a blocked exclusion'

$run=Invoke-ValidationStep @{RemoveFails=$true}
Check-Safety ("$($run.Failure.Message)" -eq 'Exit-Script 1' -and $run.Details.CleanupVerified -eq $false -and $run.Deleted.Count -eq 0) 'a failed removal stops the run and keeps the protected folder'
$run=Invoke-ValidationStep @{StaysVisible=$true}
Check-Safety ("$($run.Failure.Message)" -eq 'Exit-Script 1' -and $run.Deleted.Count -eq 0) 'a removal that never shows keeps the protected folder'

$run=Invoke-ValidationStep @{Stale=@('C:\DefenderPerfTest_1a2b3c4d');RegistryStale=@('C:\DefenderPerfTest_1a2b3c4d','C:\DefenderPerfTest_99999999')}
Check-Safety ($null -eq $run.Failure -and $run.Details.StaleTestExclusions -eq 2) 'leftover test exclusions from the preference list and registry are counted'
Check-Safety (@($run.Messages | Where-Object { $_ -like 'warn*Remove-MpPreference*' }).Count -eq 1 -and @($run.Messages | Where-Object { $_ -match '1a2b3c4d|99999999' }).Count -eq 0) 'leftovers are reported with a cleanup command but not named'
Check-Safety ($run.Removed -notcontains 'C:\DefenderPerfTest_1a2b3c4d' -and $run.Removed.Count -eq 1) 'leftovers are never removed automatically'

$staleDirs=@(('C:\FakeValidationRoot\DefenderPerfTest-'+('c'*32)),('C:\FakeValidationRoot\DefenderPerfTest-'+('d'*32)))
$run=Invoke-ValidationStep @{StaleDirs=$staleDirs}
Check-Safety ($null -eq $run.Failure -and $run.Details.StaleTestDirectories -eq 2 -and ($run.Scanned -join '|') -eq $commonData) 'leftover validation folders under ProgramData are counted'
Check-Safety (@($run.Messages | Where-Object { $_ -like 'warn*2 administrator-only folder*' }).Count -eq 1 -and
    @($run.Messages | Where-Object { $_ -like 'warn*Remove-Item*' }).Count -eq 1 -and @($run.Messages | Where-Object { $_ -match 'cccc|dddd' }).Count -eq 0) 'leftover folders are reported with a cleanup command but not named'
Check-Safety (@($run.Deleted | Where-Object { $staleDirs -contains $_ }).Count -eq 0) 'leftover folders are never deleted automatically'

# ---------------------------------------------------------------------------
# F12: only a fresh CAB that Defender wrote to its own folder is used.
Check-Safety ($code -notmatch "TEMP[^\r\n]*MpSupportFiles\.cab") 'the audit no longer looks for a support CAB in TEMP'
$expandUse=@($ast.FindAll({param($n) ($n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -match '(^|\\)expand(\.exe)?$') -or
    ($n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value -match 'expand\.exe|^-F:')},$true))
Check-Safety ($expandUse.Count -eq 0) 'the audit only expands cabinets through the validated extractor'
Check-Safety (([regex]::Matches($code,'Invoke-DefenderCabExtraction|Read-DefenderCabRegistry')).Count -ge 3) 'each CAB consumer uses the validated extractor'
$names='Get-MpSupportCabCandidates','Get-DefenderOwnedSupportCab','Get-MpSupportCabPath','Get-FileSha256Hex','New-ReportCabSnapshot'
$functions=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $names -contains $n.Name},$false))
Check-Safety ($functions.Count -eq $names.Count) 'support CAB functions located'
$cabCode=($functions | ForEach-Object { $_.Extent.Text }) -join [Environment]::NewLine
$cabFakes='Get-Acl','Get-MpPreference','Get-Prop','Invoke-ExternalTool','Start-Sleep','Get-Date'
Assert-OnlyFakes $cabCode ($cabFakes+$names+'Test-Path','Get-Item','Get-FileHash','Join-Path','Select-Object','Where-Object','ForEach-Object') 'support CAB functions'

$system='S-1-5-18'; $admins='S-1-5-32-544'; $user='S-1-5-21-1000000000-2000000000-3000000000-1001'
$root=Join-Path ([IO.Path]::GetTempPath()) ('cabsafety_'+[guid]::NewGuid().ToString('N'))
$support=Join-Path $root 'Support'; $logLocation=Join-Path $root 'LogLocation'; $temp=Join-Path $root 'Temp'; $programFiles=Join-Path $root 'ProgramFiles'
foreach ($d in $support,$logLocation,$temp,(Join-Path $programFiles 'Windows Defender')) { [void][IO.Directory]::CreateDirectory($d) }
[IO.File]::WriteAllBytes((Join-Path $programFiles 'Windows Defender\MpCmdRun.exe'),[byte[]]@())
$saved=@{TEMP=$env:TEMP;ProgramFiles=$env:ProgramFiles}
function Invoke-CabCase([hashtable]$Case) {
    & {
        param($cabCode,$case,$support,$logLocation,$temp)
        $s=@{Clock=[datetime]'2026-01-01T12:00:00';Owners=@{};Calls=0}
        if ($case['Owners']) { $s.Owners=$case['Owners'] }
        function Get-Date { $s.Clock }
        function Start-Sleep { param([int]$Milliseconds,[int]$Seconds) $s.Clock=$s.Clock.AddMilliseconds($Milliseconds+1000*$Seconds) }
        function Get-Acl { param([string]$LiteralPath) $sid=$s.Owners[(Split-Path -Leaf (Split-Path -Parent $LiteralPath))]
            if (-not $sid) { throw 'no owner' }
            [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { [pscustomobject]@{Value=$sid} }.GetNewClosure() -PassThru }
        function Get-MpPreference { [pscustomobject]@{SupportLogLocation=$case['LogLocation']} }
        function Get-Prop($Object,[string]$Name) { if ($Object -and $Object.PSObject.Properties[$Name]) { $Object.$Name } }
        function Invoke-ExternalTool { $s.Calls++
            foreach ($w in @($case['Writes'] | Where-Object { $_ })) { $p=Join-Path $w[0] 'MpSupportFiles.cab'; [IO.File]::WriteAllText($p,'synthetic'); [IO.File]::SetLastWriteTime($p,$s.Clock.AddSeconds($w[1])) }
            [pscustomobject]@{ExitCode=0;Output=@()} }
        . ([scriptblock]::Create($cabCode))
        if ($case['Candidates']) { function Get-MpSupportCabCandidates { @($support,$logLocation) | ForEach-Object { Join-Path $_ 'MpSupportFiles.cab' } } }
        $snapshot=$null; $failure=$null
        try { $snapshot=New-ReportCabSnapshot -Strict:([bool]$case['Strict']) } catch { $failure=$_.Exception.Message }
        [pscustomobject]@{Snapshot=$snapshot;Failure=$failure;Calls=$s.Calls}
    } $cabCode $Case $support $logLocation $temp
}
function Reset-CabFolders {
    foreach ($d in $support,$logLocation,$temp) { Get-ChildItem -LiteralPath $d -Force | Remove-Item -Recurse -Force }
}
try {
    $env:TEMP=$temp; $env:ProgramFiles=$programFiles
    # Candidates: Defender's support folder and a rooted SupportLogLocation, never TEMP.
    $listed=@(& { param($cabCode)
        function Get-MpPreference { [pscustomobject]@{SupportLogLocation='D:\Logs'} }
        function Get-Prop($Object,[string]$Name) { $Object.$Name }
        . ([scriptblock]::Create($cabCode)); @(Get-MpSupportCabCandidates) } $cabCode)
    Check-Safety ($listed.Count -eq 2 -and $listed[0] -eq (Join-Path $commonData 'Microsoft\Windows Defender\Support\MpSupportFiles.cab') -and
        $listed[1] -eq 'D:\Logs\MpSupportFiles.cab' -and @($listed | Where-Object { $_ -like "$temp*" }).Count -eq 0) 'CAB candidates are Defender locations only'
    $listed=@(& { param($cabCode)
        function Get-MpPreference { [pscustomobject]@{SupportLogLocation='Logs'} }
        function Get-Prop($Object,[string]$Name) { $Object.$Name }
        . ([scriptblock]::Create($cabCode)); @(Get-MpSupportCabCandidates) } $cabCode)
    Check-Safety ($listed.Count -eq 1) 'a relative SupportLogLocation is ignored'

    # A CAB planted in TEMP with a future timestamp is never the fresh snapshot.
    Reset-CabFolders
    $planted=Join-Path $temp 'MpSupportFiles.cab'; [IO.File]::WriteAllText($planted,'synthetic'); [IO.File]::SetLastWriteTime($planted,[datetime]'2026-01-02')
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{Temp=$system}}
    Check-Safety ($r.Failure -like '*no fresh*' -and $r.Calls -eq 1) 'strict mode rejects a CAB planted in TEMP'
    $r=Invoke-CabCase @{Candidates=$true;Owners=@{Temp=$system}}
    Check-Safety ($null -eq $r.Failure -and $null -eq $r.Snapshot.Path) 'the audit ignores a CAB planted in TEMP'

    # A fresh CAB in Defender's folder that a standard user owns is rejected.
    Reset-CabFolders
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{Support=$user};Writes=,@($support,1)}
    Check-Safety ($r.Failure -like '*no fresh*') 'strict mode rejects a CAB owned by a standard user'
    Check-Safety ($r.Failure -like "*$user*") 'the rejected owner is reported in strict mode'
    Reset-CabFolders
    $r=Invoke-CabCase @{Candidates=$true;Owners=@{Support=$user};Writes=,@($support,1)}
    Check-Safety ($null -eq $r.Snapshot.Path -and $r.Snapshot.Error -like "*$user*") 'the rejected owner is recorded with the snapshot'
    $diag=@(& { param($cabCode,$support,$user)
        # Keep the owner on the object. A closure loses it once the module is loaded in this session.
        function Get-Acl { [pscustomobject]@{Owner=$user} | Add-Member -MemberType ScriptMethod -Name GetOwner -Value { [pscustomobject]@{Value=$this.Owner} } -PassThru }
        function Get-Date { [datetime]'2026-01-01T12:00:00' }
        function Start-Sleep { }
        . ([scriptblock]::Create($cabCode))
        function Get-MpSupportCabCandidates { Join-Path $support 'MpSupportFiles.cab' }
        $d=@{}; $p=Get-MpSupportCabPath -TimeoutSeconds 0 -AllowStaleFallback:$false -Diagnostics $d; [pscustomobject]@{Path=$p;Rejected=$d['Rejected']} } $cabCode $support $user)
    Check-Safety ($diag.Count -eq 1 -and $null -eq $diag[0].Path -and $diag[0].Rejected -like "*$user*") 'the CAB search returns the rejection reason to its caller'

    # The CAB Defender writes during this run is accepted.
    Reset-CabFolders
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{Support=$system};Writes=,@($support,1)}
    Check-Safety ($null -eq $r.Failure -and $r.Snapshot.Fresh -and $r.Snapshot.Path -eq (Join-Path $support 'MpSupportFiles.cab') -and $r.Snapshot.SHA256) 'a fresh SYSTEM-owned CAB is the snapshot'
    Reset-CabFolders
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{LogLocation=$admins};Writes=,@($logLocation,1)}
    Check-Safety ($null -eq $r.Failure -and $r.Snapshot.Fresh -and $r.Snapshot.Path -eq (Join-Path $logLocation 'MpSupportFiles.cab')) 'a fresh CAB in SupportLogLocation owned by Administrators is the snapshot'

    # An older trusted CAB is only a labelled stale fallback.
    Reset-CabFolders
    $old=Join-Path $support 'MpSupportFiles.cab'; [IO.File]::WriteAllText($old,'synthetic'); [IO.File]::SetLastWriteTime($old,[datetime]'2025-12-31')
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{Support=$admins}}
    Check-Safety ($r.Failure -like '*no fresh*') 'strict mode rejects an older CAB'
    $r=Invoke-CabCase @{Candidates=$true;Owners=@{Support=$admins}}
    Check-Safety ($r.Snapshot.Path -eq $old -and -not $r.Snapshot.Fresh -and $r.Snapshot.StaleFallbackUsed) 'an older trusted CAB is a labelled stale fallback'

    # A timestamp well in the future is not evidence of this run.
    Reset-CabFolders
    $r=Invoke-CabCase @{Strict=$true;Candidates=$true;Owners=@{Support=$system};Writes=,@($support,86400)}
    Check-Safety ($r.Failure -like '*no fresh*') 'strict mode rejects a future timestamp'
    $r=Invoke-CabCase @{Candidates=$true;Owners=@{Support=$system};Writes=,@($support,86400)}
    Check-Safety ($null -eq $r.Snapshot.Path) 'a future timestamp is never used as a fallback'

    # A folder with the CAB name is not a CAB.
    Reset-CabFolders
    [void][IO.Directory]::CreateDirectory((Join-Path $support 'MpSupportFiles.cab'))
    $r=Invoke-CabCase @{Candidates=$true;Owners=@{Support=$system}}
    Check-Safety ($null -eq $r.Snapshot.Path) 'a directory named like the CAB is ignored'
}
finally {
    $env:TEMP=$saved.TEMP; $env:ProgramFiles=$saved.ProgramFiles
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "[PASS] $($checks.Count) exclusion validation and support CAB safety checks."
