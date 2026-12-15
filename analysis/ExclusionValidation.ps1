# Bookkeeping for -ValidateExclusions. The audit supplies the live probes;
# these helpers only retry, score and record, so they can run offline.

function New-ExclusionValidationDetails([bool]$Requested) {
    [ordered]@{
        Requested       = $Requested
        Executed        = $false
        TemporaryPath   = $null
        Results         = [ordered]@{}
        Evidence        = [ordered]@{}
        WorkingMethods  = 0
        TotalMethods    = 0
        BestMethod      = $null
        CleanupVerified = $null
        SkippedReason   = $null
        MethodStates    = [ordered]@{}
        MethodElapsedMs = [ordered]@{}
        ApplicableMethods    = @()
        SkippedMethods       = @()
        NotApplicableMethods = @()
        CleanupVerificationAttempts = 0
        CleanupVerificationWaitMs   = 0
        StaleTestExclusions         = 0
        StaleTestDirectories        = 0
    }
}

# Test exclusions end in \DefenderPerfTest_<hex>. A run that was killed can
# leave one behind. Callers report these; they never remove them automatically.
function Get-ValidationExclusionPattern { '\\DefenderPerfTest_[0-9a-f]+\\?$' }

function Find-StaleValidationExclusion([object[]]$Path) {
    $pattern=Get-ValidationExclusionPattern
    @($Path | Where-Object { $_ -is [string] -and $_ -match $pattern } | Sort-Object -Unique)
}

# A command a person can review and run. It does not name any path, so the
# console and transcript do not reveal where an exclusion still applies.
function Get-StaleValidationCleanupCommand {
    "(Get-MpPreference).ExclusionPath | Where-Object { `$_ -match '$(Get-ValidationExclusionPattern)' } | ForEach-Object { Remove-MpPreference -ExclusionPath `$_ }"
}

# Each run creates an administrator-only DefenderPerfTest-<32 hex> folder. A
# killed or blocked run can leave one behind. Callers report these by count.
function Find-StaleValidationDirectory([string]$Parent) {
    if ([string]::IsNullOrWhiteSpace($Parent) -or -not [IO.Directory]::Exists($Parent)) { return @() }
    try {
        @([IO.Directory]::GetDirectories($Parent,'DefenderPerfTest-*') | Where-Object { [IO.Path]::GetFileName($_) -match '^DefenderPerfTest-[0-9a-f]{32}$' } | Sort-Object)
    }
    catch { @() }
}

# Deletes leftover folders only while no test exclusion remains, because an
# exclusion may still point inside one of them.
function Get-StaleValidationDirectoryCleanupCommand {
    "if (-not ((Get-MpPreference).ExclusionPath | Where-Object { `$_ -match '$(Get-ValidationExclusionPattern)' })) { Get-ChildItem -LiteralPath `$env:ProgramData -Directory -Force | Where-Object { `$_.Name -match '^DefenderPerfTest-[0-9a-f]{32}$' } | Remove-Item -Recurse -Force }"
}

# The temporary exclusion lives inside a new folder that only SYSTEM and
# Administrators can change, so no other user can create the excluded path.
# The folder is created with its protected DACL in one call and checked
# afterwards, in case anything else created it first.
function Test-ValidationProtectedDirectory([string]$Path) {
    $trusted='S-1-5-18','S-1-5-32-544'
    try {
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
        if (-not $acl.AreAccessRulesProtected) { return $false }
        if ($trusted -notcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return $false }
        foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $trusted -notcontains $rule.IdentityReference.Value) { return $false }
        }
        return $true
    }
    catch { return $false }
}

function New-ValidationProtectedDirectory([Parameter(Mandatory)][string]$Parent) {
    $system=New-Object Security.Principal.SecurityIdentifier 'S-1-5-18'
    $admins=New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'
    $security=New-Object Security.AccessControl.DirectorySecurity
    $security.SetOwner($admins)
    $security.SetAccessRuleProtection($true,$false)
    foreach ($sid in $system,$admins) {
        $security.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
    }
    $path=[string](Join-Path $Parent ('DefenderPerfTest-' + [guid]::NewGuid().ToString('N')))
    if (Test-Path -LiteralPath $path) { throw 'The validation folder already exists.' }
    # Windows PowerShell has Directory.CreateDirectory(path, security); .NET Core has the ACL extension.
    $create=[IO.Directory].GetMethod('CreateDirectory',[type[]]@([string],[Security.AccessControl.DirectorySecurity]))
    if ($create) { [void][IO.Directory]::CreateDirectory($path,$security) }
    else { [IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $path),$security) }
    if (-not (Test-ValidationProtectedDirectory $path)) { throw 'The validation folder is not restricted to SYSTEM and Administrators.' }
    $path
}

# Policy refresh after Remove-MpPreference can lag. Probe returns one boolean
# per available check: $true when the entry is gone, $false while visible.
# Fails closed (Verified=$false) if any check still sees it after the last try.
# Once a check has seen the entry, an attempt with fewer checks answering (one
# unavailable) cannot clear it; only no sighting at all leaves it unverified.
function Invoke-ExclusionCleanupCheck {
    param([Parameter(Mandatory)][scriptblock]$Probe,
        [int[]]$DelaysMs=@(250,500,1000,2000,4000),
        [scriptblock]$Sleep={param($ms) Start-Sleep -Milliseconds $ms})
    $attempts=0
    $waited=0
    $checks=@()
    $needed=0
    foreach ($delay in $DelaysMs) {
        & $Sleep $delay
        $waited+=$delay
        $attempts++
        $checks=@(& $Probe)
        if ($checks -contains $false) {if ($checks.Count -gt $needed) {$needed=$checks.Count}}
        elseif ($checks.Count -ge $needed) {break}
    }
    $verified=if ($checks -contains $false -or $checks.Count -lt $needed) {$false} elseif ($checks.Count) {$true} else {$null}
    [pscustomobject]@{Verified=$verified;Attempts=$attempts;WaitMs=$waited}
}

# States: Found, NotFound, Skipped (the method could not run) or NotApplicable
# (it cannot see a local Add-MpPreference entry). Score over Found+NotFound.
function Update-ExclusionValidationDetails {
    param([Parameter(Mandatory)]$Details,[Parameter(Mandatory)][Collections.IDictionary]$States,
        [Collections.IDictionary]$ElapsedMs=@{})
    $results=[ordered]@{}
    $stateMap=[ordered]@{}
    $elapsed=[ordered]@{}
    $applicable=@()
    $skipped=@()
    $notApplicable=@()
    foreach ($name in @($States.Keys)) {
        $state=[string]$States[$name]
        if ($state -notin 'Found','NotFound','Skipped','NotApplicable') {throw "Unknown validation state '$state' for $name."}
        $results[$name]=$state -eq 'Found'
        $stateMap[$name]=$state
        if ($ElapsedMs.Contains($name)) {$elapsed[$name]=[long]$ElapsedMs[$name]}
        if ($state -eq 'Skipped') {$skipped+=$name}
        elseif ($state -eq 'NotApplicable') {$notApplicable+=$name}
        else {$applicable+=$name}
    }
    $working=@($applicable | Where-Object {$results[$_]})
    $Details['Results']=$results
    $Details['MethodStates']=$stateMap
    $Details['MethodElapsedMs']=$elapsed
    $Details['ApplicableMethods']=$applicable
    $Details['SkippedMethods']=$skipped
    $Details['NotApplicableMethods']=$notApplicable
    $Details['WorkingMethods']=$working.Count
    $Details['TotalMethods']=$applicable.Count
    $Details['BestMethod']=if ($working.Count) {$working[0]} else {$null}
    [pscustomobject]@{WorkingMethods=$working.Count;TotalMethods=$applicable.Count;BestMethod=$Details['BestMethod']}
}
