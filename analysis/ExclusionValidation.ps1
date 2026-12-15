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
    }
}

# Policy refresh after Remove-MpPreference can lag. Probe returns one boolean
# per available check: $true when the entry is gone, $false while visible.
# Fails closed (Verified=$false) if any check still sees it after the last try.
function Invoke-ExclusionCleanupCheck {
    param([Parameter(Mandatory)][scriptblock]$Probe,
        [int[]]$DelaysMs=@(250,500,1000,2000,4000),
        [scriptblock]$Sleep={param($ms) Start-Sleep -Milliseconds $ms})
    $attempts=0
    $waited=0
    $checks=@()
    foreach ($delay in $DelaysMs) {
        & $Sleep $delay
        $waited+=$delay
        $attempts++
        $checks=@(& $Probe)
        if ($checks -notcontains $false) {break}
    }
    $verified=if ($checks -contains $false) {$false} elseif ($checks.Count) {$true} else {$null}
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
